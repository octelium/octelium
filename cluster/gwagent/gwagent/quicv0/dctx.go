/*
 * Copyright Octelium Labs, LLC. All rights reserved.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License version 3,
 * as published by the Free Software Foundation of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package quicv0

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/pkg/errors"
	"github.com/quic-go/quic-go"
	"go.uber.org/zap"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

type dctx struct {
	id string

	createdAt time.Time

	connStartedAt time.Time

	mu       sync.Mutex
	isClosed bool
	conn     *quic.Conn

	sendCh    chan []byte
	processCh chan []byte

	cancelFn context.CancelFunc
	tunCh    chan<- []byte
	addrs    []netip.Prefix

	svcCIDRs []netip.Prefix

	mtu int

	stats *packetStats
}

func newDctx(sess *corev1.Session,
	conn *quic.Conn, tunCh chan<- []byte, svcCIDRs []netip.Prefix, mtu int, stats *packetStats) *dctx {

	zap.L().Debug("Creating a new dctx", zap.String("sessionUID", sess.Metadata.Uid), zap.Int("mtu", mtu))

	ret := &dctx{
		id:            sess.Metadata.Uid,
		createdAt:     time.Now(),
		connStartedAt: sess.Status.Connection.StartedAt.AsTime(),
		conn:          conn,
		sendCh:        make(chan []byte, 1024),
		processCh:     make(chan []byte, 1024),
		tunCh:         tunCh,
		mtu:           mtu,
		stats:         stats,
	}

	for _, addr := range sess.Status.Connection.Addresses {
		if addr.V4 != "" && ucorev1.ToSession(sess).HasV4() {
			ret.addrs = append(ret.addrs, netip.MustParsePrefix(addr.V4))
		}
		if addr.V6 != "" && ucorev1.ToSession(sess).HasV6() {
			ret.addrs = append(ret.addrs, netip.MustParsePrefix(addr.V6))
		}
	}

	for _, cidr := range svcCIDRs {
		if cidr.Addr().Is4() && ucorev1.ToSession(sess).HasV4() {
			ret.svcCIDRs = append(ret.svcCIDRs, cidr)
		}

		if cidr.Addr().Is6() && ucorev1.ToSession(sess).HasV6() {
			ret.svcCIDRs = append(ret.svcCIDRs, cidr)
		}
	}

	return ret
}

func (d *dctx) close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.isClosed {
		return nil
	}
	zap.L().Debug("Closing dctx", zap.String("id", d.id))
	d.isClosed = true
	if d.cancelFn != nil {
		d.cancelFn()
	}
	d.conn.CloseWithError(12, "")
	zap.L().Debug("dctx is now closed", zap.String("id", d.id))
	return nil
}

func (d *dctx) runAndWait(ctx context.Context) error {
	ctx, cancelFn := context.WithCancel(ctx)

	d.mu.Lock()
	if d.isClosed {
		d.mu.Unlock()
		cancelFn()
		return nil
	}
	d.cancelFn = cancelFn
	d.mu.Unlock()

	zap.L().Debug("Starting running dctx", zap.String("id", d.id))

	go d.startReceiveLoop(ctx)
	go d.startSendLoop(ctx)
	go d.startProcessLoop(ctx)

	zap.L().Debug("Waiting for dctx to close", zap.String("id", d.id))

	select {
	case <-ctx.Done():
		zap.L().Debug("closing dctx due to ctx closed", zap.String("id", d.id))
	case <-d.conn.Context().Done():
		zap.L().Debug("closing dctx due to conn dctx closed", zap.String("id", d.id))
	}

	return d.close()
}

func (d *dctx) startProcessLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case buf := <-d.processCh:
			if reason := d.checkPacket(buf); reason != dropReasonNone {
				d.stats.received.addDrop(reason)
				continue
			}

			select {
			case d.tunCh <- buf:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (d *dctx) checkPacket(buf []byte) dropReason {
	lenBuf := len(buf)
	if lenBuf < ipv4.HeaderLen || lenBuf > d.mtu {
		return dropReasonMalformed
	}

	var src netip.Addr
	var dst netip.Addr
	var proto uint8

	switch buf[0] >> 4 {
	case ipv4.Version:
		var srcBytes [4]byte
		var dstBytes [4]byte
		copy(srcBytes[:], buf[IPv4offsetSrc:IPv4offsetSrc+net.IPv4len])
		copy(dstBytes[:], buf[IPv4offsetDst:IPv4offsetDst+net.IPv4len])

		src = netip.AddrFrom4(srcBytes)
		dst = netip.AddrFrom4(dstBytes)
		proto = buf[IPv4offsetProtocol]
	case ipv6.Version:
		if lenBuf < ipv6.HeaderLen {
			return dropReasonMalformed
		}

		var srcBytes [16]byte
		var dstBytes [16]byte
		copy(srcBytes[:], buf[IPv6offsetSrc:IPv6offsetSrc+net.IPv6len])
		copy(dstBytes[:], buf[IPv6offsetDst:IPv6offsetDst+net.IPv6len])

		src = netip.AddrFrom16(srcBytes)
		dst = netip.AddrFrom16(dstBytes)
	default:
		return dropReasonMalformed
	}

	if !d.isSrcValid(src) {
		return dropReasonInvalidSource
	}

	if !d.isDstValid(dst, proto) {
		return dropReasonInvalidDestination
	}

	return dropReasonNone
}

func (d *dctx) isSrcValid(src netip.Addr) bool {
	for _, addr := range d.addrs {
		if addr.Contains(src) {
			return true
		}
	}
	return false
}

const (
	gwReservedBitsV4 = 28
	gwReservedBitsV6 = 124
)

func (d *dctx) isDstValid(dst netip.Addr, proto uint8) bool {
	for _, cidr := range d.svcCIDRs {
		if !cidr.Contains(dst) {
			continue
		}

		if dst.Is4() && proto == unix.IPPROTO_ICMP {
			return true
		}

		return !isGWReservedAddr(cidr, dst)
	}
	return false
}

func isGWReservedAddr(cidr netip.Prefix, addr netip.Addr) bool {
	if addr.Is4() {
		if netip.PrefixFrom(cidr.Masked().Addr(), gwReservedBitsV4).Contains(addr) {
			return true
		}

		return addr == getBroadcastAddrV4(cidr)
	}

	return netip.PrefixFrom(cidr.Masked().Addr(), gwReservedBitsV6).Contains(addr)
}

func getBroadcastAddrV4(cidr netip.Prefix) netip.Addr {
	addr := cidr.Masked().Addr().As4()
	binary.BigEndian.PutUint32(addr[:], binary.BigEndian.Uint32(addr[:])|^uint32(0)>>cidr.Bits())
	return netip.AddrFrom4(addr)
}

func (d *dctx) startReceiveLoop(ctx context.Context) {

	mtu := d.mtu
	for {
		select {
		case <-ctx.Done():
			return
		default:
			msg, err := d.conn.ReceiveDatagram(ctx)
			if err != nil {
				zap.L().Debug("Could not rcv message", zap.String("id", d.id))
				time.Sleep(100 * time.Millisecond)
				continue
			}
			lenMsg := len(msg)
			if lenMsg < ipv4.HeaderLen || lenMsg > mtu {
				d.stats.received.addDrop(dropReasonMalformed)
				continue
			}
			select {
			case d.processCh <- msg:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (d *dctx) startSendLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case buf := <-d.sendCh:
			if err := d.conn.SendDatagram(buf); err != nil {
				if !errors.Is(err, net.ErrClosed) {
					d.stats.sent.addDrop(getSendDropReason(err))
				}
				zap.L().Debug("Could not send message",
					zap.String("id", d.id), zap.Error(err), zap.Int("packet len", len(buf)))
				time.Sleep(100 * time.Millisecond)
				continue
			}

			d.stats.sent.add(len(buf))
		}
	}
}
