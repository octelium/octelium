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
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/quicv0"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/jwkctl"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/ocrypto"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/pkg/errors"
	"github.com/quic-go/quic-go"
	"go.uber.org/zap"
	"golang.zx2c4.com/wireguard/tun"
)

type QUICController struct {
	octeliumC octeliumc.ClientInterface
	lis       *quic.Listener

	cancelFn context.CancelFunc
	jwkCtl   *jwkctl.Controller

	tunWriteCh chan []byte
	tunReadCh  chan []byte

	tundev tun.Device

	lookupMap lookupMap
	dctxMap   dctxMap

	mu sync.Mutex

	gwName string

	crtMan ocrypto.TLSCertificateManager

	svcCIDRs []netip.Prefix

	fwRules []fwRule

	mtu int

	queuedPackets      atomic.Int64
	queuedPacketsSetAt time.Time

	isRunning atomic.Bool
	stats     packetStats
}

type lookupMap struct {
	sync.RWMutex
	lookupMap map[string]*dctx
}

type dctxMap struct {
	sync.RWMutex
	dctxMap map[string]*dctx
}

func New(ctx context.Context, octeliumC octeliumc.ClientInterface, gwName string) (*QUICController, error) {
	ret := &QUICController{
		octeliumC:  octeliumC,
		tunReadCh:  make(chan []byte, 1024),
		tunWriteCh: make(chan []byte, 1024),
		dctxMap: dctxMap{
			dctxMap: make(map[string]*dctx),
		},
		lookupMap: lookupMap{
			lookupMap: make(map[string]*dctx),
		},
		gwName: gwName,
	}
	var err error

	ret.jwkCtl, err = jwkctl.NewJWKController(ctx, octeliumC, &jwkctl.Opts{
		IsVerificationMode: true,
	})
	if err != nil {
		return nil, err
	}

	ret.observeMetrics()

	zap.L().Debug("Created a QUICv0 controller")

	return ret, nil
}

func (c *QUICController) Run(ctx context.Context) error {
	var err error

	ctx, cancelFn := context.WithCancel(ctx)
	c.cancelFn = cancelFn
	zap.L().Debug("Starting running QUIC controller")

	gw, err := c.octeliumC.CoreC().GetGateway(ctx, &rmetav1.GetOptions{Name: c.gwName})
	if err != nil {
		return err
	}

	if gw.Status.Quicv0 == nil {
		return errors.Errorf("status.quicv0 is not defined")
	}

	cc, err := c.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		return err
	}

	zap.L().Debug("dev MTU", zap.Int("mtu", ucorev1.ToClusterConfig(cc).GetDevMTUQUIV0()))

	c.mtu = ucorev1.ToClusterConfig(cc).GetDevMTUQUIV0()

	if gw.Status.Cidr.V4 != "" {
		c.svcCIDRs = append(c.svcCIDRs, netip.MustParsePrefix(gw.Status.Cidr.V4))
	}
	if gw.Status.Cidr.V6 != "" {
		c.svcCIDRs = append(c.svcCIDRs, netip.MustParsePrefix(gw.Status.Cidr.V6))
	}

	if err := c.jwkCtl.Run(ctx); err != nil {
		return err
	}

	if err := c.createTunDev(ctx, gw, cc); err != nil {
		return errors.Errorf("Could not create tundev: %+v", err)
	}

	c.fwRules = getFWRules(gw, cc)
	if err := setFirewall(c.fwRules); err != nil {
		zap.L().Warn("Could not set the QUICv0 firewall rules", zap.Error(err))
	}

	if err := c.runTunDev(ctx); err != nil {
		return errors.Errorf("Could not run tundev: %+v", err)
	}

	tlsCfg, err := c.getTLSConfig(ctx)
	if err != nil {
		return err
	}

	quicCfg, err := c.getQUICCfg(ctx)
	if err != nil {
		return err
	}

	addr := fmt.Sprintf(":%d", gw.Status.Quicv0.Port)
	zap.L().Debug("Starting a QUIC server", zap.String("addr", addr))
	c.lis, err = quic.ListenAddr(addr, tlsCfg, quicCfg)
	if err != nil {
		return err
	}

	c.isRunning.Store(true)

	go c.startLoop(ctx)
	go c.runFirewallLoop(ctx)

	zap.L().Debug("QUIC controller is now running")

	return nil
}

const firewallCheckPeriod = 5 * time.Second

func (c *QUICController) runFirewallLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(firewallCheckPeriod):
			if err := ensureFirewall(ctx, c.fwRules); err != nil {
				zap.L().Warn("Could not ensure the QUICv0 firewall rules", zap.Error(err))
			}
		}
	}
}

func (c *QUICController) startLoop(ctx context.Context) {
	for {
		conn, err := c.lis.Accept(ctx)
		if err != nil {
			if ctx.Err() == nil {
				c.isRunning.Store(false)
				zap.L().Error("The QUICv0 listener has stopped. Clients cannot connect anymore", zap.Error(err))
			}
			return
		}
		go c.handleConnection(ctx, conn)
	}
}

func (c *QUICController) handleConnection(ctx context.Context, conn *quic.Conn) {
	if err := c.doHandleConnection(ctx, conn); err != nil {
		recordSetup(ctx, err)
		conn.CloseWithError(8, "")
		zap.L().Debug("Could not handle connection", zap.Error(err))
	}
}

const hdrSize = 8

func (c *QUICController) getBuf(ctx context.Context, stream *quic.Stream, desiredType uint32) ([]byte, error) {
	payload, typ, err := decodeMsg(stream)
	if err != nil {
		return nil, err
	}

	if typ != desiredType {
		return nil, errors.Errorf("Invalid msg type. Desired type = %d", desiredType)
	}

	return payload, nil
}

func decodeMsg(stream *quic.Stream) ([]byte, uint32, error) {
	hdr := make([]byte, hdrSize)
	if _, err := io.ReadFull(stream, hdr); err != nil {
		return nil, 0, errors.Wrap(err, "Could not read message header")
	}

	payloadSize := binary.BigEndian.Uint32(hdr[:4])
	typ := binary.BigEndian.Uint32(hdr[4:hdrSize])

	if typ == 0 {
		return nil, 0, errors.Errorf("Invalid msg type")
	}

	if payloadSize == 0 || payloadSize > 4096 {
		return nil, 0, errors.Errorf("Invalid payload size: %d", payloadSize)
	}

	payload := make([]byte, payloadSize)
	if _, err := io.ReadFull(stream, payload); err != nil {
		return nil, 0, errors.Wrap(err, "Could not read message payload")
	}

	return payload, typ, nil
}

func (c *QUICController) doInit(ctx context.Context, stream *quic.Stream) (*corev1.Session, error) {
	buf, err := c.getBuf(ctx, stream, 1)
	if err != nil {
		return nil, err
	}

	req := &quicv0.InitRequest{}

	if err := pbutils.Unmarshal(buf[:], req); err != nil {
		return nil, err
	}

	claims, err := c.jwkCtl.VerifyAccessToken(req.AccessToken)
	if err != nil {
		return nil, newSetupError(getAccessTokenReason(err), err)
	}

	sess, err := c.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: claims.SessionUID})
	if err != nil {
		return nil, newSetupError(getSessionLookupReason(err), err)
	}

	if !ucorev1.ToSession(sess).IsValid() {
		return nil, newSetupError(getInvalidSessionReason(sess), errors.Errorf("The Session is not valid"))
	}

	if sess.Status.Authentication.TokenID != claims.TokenID {
		return nil, newSetupError(metrics.TunnelSetupReasonAccessTokenReplaced, errors.Errorf("Invalid claims"))
	}

	zap.L().Debug("Found Session", zap.String("session", sess.Metadata.Uid))

	if !ucorev1.ToSession(sess).IsClient() {
		return nil, newSetupError(metrics.TunnelSetupReasonSessionNotConnected,
			errors.Errorf("Not a CLIENT Session"))
	}

	if sess.Status.Connection == nil {
		return nil, newSetupError(metrics.TunnelSetupReasonSessionNotConnected,
			errors.Errorf("This Session is not Connected"))
	}

	if sess.Status.Connection.Type != corev1.Session_Status_Connection_QUICV0 {
		return nil, newSetupError(metrics.TunnelSetupReasonSessionNotConnected,
			errors.Errorf("Not a QUIC connection"))
	}

	if sess.Status.IsLocked {
		return nil, newSetupError(metrics.TunnelSetupReasonSessionLocked, errors.Errorf("Session is locked"))
	}

	resp := &quicv0.InitResponse{
		Type: quicv0.InitResponse_OK,
	}

	if err := c.writeResponse(ctx, stream, resp, 1); err != nil {
		return nil, err
	}
	return sess, nil
}

func (c *QUICController) writeResponse(ctx context.Context, stream *quic.Stream, resp pbutils.Message, typ uint32) error {

	buf, err := encodeMsg(resp, typ)
	if err != nil {
		return err
	}
	if _, err := stream.Write(buf); err != nil {
		return err
	}

	return nil
}

func encodeMsg(resp pbutils.Message, typ uint32) ([]byte, error) {

	respBytes, err := pbutils.Marshal(resp)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, len(respBytes)+hdrSize)

	binary.BigEndian.PutUint32(buf[0:4], uint32(len(respBytes)))
	binary.BigEndian.PutUint32(buf[4:hdrSize], typ)
	copy(buf[hdrSize:], respBytes[:])

	return buf, nil
}

func (c *QUICController) doHandleConnection(ctx context.Context, conn *quic.Conn) error {
	initCtx, cancelFn := context.WithTimeout(ctx, 3*time.Second)
	defer cancelFn()
	zap.L().Debug("Accepting new stream", zap.String("conn", conn.RemoteAddr().String()))
	initStream, err := conn.AcceptStream(initCtx)
	if err != nil {
		return err
	}
	defer initStream.Close()

	if err := initStream.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}

	sess, err := c.doInit(ctx, initStream)
	if err != nil {
		return err
	}

	dctx := newDctx(sess, conn, c.tunWriteCh, c.svcCIDRs, c.mtu, &c.stats)

	if err := c.addDctx(dctx); err != nil {
		return err
	}
	defer c.removeDctx(dctx)

	recordSetup(ctx, nil)

	if err := dctx.runAndWait(ctx); err != nil {
		zap.L().Debug("runAndWait error", zap.Error(err))
	}

	return nil
}

func (c *QUICController) addDctx(dctx *dctx) error {
	c.dctxMap.Lock()
	old := c.dctxMap.dctxMap[dctx.id]
	if old != nil && old.connStartedAt.Equal(dctx.connStartedAt) {
		c.dctxMap.Unlock()
		return newSetupError(metrics.TunnelSetupReasonAlreadyConnected,
			errors.Errorf("Session already has another active Connection"))
	}
	c.dctxMap.dctxMap[dctx.id] = dctx
	c.dctxMap.Unlock()

	c.lookupMap.Lock()
	for _, addr := range dctx.addrs {
		c.lookupMap.lookupMap[addr.Addr().String()] = dctx
	}
	c.lookupMap.Unlock()

	if old != nil {
		zap.L().Debug("Evicting the dctx of an old Connection of the Session",
			zap.String("id", old.id))
		old.close()
	}

	return nil
}

func (c *QUICController) removeDctx(dctx *dctx) {
	c.dctxMap.Lock()
	if cur, ok := c.dctxMap.dctxMap[dctx.id]; ok && cur == dctx {
		delete(c.dctxMap.dctxMap, dctx.id)
	}
	c.dctxMap.Unlock()

	c.lookupMap.Lock()
	for _, addr := range dctx.addrs {
		k := addr.Addr().String()
		if cur, ok := c.lookupMap.lookupMap[k]; ok && cur == dctx {
			delete(c.lookupMap.lookupMap, k)
		}
	}
	c.lookupMap.Unlock()
}

func (c *QUICController) listDctxs() []*dctx {
	c.dctxMap.RLock()
	defer c.dctxMap.RUnlock()

	return slices.Collect(maps.Values(c.dctxMap.dctxMap))
}

func (c *QUICController) Close() error {

	c.mu.Lock()
	defer c.mu.Unlock()

	zap.L().Debug("Closing QUIC controller")

	c.cancelFn()

	for _, dctx := range c.listDctxs() {
		dctx.close()
	}

	if c.lis != nil {
		c.lis.Close()
	}
	if c.tundev != nil {
		c.tundev.Close()
	}

	unsetFirewall(c.fwRules)

	zap.L().Debug("QUIC controller closed")

	return nil
}

func (s *QUICController) getTLSConfig(ctx context.Context) (*tls.Config, error) {

	crt, err := s.octeliumC.CoreC().GetSecret(ctx, &rmetav1.GetOptions{Name: vutils.ClusterCertSecretName})
	if err != nil && !grpcerr.IsNotFound(err) {
		return nil, err
	}

	if crt == nil {
		zap.L().Warn(
			"The Cluster certificate is not set yet. QUICv0 handshakes will be rejected until it is set")
	}

	s.crtMan.Set(crt)

	ret := &tls.Config{
		NextProtos: []string{"h3"},
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			crt, err := s.crtMan.GetCertificate(info)
			if err != nil {
				recordSetup(ctx, newSetupError(metrics.TunnelSetupReasonCertificateMissing, err))
			}

			return crt, err
		},
	}

	return ret, nil
}

func (c *QUICController) getQUICCfg(ctx context.Context) (*quic.Config, error) {
	ret := &quic.Config{
		EnableDatagrams:       true,
		Versions:              []quic.Version{quic.Version1, quic.Version2},
		MaxIncomingStreams:    5,
		MaxIncomingUniStreams: -1,
		HandshakeIdleTimeout:  3 * time.Second,
		MaxIdleTimeout:        45 * time.Second,
	}

	return ret, nil
}

func (c *QUICController) SetClusterCertificate(crt *corev1.Secret) error {
	zap.L().Debug("QUICv0 ctl: Setting Cluster Certificate")
	c.crtMan.Set(crt)
	return nil
}

func (c *QUICController) RemoveConnection(sess *corev1.Session) error {
	conn := sess.Status.Connection
	if conn == nil {
		return nil
	}

	if conn.Type != corev1.Session_Status_Connection_QUICV0 {
		return nil
	}

	zap.L().Debug("QUICv0: Removing Session", zap.String("uid", sess.Metadata.Uid))

	c.dctxMap.RLock()
	dctx, ok := c.dctxMap.dctxMap[sess.Metadata.Uid]
	c.dctxMap.RUnlock()
	if !ok {
		zap.L().Debug("Session doesn't exist. Nothing to be done...", zap.String("id", sess.Metadata.Uid))
		return nil
	}

	if !dctx.connStartedAt.Equal(conn.StartedAt.AsTime()) {
		zap.L().Debug("The Session is now using a newer Connection. Nothing to be done...",
			zap.String("uid", sess.Metadata.Uid))
		return nil
	}

	zap.L().Debug("Closing dctx of Session", zap.String("uid", sess.Metadata.Uid))

	return dctx.close()
}
