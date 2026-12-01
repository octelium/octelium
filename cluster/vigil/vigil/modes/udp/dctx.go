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

package udp

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/vutils"
	"go.uber.org/zap"
)

type dctx struct {
	network *corev1.AccessLog_Entry_Common_Network

	id           string
	key          netip.AddrPort
	sessUID      string
	addr         *net.UDPAddr
	connUpstream *net.UDPConn

	createdAt time.Time
	i         *corev1.RequestContext

	mu            sync.Mutex
	svc           *corev1.Service
	authorizedAt  time.Time
	refreshedAt   time.Time
	isAuthorizing bool
	isQueueing    bool
	isClosed      bool
	pending       [][]byte
	pendingSize   int

	bytesToClient   atomic.Int64
	bytesFromClient atomic.Int64

	packetsToClient   atomic.Int64
	packetsFromClient atomic.Int64
}

func newDctx(key netip.AddrPort, addr *net.UDPAddr) *dctx {
	return &dctx{
		id:   vutils.GenerateLogID(),
		key:  key,
		addr: addr,
	}
}

func (c *dctx) getDownstreamRequest() *coctovigilv1.DownstreamRequest {
	return &coctovigilv1.DownstreamRequest{
		Source: &coctovigilv1.DownstreamRequest_Source{
			Address: c.addr.IP.String(),
			Port:    int32(c.addr.Port),
		},
	}
}

func (c *dctx) isAuthorized(svc *corev1.Service, now time.Time) bool {
	return c.connUpstream != nil && c.svc == svc && now.Sub(c.authorizedAt) < udpAuthorizationTimeout
}

func (c *dctx) route(buf []byte, svc *corev1.Service, now time.Time) (*net.UDPConn, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.isClosed {
		return nil, false
	}

	if !c.isQueueing && c.isAuthorized(svc, now) {
		if c.isAuthorizing || now.Sub(c.refreshedAt) < udpAuthorizationRefresh {
			return c.connUpstream, false
		}

		c.isAuthorizing = true
		return c.connUpstream, true
	}

	c.isQueueing = true
	if len(c.pending) < udpMaxPendingDatagrams && c.pendingSize+len(buf) <= udpMaxPendingBytes {
		c.pending = append(c.pending, bytes.Clone(buf))
		c.pendingSize += len(buf)
	}

	if c.isAuthorizing {
		return nil, false
	}

	c.isAuthorizing = true
	return nil, true
}

func (c *dctx) close() error {
	zap.L().Debug("Closing dctx", zap.String("id", c.id))

	c.mu.Lock()
	c.isClosed = true
	c.pending, c.pendingSize = nil, 0
	connUpstream := c.connUpstream
	c.mu.Unlock()

	if connUpstream != nil {
		connUpstream.Close()
	}

	zap.L().Debug("dctx closed", zap.String("id", c.id))

	return nil
}
