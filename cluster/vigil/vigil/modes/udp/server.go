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
	"context"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/otelutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/controllers"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/logentry"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes"
	"github.com/octelium/octelium/cluster/vigil/vigil/octovigilc"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/pkg/errors"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"
)

const udpReadBufferSize = 64 * 1024

const (
	udpMaxPendingDatagrams = 64
	udpMaxPendingBytes     = 256 * 1024
)

var udpConnTrackTimeout = 30 * time.Second

var (
	udpAuthorizationRefresh = 10 * time.Second
	udpAuthorizationTimeout = 30 * time.Second
)

type Server struct {
	octovigilC *octovigilc.Client
	vCache     *vcache.Cache
	mu         sync.RWMutex

	lis *net.UDPConn

	octeliumC octeliumc.ClientInterface

	cancelFn context.CancelFunc

	isClosed bool

	svcCtl     *controllers.ServiceController
	sessionCtl *controllers.SessionController
	lbManager  *loadbalancer.LBManager

	secretMan *secretman.SecretManager

	Listener *net.UDPConn

	dctxMap struct {
		mu      sync.Mutex
		dctxMap map[netip.AddrPort]*dctx
	}
	svcRef *metav1.ObjectReference

	metricsStore *metricsStore
}

type metricsStore struct {
	*metricutils.CommonMetrics
}

func New(ctx context.Context, opts *modes.Opts) (*Server, error) {
	ret := &Server{
		octovigilC:   opts.OctovigilC,
		vCache:       opts.VCache,
		octeliumC:    opts.OcteliumC,
		lbManager:    opts.LBManager,
		svcCtl:       &controllers.ServiceController{},
		sessionCtl:   &controllers.SessionController{},
		secretMan:    opts.SecretMan,
		metricsStore: &metricsStore{},
	}

	var err error
	ret.metricsStore.CommonMetrics, err = metricutils.NewCommonMetrics(ctx, opts.VCache.GetService())
	if err != nil {
		return nil, err
	}

	ret.dctxMap.dctxMap = make(map[netip.AddrPort]*dctx)

	return ret, nil
}

func (s *Server) SetClusterCertificate(crt *corev1.Secret) error {
	return nil
}

func (s *Server) Run(ctx context.Context) error {
	zap.L().Debug("Starting running UDP server")

	svc := s.vCache.GetService()
	if svc == nil {
		return errors.Errorf("Nil svc")
	}
	s.svcRef = umetav1.GetObjectReference(svc)

	var err error

	addr := &net.UDPAddr{
		IP:   net.ParseIP("::"),
		Port: ucorev1.ToService(svc).RealPort(),
	}

	zap.L().Debug("Listening to addr", zap.String("addr", addr.String()))

	s.lis, err = net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}

	ctx, cancelFn := context.WithCancel(ctx)
	s.cancelFn = cancelFn

	go s.doRun(ctx)

	zap.L().Debug("UDP server is now running")

	return nil
}

func (s *Server) closeDctx(dctx *dctx) {

	logE := logentry.InitializeLogEntry(&logentry.InitializeLogEntryOpts{
		StartTime:       dctx.createdAt,
		IsAuthenticated: true,
		IsAuthorized:    true,
		ReqCtx:          dctx.i,
		ConnectionID:    dctx.id,
		Network:         dctx.network,
	})

	logE.Entry.Info.Type = &corev1.AccessLog_Entry_Info_Udp{
		Udp: &corev1.AccessLog_Entry_Info_UDP{
			Type: corev1.AccessLog_Entry_Info_UDP_END,
		},
	}
	otelutils.EmitAccessLog(logE)

	s.metricsStore.AddBytesTransferred(dctx.bytesToClient.Load(), dctx.bytesFromClient.Load())
	s.metricsStore.AddPacketsTransferred(
		dctx.packetsToClient.Load(), dctx.packetsFromClient.Load())

	s.removeDctx(dctx)
}

func (s *Server) removeDctx(dctx *dctx) {
	dctx.close()

	s.dctxMap.mu.Lock()
	if s.dctxMap.dctxMap[dctx.key] == dctx {
		delete(s.dctxMap.dctxMap, dctx.key)
	}
	s.dctxMap.mu.Unlock()
}

func (s *Server) getDctx(addr netip.AddrPort) *dctx {
	key := netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())

	s.dctxMap.mu.Lock()
	defer s.dctxMap.mu.Unlock()

	ret, ok := s.dctxMap.dctxMap[key]
	if !ok {
		ret = newDctx(key, net.UDPAddrFromAddrPort(addr))
		s.dctxMap.dctxMap[key] = ret
	}

	return ret
}

func (s *Server) replyLoop(dctx *dctx) {
	defer modes.Recover()

	s.metricsStore.AtRequestStart()
	s.metricsStore.AtSessionStart()
	defer s.closeDctx(dctx)
	defer s.metricsStore.AtRequestEnd(dctx.createdAt, metric.WithAttributes(attribute.String("state", "ALLOWED")))
	defer s.metricsStore.AtSessionEnd(dctx.createdAt,
		metric.WithAttributes(attribute.String("state", "ALLOWED")))

	readBuf := make([]byte, udpReadBufferSize)
	for {
		dctx.connUpstream.SetReadDeadline(time.Now().Add(udpConnTrackTimeout))
		read, _, err := readUDPDatagram(dctx.connUpstream, readBuf)
		if err != nil {
			return
		}
		written, err := s.lis.WriteToUDP(readBuf[:read], dctx.addr)
		if err != nil {
			return
		}
		dctx.bytesToClient.Add(int64(written))
		dctx.packetsToClient.Add(1)
	}
}

func (s *Server) doRun(ctx context.Context) {
	zap.L().Debug("Starting running the run loop")
	readBuf := make([]byte, udpReadBufferSize)
	for {
		select {
		case <-ctx.Done():
			return
		default:
			n, addr, err := readUDPDatagram(s.lis, readBuf)
			if err != nil {
				time.Sleep(100 * time.Millisecond)
				continue
			}

			if err := s.handlePacket(ctx, readBuf[:n], addr); err != nil {
				zap.L().Warn("Could not handle packet", zap.Error(err))
			}
		}
	}
}

func readUDPDatagram(conn *net.UDPConn, buf []byte) (int, netip.AddrPort, error) {
	for {
		n, _, flags, addr, err := conn.ReadMsgUDPAddrPort(buf, nil)
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		if flags&syscall.MSG_TRUNC == 0 {
			return n, addr, nil
		}
	}
}

func (s *Server) handlePacket(ctx context.Context, buf []byte, addr netip.AddrPort) error {
	defer modes.Recover()

	svc := s.vCache.GetServiceReadOnly()
	if svc == nil {
		zap.L().Warn("Could not get the Service from cache")
		return errors.Errorf("Cannot find svc in cache")
	}

	if svc.Spec.IsDisabled {
		return nil
	}

	dctx := s.getDctx(addr)

	connUpstream, doAuthorize := dctx.route(buf, svc, time.Now())
	if doAuthorize {
		go s.authorize(ctx, dctx)
	}

	if connUpstream == nil {
		return nil
	}

	written, err := connUpstream.Write(buf)
	if err != nil {
		return err
	}
	dctx.bytesFromClient.Add(int64(written))
	dctx.packetsFromClient.Add(1)

	return nil
}

func (s *Server) authorize(ctx context.Context, dctx *dctx) {
	defer modes.Recover(func(any) {
		s.removeDctx(dctx)
	})

	if s.doAuthorize(ctx, dctx) {
		s.flushPending(dctx)
	}
}

func (s *Server) doAuthorize(ctx context.Context, dctx *dctx) bool {
	svc := s.vCache.GetServiceReadOnly()
	if svc == nil || svc.Spec.IsDisabled {
		s.stopAuthorizing(dctx)
		return false
	}

	startTime := time.Now()

	authResp, err := s.octovigilC.AuthenticateAndAuthorize(ctx, &octovigilc.AuthenticateAndAuthorizeRequest{
		Request: dctx.getDownstreamRequest(),
		Service: svc,
	})

	dctx.mu.Lock()
	isEstablished := dctx.connUpstream != nil
	sessUID := dctx.sessUID
	dctx.refreshedAt = startTime
	dctx.mu.Unlock()

	if err != nil {
		zap.L().Warn("Could not authorize downstream", zap.Error(err))
		if !isEstablished {
			s.metricsStore.AtRequestStart()
			s.metricsStore.AtRequestEnd(startTime, metric.WithAttributes(attribute.String("state", "DENIED")))
		}
		s.stopAuthorizing(dctx)
		return false
	}

	if !authResp.IsAuthenticated {
		s.metricsStore.AtRequestStart()
		s.metricsStore.AtRequestEnd(startTime, metric.WithAttributes(attribute.String("state", "DENIED")))
		s.removeDctx(dctx)
		return false
	}

	if !authResp.IsAuthorized {
		logE := logentry.InitializeLogEntry(&logentry.InitializeLogEntryOpts{
			StartTime:       time.Now(),
			IsAuthenticated: authResp.IsAuthenticated,
			IsAuthorized:    authResp.IsAuthorized,
			ReqCtx:          authResp.RequestContext,
			Reason:          authResp.AuthorizationDecisionReason,
			Network:         logentry.GetNetwork(dctx.addr),
		})
		logE.Entry.Info.Type = &corev1.AccessLog_Entry_Info_Udp{
			Udp: &corev1.AccessLog_Entry_Info_UDP{
				Type: corev1.AccessLog_Entry_Info_UDP_START,
			},
		}
		otelutils.EmitAccessLog(logE)

		s.metricsStore.AtRequestStart()
		s.metricsStore.AtRequestEnd(startTime, metric.WithAttributeSet(attribute.NewSet(
			attribute.String("state", "DENIED"),
			attribute.String("reason", authResp.AuthorizationDecisionReason.GetType().String()),
		)))
		s.removeDctx(dctx)
		return false
	}

	if !isEstablished {
		return s.establish(ctx, dctx, svc, startTime, authResp)
	}

	if authResp.RequestContext.GetSession().GetMetadata().GetUid() != sessUID {
		zap.L().Warn("Could not reauthorize downstream",
			zap.Error(errors.Errorf("stored dctx and Session UID do not match")))
		s.removeDctx(dctx)
		return false
	}

	dctx.mu.Lock()
	dctx.svc = svc
	dctx.authorizedAt = startTime
	dctx.mu.Unlock()

	return true
}

func (s *Server) establish(ctx context.Context, dctx *dctx, svc *corev1.Service, startTime time.Time,
	authResp *coctovigilv1.AuthenticateAndAuthorizeResponse) bool {
	i := authResp.RequestContext
	createdAt := time.Now()

	connUpstream, err := s.getUpstreamConn(ctx, authResp)

	dctx.mu.Lock()
	isClosed := dctx.isClosed || ctx.Err() != nil
	if !isClosed {
		dctx.sessUID = i.Session.Metadata.Uid
		dctx.createdAt = createdAt
		dctx.i = i
		dctx.network = logentry.GetNetwork(dctx.addr)
		if err == nil {
			dctx.connUpstream = connUpstream
			dctx.network = logentry.WithUpstream(dctx.network, connUpstream)
			dctx.svc = svc
			dctx.authorizedAt = startTime
		}
	}
	dctx.mu.Unlock()

	if isClosed {
		if connUpstream != nil {
			connUpstream.Close()
		}
		s.removeDctx(dctx)
		return false
	}

	logE := logentry.InitializeLogEntry(&logentry.InitializeLogEntryOpts{
		StartTime:       dctx.createdAt,
		IsAuthenticated: true,
		IsAuthorized:    true,
		ReqCtx:          dctx.i,
		ConnectionID:    dctx.id,
		Reason:          authResp.AuthorizationDecisionReason,
		Network:         dctx.network,
	})
	logE.Entry.Info.Type = &corev1.AccessLog_Entry_Info_Udp{
		Udp: &corev1.AccessLog_Entry_Info_UDP{
			Type: corev1.AccessLog_Entry_Info_UDP_START,
		},
	}
	otelutils.EmitAccessLog(logE)

	if err != nil {
		zap.L().Warn("Could not get upstream conn", zap.Error(err))
		s.closeDctx(dctx)
		return false
	}

	go s.replyLoop(dctx)
	zap.L().Debug("Successfully built new dctx", zap.String("addr", dctx.addr.String()))

	return true
}

func (s *Server) stopAuthorizing(dctx *dctx) {
	dctx.mu.Lock()
	if dctx.connUpstream == nil {
		dctx.mu.Unlock()
		s.removeDctx(dctx)
		return
	}
	dctx.isAuthorizing = false
	dctx.isQueueing = false
	dctx.pending, dctx.pendingSize = nil, 0
	dctx.mu.Unlock()
}

func (s *Server) flushPending(dctx *dctx) {
	for {
		dctx.mu.Lock()
		if dctx.isClosed || len(dctx.pending) == 0 {
			dctx.isAuthorizing = false
			dctx.isQueueing = false
			dctx.mu.Unlock()
			return
		}

		pending := dctx.pending
		dctx.pending, dctx.pendingSize = nil, 0
		connUpstream := dctx.connUpstream
		dctx.mu.Unlock()

		for _, buf := range pending {
			written, err := connUpstream.Write(buf)
			if err != nil {
				zap.L().Warn("Could not handle packet", zap.Error(err))
				continue
			}
			dctx.bytesFromClient.Add(int64(written))
			dctx.packetsFromClient.Add(1)
		}
	}
}

func (s *Server) getUpstreamConn(ctx context.Context, authResp *coctovigilv1.AuthenticateAndAuthorizeResponse) (*net.UDPConn, error) {
	upstream, err := s.lbManager.GetUpstream(ctx, authResp)
	if err != nil {
		return nil, err
	}

	addr, err := net.ResolveUDPAddr("udp", upstream.HostPort)
	if err != nil {
		return nil, err
	}

	return net.DialUDP("udp", nil, addr)
}

func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isClosed {
		return nil
	}
	zap.L().Debug("Starting closing UDP server")
	s.isClosed = true
	s.cancelFn()

	s.lis.Close()

	s.dctxMap.mu.Lock()
	oldMap := s.dctxMap.dctxMap
	s.dctxMap.dctxMap = make(map[netip.AddrPort]*dctx)
	s.dctxMap.mu.Unlock()

	for _, dctx := range oldMap {
		dctx.close()
	}

	zap.L().Debug("UDP server is now closed")
	return nil
}
