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

package user

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/upstream"
	"github.com/octelium/octelium/cluster/common/userctx"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	sessionSendQueueSize = 256
	sessionSendTimeout   = 15 * time.Second
	sessionDisplaceGrace = 5 * time.Second
)

type Server struct {
	octeliumC octeliumc.ClientInterface

	userv1.UnimplementedMainServiceServer
	connServer   *connServer
	addrManager  *upstream.AddressManager
	setupLimiter *setupLimiter
}

func NewServer(octeliumC octeliumc.ClientInterface) *Server {
	ret := &Server{
		octeliumC: octeliumC,
		connServer: &connServer{
			connectedSessMap: make(map[string]*connectedSession),
		},
		addrManager:  upstream.NewAddressManager(octeliumC),
		setupLimiter: newSetupLimiter(setupMaxConcurrent, setupWaitTimeout),
	}

	ret.connServer.observeActiveConnections()

	return ret
}

func (s *Server) SetShuttingDown() {
	s.connServer.isShuttingDown.Store(true)
}

func (s *Server) ConnServer() ConnServerI {
	return s.connServer
}

type ConnServerI interface {
	BroadcastMessage(msg *userv1.ConnectResponse) error
	BroadcastMessageByL3Mode(fn func(l3Mode corev1.Session_Status_Connection_L3Mode) *userv1.ConnectResponse) error
	SendMessage(msg *userv1.ConnectResponse, sessUID string) error
	SendMessageToConnection(msg *userv1.ConnectResponse, sessUID string,
		conn *corev1.Session_Status_Connection) error
}

type connectedSession struct {
	sess     *corev1.Session
	conn     *corev1.Session_Status_Connection
	l3Mode   corev1.Session_Status_Connection_L3Mode
	userType corev1.User_Spec_Type
	stream   userv1.MainService_ConnectServer

	sendCh chan *userv1.ConnectResponse
	ctx    context.Context
	cancel context.CancelFunc

	closeReason atomic.Pointer[string]
	isReplacing atomic.Bool
}

func (cs *connectedSession) Done() <-chan struct{} {
	return cs.ctx.Done()
}

func (cs *connectedSession) setCloseReason(reason string) {
	cs.closeReason.CompareAndSwap(nil, &reason)
}

func (cs *connectedSession) setDisconnected() {
	if cs.isReplacing.Load() {
		cs.setCloseReason(metrics.ClientConnectionClosureReasonDisplaced)
		return
	}

	cs.setCloseReason(metrics.ClientConnectionClosureReasonDisconnected)
}

func (cs *connectedSession) close(reason string) {
	cs.setCloseReason(reason)
	cs.cancel()
}

func (cs *connectedSession) enqueue(msg *userv1.ConnectResponse) bool {
	select {
	case cs.sendCh <- msg:
		return true
	default:
		return false
	}
}

func (cs *connectedSession) displace() {
	cs.setCloseReason(metrics.ClientConnectionClosureReasonDisplaced)
	cs.enqueue(&userv1.ConnectResponse{
		CreatedAt: pbutils.Now(),
		Event: &userv1.ConnectResponse_Disconnect_{
			Disconnect: &userv1.ConnectResponse_Disconnect{},
		},
	})

	go func() {
		select {
		case <-cs.ctx.Done():
		case <-time.After(sessionDisplaceGrace):
		}
		cs.cancel()
	}()
}

func (cs *connectedSession) runSendLoop() {
	for {
		select {
		case <-cs.ctx.Done():
			return
		case msg := <-cs.sendCh:
			if err := cs.send(msg); err != nil {
				zap.L().Debug("Could not send message to Session stream, closing",
					zap.String("sessUID", cs.sess.Metadata.Uid), zap.Error(err))
				if cs.ctx.Err() == nil && status.Code(err) != codes.Unavailable {
					cs.setCloseReason(metrics.ClientConnectionClosureReasonSend)
				}
				cs.cancel()
				return
			}
		}
	}
}

func (cs *connectedSession) send(msg *userv1.ConnectResponse) (err error) {
	defer vutils.RecoverErr(&err)

	timer := time.AfterFunc(sessionSendTimeout, func() {
		cs.close(metrics.ClientConnectionClosureReasonUnresponsive)
	})
	defer timer.Stop()

	return cs.stream.Send(msg)
}

type connServer struct {
	sync.RWMutex
	connectedSessMap map[string]*connectedSession
	isShuttingDown   atomic.Bool
}

func (s *connServer) addConnectedSess(
	streamCtx context.Context,
	i *userctx.UserCtx,
	conn *corev1.Session_Status_Connection,
	stream userv1.MainService_ConnectServer,
) *connectedSession {
	ctx, cancel := context.WithCancel(streamCtx)
	sess := i.Session

	cs := &connectedSession{
		sess:     sess,
		conn:     conn,
		l3Mode:   conn.GetL3Mode(),
		userType: i.User.GetSpec().GetType(),
		stream:   stream,
		sendCh:   make(chan *userv1.ConnectResponse, sessionSendQueueSize),
		ctx:      ctx,
		cancel:   cancel,
	}

	s.Lock()
	old := s.connectedSessMap[sess.Metadata.Uid]
	s.connectedSessMap[sess.Metadata.Uid] = cs
	s.Unlock()

	go cs.runSendLoop()

	if old != nil {
		old.displace()
	}

	return cs
}

func (s *connServer) removeConnectedSess(cs *connectedSession) {
	s.Lock()
	if cur, ok := s.connectedSessMap[cs.sess.Metadata.Uid]; ok && cur == cs {
		delete(s.connectedSessMap, cs.sess.Metadata.Uid)
	}
	s.Unlock()

	cs.cancel()
	s.recordConnectionClosure(cs)
}

func (s *connServer) setReplacing(sessUID string, isReplacing bool) {
	s.RLock()
	defer s.RUnlock()

	if cs, ok := s.connectedSessMap[sessUID]; ok {
		cs.isReplacing.Store(isReplacing)
	}
}

func (s *connServer) BroadcastMessage(msg *userv1.ConnectResponse) error {
	if msg.CreatedAt == nil {
		msg.CreatedAt = pbutils.Now()
	}

	// zap.L().Debug("Broadcasting message", zap.Any("msg", msg))

	s.RLock()
	conns := make([]*connectedSession, 0, len(s.connectedSessMap))
	for _, conn := range s.connectedSessMap {
		conns = append(conns, conn)
	}
	s.RUnlock()

	for _, conn := range conns {
		if !conn.enqueue(msg) {
			zap.L().Warn("Session send queue is full",
				zap.String("sessUID", conn.sess.Metadata.Uid))
			conn.close(metrics.ClientConnectionClosureReasonUnresponsive)
		}
	}

	return nil
}

func (s *connServer) BroadcastMessageByL3Mode(
	fn func(l3Mode corev1.Session_Status_Connection_L3Mode) *userv1.ConnectResponse) error {

	s.RLock()
	conns := make([]*connectedSession, 0, len(s.connectedSessMap))
	for _, conn := range s.connectedSessMap {
		conns = append(conns, conn)
	}
	s.RUnlock()

	msgs := make(map[corev1.Session_Status_Connection_L3Mode]*userv1.ConnectResponse)

	for _, conn := range conns {
		msg, ok := msgs[conn.l3Mode]
		if !ok {
			msg = fn(conn.l3Mode)
			if msg != nil && msg.CreatedAt == nil {
				msg.CreatedAt = pbutils.Now()
			}
			msgs[conn.l3Mode] = msg
		}

		if msg == nil {
			continue
		}

		if !conn.enqueue(msg) {
			zap.L().Warn("Session send queue is full",
				zap.String("sessUID", conn.sess.Metadata.Uid))
			conn.close(metrics.ClientConnectionClosureReasonUnresponsive)
		}
	}

	return nil
}

func (s *connServer) SendMessage(msg *userv1.ConnectResponse, sessUID string) error {
	s.RLock()
	conn, ok := s.connectedSessMap[sessUID]
	s.RUnlock()
	if !ok {
		return nil
	}

	if msg.CreatedAt == nil {
		msg.CreatedAt = pbutils.Now()
	}

	// zap.L().Debug("Sending unicast msg", zap.Any("msg", msg), zap.String("sessUID", sessUID))

	if msg.GetDisconnect() != nil {
		conn.setDisconnected()
	}

	if !conn.enqueue(msg) {
		zap.L().Warn("Session send queue is full. Dropping msg",
			zap.String("sessUID", sessUID))
		conn.close(metrics.ClientConnectionClosureReasonUnresponsive)
	}

	return nil
}

func (s *connServer) SendMessageToConnection(msg *userv1.ConnectResponse, sessUID string,
	conn *corev1.Session_Status_Connection) error {
	s.RLock()
	cs, ok := s.connectedSessMap[sessUID]
	s.RUnlock()
	if !ok {
		return nil
	}

	if !isSameConnection(cs.conn, conn) {
		zap.L().Debug("The Session stream belongs to another Connection. Skipping msg",
			zap.String("sessUID", sessUID))
		return nil
	}

	if msg.CreatedAt == nil {
		msg.CreatedAt = pbutils.Now()
	}

	if msg.GetDisconnect() != nil {
		cs.setDisconnected()
	}

	if !cs.enqueue(msg) {
		zap.L().Warn("Session send queue is full. Dropping msg",
			zap.String("sessUID", sessUID))
		cs.close(metrics.ClientConnectionClosureReasonUnresponsive)
	}

	return nil
}
