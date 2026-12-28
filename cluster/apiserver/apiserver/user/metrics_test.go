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
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/serr"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/userctx"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func getTstSetups(r *metricstest.Reader, outcome, reason string) int {
	attrs := []attribute.KeyValue{
		metrics.AttrTunnelType.String("WIREGUARD"),
		metrics.AttrOutcome.String(outcome),
	}
	if reason != "" {
		attrs = append(attrs, metrics.AttrReason.String(reason))
	}

	return int(r.GetValue(metrics.ConnectionSetups.Definition, attrs...))
}

func getTstClosures(r *metricstest.Reader, reason string) int {
	return int(r.GetValue(metrics.ConnectionClosures.Definition, metrics.AttrReason.String(reason)))
}

func getTstActiveConnections(r *metricstest.Reader, attrs ...attribute.KeyValue) int {
	return int(r.GetValue(metrics.ConnectionActive.Definition, attrs...))
}

func TestGetConnectionSetupResult(t *testing.T) {
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	for _, tc := range []struct {
		name    string
		ctx     context.Context
		err     error
		outcome string
		reason  string
	}{
		{"success", t.Context(), nil, metrics.OutcomeSuccess, ""},
		{"success-canceled", canceledCtx, nil, metrics.OutcomeSuccess, ""},
		{"canceled", canceledCtx, serr.InternalWithErr(context.Canceled), metrics.OutcomeCancelled, ""},
		{"canceled-send", canceledCtx, errSendState, metrics.OutcomeCancelled, ""},
		{"replaced", t.Context(), errSetupReplaced,
			metrics.OutcomeCancelled, metrics.ConnectionSetupReasonReplaced},
		{"replaced-canceled", canceledCtx, errSetupReplaced,
			metrics.OutcomeCancelled, metrics.ConnectionSetupReasonReplaced},
		{"timeout", t.Context(), errSetupTimeout,
			metrics.OutcomeFailure, metrics.ConnectionSetupReasonQueueTimeout},
		{"send", t.Context(), errSendState,
			metrics.OutcomeFailure, metrics.ConnectionSetupReasonSend},
		{"invalid", t.Context(), serr.InvalidArg("invalid"),
			metrics.OutcomeRejected, metrics.ConnectionSetupReasonInvalidRequest},
		{"not-found", t.Context(), status.Error(codes.NotFound, "removed"),
			metrics.OutcomeRejected, metrics.ConnectionSetupReasonInvalidRequest},
		{"internal", t.Context(), serr.Internal("internal"),
			metrics.OutcomeFailure, metrics.ConnectionSetupReasonInternal},
		{"other-exhausted", t.Context(), status.Error(codes.ResourceExhausted, "exhausted"),
			metrics.OutcomeFailure, metrics.ConnectionSetupReasonInternal},
		{"unknown", t.Context(), errors.New("unknown"),
			metrics.OutcomeFailure, metrics.ConnectionSetupReasonInternal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outcome, reason := getConnectionSetupResult(tc.ctx, tc.err)
			assert.Equal(t, tc.outcome, outcome)
			assert.Equal(t, tc.reason, reason)
		})
	}
}

func TestActiveConnectionMetrics(t *testing.T) {
	r := metricstest.New(t)
	s := NewServer(nil)

	assert.Len(t, r.ListPoints(metrics.ConnectionActive.Definition), 4)
	assert.Equal(t, 0, getTstActiveConnections(r))

	var sessions []*connectedSession
	for _, tc := range []struct {
		connType corev1.Session_Status_Connection_Type
		userType corev1.User_Spec_Type
		count    int
	}{
		{corev1.Session_Status_Connection_WIREGUARD, corev1.User_Spec_HUMAN, 3},
		{corev1.Session_Status_Connection_WIREGUARD, corev1.User_Spec_WORKLOAD, 2},
		{corev1.Session_Status_Connection_QUICV0, corev1.User_Spec_WORKLOAD, 1},
	} {
		for range tc.count {
			stream := newFakeConnectStream()
			sessions = append(sessions, s.connServer.addConnectedSess(stream.ctx, &userctx.UserCtx{
				User: &corev1.User{Spec: &corev1.User_Spec{Type: tc.userType}},
				Session: &corev1.Session{
					Metadata: &metav1.Metadata{Uid: utilrand.GetRandomStringCanonical(8)},
				},
			}, &corev1.Session_Status_Connection{Type: tc.connType}, stream))
		}

		assert.Equal(t, tc.count, getTstActiveConnections(r,
			metrics.AttrTunnelType.String(tc.connType.String()),
			metrics.AttrUserType.String(tc.userType.String())))
	}
	assert.Equal(t, 6, getTstActiveConnections(r))
	assert.Len(t, r.ListPoints(metrics.ConnectionActive.Definition), 4)

	for _, cs := range sessions {
		s.connServer.removeConnectedSess(cs)
	}
	assert.Equal(t, 0, getTstActiveConnections(r))
	assert.Len(t, r.ListPoints(metrics.ConnectionActive.Definition), 4)
	assert.Equal(t, 6, getTstClosures(r, metrics.ConnectionClosureReasonClient))
}

func TestConnectionClosureMetrics(t *testing.T) {
	newDisconnect := func() *userv1.ConnectResponse {
		return &userv1.ConnectResponse{
			Event: &userv1.ConnectResponse_Disconnect_{
				Disconnect: &userv1.ConnectResponse_Disconnect{},
			},
		}
	}

	for _, tc := range []struct {
		name   string
		fn     func(t *testing.T, s *Server, cs *connectedSession)
		reason string
	}{
		{"client", func(t *testing.T, s *Server, cs *connectedSession) {}, metrics.ConnectionClosureReasonClient},
		{"message", func(t *testing.T, s *Server, cs *connectedSession) {
			assert.Nil(t, s.connServer.SendMessage(&userv1.ConnectResponse{}, cs.sess.Metadata.Uid))
		}, metrics.ConnectionClosureReasonClient},
		{"session-disconnect", func(t *testing.T, s *Server, cs *connectedSession) {
			assert.Nil(t, s.connServer.SendMessage(newDisconnect(), cs.sess.Metadata.Uid))
		}, metrics.ConnectionClosureReasonDisconnected},
		{"connection-disconnect", func(t *testing.T, s *Server, cs *connectedSession) {
			assert.Nil(t, s.connServer.SendMessageToConnection(newDisconnect(), cs.sess.Metadata.Uid, cs.conn))
		}, metrics.ConnectionClosureReasonDisconnected},
		{"other-connection-disconnect", func(t *testing.T, s *Server, cs *connectedSession) {
			assert.Nil(t, s.connServer.SendMessageToConnection(newDisconnect(), cs.sess.Metadata.Uid,
				&corev1.Session_Status_Connection{X25519PublicKey: []byte("other")}))
		}, metrics.ConnectionClosureReasonClient},
		{"displaced", func(t *testing.T, s *Server, cs *connectedSession) {
			s.connServer.setReplacing(cs.sess.Metadata.Uid, true)
			assert.Nil(t, s.connServer.SendMessage(newDisconnect(), cs.sess.Metadata.Uid))
			s.connServer.setReplacing(cs.sess.Metadata.Uid, false)
		}, metrics.ConnectionClosureReasonDisplaced},
		{"displaced-connection", func(t *testing.T, s *Server, cs *connectedSession) {
			s.connServer.setReplacing(cs.sess.Metadata.Uid, true)
			assert.Nil(t, s.connServer.SendMessageToConnection(newDisconnect(), cs.sess.Metadata.Uid, cs.conn))
		}, metrics.ConnectionClosureReasonDisplaced},
		{"displaced-closed", func(t *testing.T, s *Server, cs *connectedSession) {
			s.connServer.setReplacing(cs.sess.Metadata.Uid, true)
		}, metrics.ConnectionClosureReasonDisplaced},
		{"replacement-failed", func(t *testing.T, s *Server, cs *connectedSession) {
			s.connServer.setReplacing(cs.sess.Metadata.Uid, true)
			s.connServer.setReplacing(cs.sess.Metadata.Uid, false)
		}, metrics.ConnectionClosureReasonClient},
		{"replacement-failed-disconnect", func(t *testing.T, s *Server, cs *connectedSession) {
			s.connServer.setReplacing(cs.sess.Metadata.Uid, true)
			s.connServer.setReplacing(cs.sess.Metadata.Uid, false)
			assert.Nil(t, s.connServer.SendMessage(newDisconnect(), cs.sess.Metadata.Uid))
		}, metrics.ConnectionClosureReasonDisconnected},
		{"broadcast-queue-full", func(t *testing.T, s *Server, cs *connectedSession) {
			assert.Nil(t, s.connServer.BroadcastMessage(&userv1.ConnectResponse{}))
			assert.Nil(t, s.connServer.BroadcastMessage(&userv1.ConnectResponse{}))
		}, metrics.ConnectionClosureReasonUnresponsive},
		{"unicast-queue-full", func(t *testing.T, s *Server, cs *connectedSession) {
			assert.Nil(t, s.connServer.SendMessage(&userv1.ConnectResponse{}, cs.sess.Metadata.Uid))
			assert.Nil(t, s.connServer.SendMessage(&userv1.ConnectResponse{}, cs.sess.Metadata.Uid))
			assert.NotNil(t, cs.ctx.Err())
			s.SetShuttingDown()
		}, metrics.ConnectionClosureReasonUnresponsive},
		{"shutdown", func(t *testing.T, s *Server, cs *connectedSession) {
			s.SetShuttingDown()
		}, metrics.ConnectionClosureReasonShutdown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)
			s := NewServer(nil)

			cs := tstConnectedSession(t, utilrand.GetRandomStringCanonical(8), 1)
			cs.conn = &corev1.Session_Status_Connection{X25519PublicKey: []byte("current")}
			s.connServer.connectedSessMap[cs.sess.Metadata.Uid] = cs

			tc.fn(t, s, cs)
			s.connServer.removeConnectedSess(cs)

			points := r.ListPoints(metrics.ConnectionClosures.Definition)
			require.Len(t, points, 1)
			assert.Equal(t, 1.0, points[0].Value)
			assert.Equal(t, attribute.NewSet(metrics.AttrReason.String(tc.reason)), points[0].Attributes)
		})
	}
}

func TestConnectMetrics(t *testing.T) {
	r := metricstest.New(t)
	c := newTstSetupLimit(t, 1, 300*time.Millisecond)
	first, second := c.newUser(t), c.newUser(t)

	conn := c.connect(first.Ctx())
	requireTstSetupState(t, conn)
	assert.Eventually(t, func() bool {
		return getTstActiveConnections(r,
			metrics.AttrTunnelType.String("WIREGUARD"), metrics.AttrUserType.String("HUMAN")) == 1
	}, 10*time.Second, 5*time.Millisecond)
	assert.Equal(t, 1, getTstSetups(r, metrics.OutcomeSuccess, ""))
	assert.Equal(t, 1, r.GetCount(metrics.ConnectionSetupDuration.Definition,
		metrics.AttrOutcome.String(metrics.OutcomeSuccess)))

	next := c.connect(first.Ctx())
	requireTstSetupState(t, next)
	assert.Eventually(t, func() bool {
		return getTstActiveConnections(r) == 1 && getTstSetups(r, metrics.OutcomeSuccess, "") == 2
	}, 10*time.Second, 5*time.Millisecond)
	conn.stop(t)
	assert.Equal(t, 1, getTstClosures(r, metrics.ConnectionClosureReasonDisplaced))

	c.block()
	blockedConn := c.connect(second.Ctx())
	c.waitEntered(t, 1)
	third := c.newUser(t)
	timedOutConn := c.connect(third.Ctx())
	requireTstSetupErr(t, timedOutConn)
	assert.Equal(t, 1, getTstSetups(r, metrics.OutcomeFailure, metrics.ConnectionSetupReasonQueueTimeout))
	canceledConn := c.connect(third.Ctx())
	c.requireWaiting(t, third, 1)
	canceledConn.cancel()
	requireTstSetupErr(t, canceledConn)
	assert.Equal(t, 1, getTstSetups(r, metrics.OutcomeCancelled, ""))
	close(c.unblock)
	requireTstSetupState(t, blockedConn)
	c.coreC.setHooks(nil, nil)

	invalid := &tstConnectStream{fakeConnectStream: newFakeConnectStream(), requests: make(chan *userv1.ConnectRequest, 1)}
	invalid.ctx = third.Ctx()
	invalid.requests <- &userv1.ConnectRequest{Type: &userv1.ConnectRequest_Initialize_{
		Initialize: &userv1.ConnectRequest_Initialize{
			ConnectionType: userv1.ConnectRequest_Initialize_QUICV0,
			ESSHPort:       100000,
		},
	}}
	assert.Equal(t, codes.InvalidArgument, status.Code(c.s.Connect(invalid)))
	assert.Equal(t, 1.0, r.GetValue(metrics.ConnectionSetups.Definition,
		metrics.AttrTunnelType.String("QUICV0"),
		metrics.AttrOutcome.String(metrics.OutcomeRejected),
		metrics.AttrReason.String(metrics.ConnectionSetupReasonInvalidRequest)))

	next.stop(t)
	assert.Equal(t, 1, getTstClosures(r, metrics.ConnectionClosureReasonClient))
	assert.Equal(t, 0, int(r.GetValue(metrics.ConnectionCleanupFailures.Definition)))

	c.coreC.setErrs(status.Error(codes.Internal, "internal"), nil)
	blockedConn.stop(t)
	c.coreC.setErrs(nil, nil)
	assert.Equal(t, 1, int(r.GetValue(metrics.ConnectionCleanupFailures.Definition)))

	removedConn := c.connect(third.Ctx())
	requireTstSetupState(t, removedConn)
	_, err := c.tst.C.OcteliumC.CoreC().DeleteSession(t.Context(),
		&rmetav1.DeleteOptions{Uid: third.Session.Metadata.Uid})
	require.Nil(t, err)
	removedConn.stop(t)
	assert.Equal(t, 1, int(r.GetValue(metrics.ConnectionCleanupFailures.Definition)))

	setups := getTstSetups(r, metrics.OutcomeSuccess, "")
	assert.Equal(t, 4, setups)
	assert.Equal(t, setups, int(r.GetValue(metrics.ConnectionClosures.Definition)))
	assert.Equal(t, 0, getTstActiveConnections(r))
	assert.Equal(t, 7, r.GetCount(metrics.ConnectionSetupDuration.Definition))
}

func TestConnectFailedReplacementMetrics(t *testing.T) {
	c := newTstSetupLimit(t, 1, time.Minute)
	errInternal := status.Error(codes.Internal, "internal")

	for _, tc := range []struct {
		name string
		set  func(err error)
	}{
		{"get", func(err error) {
			c.coreC.setGetSessionFn(func() error { return err })
		}},
		{"update", func(err error) {
			c.coreC.setErrs(err, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)
			usr := c.newUser(t)

			conn := c.connect(usr.Ctx())
			requireTstSetupState(t, conn)
			assert.Eventually(t, func() bool {
				return len(c.s.connServer.countActiveConnections()) == 1
			}, 10*time.Second, 5*time.Millisecond)

			tc.set(errInternal)
			requireTstSetupErr(t, c.connect(usr.Ctx()))
			tc.set(nil)
			assert.Equal(t, 1, getTstSetups(r, metrics.OutcomeFailure, metrics.ConnectionSetupReasonInternal))
			assert.Equal(t, 0, int(r.GetValue(metrics.ConnectionClosures.Definition)))

			conn.stop(t)
			assert.Equal(t, 1, getTstClosures(r, metrics.ConnectionClosureReasonClient))
			assert.Equal(t, 1, int(r.GetValue(metrics.ConnectionClosures.Definition)))
		})
	}
}

func TestConnectSendMetrics(t *testing.T) {
	r := metricstest.New(t)
	c := newTstSetupLimit(t, 1, time.Minute)

	stream := &tstConnectStream{fakeConnectStream: newFakeConnectStream(), requests: make(chan *userv1.ConnectRequest, 1)}
	stream.ctx = c.newUser(t).Ctx()
	stream.sendErr = status.Error(codes.Unavailable, "transport is closing")
	stream.requests <- &userv1.ConnectRequest{Type: &userv1.ConnectRequest_Initialize_{
		Initialize: &userv1.ConnectRequest_Initialize{},
	}}
	assert.Equal(t, codes.Internal, status.Code(c.s.Connect(stream)))
	assert.Equal(t, 1, getTstSetups(r, metrics.OutcomeFailure, metrics.ConnectionSetupReasonSend))
	assert.Equal(t, 0, int(r.GetValue(metrics.ConnectionClosures.Definition)))
	assert.Equal(t, 0, getTstActiveConnections(r))
}
