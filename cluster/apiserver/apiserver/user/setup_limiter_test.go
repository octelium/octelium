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
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestSetupLimiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newSetupLimiter(2, 10*time.Second)

		releaseFirst, err := l.acquire(t.Context())
		require.Nil(t, err)
		releaseSecond, err := l.acquire(t.Context())
		require.Nil(t, err)

		type result struct {
			idx     int
			release func()
			err     error
		}
		resCh := make(chan result, 3)
		for i := range 3 {
			go func() {
				release, err := l.acquire(t.Context())
				resCh <- result{idx: i, release: release, err: err}
			}()
			synctest.Wait()
		}
		assert.Equal(t, 0, len(resCh))

		time.Sleep(4 * time.Second)
		releaseFirst()
		synctest.Wait()
		require.Equal(t, 1, len(resCh))
		first := <-resCh
		assert.Equal(t, 0, first.idx)
		require.Nil(t, first.err)

		time.Sleep(5 * time.Second)
		releaseSecond()
		synctest.Wait()
		require.Equal(t, 1, len(resCh))
		second := <-resCh
		assert.Equal(t, 1, second.idx)
		require.Nil(t, second.err)

		time.Sleep(time.Second)
		synctest.Wait()
		require.Equal(t, 1, len(resCh))
		third := <-resCh
		assert.Equal(t, 2, third.idx)
		assert.Equal(t, codes.ResourceExhausted, status.Code(third.err))
		assert.Nil(t, third.release)

		assert.Equal(t, 2, len(l.slots))
		first.release()
		second.release()
		assert.Equal(t, 0, len(l.slots))
	})
}

func TestSetupLimiterCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newSetupLimiter(1, 10*time.Second)

		release, err := l.acquire(t.Context())
		require.Nil(t, err)

		errCh := make(chan error, 1)
		startedAt := time.Now()

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			_, err := l.acquire(ctx)
			errCh <- err
		}()
		synctest.Wait()
		assert.Equal(t, 0, len(errCh))
		cancel()
		assert.Equal(t, codes.Canceled, status.Code(<-errCh))
		assert.Equal(t, time.Duration(0), time.Since(startedAt))

		ctx, cancel = context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		_, err = l.acquire(ctx)
		assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
		assert.Equal(t, 2*time.Second, time.Since(startedAt))

		assert.Equal(t, 1, len(l.slots))
		release()
		assert.Equal(t, 0, len(l.slots))

		release, err = l.acquire(t.Context())
		require.Nil(t, err)
		release()
	})
}

func TestSetupLimiterConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const total = 1000
		l := newSetupLimiter(setupMaxConcurrent, setupWaitTimeout)

		var active, maxActive, done atomic.Int64
		for range total {
			go func() {
				release, err := l.acquire(t.Context())
				if !assert.Nil(t, err) {
					return
				}
				defer release()

				if cur := active.Add(1); cur > maxActive.Load() {
					maxActive.Store(cur)
				}
				time.Sleep(100 * time.Millisecond)
				active.Add(-1)
				done.Add(1)
			}()
			synctest.Wait()
		}

		assert.Equal(t, int64(setupMaxConcurrent), active.Load())
		time.Sleep(time.Second)
		synctest.Wait()
		assert.Equal(t, int64(total), done.Load())
		assert.Equal(t, int64(setupMaxConcurrent), maxActive.Load())
		assert.Equal(t, 0, len(l.slots))
	})
}

type tstSetupLimit struct {
	tst       *tests.T
	s         *Server
	adminS    *admin.Server
	coreC     *failingCoreC
	entered   chan struct{}
	unblock   chan struct{}
	active    atomic.Int64
	maxActive atomic.Int64
}

func newTstSetupLimit(t *testing.T, limit int, waitTimeout time.Duration) *tstSetupLimit {
	t.Helper()
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { tst.Destroy() })

	coreC := &failingCoreC{ResourceServiceClient: tst.C.OcteliumC.CoreC()}
	s := NewServer(&failingOcteliumC{ClientInterface: tst.C.OcteliumC, coreC: coreC})
	s.setupLimiter = newSetupLimiter(limit, waitTimeout)
	_, adminS := newFakeServers(tst.C)

	return &tstSetupLimit{
		tst:     tst,
		s:       s,
		adminS:  adminS,
		coreC:   coreC,
		entered: make(chan struct{}, 64),
	}
}

func (c *tstSetupLimit) newUser(t *testing.T) *tstuser.User {
	t.Helper()
	usr, err := tstuser.NewUserWithType(c.tst.C.OcteliumC, c.adminS, c.s, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	require.Nil(t, err, "%+v", err)
	return usr
}

func (c *tstSetupLimit) block() {
	c.unblock = make(chan struct{})
	c.coreC.setHooks(nil, func() error {
		cur := c.active.Add(1)
		defer c.active.Add(-1)
		for {
			prev := c.maxActive.Load()
			if cur <= prev || c.maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		c.entered <- struct{}{}
		<-c.unblock
		return nil
	})
}

func (c *tstSetupLimit) waitEntered(t *testing.T, count int) {
	t.Helper()
	for range count {
		select {
		case <-c.entered:
		case <-time.After(10 * time.Second):
			require.FailNow(t, "the Connection setup did not start")
		}
	}
}

func (c *tstSetupLimit) connect(ctx context.Context) *testReliabilityConnectStream {
	ctx, cancel := context.WithCancel(ctx)
	stream := &tstConnectStream{fakeConnectStream: newFakeConnectStream(), requests: make(chan *userv1.ConnectRequest, 2)}
	stream.ctx = ctx
	stream.requests <- &userv1.ConnectRequest{Type: &userv1.ConnectRequest_Initialize_{Initialize: &userv1.ConnectRequest_Initialize{}}}
	ret := &testReliabilityConnectStream{stream: stream, cancel: cancel, done: make(chan error, 1)}
	go func() { ret.done <- c.s.Connect(stream) }()
	return ret
}

func requireTstSetupState(t *testing.T, conn *testReliabilityConnectStream) {
	t.Helper()
	select {
	case msg := <-conn.stream.sent:
		require.NotNil(t, msg.GetState())
	case err := <-conn.done:
		require.FailNow(t, "the connection ended before sending its state", "%+v", err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the connection did not send its state")
	}
}

func requireTstSetupErr(t *testing.T, conn *testReliabilityConnectStream) error {
	t.Helper()
	select {
	case err := <-conn.done:
		require.NotNil(t, err)
		return err
	case <-conn.stream.sent:
		require.FailNow(t, "the connection must not receive a message")
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the connection did not exit")
	}
	return nil
}

func TestConnectSetupLimit(t *testing.T) {
	c := newTstSetupLimit(t, 2, time.Minute)

	const total = 8
	var usrs []*tstuser.User
	for range total {
		usrs = append(usrs, c.newUser(t))
	}

	c.block()
	var conns []*testReliabilityConnectStream
	for _, usr := range usrs {
		conns = append(conns, c.connect(usr.Ctx()))
	}
	c.waitEntered(t, 2)
	select {
	case <-c.entered:
		require.FailNow(t, "more Connections than the limit are being set up")
	case <-time.After(500 * time.Millisecond):
	}
	assert.Equal(t, 2, len(getTestReliabilityActiveIndexes(t, c.tst)))

	close(c.unblock)
	for _, conn := range conns {
		requireTstSetupState(t, conn)
	}
	assert.True(t, c.maxActive.Load() <= 2, "%d", c.maxActive.Load())
	assert.Equal(t, 0, len(c.s.setupLimiter.slots))
	assert.Equal(t, total, len(getTestReliabilityActiveIndexes(t, c.tst)))
	for _, usr := range usrs {
		usr.Resync()
		assert.True(t, usr.Session.Status.IsConnected)
	}

	for _, conn := range conns {
		conn.stop(t)
	}
	assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))
}

func TestConnectSetupLimitTimeout(t *testing.T) {
	c := newTstSetupLimit(t, 1, 300*time.Millisecond)
	first, second := c.newUser(t), c.newUser(t)

	c.block()
	firstConn := c.connect(first.Ctx())
	c.waitEntered(t, 1)

	secondConn := c.connect(second.Ctx())
	assert.Equal(t, codes.ResourceExhausted, status.Code(requireTstSetupErr(t, secondConn)))
	second.Resync()
	assert.False(t, second.Session.Status.IsConnected)
	assert.Nil(t, second.Session.Status.Connection)
	assert.Equal(t, uint32(0), second.Session.Status.TotalConnections)
	assert.Equal(t, 1, len(getTestReliabilityActiveIndexes(t, c.tst)))

	close(c.unblock)
	requireTstSetupState(t, firstConn)

	secondConn = c.connect(second.Ctx())
	requireTstSetupState(t, secondConn)
	assert.Equal(t, 2, len(getTestReliabilityActiveIndexes(t, c.tst)))

	firstConn.stop(t)
	secondConn.stop(t)
	assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))
}

func TestConnectSetupLimitCanceled(t *testing.T) {
	c := newTstSetupLimit(t, 1, time.Minute)
	first, second := c.newUser(t), c.newUser(t)

	c.block()
	firstConn := c.connect(first.Ctx())
	c.waitEntered(t, 1)

	secondConn := c.connect(second.Ctx())
	select {
	case err := <-secondConn.done:
		require.FailNow(t, "the connection must wait for the other one", "%+v", err)
	case <-time.After(300 * time.Millisecond):
	}
	secondConn.cancel()
	assert.Equal(t, codes.Canceled, status.Code(requireTstSetupErr(t, secondConn)))
	assert.Equal(t, 1, len(c.s.setupLimiter.slots))

	close(c.unblock)
	requireTstSetupState(t, firstConn)
	second.Resync()
	assert.False(t, second.Session.Status.IsConnected)
	assert.Equal(t, uint32(0), second.Session.Status.TotalConnections)
	assert.Equal(t, 1, len(getTestReliabilityActiveIndexes(t, c.tst)))
	firstConn.stop(t)
}

func TestConnectSetupLimitKeepsPreviousConnection(t *testing.T) {
	c := newTstSetupLimit(t, 1, 300*time.Millisecond)
	first, second := c.newUser(t), c.newUser(t)

	prevConn := c.connect(second.Ctx())
	requireTstSetupState(t, prevConn)
	second.Resync()
	require.NotNil(t, second.Session.Status.Connection)
	prev := second.Session.Status.Connection

	c.block()
	firstConn := c.connect(first.Ctx())
	c.waitEntered(t, 1)

	assert.Equal(t, codes.ResourceExhausted,
		status.Code(requireTstSetupErr(t, c.connect(second.Ctx()))))
	second.Resync()
	assert.True(t, second.Session.Status.IsConnected)
	assert.True(t, isSameConnection(prev, second.Session.Status.Connection))
	select {
	case err := <-prevConn.done:
		require.FailNow(t, "the previous connection must stay connected", "%+v", err)
	default:
	}

	close(c.unblock)
	requireTstSetupState(t, firstConn)

	nextConn := c.connect(second.Ctx())
	requireTstSetupState(t, nextConn)
	second.Resync()
	assert.False(t, isSameConnection(prev, second.Session.Status.Connection))
	assert.Equal(t, 2, len(getTestReliabilityActiveIndexes(t, c.tst)))

	prevConn.stop(t)
	firstConn.stop(t)
	nextConn.stop(t)
	assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))
}

func TestConnectSetupLimitDoesNotBlockDisconnect(t *testing.T) {
	c := newTstSetupLimit(t, 1, time.Minute)
	first, second, third := c.newUser(t), c.newUser(t), c.newUser(t)

	secondConn := c.connect(second.Ctx())
	requireTstSetupState(t, secondConn)
	thirdConn := c.connect(third.Ctx())
	requireTstSetupState(t, thirdConn)
	assert.Equal(t, 2, len(getTestReliabilityActiveIndexes(t, c.tst)))

	c.block()
	firstConn := c.connect(first.Ctx())
	c.waitEntered(t, 1)

	secondConn.stop(t)
	ctx, cancel := context.WithTimeout(third.Ctx(), 10*time.Second)
	defer cancel()
	_, err := c.s.Disconnect(ctx, &userv1.DisconnectRequest{})
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, 1, len(getTestReliabilityActiveIndexes(t, c.tst)))
	for _, usr := range []*tstuser.User{second, third} {
		usr.Resync()
		assert.False(t, usr.Session.Status.IsConnected)
	}

	close(c.unblock)
	requireTstSetupState(t, firstConn)
	firstConn.stop(t)
	thirdConn.stop(t)
	assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))
}

type tstBlockedSendStream struct {
	*tstConnectStream
	sending chan struct{}
}

func (s *tstBlockedSendStream) Send(msg *userv1.ConnectResponse) error {
	close(s.sending)
	<-s.ctx.Done()
	return s.ctx.Err()
}

func TestConnectSetupLimitSlowClient(t *testing.T) {
	c := newTstSetupLimit(t, 1, 300*time.Millisecond)
	first, second := c.newUser(t), c.newUser(t)

	ctx, cancel := context.WithCancel(first.Ctx())
	defer cancel()
	stream := &tstBlockedSendStream{
		tstConnectStream: &tstConnectStream{fakeConnectStream: newFakeConnectStream(), requests: make(chan *userv1.ConnectRequest, 2)},
		sending:          make(chan struct{}),
	}
	stream.ctx = ctx
	stream.requests <- &userv1.ConnectRequest{Type: &userv1.ConnectRequest_Initialize_{Initialize: &userv1.ConnectRequest_Initialize{}}}
	done := make(chan error, 1)
	go func() { done <- c.s.Connect(stream) }()
	select {
	case <-stream.sending:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the connection did not send its state")
	}

	secondConn := c.connect(second.Ctx())
	requireTstSetupState(t, secondConn)
	secondConn.stop(t)

	cancel()
	select {
	case err := <-done:
		assert.NotNil(t, err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the connection did not exit")
	}
	assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))
}

func TestConnectSetupLimitReleasedAfterErrors(t *testing.T) {
	c := newTstSetupLimit(t, 1, 300*time.Millisecond)
	usr, connected := c.newUser(t), c.newUser(t)

	prevConn := c.connect(connected.Ctx())
	requireTstSetupState(t, prevConn)
	connected.Resync()

	for _, tc := range []struct {
		name             string
		usr              *tstuser.User
		updateSessionErr error
		getServiceErr    error
		req              *userv1.ConnectRequest_Initialize
		code             codes.Code
	}{
		{
			name: "invalid-request",
			usr:  usr,
			req:  &userv1.ConnectRequest_Initialize{ESSHPort: 100000},
			code: codes.InvalidArgument,
		},
		{
			name:          "state",
			usr:           usr,
			getServiceErr: status.Error(codes.Internal, "internal"),
			req:           &userv1.ConnectRequest_Initialize{},
			code:          codes.Internal,
		},
		{
			name:             "update-session",
			usr:              usr,
			updateSessionErr: status.Error(codes.NotFound, "removed"),
			req:              &userv1.ConnectRequest_Initialize{},
			code:             codes.NotFound,
		},
		{
			name:             "disconnect-previous",
			usr:              connected,
			updateSessionErr: status.Error(codes.Internal, "internal"),
			req:              &userv1.ConnectRequest_Initialize{},
			code:             codes.Internal,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.coreC.setErrs(tc.updateSessionErr, tc.getServiceErr)
			defer c.coreC.setErrs(nil, nil)

			stream := &tstConnectStream{fakeConnectStream: newFakeConnectStream(), requests: make(chan *userv1.ConnectRequest, 2)}
			stream.ctx = tc.usr.Ctx()
			stream.requests <- &userv1.ConnectRequest{Type: &userv1.ConnectRequest_Initialize_{Initialize: tc.req}}
			assert.Equal(t, tc.code, status.Code(c.s.Connect(stream)))
			assert.Equal(t, 0, len(c.s.setupLimiter.slots))
		})
	}

	prevConn.stop(t)
	conn := c.connect(usr.Ctx())
	requireTstSetupState(t, conn)
	conn.stop(t)
	assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))
}

func TestConnectSetupLimitDefault(t *testing.T) {
	s := NewServer(nil)
	assert.Equal(t, setupMaxConcurrent, cap(s.setupLimiter.slots))
	assert.Equal(t, setupWaitTimeout, s.setupLimiter.waitTimeout)

	const oldClientStateTimeout = 20 * time.Second
	assert.True(t, setupWaitTimeout <= oldClientStateTimeout*3/4)
}
