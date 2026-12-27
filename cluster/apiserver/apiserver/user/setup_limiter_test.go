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
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func getTstSetupLimiterActive(l *setupLimiter) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.active
}

func requireTstSetupLimiterIdle(t *testing.T, l *setupLimiter) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	require.Equal(t, 0, l.active)
	require.Equal(t, 0, len(l.sessions))
	require.Equal(t, 0, len(l.queue))
}

func TestSetupLimiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newSetupLimiter(2, 10*time.Second)

		releaseFirst, err := l.acquire(t.Context(), "first")
		require.Nil(t, err)
		releaseSecond, err := l.acquire(t.Context(), "second")
		require.Nil(t, err)

		type result struct {
			idx     int
			release func()
			err     error
		}
		resCh := make(chan result, 3)
		for i := range 3 {
			go func() {
				release, err := l.acquire(t.Context(), fmt.Sprintf("sess-%d", i))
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

		assert.Equal(t, 2, l.active)
		first.release()
		second.release()
		requireTstSetupLimiterIdle(t, l)
	})
}

func TestSetupLimiterCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newSetupLimiter(1, 10*time.Second)

		release, err := l.acquire(t.Context(), "first")
		require.Nil(t, err)

		errCh := make(chan error, 1)
		startedAt := time.Now()

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			_, err := l.acquire(ctx, "second")
			errCh <- err
		}()
		synctest.Wait()
		assert.Equal(t, 0, len(errCh))
		cancel()
		assert.Equal(t, codes.Canceled, status.Code(<-errCh))
		assert.Equal(t, time.Duration(0), time.Since(startedAt))

		ctx, cancel = context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		_, err = l.acquire(ctx, "second")
		assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
		assert.Equal(t, 2*time.Second, time.Since(startedAt))

		assert.Equal(t, 1, l.active)
		release()
		requireTstSetupLimiterIdle(t, l)

		release, err = l.acquire(t.Context(), "second")
		require.Nil(t, err)
		release()
	})
}

func TestSetupLimiterConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const total = 1000
		l := newSetupLimiter(setupMaxConcurrent, setupWaitTimeout)

		var active, maxActive, done atomic.Int64
		for i := range total {
			go func() {
				release, err := l.acquire(t.Context(), fmt.Sprintf("sess-%d", i))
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
		requireTstSetupLimiterIdle(t, l)
	})
}

type tstSetupLimiterRequest struct {
	name    string
	cancel  context.CancelFunc
	release func()
	err     error
	doneCh  chan struct{}
}

type tstSetupLimiter struct {
	l       *setupLimiter
	started []string
}

func (c *tstSetupLimiter) acquire(t *testing.T, sessUID, name string) *tstSetupLimiterRequest {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ret := &tstSetupLimiterRequest{
		name:   name,
		cancel: cancel,
		doneCh: make(chan struct{}),
	}
	go func() {
		defer close(ret.doneCh)
		ret.release, ret.err = c.l.acquire(ctx, sessUID)
		if ret.err == nil {
			c.started = append(c.started, name)
		}
	}()
	synctest.Wait()
	return ret
}

func (r *tstSetupLimiterRequest) isWaiting() bool {
	select {
	case <-r.doneCh:
		return false
	default:
		return true
	}
}

func (r *tstSetupLimiterRequest) finish(t *testing.T) {
	t.Helper()
	require.False(t, r.isWaiting(), "%s", r.name)
	require.Nil(t, r.err, "%s", r.name)
	r.release()
	synctest.Wait()
}

func TestSetupLimiterSameSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &tstSetupLimiter{l: newSetupLimiter(4, 10*time.Second)}

		first := c.acquire(t, "busy", "first")
		second := c.acquire(t, "busy", "second")
		third := c.acquire(t, "busy", "third")
		other := c.acquire(t, "other", "other")
		assert.Equal(t, []string{"first", "other"}, c.started)
		assert.Equal(t, 2, c.l.active)
		other.finish(t)

		time.Sleep(4 * time.Second)
		synctest.Wait()
		assert.True(t, second.isWaiting())
		assert.True(t, third.isWaiting())

		first.finish(t)
		assert.Equal(t, []string{"first", "other", "third"}, c.started)
		assert.True(t, second.isWaiting())
		assert.Equal(t, 1, c.l.active)

		third.finish(t)
		assert.True(t, second.isWaiting())
		requireTstSetupLimiterIdle(t, c.l)

		time.Sleep(6 * time.Second)
		synctest.Wait()
		assert.False(t, second.isWaiting())
		assert.Equal(t, codes.Aborted, status.Code(second.err))
		assert.Nil(t, second.release)
		requireTstSetupLimiterIdle(t, c.l)

		fourth := c.acquire(t, "busy", "fourth")
		fourth.finish(t)
		requireTstSetupLimiterIdle(t, c.l)
	})
}

func TestSetupLimiterSameSessionKeepsPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &tstSetupLimiter{l: newSetupLimiter(1, 10*time.Second)}

		active := c.acquire(t, "active", "active")
		oldAttempt := c.acquire(t, "client", "client-old")
		other := c.acquire(t, "other", "other")
		time.Sleep(3 * time.Second)
		newAttempt := c.acquire(t, "client", "client-new")

		active.finish(t)
		assert.Equal(t, []string{"active", "client-new"}, c.started)
		newAttempt.finish(t)
		assert.Equal(t, []string{"active", "client-new", "other"}, c.started)
		other.finish(t)

		assert.True(t, oldAttempt.isWaiting())
		time.Sleep(7 * time.Second)
		synctest.Wait()
		assert.Equal(t, codes.Aborted, status.Code(oldAttempt.err))
		requireTstSetupLimiterIdle(t, c.l)
	})
}

func TestSetupLimiterSameSessionTakesTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &tstSetupLimiter{l: newSetupLimiter(1, time.Minute)}

		cur := c.acquire(t, "busy", "busy-0")
		var others []*tstSetupLimiterRequest
		for i := range 5 {
			others = append(others, c.acquire(t, fmt.Sprintf("sess-%d", i), fmt.Sprintf("sess-%d", i)))
			for range 20 {
				c.acquire(t, "busy", "busy-replaced")
			}
		}
		next := c.acquire(t, "busy", "busy-1")
		assert.Equal(t, 6, len(c.l.sessions))
		assert.Equal(t, 5, len(c.l.queue))

		cur.finish(t)
		for _, other := range others {
			other.finish(t)
		}
		next.finish(t)
		assert.Equal(t, []string{"busy-0", "sess-0", "sess-1", "sess-2", "sess-3", "sess-4", "busy-1"}, c.started)
		requireTstSetupLimiterIdle(t, c.l)
		time.Sleep(time.Minute)
	})
}

func TestSetupLimiterSameSessionCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &tstSetupLimiter{l: newSetupLimiter(1, 10*time.Second)}

		active := c.acquire(t, "active", "active")
		first := c.acquire(t, "client", "client-first")
		other := c.acquire(t, "other", "other")

		first.cancel()
		synctest.Wait()
		assert.Equal(t, codes.Canceled, status.Code(first.err))

		second := c.acquire(t, "client", "client-second")
		assert.Equal(t, 2, len(c.l.queue))
		active.finish(t)
		assert.Equal(t, []string{"active", "client-second"}, c.started)

		third := c.acquire(t, "client", "client-third")
		third.cancel()
		synctest.Wait()
		assert.Equal(t, codes.Canceled, status.Code(third.err))

		second.finish(t)
		assert.Equal(t, []string{"active", "client-second", "other"}, c.started)

		gone := c.acquire(t, "gone", "gone")
		gone.cancel()
		synctest.Wait()
		last := c.acquire(t, "last", "last")
		other.finish(t)
		assert.Equal(t, []string{"active", "client-second", "other", "last"}, c.started)
		last.finish(t)
		requireTstSetupLimiterIdle(t, c.l)
	})
}

func TestSetupLimiterSameSessionReplacedAndCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &tstSetupLimiter{l: newSetupLimiter(1, 10*time.Second)}

		active := c.acquire(t, "client", "active")
		replaced := c.acquire(t, "client", "replaced")
		newest := c.acquire(t, "client", "newest")
		replaced.cancel()
		synctest.Wait()
		assert.Equal(t, codes.Canceled, status.Code(replaced.err))

		active.finish(t)
		assert.Equal(t, []string{"active", "newest"}, c.started)
		newest.finish(t)
		requireTstSetupLimiterIdle(t, c.l)
	})
}

func TestSetupLimiterSameSessionNewestLeaves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &tstSetupLimiter{l: newSetupLimiter(1, 10*time.Second)}

		active := c.acquire(t, "client", "active")
		first := c.acquire(t, "client", "first")
		second := c.acquire(t, "client", "second")
		third := c.acquire(t, "client", "third")
		third.cancel()
		synctest.Wait()
		assert.Equal(t, codes.Canceled, status.Code(third.err))

		active.finish(t)
		assert.Equal(t, []string{"active", "second"}, c.started)
		assert.True(t, first.isWaiting())
		second.finish(t)
		requireTstSetupLimiterIdle(t, c.l)

		time.Sleep(10 * time.Second)
		synctest.Wait()
		assert.Equal(t, codes.Aborted, status.Code(first.err))
	})
}

func TestSetupLimiterSameSessionTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &tstSetupLimiter{l: newSetupLimiter(4, 10*time.Second)}

		active := c.acquire(t, "client", "active")
		replaced := c.acquire(t, "client", "replaced")
		time.Sleep(4 * time.Second)
		waiting := c.acquire(t, "client", "waiting")
		time.Sleep(6 * time.Second)
		synctest.Wait()
		assert.Equal(t, codes.Aborted, status.Code(replaced.err))
		assert.True(t, waiting.isWaiting())
		time.Sleep(4 * time.Second)
		synctest.Wait()
		assert.Equal(t, codes.ResourceExhausted, status.Code(waiting.err))
		assert.Equal(t, 1, c.l.active)

		active.finish(t)
		requireTstSetupLimiterIdle(t, c.l)
		c.acquire(t, "client", "next").finish(t)
		requireTstSetupLimiterIdle(t, c.l)
	})
}

func TestSetupLimiterStoppedWhileStarting(t *testing.T) {
	l := newSetupLimiter(1, time.Minute)

	first := l.startWaiting("first")
	second := l.startWaiting("second")
	<-first
	assert.False(t, l.stopWaiting("first", first))
	<-second
	assert.Equal(t, 1, l.active)

	next := l.startWaiting("second")
	assert.False(t, l.stopWaiting("second", second))
	<-next
	assert.Equal(t, 1, l.active)

	l.release("second")
	requireTstSetupLimiterIdle(t, l)
}

func TestSetupLimiterRandom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const limit = 8
		const totalSessions = 40
		l := newSetupLimiter(limit, 500*time.Millisecond)

		var mu sync.Mutex
		var active, maxActive int
		activeSessions := make(map[string]int)
		results := make(map[codes.Code]int)

		var wg sync.WaitGroup
		for i := range 4000 {
			sessUID := fmt.Sprintf("sess-%d", i%totalSessions)
			if i%4 == 0 {
				sessUID = "busy"
			}
			delay := time.Duration(utilrand.GetRandomRangeMath(0, 5000)) * time.Millisecond
			hold := time.Duration(utilrand.GetRandomRangeMath(1, 80)) * time.Millisecond
			timeout := time.Duration(utilrand.GetRandomRangeMath(1, 1000)) * time.Millisecond
			wg.Go(func() {
				time.Sleep(delay)
				ctx, cancel := context.WithTimeout(t.Context(), timeout)
				defer cancel()

				release, err := l.acquire(ctx, sessUID)
				mu.Lock()
				results[status.Code(err)]++
				if err != nil {
					mu.Unlock()
					return
				}
				active++
				maxActive = max(maxActive, active)
				activeSessions[sessUID]++
				assert.Equal(t, 1, activeSessions[sessUID])
				mu.Unlock()

				time.Sleep(hold)

				mu.Lock()
				active--
				activeSessions[sessUID]--
				mu.Unlock()
				release()
			})
		}
		wg.Wait()

		assert.Equal(t, limit, maxActive)
		requireTstSetupLimiterIdle(t, l)
		assert.True(t, results[codes.OK] > 0)
		assert.True(t, results[codes.Aborted] > 0)
		assert.True(t, results[codes.DeadlineExceeded] > 0)
		assert.Equal(t, 4000, results[codes.OK]+results[codes.Aborted]+
			results[codes.DeadlineExceeded]+results[codes.ResourceExhausted])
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
	requireTstSetupLimiterIdle(t, c.s.setupLimiter)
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
	assert.Equal(t, 1, getTstSetupLimiterActive(c.s.setupLimiter))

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
			requireTstSetupLimiterIdle(t, c.s.setupLimiter)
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
	assert.Equal(t, setupMaxConcurrent, s.setupLimiter.limit)
	assert.Equal(t, setupWaitTimeout, s.setupLimiter.waitTimeout)

	const oldClientStateTimeout = 20 * time.Second
	assert.True(t, setupWaitTimeout <= oldClientStateTimeout*3/4)
}

func (c *tstSetupLimit) requireWaiting(t *testing.T, usr *tstuser.User, count int) {
	t.Helper()
	require.Eventually(t, func() bool {
		c.s.setupLimiter.mu.Lock()
		defer c.s.setupLimiter.mu.Unlock()
		sess, ok := c.s.setupLimiter.sessions[usr.Session.Metadata.Uid]
		return ok && len(sess.waiting) == count
	}, 10*time.Second, 5*time.Millisecond)
}

func TestConnectSameSession(t *testing.T) {
	c := newTstSetupLimit(t, 2, 4*time.Second)
	usr, other := c.newUser(t), c.newUser(t)

	c.block()
	firstConn := c.connect(usr.Ctx())
	c.waitEntered(t, 1)
	secondConn := c.connect(usr.Ctx())
	c.requireWaiting(t, usr, 1)
	thirdConn := c.connect(usr.Ctx())
	c.requireWaiting(t, usr, 2)
	otherConn := c.connect(other.Ctx())
	c.waitEntered(t, 1)
	assert.Equal(t, 2, getTstSetupLimiterActive(c.s.setupLimiter))
	assert.Equal(t, 2, len(getTestReliabilityActiveIndexes(t, c.tst)))

	close(c.unblock)
	requireTstSetupState(t, otherConn)
	requireTstSetupState(t, firstConn)
	requireTstSetupState(t, thirdConn)
	assert.Equal(t, codes.Aborted, status.Code(requireTstSetupErr(t, secondConn)))

	select {
	case msg := <-firstConn.stream.sent:
		assert.NotNil(t, msg.GetDisconnect())
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the replaced connection must be told to stop")
	}
	firstConn.stop(t)

	usr.Resync()
	assert.True(t, usr.Session.Status.IsConnected)
	assert.Equal(t, uint32(2), usr.Session.Status.TotalConnections)
	assert.Equal(t, 2, len(getTestReliabilityActiveIndexes(t, c.tst)))
	requireTstBroadcast(t, c.s, thirdConn)

	thirdConn.stop(t)
	otherConn.stop(t)
	requireTstSetupLimiterIdle(t, c.s.setupLimiter)
	assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))
}

func TestConnectSameSessionAfterDeadAttempt(t *testing.T) {
	c := newTstSetupLimit(t, 2, time.Minute)
	usr := c.newUser(t)

	c.block()
	deadConn := c.connect(usr.Ctx())
	c.waitEntered(t, 1)
	nextConn := c.connect(usr.Ctx())
	c.requireWaiting(t, usr, 1)
	deadConn.stream.sendErr = status.Error(codes.Canceled, "canceled")
	deadConn.cancel()

	close(c.unblock)
	assert.NotNil(t, <-deadConn.done)
	requireTstSetupState(t, nextConn)
	usr.Resync()
	assert.True(t, usr.Session.Status.IsConnected)
	assert.Equal(t, 1, len(getTestReliabilityActiveIndexes(t, c.tst)))
	requireTstBroadcast(t, c.s, nextConn)

	nextConn.stop(t)
	requireTstSetupLimiterIdle(t, c.s.setupLimiter)
	assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))
}

func TestConnectOutdatedSession(t *testing.T) {
	c := newTstSetupLimit(t, 2, time.Minute)
	usr := c.newUser(t)

	var prevConn *testReliabilityConnectStream
	for range 4 {
		ctx := usr.Ctx()
		assert.Nil(t, usr.Session.Status.Connection)

		conn := c.connect(ctx)
		requireTstSetupState(t, conn)
		assert.Equal(t, 1, len(getTestReliabilityActiveIndexes(t, c.tst)))
		if prevConn != nil {
			prevConn.stop(t)
		}
		assert.Equal(t, 1, len(getTestReliabilityActiveIndexes(t, c.tst)))
		prevConn = conn
	}

	usr.Resync()
	assert.True(t, usr.Session.Status.IsConnected)
	outdated := usr.Ctx()
	prevConn.stop(t)
	assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))

	conn := c.connect(outdated)
	requireTstSetupState(t, conn)
	conn.stop(t)
	assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))
}

func TestConnectBusySession(t *testing.T) {
	c := newTstSetupLimit(t, 4, 10*time.Second)
	busy := c.newUser(t)
	var usrs []*tstuser.User
	for range 10 {
		usrs = append(usrs, c.newUser(t))
	}

	ctx, cancel := context.WithCancel(busy.Ctx())
	defer cancel()
	var connected atomic.Int64
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() {
			for ctx.Err() == nil {
				conn := c.connect(ctx)
				select {
				case <-conn.stream.sent:
					connected.Add(1)
					conn.cancel()
					<-conn.done
				case err := <-conn.done:
					conn.cancel()
					if ctx.Err() == nil {
						assert.Contains(t, []codes.Code{codes.Aborted, codes.ResourceExhausted}, status.Code(err), "%+v", err)
					}
				}
			}
		})
	}

	for range 3 {
		var conns []*testReliabilityConnectStream
		for _, usr := range usrs {
			conns = append(conns, c.connect(usr.Ctx()))
		}
		for _, conn := range conns {
			requireTstSetupState(t, conn)
		}
		for _, conn := range conns {
			conn.stop(t)
		}
	}

	require.Eventually(t, func() bool {
		return connected.Load() >= 3
	}, 10*time.Second, 10*time.Millisecond)
	cancel()
	wg.Wait()

	busy.Resync()
	assert.False(t, busy.Session.Status.IsConnected)
	assert.Nil(t, busy.Session.Status.Connection)
	requireTstSetupLimiterIdle(t, c.s.setupLimiter)
	assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))
}
