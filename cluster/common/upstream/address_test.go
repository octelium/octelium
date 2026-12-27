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

package upstream

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/cluster/cclusterv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rlockv1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
)

type fakeAddressC struct {
	octeliumc.ClientInterface
	rcorev1.ResourceServiceClient
	rlockv1.MainServiceClient

	mu             sync.Mutex
	connInfo       *cclusterv1.ClusterConnInfo
	version        int
	leaseKey       string
	leaseID        string
	leaseExpiresAt time.Time

	locks     int
	unlocks   int
	expired   int
	refreshes int
	gets      int
	updates   int
	conflicts int

	latency   time.Duration
	lockFn    func(ctx context.Context) error
	unlockFn  func(ctx context.Context) error
	refreshFn func(ctx context.Context) error
	getFn     func(ctx context.Context) error
	updateFn  func(ctx context.Context) error
}

func newFakeAddressC() *fakeAddressC {
	return &fakeAddressC{
		connInfo: &cclusterv1.ClusterConnInfo{},
		latency:  time.Millisecond,
	}
}

func (c *fakeAddressC) LockC() rlockv1.MainServiceClient {
	return c
}

func (c *fakeAddressC) CoreC() rcorev1.ResourceServiceClient {
	return c
}

func (c *fakeAddressC) Lock(ctx context.Context,
	in *rlockv1.LockRequest, opts ...grpc.CallOption) (*rlockv1.LockResponse, error) {
	time.Sleep(c.latency)
	if c.lockFn != nil {
		if err := c.lockFn(ctx); err != nil {
			return nil, err
		}
	}

	deadline := time.Now().Add(umetav1.ToDuration(in.Wait).ToGo())
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if leaseID := c.tryLock(in.Key, umetav1.ToDuration(in.Ttl).ToGo()); leaseID != "" {
			return &rlockv1.LockResponse{
				Acquired: true,
				LeaseID:  []byte(leaseID),
			}, nil
		}

		if !time.Now().Before(deadline) {
			return &rlockv1.LockResponse{}, nil
		}

		time.Sleep(100 * time.Millisecond)
	}
}

func (c *fakeAddressC) tryLock(key []byte, ttl time.Duration) string {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.setExpiredLease()
	if c.leaseID != "" {
		return ""
	}

	c.locks++
	c.leaseKey = string(key)
	c.leaseID = fmt.Sprintf("lease-%d", c.locks)
	c.leaseExpiresAt = time.Now().Add(ttl)

	return c.leaseID
}

func (c *fakeAddressC) setExpiredLease() {
	if c.leaseID == "" || c.leaseExpiresAt.IsZero() || time.Now().Before(c.leaseExpiresAt) {
		return
	}

	c.leaseID = ""
	c.leaseExpiresAt = time.Time{}
	c.expired++
}

func (c *fakeAddressC) isLocked() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.setExpiredLease()

	return c.leaseID != ""
}

func (c *fakeAddressC) Refresh(ctx context.Context,
	in *rlockv1.RefreshRequest, opts ...grpc.CallOption) (*rlockv1.RefreshResponse, error) {
	time.Sleep(c.latency)

	c.mu.Lock()
	c.refreshes++
	c.mu.Unlock()

	if c.refreshFn != nil {
		if err := c.refreshFn(ctx); err != nil {
			return nil, err
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.setExpiredLease()
	if c.leaseKey != string(in.Key) || c.leaseID != string(in.LeaseID) {
		return &rlockv1.RefreshResponse{}, nil
	}

	c.leaseExpiresAt = time.Now().Add(umetav1.ToDuration(in.Ttl).ToGo())

	return &rlockv1.RefreshResponse{Refreshed: true}, nil
}

func (c *fakeAddressC) Unlock(ctx context.Context,
	in *rlockv1.UnlockRequest, opts ...grpc.CallOption) (*rlockv1.UnlockResponse, error) {
	time.Sleep(c.latency)
	if c.unlockFn != nil {
		if err := c.unlockFn(ctx); err != nil {
			return nil, err
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.setExpiredLease()
	if c.leaseKey != string(in.Key) || c.leaseID != string(in.LeaseID) {
		return &rlockv1.UnlockResponse{}, nil
	}

	c.leaseID = ""
	c.leaseExpiresAt = time.Time{}
	c.unlocks++

	return &rlockv1.UnlockResponse{Released: true}, nil
}

func (c *fakeAddressC) GetConfig(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Config, error) {
	time.Sleep(c.latency)
	if c.getFn != nil {
		if err := c.getFn(ctx); err != nil {
			return nil, err
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.gets++

	attrs, err := pbutils.MessageToStruct(c.connInfo)
	if err != nil {
		return nil, err
	}

	return &corev1.Config{
		Metadata: &metav1.Metadata{
			Name:            in.Name,
			ResourceVersion: fmt.Sprintf("%d", c.version),
		},
		Data: &corev1.Config_Data{
			Type: &corev1.Config_Data_Attrs{
				Attrs: attrs,
			},
		},
	}, nil
}

func (c *fakeAddressC) UpdateConfig(ctx context.Context,
	in *corev1.Config, opts ...grpc.CallOption) (*corev1.Config, error) {
	time.Sleep(c.latency)
	if c.updateFn != nil {
		if err := c.updateFn(ctx); err != nil {
			return nil, err
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if in.Metadata.ResourceVersion != fmt.Sprintf("%d", c.version) {
		c.conflicts++
		return nil, errors.Errorf("The Config has already changed")
	}

	connInfo := &cclusterv1.ClusterConnInfo{}
	if err := pbutils.StructToMessage(in.Data.GetAttrs(), connInfo); err != nil {
		return nil, err
	}

	c.connInfo = connInfo
	c.version++
	c.updates++

	return in, nil
}

func (c *fakeAddressC) getActive() []ConnIndex {
	c.mu.Lock()
	defer c.mu.Unlock()

	return getActiveConnIndexes(c.connInfo)
}

func newTestAddressSess(typ corev1.Session_Status_Connection_Type) *corev1.Session {
	return &corev1.Session{
		Metadata: &metav1.Metadata{
			Name: "session",
		},
		Status: &corev1.Session_Status{
			Connection: &corev1.Session_Status_Connection{
				Type: typ,
			},
		},
	}
}

func newTestAddressClusterConfig() *corev1.ClusterConfig {
	return &corev1.ClusterConfig{
		Status: &corev1.ClusterConfig_Status{
			Network: &corev1.ClusterConfig_Status_Network{
				WgConnSubnet: &metav1.DualStackNetwork{
					V4: "10.99.0.0/16",
					V6: "fdee:99::/112",
				},
				QuicConnSubnet: &metav1.DualStackNetwork{
					V4: "10.98.0.0/16",
					V6: "fdee:98::/112",
				},
			},
		},
	}
}

func getTestAddressIndexes(sessList []*corev1.Session) []ConnIndex {
	var ret []ConnIndex
	for _, sess := range sessList {
		ret = append(ret, GetConnectionIndexes(sess)...)
	}

	return ret
}

func assertAddressManagerIdle(t *testing.T, m *AddressManager, c *fakeAddressC) {
	t.Helper()

	time.Sleep(time.Minute)
	synctest.Wait()

	m.mu.Lock()
	defer m.mu.Unlock()
	assert.False(t, m.isRunning)
	assert.Equal(t, 0, len(m.pending))

	assert.False(t, c.isLocked())

	c.mu.Lock()
	defer c.mu.Unlock()
	assert.Equal(t, c.locks, c.unlocks+c.expired)
}

func TestAddressManager(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		m := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		wgSess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		quicSess := newTestAddressSess(corev1.Session_Status_Connection_QUICV0)

		startedAt := time.Now()
		for _, sess := range []*corev1.Session{wgSess, quicSess, wgSess} {
			err := m.AddAddress(ctx, sess, cc)
			assert.Nil(t, err, "%+v", err)
			assert.Equal(t, "", c.leaseID)
			synctest.Wait()
		}
		assert.True(t, time.Since(startedAt) < addressGroupInterval)
		assert.Equal(t, 3, c.updates)

		assert.Equal(t, 2, len(wgSess.Status.Connection.Addresses))
		assert.Equal(t, 1, len(quicSess.Status.Connection.Addresses))
		assert.ElementsMatch(t, getTestAddressIndexes([]*corev1.Session{wgSess, quicSess}), c.getActive())

		for _, addr := range wgSess.Status.Connection.Addresses {
			assert.Regexp(t, `^10\.99\.\d+\.\d+/32$`, addr.V4)
			assert.Regexp(t, `^fdee:99::[0-9a-f]+/128$`, addr.V6)
		}
		for _, addr := range quicSess.Status.Connection.Addresses {
			assert.Regexp(t, `^10\.98\.\d+\.\d+/32$`, addr.V4)
			assert.Regexp(t, `^fdee:98::[0-9a-f]+/128$`, addr.V6)
		}

		err := m.RemoveAllAddresses(ctx, wgSess)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 4, c.updates)
		assert.Equal(t, 0, len(wgSess.Status.Connection.Addresses))
		assert.Equal(t, GetConnectionIndexes(quicSess), c.getActive())

		err = m.RemoveAllAddresses(ctx, wgSess)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 4, c.updates)

		assertAddressManagerIdle(t, m, c)
	})
}

func TestAddressManagerInvalidConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		m := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		err := m.AddAddress(ctx, &corev1.Session{Status: &corev1.Session_Status{}}, cc)
		assert.NotNil(t, err)

		sess := newTestAddressSess(corev1.Session_Status_Connection_TYPE_UNKNOWN)
		err = m.AddAddress(ctx, sess, cc)
		assert.NotNil(t, err)
		assert.Equal(t, 0, len(sess.Status.Connection.Addresses))

		err = m.RemoveAllAddresses(ctx, &corev1.Session{Status: &corev1.Session_Status{}})
		assert.Nil(t, err, "%+v", err)

		assertAddressManagerIdle(t, m, c)
		assert.Equal(t, 0, c.locks)
	})
}

func TestAddressManagerSingleStack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := NewAddressManager(newFakeAddressC())

		for _, tc := range []struct {
			subnet *metav1.DualStackNetwork
			hasV4  bool
			hasV6  bool
		}{
			{
				subnet: &metav1.DualStackNetwork{V4: "10.99.0.0/16"},
				hasV4:  true,
			},
			{
				subnet: &metav1.DualStackNetwork{V6: "fdee:99::/112"},
				hasV6:  true,
			},
		} {
			cc := newTestAddressClusterConfig()
			cc.Status.Network.WgConnSubnet = tc.subnet

			sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
			err := m.AddAddress(t.Context(), sess, cc)
			assert.Nil(t, err, "%+v", err)
			assert.Equal(t, 1, len(sess.Status.Connection.Addresses))
			assert.Equal(t, tc.hasV4, sess.Status.Connection.Addresses[0].V4 != "")
			assert.Equal(t, tc.hasV6, sess.Status.Connection.Addresses[0].V6 != "")
		}
	})
}

func TestAddressManagerGroup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		c.latency = 10 * time.Millisecond
		m := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		const total = 2000
		sessList := make([]*corev1.Session, total)

		var wg sync.WaitGroup
		for i := range sessList {
			typ := corev1.Session_Status_Connection_WIREGUARD
			if i%2 == 0 {
				typ = corev1.Session_Status_Connection_QUICV0
			}
			sessList[i] = newTestAddressSess(typ)

			wg.Go(func() {
				err := m.AddAddress(ctx, sessList[i], cc)
				assert.Nil(t, err, "%+v", err)
			})
		}

		startedAt := time.Now()
		wg.Wait()
		assert.True(t, time.Since(startedAt) < time.Second)
		assert.Equal(t, 1, c.updates)

		active := make(map[ConnIndex]bool)
		for _, itm := range getTestAddressIndexes(sessList) {
			assert.False(t, active[itm])
			active[itm] = true
		}
		assert.Equal(t, total, len(active))
		assert.ElementsMatch(t, getTestAddressIndexes(sessList), c.getActive())

		for _, sess := range sessList[:total/2] {
			wg.Go(func() {
				err := m.RemoveAllAddresses(ctx, sess)
				assert.Nil(t, err, "%+v", err)
			})
		}

		added := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		wg.Go(func() {
			err := m.AddAddress(ctx, added, cc)
			assert.Nil(t, err, "%+v", err)
		})
		wg.Wait()

		assert.Equal(t, 2, c.updates)
		assert.Equal(t, 0, c.refreshes)
		assert.ElementsMatch(t, getTestAddressIndexes(append(sessList, added)), c.getActive())
		assert.Equal(t, total/2+1, len(c.getActive()))

		assertAddressManagerIdle(t, m, c)
	})
}

func TestAddressManagerGroupInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		m := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		var nextDoneAt time.Time
		var wg sync.WaitGroup
		c.updateFn = func(ctx context.Context) error {
			c.updateFn = nil
			wg.Go(func() {
				err := m.AddAddress(t.Context(),
					newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD), cc)
				assert.Nil(t, err, "%+v", err)
				nextDoneAt = time.Now()
			})
			synctest.Wait()
			return nil
		}

		err := m.AddAddress(ctx, newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD), cc)
		assert.Nil(t, err, "%+v", err)
		doneAt := time.Now()
		wg.Wait()

		assert.Equal(t, 2, c.updates)
		assert.True(t, nextDoneAt.Sub(doneAt) >= addressGroupInterval)
		assert.True(t, nextDoneAt.Sub(doneAt) < 2*addressGroupInterval)
		assertAddressManagerIdle(t, m, c)
	})
}

func TestAddressManagerContention(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		c.latency = 10 * time.Millisecond
		m := NewAddressManager(c)
		other := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		stopCtx, stop := context.WithCancel(ctx)
		var wg sync.WaitGroup
		for range 50 {
			wg.Go(func() {
				for stopCtx.Err() == nil {
					sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
					err := m.AddAddress(ctx, sess, cc)
					assert.Nil(t, err, "%+v", err)

					time.Sleep(time.Duration(rand.IntN(50)) * time.Millisecond)

					err = m.RemoveAllAddresses(ctx, sess)
					assert.Nil(t, err, "%+v", err)
				}
			})
		}

		for range 20 {
			startedAt := time.Now()
			sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
			err := other.AddAddress(ctx, sess, cc)
			assert.Nil(t, err, "%+v", err)
			err = other.RemoveAllAddresses(ctx, sess)
			assert.Nil(t, err, "%+v", err)
			assert.True(t, time.Since(startedAt) < time.Second)
		}

		stop()
		wg.Wait()

		assertAddressManagerIdle(t, m, c)
		assertAddressManagerIdle(t, other, c)
		assert.Equal(t, 0, len(c.getActive()))
	})
}

func TestAddressManagerLockNotAcquired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		c.leaseID = "crashed"
		m := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		var wg sync.WaitGroup
		early := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		wg.Go(func() {
			startedAt := time.Now()
			err := m.AddAddress(ctx, early, cc)
			assert.NotNil(t, err)
			assert.True(t, time.Since(startedAt) >= lockWait)
			assert.True(t, time.Since(startedAt) < lockWait+time.Second)
			assert.Equal(t, 0, len(early.Status.Connection.Addresses))
		})

		late := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		wg.Go(func() {
			time.Sleep(lockWait - time.Second)
			err := m.AddAddress(ctx, late, cc)
			assert.Nil(t, err, "%+v", err)
		})

		time.Sleep(lockWait + 5*time.Second)
		c.mu.Lock()
		c.leaseID = ""
		c.mu.Unlock()
		wg.Wait()

		assert.Equal(t, GetConnectionIndexes(late), c.getActive())
		assertAddressManagerIdle(t, m, c)
	})
}

func TestAddressManagerCrashedHolder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		heldFor time.Duration
	}{
		{
			name: "acquired",
		},
		{
			name:    "refreshed",
			heldFor: 3 * lockTTL,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				c := newFakeAddressC()
				m := NewAddressManager(c)
				cc := newTestAddressClusterConfig()

				leaseID, err := doLock(ctx, c)
				assert.Nil(t, err, "%+v", err)
				stopLockRefresh := startLockRefresh(ctx, c, leaseID)
				time.Sleep(tc.heldFor)
				assert.True(t, c.isLocked())
				stopLockRefresh()

				startedAt := time.Now()
				sessList := make([]*corev1.Session, 100)
				var wg sync.WaitGroup
				for i := range sessList {
					sessList[i] = newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
					wg.Go(func() {
						err := m.AddAddress(ctx, sessList[i], cc)
						assert.Nil(t, err, "%+v", err)
					})
				}
				wg.Wait()

				assert.True(t, time.Since(startedAt) >= lockTTL-lockRefreshInterval)
				assert.True(t, time.Since(startedAt) < lockTTL+time.Second)
				assert.Equal(t, 1, c.expired)
				assert.Equal(t, 1, c.updates)
				assert.ElementsMatch(t, getTestAddressIndexes(sessList), c.getActive())
				assertAddressManagerIdle(t, m, c)
			})
		})
	}
}

func TestAddressManagerRepeatedCrashes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		c.latency = 10 * time.Millisecond
		cc := newTestAddressClusterConfig()
		managers := []*AddressManager{NewAddressManager(c), NewAddressManager(c)}

		var wg sync.WaitGroup
		for i := range 5 {
			wg.Go(func() {
				time.Sleep(time.Duration(i) * 15 * time.Second)
				_, err := doLock(ctx, c)
				assert.Nil(t, err, "%+v", err)
			})
		}

		sessList := make([]*corev1.Session, 500)
		for i := range sessList {
			sessList[i] = newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
			wg.Go(func() {
				time.Sleep(time.Duration(rand.IntN(75000)) * time.Millisecond)

				startedAt := time.Now()
				err := managers[i%len(managers)].AddAddress(ctx, sessList[i], cc)
				assert.Nil(t, err, "%+v", err)
				assert.True(t, time.Since(startedAt) < lockTTL+time.Second)
			})
		}
		wg.Wait()

		assert.Equal(t, 5, c.expired)
		assert.Equal(t, 0, c.conflicts)
		assert.ElementsMatch(t, getTestAddressIndexes(sessList), c.getActive())
		for _, m := range managers {
			assertAddressManagerIdle(t, m, c)
		}
	})
}

func TestAddressManagerSlowHolder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		m := NewAddressManager(c)
		other := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		var isStarted atomic.Bool
		c.getFn = func(ctx context.Context) error {
			if isStarted.CompareAndSwap(false, true) {
				time.Sleep(lockSectionTimeout - time.Second)
			}
			return ctx.Err()
		}

		var wg sync.WaitGroup
		slowSess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		wg.Go(func() {
			err := m.AddAddress(ctx, slowSess, cc)
			assert.Nil(t, err, "%+v", err)
		})

		time.Sleep(lockTTL + time.Second)
		assert.True(t, c.isLocked())
		sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		err := other.AddAddress(ctx, sess, cc)
		assert.Nil(t, err, "%+v", err)
		wg.Wait()

		assert.Equal(t, 0, c.expired)
		assert.Equal(t, 0, c.conflicts)
		assert.Equal(t, 2, c.updates)
		assert.True(t, c.refreshes >= 12)
		assert.ElementsMatch(t,
			getTestAddressIndexes([]*corev1.Session{slowSess, sess}), c.getActive())
		assertAddressManagerIdle(t, m, c)
		assertAddressManagerIdle(t, other, c)
	})
}

func TestAddressManagerHungHolder(t *testing.T) {
	for _, tc := range []struct {
		name     string
		unlockFn func(ctx context.Context) error
		expired  int
	}{
		{
			name: "unlocked",
		},
		{
			name: "notUnlocked",
			unlockFn: func(ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			},
			expired: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				c := newFakeAddressC()
				c.unlockFn = tc.unlockFn
				c.getFn = func(ctx context.Context) error {
					<-ctx.Done()
					return ctx.Err()
				}
				m := NewAddressManager(c)
				cc := newTestAddressClusterConfig()

				startedAt := time.Now()
				sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
				err := m.AddAddress(ctx, sess, cc)
				assert.ErrorIs(t, err, context.DeadlineExceeded)
				assert.True(t, time.Since(startedAt) < lockSectionTimeout+unlockTimeout+time.Second)
				refreshes := c.refreshes
				assert.True(t, refreshes >= 13)

				synctest.Wait()
				c.unlockFn = nil
				c.getFn = nil
				startedAt = time.Now()
				err = m.AddAddress(ctx, sess, cc)
				assert.Nil(t, err, "%+v", err)
				assert.True(t, time.Since(startedAt) < time.Second)

				assert.Equal(t, refreshes, c.refreshes)
				assert.Equal(t, tc.expired, c.expired)
				assert.Equal(t, GetConnectionIndexes(sess), c.getActive())
				assertAddressManagerIdle(t, m, c)
			})
		})
	}
}

func TestAddressManagerFailedUnlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		c.unlockFn = func(ctx context.Context) error {
			return errors.Errorf("failed")
		}
		m := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		var sessList []*corev1.Session
		for range 3 {
			startedAt := time.Now()
			sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
			err := m.AddAddress(ctx, sess, cc)
			assert.Nil(t, err, "%+v", err)
			assert.True(t, time.Since(startedAt) < lockTTL+time.Second)
			sessList = append(sessList, sess)
		}

		assert.Equal(t, 0, c.unlocks)
		assert.Equal(t, 0, c.refreshes)
		assert.ElementsMatch(t, getTestAddressIndexes(sessList), c.getActive())
		assertAddressManagerIdle(t, m, c)
	})
}

func TestAddressManagerFailedRefresh(t *testing.T) {
	for _, tc := range []struct {
		name      string
		refreshFn func(ctx context.Context, idx int) error
		isLost    bool
	}{
		{
			name: "recovered",
			refreshFn: func(ctx context.Context, idx int) error {
				if idx%4 != 0 {
					return errors.Errorf("failed")
				}
				return nil
			},
		},
		{
			name: "recovered-panic",
			refreshFn: func(ctx context.Context, idx int) error {
				if idx%4 != 0 {
					panic("failed")
				}
				return nil
			},
		},
		{
			name: "failed",
			refreshFn: func(ctx context.Context, idx int) error {
				return errors.Errorf("failed")
			},
			isLost: true,
		},
		{
			name: "hung",
			refreshFn: func(ctx context.Context, idx int) error {
				<-ctx.Done()
				return ctx.Err()
			},
			isLost: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				c := newFakeAddressC()
				c.refreshFn = func(ctx context.Context) error {
					return tc.refreshFn(ctx, c.refreshes)
				}
				m := NewAddressManager(c)
				other := NewAddressManager(c)
				cc := newTestAddressClusterConfig()

				var isStarted atomic.Bool
				c.updateFn = func(ctx context.Context) error {
					if isStarted.CompareAndSwap(false, true) {
						time.Sleep(lockTTL + 3*time.Second)
					}
					return ctx.Err()
				}

				var wg sync.WaitGroup
				slowSess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
				wg.Go(func() {
					err := m.AddAddress(ctx, slowSess, cc)
					if tc.isLost {
						assert.NotNil(t, err)
						assert.Equal(t, 0, len(slowSess.Status.Connection.Addresses))
					} else {
						assert.Nil(t, err, "%+v", err)
					}
				})

				time.Sleep(time.Second)
				sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
				err := other.AddAddress(ctx, sess, cc)
				assert.Nil(t, err, "%+v", err)
				wg.Wait()

				if tc.isLost {
					assert.Equal(t, 1, c.expired)
					assert.Equal(t, 1, c.conflicts)

					err := m.AddAddress(ctx, slowSess, cc)
					assert.Nil(t, err, "%+v", err)
				} else {
					assert.Equal(t, 0, c.expired)
					assert.Equal(t, 0, c.conflicts)
				}

				assert.Equal(t, 2, c.updates)
				assert.ElementsMatch(t,
					getTestAddressIndexes([]*corev1.Session{slowSess, sess}), c.getActive())
				assertAddressManagerIdle(t, m, c)
				assertAddressManagerIdle(t, other, c)
			})
		})
	}
}

func TestAddressManagerHungRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newFakeAddressC()
		c.getFn = func(ctx context.Context) error {
			time.Sleep(lockRefreshInterval + 500*time.Millisecond)
			return ctx.Err()
		}
		c.refreshFn = func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		}
		m := NewAddressManager(c)

		startedAt := time.Now()
		sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		err := m.AddAddress(t.Context(), sess, newTestAddressClusterConfig())
		assert.Nil(t, err, "%+v", err)
		assert.True(t, time.Since(startedAt) < lockRefreshInterval+600*time.Millisecond)
		assert.Equal(t, 1, c.refreshes)
		assert.Equal(t, GetConnectionIndexes(sess), c.getActive())
		assertAddressManagerIdle(t, m, c)
	})
}

func TestAddressManagerLostLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newFakeAddressC()
		c.getFn = func(ctx context.Context) error {
			c.mu.Lock()
			c.leaseID = "other"
			c.leaseExpiresAt = time.Time{}
			c.mu.Unlock()

			time.Sleep(lockSectionTimeout - time.Second)
			return ctx.Err()
		}
		m := NewAddressManager(c)

		sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		err := m.AddAddress(t.Context(), sess, newTestAddressClusterConfig())
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 1, c.refreshes)
		assert.Equal(t, 0, c.unlocks)
		assert.Equal(t, "other", c.leaseID)
		assert.Equal(t, GetConnectionIndexes(sess), c.getActive())
	})
}

func TestAddressManagerHungLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		c.lockFn = func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		}
		m := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		startedAt := time.Now()
		sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		err := m.AddAddress(ctx, sess, cc)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.True(t, time.Since(startedAt) <= addressGroupTimeout+time.Second)

		synctest.Wait()
		c.lockFn = nil
		err = m.AddAddress(ctx, sess, cc)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, GetConnectionIndexes(sess), c.getActive())

		assertAddressManagerIdle(t, m, c)
	})
}

func TestAddressManagerFailedGroup(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(c *fakeAddressC, fn func(ctx context.Context) error)
	}{
		{
			name: "lock",
			set: func(c *fakeAddressC, fn func(ctx context.Context) error) {
				c.lockFn = fn
			},
		},
		{
			name: "get",
			set: func(c *fakeAddressC, fn func(ctx context.Context) error) {
				c.getFn = fn
			},
		},
		{
			name: "update",
			set: func(c *fakeAddressC, fn func(ctx context.Context) error) {
				c.updateFn = fn
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				c := newFakeAddressC()
				m := NewAddressManager(c)
				cc := newTestAddressClusterConfig()

				kept := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
				err := m.AddAddress(ctx, kept, cc)
				assert.Nil(t, err, "%+v", err)
				keptIndexes := GetConnectionIndexes(kept)
				synctest.Wait()

				failErr := errors.Errorf("failed")
				calls := 0
				tc.set(c, func(ctx context.Context) error {
					calls++
					if calls > 1 {
						return nil
					}
					time.Sleep(time.Second)
					return failErr
				})

				var wg sync.WaitGroup
				for range 100 {
					wg.Go(func() {
						sess := newTestAddressSess(corev1.Session_Status_Connection_QUICV0)
						err := m.AddAddress(ctx, sess, cc)
						assert.ErrorIs(t, err, failErr)
						assert.Equal(t, 0, len(sess.Status.Connection.Addresses))
					})
				}
				wg.Go(func() {
					err := m.RemoveAllAddresses(ctx, kept)
					assert.ErrorIs(t, err, failErr)
					assert.Equal(t, keptIndexes, GetConnectionIndexes(kept))
				})

				next := make([]*corev1.Session, 100)
				for i := range next {
					next[i] = newTestAddressSess(corev1.Session_Status_Connection_QUICV0)
					wg.Go(func() {
						time.Sleep(500 * time.Millisecond)
						err := m.AddAddress(ctx, next[i], cc)
						assert.Nil(t, err, "%+v", err)
					})
				}
				wg.Wait()

				assert.Equal(t, 2, calls)
				assert.ElementsMatch(t,
					append(getTestAddressIndexes(next), keptIndexes...), c.getActive())
				assertAddressManagerIdle(t, m, c)
			})
		})
	}
}

func TestAddressManagerPanic(t *testing.T) {
	for _, tc := range []struct {
		name  string
		locks int
		set   func(c *fakeAddressC, fn func(ctx context.Context) error)
	}{
		{
			name:  "lock",
			locks: 0,
			set: func(c *fakeAddressC, fn func(ctx context.Context) error) {
				c.lockFn = fn
			},
		},
		{
			name:  "get",
			locks: 1,
			set: func(c *fakeAddressC, fn func(ctx context.Context) error) {
				c.getFn = fn
			},
		},
		{
			name:  "update",
			locks: 1,
			set: func(c *fakeAddressC, fn func(ctx context.Context) error) {
				c.updateFn = fn
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				c := newFakeAddressC()
				c.connInfo.ActiveIndexesWG = []uint32{1}
				m := NewAddressManager(c)
				cc := newTestAddressClusterConfig()

				calls := 0
				tc.set(c, func(ctx context.Context) error {
					calls++
					if calls > 1 {
						return nil
					}
					time.Sleep(time.Second)
					panic("failed")
				})

				var wg sync.WaitGroup
				for range 100 {
					wg.Go(func() {
						startedAt := time.Now()
						sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
						err := m.AddAddress(ctx, sess, cc)
						assert.NotNil(t, err)
						assert.Equal(t, 0, len(sess.Status.Connection.Addresses))
						assert.True(t, time.Since(startedAt) < 2*time.Second)
					})
				}

				next := make([]*corev1.Session, 100)
				for i := range next {
					next[i] = newTestAddressSess(corev1.Session_Status_Connection_QUICV0)
					wg.Go(func() {
						time.Sleep(500 * time.Millisecond)
						err := m.AddAddress(ctx, next[i], cc)
						assert.Nil(t, err, "%+v", err)
					})
				}
				wg.Wait()

				assert.Equal(t, 2, calls)
				assert.Equal(t, tc.locks+1, c.locks)
				assert.Equal(t, 0, c.expired)
				assert.ElementsMatch(t, append(getTestAddressIndexes(next), ConnIndex{
					Type:  corev1.Session_Status_Connection_WIREGUARD,
					Index: 1,
				}), c.getActive())
				assertAddressManagerIdle(t, m, c)
			})
		})
	}
}

func TestAddressManagerCanceledPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newFakeAddressC()
		m := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		kept := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		err := m.AddAddress(t.Context(), kept, cc)
		assert.Nil(t, err, "%+v", err)
		keptIndexes := GetConnectionIndexes(kept)
		synctest.Wait()

		c.mu.Lock()
		c.leaseID = "other"
		c.mu.Unlock()

		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		for range 100 {
			wg.Go(func() {
				sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
				err := m.AddAddress(ctx, sess, cc)
				assert.ErrorIs(t, err, context.Canceled)
				assert.Equal(t, 0, len(sess.Status.Connection.Addresses))
			})
		}
		wg.Go(func() {
			err := m.RemoveAllAddresses(ctx, kept)
			assert.ErrorIs(t, err, context.Canceled)
			assert.Equal(t, keptIndexes, GetConnectionIndexes(kept))
		})

		active := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		var activeWG sync.WaitGroup
		activeWG.Go(func() {
			err := m.AddAddress(t.Context(), active, cc)
			assert.Nil(t, err, "%+v", err)
		})

		time.Sleep(time.Second)
		startedAt := time.Now()
		cancel()
		wg.Wait()
		assert.Equal(t, time.Duration(0), time.Since(startedAt))

		c.mu.Lock()
		c.leaseID = ""
		c.unlocks++
		c.locks++
		c.mu.Unlock()
		activeWG.Wait()

		assert.ElementsMatch(t, append(GetConnectionIndexes(active), keptIndexes...), c.getActive())
		assert.Equal(t, 2, c.updates)
		assertAddressManagerIdle(t, m, c)
	})
}

func TestAddressManagerCanceledWhileUpdating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newFakeAddressC()
		m := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		ctx, cancel := context.WithCancel(t.Context())
		c.updateFn = func(updateCtx context.Context) error {
			cancel()
			time.Sleep(time.Second)
			return updateCtx.Err()
		}

		sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		err := m.AddAddress(ctx, sess, cc)
		assert.Nil(t, err, "%+v", err)
		assert.NotNil(t, ctx.Err())
		assert.Equal(t, 1, len(sess.Status.Connection.Addresses))
		assert.Equal(t, GetConnectionIndexes(sess), c.getActive())

		assertAddressManagerIdle(t, m, c)
	})
}

func TestAddressManagerAllCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newFakeAddressC()
		m := NewAddressManager(c)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		for range 100 {
			err := m.AddAddress(ctx, newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD),
				newTestAddressClusterConfig())
			assert.ErrorIs(t, err, context.Canceled)
		}

		assertAddressManagerIdle(t, m, c)
		assert.Equal(t, 0, c.updates)
		assert.Equal(t, 0, len(c.getActive()))
	})
}

func TestAddressManagerInvalidSubnet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		m := NewAddressManager(c)

		invalidCC := newTestAddressClusterConfig()
		invalidCC.Status.Network.WgConnSubnet.V4 = "invalid"

		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
				err := m.AddAddress(ctx, sess, invalidCC)
				assert.NotNil(t, err)
				assert.Equal(t, 0, len(sess.Status.Connection.Addresses))
			})
		}

		sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
		wg.Go(func() {
			err := m.AddAddress(ctx, sess, newTestAddressClusterConfig())
			assert.Nil(t, err, "%+v", err)
		})
		wg.Wait()

		assert.Equal(t, 1, c.updates)
		assert.Equal(t, GetConnectionIndexes(sess), c.getActive())
		assertAddressManagerIdle(t, m, c)
	})
}

func TestAddressManagerExhausted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		c := newFakeAddressC()
		for i := range uint32(65536) {
			c.connInfo.ActiveIndexesWG = append(c.connInfo.ActiveIndexesWG, i)
		}
		m := NewAddressManager(c)
		cc := newTestAddressClusterConfig()

		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				sess := newTestAddressSess(corev1.Session_Status_Connection_WIREGUARD)
				err := m.AddAddress(ctx, sess, cc)
				assert.NotNil(t, err)
				assert.Equal(t, 0, len(sess.Status.Connection.Addresses))
			})
		}

		quicSess := newTestAddressSess(corev1.Session_Status_Connection_QUICV0)
		wg.Go(func() {
			err := m.AddAddress(ctx, quicSess, cc)
			assert.Nil(t, err, "%+v", err)
		})
		wg.Wait()

		assert.Equal(t, 65536, len(c.connInfo.ActiveIndexesWG))
		assert.Equal(t, []uint32{GetConnectionIndexes(quicSess)[0].Index}, c.connInfo.ActiveIndexesQUIC)
		assertAddressManagerIdle(t, m, c)
	})
}

func TestAddressManagerRandomLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newFakeAddressC()
		c.latency = 5 * time.Millisecond
		c.updateFn = func(ctx context.Context) error {
			if rand.IntN(5) == 0 {
				return errors.Errorf("failed")
			}
			return nil
		}
		cc := newTestAddressClusterConfig()
		managers := []*AddressManager{NewAddressManager(c), NewAddressManager(c)}

		var mu sync.Mutex
		var expected []ConnIndex

		var wg sync.WaitGroup
		for i := range 500 {
			wg.Go(func() {
				m := managers[i%len(managers)]
				typ := corev1.Session_Status_Connection_WIREGUARD
				if i%3 == 0 {
					typ = corev1.Session_Status_Connection_QUICV0
				}

				sess := newTestAddressSess(typ)
				for range 10 {
					time.Sleep(time.Duration(rand.IntN(200)) * time.Millisecond)

					ctx, cancel := context.WithTimeout(t.Context(),
						time.Duration(rand.IntN(400))*time.Millisecond)
					if len(sess.Status.Connection.Addresses) == 0 {
						m.AddAddress(ctx, sess, cc)
					} else {
						m.RemoveAllAddresses(ctx, sess)
					}
					cancel()
				}

				mu.Lock()
				defer mu.Unlock()
				expected = append(expected, GetConnectionIndexes(sess)...)
			})
		}
		wg.Wait()

		assert.NotEqual(t, 0, len(expected))
		assert.ElementsMatch(t, expected, c.getActive())

		unique := make(map[ConnIndex]bool)
		for _, itm := range expected {
			unique[itm] = true
		}
		assert.Equal(t, len(expected), len(unique))

		for _, m := range managers {
			assertAddressManagerIdle(t, m, c)
		}
	})
}

func TestReleaseConnIndexesFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newFakeAddressC()
		c.connInfo.ActiveIndexesWG = []uint32{1, 2}
		c.updateFn = func(ctx context.Context) error {
			return errors.Errorf("failed")
		}

		released, err := ReleaseConnIndexes(t.Context(), c, func(active []ConnIndex) []ConnIndex {
			return active[:1]
		})
		assert.NotNil(t, err)
		assert.Equal(t, 0, len(released))
		assert.Equal(t, []uint32{1, 2}, c.connInfo.ActiveIndexesWG)
		assert.Equal(t, "", c.leaseID)
	})
}

func TestReleaseConnIndexesPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newFakeAddressC()
		c.connInfo.ActiveIndexesWG = []uint32{1, 2}

		released, err := ReleaseConnIndexes(t.Context(), c, func(active []ConnIndex) []ConnIndex {
			panic("failed")
		})
		assert.NotNil(t, err)
		assert.Equal(t, 0, len(released))
		assert.Equal(t, 0, c.updates)
		assert.Equal(t, 1, c.unlocks)
		assert.False(t, c.isLocked())

		released, err = ReleaseConnIndexes(t.Context(), c, func(active []ConnIndex) []ConnIndex {
			return active[:1]
		})
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 1, len(released))
		assert.Equal(t, []uint32{2}, c.connInfo.ActiveIndexesWG)
	})
}

func BenchmarkApplyAddressOps(b *testing.B) {
	for _, total := range []int{1000, 20000} {
		b.Run(fmt.Sprintf("%d", total), func(b *testing.B) {
			subnet := newTestAddressClusterConfig().Status.Network.WgConnSubnet
			for b.Loop() {
				connInfo := &cclusterv1.ClusterConnInfo{}
				for i := range uint32(total) {
					connInfo.ActiveIndexesWG = append(connInfo.ActiveIndexesWG, i+1)
				}
				ops := make([]*addressOp, 1000)
				for i := range ops {
					ops[i] = &addressOp{
						allocate: &addressAllocation{
							typ:    corev1.Session_Status_Connection_WIREGUARD,
							subnet: subnet,
						},
					}
				}
				applyAddressOps(connInfo, ops)
			}
		})
	}
}
