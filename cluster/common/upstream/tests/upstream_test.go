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

package upstreamtests

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/cclusterv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rlockv1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/upstream"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
)

func TestAddressToConnection(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	fakeC := tst.C

	getConnInfo := func() *cclusterv1.ClusterConnInfo {
		cfg, err := fakeC.OcteliumC.CoreC().GetConfig(ctx, &rmetav1.GetOptions{Name: "sys:conn-info"})
		assert.Nil(t, err)

		ret := &cclusterv1.ClusterConnInfo{}

		err = pbutils.StructToMessage(cfg.Data.GetAttrs(), ret)
		return ret
	}

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	usrSrv := user.NewServer(fakeC.OcteliumC)

	usr, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, usrSrv, nil)
	assert.Nil(t, err)

	network, err := adminSrv.CreateNamespace(ctx, tests.GenNamespace())
	assert.Nil(t, err)

	networkK8s, err := fakeC.OcteliumC.CoreC().GetNamespace(ctx, &rmetav1.GetOptions{Name: network.Metadata.Name})
	assert.Nil(t, err)

	_, err = fakeC.OcteliumC.CoreC().UpdateNamespace(ctx, networkK8s)
	assert.Nil(t, err)

	network, err = adminSrv.UpdateNamespace(ctx, network)
	assert.Nil(t, err)

	err = usr.Connect()
	assert.Nil(t, err)
	assert.Equal(t, 1, len(usr.Session.Status.Connection.Addresses))

	assert.Equal(t, 1, len(getConnInfo().ActiveIndexesWG))

	for i := 2; i < 20; i++ {
		err = upstream.AddAddressToConnection(ctx, fakeC.OcteliumC, usr.Session)
		assert.Nil(t, err)
		assert.Equal(t, i, len(usr.Session.Status.Connection.Addresses))

		assert.Equal(t, i, len(getConnInfo().ActiveIndexesWG))
	}
	assert.Equal(t, 19, len(usr.Session.Status.Connection.Addresses))

	err = upstream.RemoveAllAddressFromConnection(ctx, fakeC.OcteliumC, usr.Session)
	assert.Nil(t, err)
	assert.Equal(t, 0, len(getConnInfo().ActiveIndexesWG))
}

func TestAddressToConnectionInvalidSubnet(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	fakeC := tst.C

	getConnInfo := func() *cclusterv1.ClusterConnInfo {
		cfg, err := fakeC.OcteliumC.CoreC().GetConfig(ctx, &rmetav1.GetOptions{Name: "sys:conn-info"})
		assert.Nil(t, err)
		ret := &cclusterv1.ClusterConnInfo{}
		err = pbutils.StructToMessage(cfg.Data.GetAttrs(), ret)
		assert.Nil(t, err)
		return ret
	}

	cc, err := fakeC.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)
	cc.Status.Network.WgConnSubnet.V4 = "invalid"
	_, err = fakeC.OcteliumC.CoreC().UpdateClusterConfig(ctx, cc)
	assert.Nil(t, err)

	sess := &corev1.Session{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Status: &corev1.Session_Status{
			Connection: &corev1.Session_Status_Connection{
				Type: corev1.Session_Status_Connection_WIREGUARD,
			},
		},
	}

	err = upstream.AddAddressToConnection(ctx, fakeC.OcteliumC, sess)
	assert.NotNil(t, err)
	assert.Equal(t, 0, len(sess.Status.Connection.Addresses))
	assert.Equal(t, 0, len(getConnInfo().ActiveIndexesWG))
}

func TestAddressToConnectionConcurrent(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	fakeC := tst.C

	getConnInfo := func() *cclusterv1.ClusterConnInfo {
		cfg, err := fakeC.OcteliumC.CoreC().GetConfig(ctx, &rmetav1.GetOptions{Name: "sys:conn-info"})
		assert.Nil(t, err)
		ret := &cclusterv1.ClusterConnInfo{}
		err = pbutils.StructToMessage(cfg.Data.GetAttrs(), ret)
		return ret
	}

	assert.Equal(t, 0, len(getConnInfo().ActiveIndexesWG))

	var wg sync.WaitGroup

	sessLen := 20
	sessList := make([]*corev1.Session, sessLen)
	for i := range sessLen {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sess := &corev1.Session{
				Metadata: &metav1.Metadata{
					Name: utilrand.GetRandomStringCanonical(8),
				},
				Status: &corev1.Session_Status{
					Connection: &corev1.Session_Status_Connection{
						Type: corev1.Session_Status_Connection_WIREGUARD,
					},
				},
			}
			sessList[i] = sess
			err := upstream.AddAddressToConnection(ctx, fakeC.OcteliumC, sess)
			assert.Nil(t, err, "%+v", err)

		}()
	}

	wg.Wait()
	assert.Equal(t, sessLen, len(getConnInfo().ActiveIndexesWG))
	time.Sleep(3 * time.Second)

	var wg2 sync.WaitGroup
	for _, sess := range sessList {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			err := upstream.RemoveAllAddressFromConnection(ctx, fakeC.OcteliumC, sess)
			assert.Nil(t, err, "%+v", err)
		}()
	}

	wg2.Wait()
	time.Sleep(1 * time.Second)

	assert.Equal(t, 0, len(getConnInfo().ActiveIndexesWG))
}

func TestReleaseConnIndexes(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	fakeC := tst.C

	getConnInfo := func() *cclusterv1.ClusterConnInfo {
		cfg, err := fakeC.OcteliumC.CoreC().GetConfig(ctx, &rmetav1.GetOptions{Name: "sys:conn-info"})
		assert.Nil(t, err)
		ret := &cclusterv1.ClusterConnInfo{}
		err = pbutils.StructToMessage(cfg.Data.GetAttrs(), ret)
		assert.Nil(t, err)
		return ret
	}

	newSess := func(typ corev1.Session_Status_Connection_Type) *corev1.Session {
		sess := &corev1.Session{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Status: &corev1.Session_Status{
				Connection: &corev1.Session_Status_Connection{
					Type: typ,
				},
			},
		}
		err := upstream.AddAddressToConnection(ctx, fakeC.OcteliumC, sess)
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	wg1 := newSess(corev1.Session_Status_Connection_WIREGUARD)
	wg2 := newSess(corev1.Session_Status_Connection_WIREGUARD)
	quic1 := newSess(corev1.Session_Status_Connection_QUICV0)

	var active []upstream.ConnIndex
	released, err := upstream.ReleaseConnIndexes(ctx, fakeC.OcteliumC,
		func(arg []upstream.ConnIndex) []upstream.ConnIndex {
			active = arg
			return nil
		})
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, 0, len(released))

	var expected []upstream.ConnIndex
	for _, sess := range []*corev1.Session{wg1, wg2, quic1} {
		expected = append(expected, upstream.GetConnectionIndexes(sess)...)
	}
	assert.ElementsMatch(t, expected, active)

	toRelease := append(upstream.GetConnectionIndexes(wg2), upstream.GetConnectionIndexes(quic1)...)
	released, err = upstream.ReleaseConnIndexes(ctx, fakeC.OcteliumC,
		func(arg []upstream.ConnIndex) []upstream.ConnIndex {
			return toRelease
		})
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, toRelease, released)

	connInfo := getConnInfo()
	assert.Equal(t, []uint32{upstream.GetConnectionIndexes(wg1)[0].Index}, connInfo.ActiveIndexesWG)
	assert.Equal(t, 0, len(connInfo.ActiveIndexesQUIC))
}

func TestAddAddressToConnectionWithClusterConfig(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	fakeC := tst.C

	cc, err := fakeC.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	cc.Status.Network.WgConnSubnet.V4 = "10.99.0.0/16"
	cc.Status.Network.QuicConnSubnet.V4 = "10.98.0.0/16"

	for _, typ := range []corev1.Session_Status_Connection_Type{
		corev1.Session_Status_Connection_WIREGUARD,
		corev1.Session_Status_Connection_QUICV0,
	} {
		sess := &corev1.Session{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Status: &corev1.Session_Status{
				Connection: &corev1.Session_Status_Connection{
					Type: typ,
				},
			},
		}

		err = upstream.AddAddressToConnectionWithClusterConfig(ctx, fakeC.OcteliumC, sess, cc)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 1, len(sess.Status.Connection.Addresses))

		switch typ {
		case corev1.Session_Status_Connection_WIREGUARD:
			assert.True(t, strings.HasPrefix(sess.Status.Connection.Addresses[0].V4, "10.99."))
		case corev1.Session_Status_Connection_QUICV0:
			assert.True(t, strings.HasPrefix(sess.Status.Connection.Addresses[0].V4, "10.98."))
		}
	}
}

func TestAddressManagerConcurrent(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	fakeC := tst.C

	cc, err := fakeC.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	getActiveIndexes := func() []upstream.ConnIndex {
		var ret []upstream.ConnIndex
		_, err := upstream.ReleaseConnIndexes(ctx, fakeC.OcteliumC,
			func(active []upstream.ConnIndex) []upstream.ConnIndex {
				ret = active
				return nil
			})
		assert.Nil(t, err, "%+v", err)
		return ret
	}

	managers := []*upstream.AddressManager{
		upstream.NewAddressManager(fakeC.OcteliumC),
		upstream.NewAddressManager(fakeC.OcteliumC),
	}

	var wg sync.WaitGroup
	sessList := make([]*corev1.Session, 1000)
	for i := range sessList {
		sessList[i] = &corev1.Session{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Status: &corev1.Session_Status{
				Connection: &corev1.Session_Status_Connection{
					Type: corev1.Session_Status_Connection_WIREGUARD,
				},
			},
		}
		if i%2 == 0 {
			sessList[i].Status.Connection.Type = corev1.Session_Status_Connection_QUICV0
		}

		wg.Go(func() {
			var err error
			if i%100 == 0 {
				err = upstream.AddAddressToConnection(ctx, fakeC.OcteliumC, sessList[i])
			} else {
				err = managers[i%len(managers)].AddAddress(ctx, sessList[i], cc)
			}
			assert.Nil(t, err, "%+v", err)
		})
	}
	wg.Wait()

	getExpected := func() []upstream.ConnIndex {
		var ret []upstream.ConnIndex
		for _, sess := range sessList {
			ret = append(ret, upstream.GetConnectionIndexes(sess)...)
		}
		return ret
	}

	unique := make(map[upstream.ConnIndex]bool)
	for _, itm := range getExpected() {
		unique[itm] = true
	}
	assert.Equal(t, len(sessList), len(unique))
	assert.ElementsMatch(t, getExpected(), getActiveIndexes())

	for i, sess := range sessList[:len(sessList)/2] {
		wg.Go(func() {
			var err error
			if i%100 == 0 {
				err = upstream.RemoveAllAddressFromConnection(ctx, fakeC.OcteliumC, sess)
			} else {
				err = managers[i%len(managers)].RemoveAllAddresses(ctx, sess)
			}
			assert.Nil(t, err, "%+v", err)
		})
	}
	wg.Wait()

	assert.Equal(t, len(sessList)/2, len(getExpected()))
	assert.ElementsMatch(t, getExpected(), getActiveIndexes())
}

type tstLockC struct {
	octeliumc.ClientInterface
	rlockv1.MainServiceClient
	rcorev1.ResourceServiceClient

	key          []byte
	failUnlock   bool
	getConfigDur time.Duration
}

func newTstLockC(octeliumC octeliumc.ClientInterface, key []byte) *tstLockC {
	return &tstLockC{
		ClientInterface:       octeliumC,
		MainServiceClient:     octeliumC.LockC(),
		ResourceServiceClient: octeliumC.CoreC(),
		key:                   key,
	}
}

func (c *tstLockC) LockC() rlockv1.MainServiceClient {
	return c
}

func (c *tstLockC) CoreC() rcorev1.ResourceServiceClient {
	return c
}

func (c *tstLockC) Lock(ctx context.Context,
	in *rlockv1.LockRequest, opts ...grpc.CallOption) (*rlockv1.LockResponse, error) {
	in.Key = c.key

	return c.MainServiceClient.Lock(ctx, in, opts...)
}

func (c *tstLockC) Refresh(ctx context.Context,
	in *rlockv1.RefreshRequest, opts ...grpc.CallOption) (*rlockv1.RefreshResponse, error) {
	in.Key = c.key

	return c.MainServiceClient.Refresh(ctx, in, opts...)
}

func (c *tstLockC) Unlock(ctx context.Context,
	in *rlockv1.UnlockRequest, opts ...grpc.CallOption) (*rlockv1.UnlockResponse, error) {
	if c.failUnlock {
		return nil, errors.Errorf("failed")
	}
	in.Key = c.key

	return c.MainServiceClient.Unlock(ctx, in, opts...)
}

func (c *tstLockC) GetConfig(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Config, error) {
	time.Sleep(c.getConfigDur)

	return c.ResourceServiceClient.GetConfig(ctx, in, opts...)
}

func TestAddressManagerLock(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	lockKey := utilrand.GetRandomBytesMust(16)
	octeliumC := newTstLockC(tst.C.OcteliumC, lockKey)

	cc, err := octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	newSess := func() *corev1.Session {
		return &corev1.Session{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Status: &corev1.Session_Status{
				Connection: &corev1.Session_Status_Connection{
					Type: corev1.Session_Status_Connection_WIREGUARD,
				},
			},
		}
	}

	tryLock := func() bool {
		res, err := octeliumC.LockC().Lock(ctx, &rlockv1.LockRequest{
			Ttl: &metav1.Duration{
				Type: &metav1.Duration_Seconds{
					Seconds: 1,
				},
			},
		})
		assert.Nil(t, err, "%+v", err)
		if !res.Acquired {
			return false
		}

		_, err = octeliumC.LockC().Unlock(ctx, &rlockv1.UnlockRequest{
			LeaseID: res.LeaseID,
		})
		assert.Nil(t, err, "%+v", err)
		return true
	}

	var sessList []*corev1.Session

	{
		crashedC := newTstLockC(tst.C.OcteliumC, lockKey)
		crashedC.failUnlock = true
		sess := newSess()
		err := upstream.NewAddressManager(crashedC).AddAddress(ctx, sess, cc)
		assert.Nil(t, err, "%+v", err)
		assert.False(t, tryLock())
		sessList = append(sessList, sess)

		m := upstream.NewAddressManager(octeliumC)
		startedAt := time.Now()
		var wg sync.WaitGroup
		for range 100 {
			sess := newSess()
			sessList = append(sessList, sess)
			wg.Go(func() {
				err := m.AddAddress(ctx, sess, cc)
				assert.Nil(t, err, "%+v", err)
			})
		}
		wg.Wait()
		assert.True(t, time.Since(startedAt) > 3*time.Second)
		assert.True(t, time.Since(startedAt) < 8*time.Second)
	}

	{
		slowC := newTstLockC(tst.C.OcteliumC, lockKey)
		slowC.getConfigDur = 7 * time.Second
		sess, otherSess := newSess(), newSess()
		sessList = append(sessList, sess, otherSess)

		var wg sync.WaitGroup
		wg.Go(func() {
			err := upstream.NewAddressManager(slowC).AddAddress(ctx, sess, cc)
			assert.Nil(t, err, "%+v", err)
		})

		time.Sleep(6 * time.Second)
		assert.False(t, tryLock())
		assert.Equal(t, 0, len(otherSess.Status.Connection.Addresses))

		err := upstream.NewAddressManager(octeliumC).AddAddress(ctx, otherSess, cc)
		assert.Nil(t, err, "%+v", err)
		wg.Wait()
		assert.True(t, tryLock())
	}

	var expected []upstream.ConnIndex
	for _, sess := range sessList {
		expected = append(expected, upstream.GetConnectionIndexes(sess)...)
	}
	assert.Equal(t, len(sessList), len(expected))

	_, err = upstream.ReleaseConnIndexes(ctx, octeliumC,
		func(active []upstream.ConnIndex) []upstream.ConnIndex {
			assert.ElementsMatch(t, expected, active)
			return nil
		})
	assert.Nil(t, err, "%+v", err)
}
