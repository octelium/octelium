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

package watcher

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/identityassertion"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInventoryMetrics(t *testing.T) {
	ctx := context.Background()
	reader := metricstest.New(t)

	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	coreC := tst.C.OcteliumC.CoreC()

	w := InitWatcher(tst.C.OcteliumC)
	w.observeMetrics()
	assert.Empty(t, reader.ListPoints(metrics.UserCount.Definition), "an unknown number must not be reported as 0")

	getUsers := func(typ string) float64 {
		return reader.GetValue(metrics.UserCount.Definition, metrics.AttrUserType.String(typ))
	}
	getSessions := func(typ, state string) float64 {
		return reader.GetValue(metrics.SessionCount.Definition,
			metrics.AttrSessionType.String(typ), metrics.AttrSessionState.String(state))
	}
	getDevices := func(state string) float64 {
		return reader.GetValue(metrics.DeviceCount.Definition, metrics.AttrDeviceState.String(state))
	}

	require.Nil(t, w.setInventory(ctx))
	assert.Zero(t, getUsers("HUMAN"))
	assert.Equal(t, float64(1), getUsers("WORKLOAD"))
	assert.Len(t, reader.ListPoints(metrics.UserCount.Definition), 2)
	assert.Len(t, reader.ListPoints(metrics.SessionCount.Definition), 6, "all types and states must be reported")
	assert.Len(t, reader.ListPoints(metrics.DeviceCount.Definition), 3)

	newMetadata := func() *metav1.Metadata {
		return &metav1.Metadata{Name: utilrand.GetRandomStringCanonical(8)}
	}

	var usr *corev1.User
	for _, typ := range []corev1.User_Spec_Type{
		corev1.User_Spec_HUMAN, corev1.User_Spec_HUMAN, corev1.User_Spec_HUMAN, corev1.User_Spec_WORKLOAD,
	} {
		usr, err = coreC.CreateUser(ctx, &corev1.User{
			Metadata: newMetadata(),
			Spec:     &corev1.User_Spec{Type: typ},
			Status:   &corev1.User_Status{},
		})
		require.Nil(t, err)
	}

	var sess *corev1.Session
	for _, itm := range []struct {
		typ   corev1.Session_Status_Type
		state corev1.Session_Spec_State
	}{
		{corev1.Session_Status_CLIENTLESS, corev1.Session_Spec_ACTIVE},
		{corev1.Session_Status_CLIENTLESS, corev1.Session_Spec_REJECTED},
		{corev1.Session_Status_CLIENT, corev1.Session_Spec_PENDING},
		{corev1.Session_Status_CLIENT, corev1.Session_Spec_ACTIVE},
		{corev1.Session_Status_CLIENT, corev1.Session_Spec_ACTIVE},
	} {
		sess, err = coreC.CreateSession(ctx, &corev1.Session{
			Metadata: newMetadata(),
			Spec: &corev1.Session_Spec{
				State:     itm.state,
				ExpiresAt: pbutils.Timestamp(time.Now().Add(time.Hour)),
			},
			Status: &corev1.Session_Status{
				UserRef: umetav1.GetObjectReference(usr),
				Type:    itm.typ,
			},
		})
		require.Nil(t, err)
	}

	for _, state := range []corev1.Device_Spec_State{
		corev1.Device_Spec_ACTIVE, corev1.Device_Spec_PENDING, corev1.Device_Spec_PENDING,
	} {
		_, err = coreC.CreateDevice(ctx, &corev1.Device{
			Metadata: newMetadata(),
			Spec:     &corev1.Device_Spec{State: state},
			Status: &corev1.Device_Status{
				UserRef: umetav1.GetObjectReference(usr),
				OsType:  corev1.Device_Status_LINUX,
			},
		})
		require.Nil(t, err)
	}

	require.Nil(t, w.setInventory(ctx))
	assert.Equal(t, float64(3), getUsers("HUMAN"))
	assert.Equal(t, float64(2), getUsers("WORKLOAD"))
	assert.Equal(t, float64(2), getSessions("CLIENT", "ACTIVE"))
	assert.Equal(t, float64(1), getSessions("CLIENT", "PENDING"))
	assert.Zero(t, getSessions("CLIENT", "REJECTED"))
	assert.Equal(t, float64(1), getSessions("CLIENTLESS", "ACTIVE"))
	assert.Zero(t, getSessions("CLIENTLESS", "PENDING"))
	assert.Equal(t, float64(1), getSessions("CLIENTLESS", "REJECTED"))
	assert.Equal(t, float64(1), getDevices("ACTIVE"))
	assert.Equal(t, float64(2), getDevices("PENDING"))
	assert.Zero(t, getDevices("REJECTED"))

	_, err = coreC.DeleteSession(ctx, &rmetav1.DeleteOptions{Uid: sess.Metadata.Uid})
	require.Nil(t, err)
	require.Nil(t, w.setInventory(ctx))
	assert.Equal(t, float64(1), getSessions("CLIENT", "ACTIVE"))
}

func TestInventoryLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reader := metricstest.New(t)
		var count atomic.Uint32
		var isFailing atomic.Bool
		count.Store(1)
		w := InitWatcher(&fakeOcteliumC{coreC: &fakeCoreC{
			listUser: func(in *rmetav1.ListOptions) (*corev1.UserList, error) {
				assert.True(t, in.Paginate)
				assert.Equal(t, uint32(1), in.ItemsPerPage)
				return &corev1.UserList{ListResponseMeta: &metav1.ListResponseMeta{TotalCount: count.Load()}}, nil
			},
			listSession: func(in *rmetav1.ListOptions) (*corev1.SessionList, error) {
				return &corev1.SessionList{}, nil
			},
			listDevice: func(in *rmetav1.ListOptions) (*corev1.DeviceList, error) {
				if isFailing.Load() {
					return nil, errors.New("could not list Devices")
				}
				return &corev1.DeviceList{}, nil
			},
		}})
		w.observeMetrics()
		get := func() float64 {
			return reader.GetValue(metrics.UserCount.Definition)
		}

		go w.runInventory(t.Context())
		synctest.Wait()
		assert.Equal(t, float64(2), get(), "the numbers must be known right after the start")

		count.Store(5)
		isFailing.Store(true)
		time.Sleep(inventoryInterval)
		synctest.Wait()
		assert.Equal(t, float64(2), get(), "an incomplete round must not change the numbers")

		time.Sleep(inventoryMaxAge - inventoryInterval)
		synctest.Wait()
		assert.Empty(t, reader.ListPoints(metrics.UserCount.Definition), "an old number must not be reported")

		isFailing.Store(false)
		time.Sleep(inventoryInterval)
		synctest.Wait()
		assert.Equal(t, float64(10), get())
	})
}

func TestSigningKeyMetrics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		reader := metricstest.New(t)
		getAge := func(typ string) time.Duration {
			return time.Duration(reader.GetValue(metrics.SigningKeyAge.Definition,
				metrics.AttrSigningKeyType.String(typ))) * time.Second
		}
		newSecret := func(createdAt time.Time) *corev1.Secret {
			return &corev1.Secret{Metadata: &metav1.Metadata{CreatedAt: pbutils.Timestamp(createdAt)}}
		}

		var secrets, assertionSecrets []*corev1.Secret
		w := InitWatcher(&fakeOcteliumC{coreC: &fakeCoreC{
			listSecret: func(in *rmetav1.ListOptions) (*corev1.SecretList, error) {
				if in.SystemLabels[identityassertion.KeySecretLabel] == "true" {
					return &corev1.SecretList{Items: assertionSecrets}, nil
				}
				return &corev1.SecretList{Items: secrets}, nil
			},
			createSecret: func(in *corev1.Secret) (*corev1.Secret, error) {
				in.Metadata.CreatedAt = pbutils.Now()
				assertionSecrets = append(assertionSecrets, in)
				return in, nil
			},
		}})
		w.observeMetrics()

		require.Nil(t, w.doRunJWKSecret(ctx))
		assert.Empty(t, reader.ListPoints(metrics.SigningKeyAge.Definition), "an unknown age must not be reported")

		secrets = []*corev1.Secret{
			newSecret(time.Now().Add(-90 * 24 * time.Hour)),
			newSecret(time.Now().Add(-10 * 24 * time.Hour)),
			newSecret(time.Now().Add(-40 * 24 * time.Hour)),
		}
		require.Nil(t, w.doRunJWKSecret(ctx))
		assert.Equal(t, 10*24*time.Hour, getAge(metrics.SigningKeyTypeAccessToken), "only the newest key counts")
		assert.Len(t, reader.ListPoints(metrics.SigningKeyAge.Definition), 1)

		keys := secrets
		secrets = nil
		require.Nil(t, w.doRunJWKSecret(ctx))
		assert.Empty(t, reader.ListPoints(metrics.SigningKeyAge.Definition), "a deleted key has no age")
		secrets = keys
		require.Nil(t, w.doRunJWKSecret(ctx))

		require.Nil(t, w.doRunIdentityAssertionKeys(ctx))
		assert.Zero(t, getAge(metrics.SigningKeyTypeIdentityAssertion))

		time.Sleep(24 * time.Hour)
		assert.Equal(t, 11*24*time.Hour, getAge(metrics.SigningKeyTypeAccessToken), "the age must grow without a new check")
		assert.Equal(t, 24*time.Hour, getAge(metrics.SigningKeyTypeIdentityAssertion))
	})
}
