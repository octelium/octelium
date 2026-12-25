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

package tests

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/postgresutils"
	"github.com/octelium/octelium/cluster/common/redisutils"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/common/watchers"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestWatcherCore(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	watcher := watchers.NewCoreV1(fakeC.OcteliumC)

	req := &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec:   &corev1.Service_Spec{},
		Status: &corev1.Service_Status{},
	}

	didCreate := false
	didUpdate := false
	didDelete := false

	err = watcher.Service(ctx, nil, func(ctx context.Context, item *corev1.Service) error {

		if item.Metadata.Name == req.Metadata.Name {
			didCreate = true
		}
		return nil
	},
		func(ctx context.Context, new, old *corev1.Service) error {
			if new.Metadata.Name == req.Metadata.Name {
				assert.Equal(t, new.Metadata.Uid, old.Metadata.Uid)
				didUpdate = true
			}

			return nil
		},
		func(ctx context.Context, item *corev1.Service) error {
			if item.Metadata.Name == req.Metadata.Name {
				assert.Equal(t, item.Metadata.Name, req.Metadata.Name)
				didDelete = true
			}

			return nil
		})
	assert.Nil(t, err)

	svc, err := fakeC.OcteliumC.CoreC().CreateService(ctx, req)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

	svc.Spec.Port = uint32(utilrand.GetRandomRangeMath(0, 40000))
	svc, err = fakeC.OcteliumC.CoreC().UpdateService(ctx, svc)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)
	_, err = fakeC.OcteliumC.CoreC().DeleteService(ctx, &rmetav1.DeleteOptions{Uid: svc.Metadata.Uid})
	assert.Nil(t, err, "%+v", err)
	time.Sleep(3 * time.Second)

	assert.True(t, didCreate && didUpdate && didDelete)
	cancel()
}

/*
func TestWatcherCluster(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	watcher := watchers.NewClusterV1(fakeC.OcteliumC)

	req := &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec:   &corev1.IdentityProvider_Spec{},
		Status: &corev1.IdentityProvider_Status{},
	}

	didCreate := false
	didUpdate := false
	didDelete := false

	err = watcher.IdentityProvider(ctx, nil, func(ctx context.Context, item *corev1.IdentityProvider) error {

		if item.Metadata.Name == req.Metadata.Name {
			didCreate = true
		}
		return nil
	},
		func(ctx context.Context, new, old *corev1.IdentityProvider) error {
			if new.Metadata.Name == req.Metadata.Name {
				assert.Equal(t, new.Metadata.Uid, old.Metadata.Uid)
				didUpdate = true
			}
			return nil
		},
		func(ctx context.Context, item *corev1.IdentityProvider) error {
			if item.Metadata.Name == req.Metadata.Name {
				assert.Equal(t, item.Metadata.Name, req.Metadata.Name)
				didDelete = true
			}
			return nil
		})
	assert.Nil(t, err)

	svc, err := fakeC.OcteliumC.CoreC().CreateIdentityProvider(ctx, req)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

	svc.Spec.AllowUserEmail = true
	svc, err = fakeC.OcteliumC.CoreC().UpdateIdentityProvider(ctx, svc)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)
	_, err = fakeC.OcteliumC.CoreC().DeleteIdentityProvider(ctx, &rmetav1.DeleteOptions{Uid: svc.Metadata.Uid})
	assert.Nil(t, err)
	time.Sleep(3 * time.Second)

	assert.True(t, didCreate && didUpdate && didDelete)
	cancel()
}
*/

type tstClusterConfigWatchClient struct {
	octeliumc.ClientInterface
	rcorev1.ResourceServiceClient
	ready chan struct{}
}

func (c *tstClusterConfigWatchClient) CoreC() rcorev1.ResourceServiceClient {
	return c
}

func (c *tstClusterConfigWatchClient) WatchClusterConfig(ctx context.Context, opts *rmetav1.WatchOptions,
	callOpts ...grpc.CallOption) (grpc.ServerStreamingClient[rmetav1.WatchEvent], error) {
	stream, err := c.ResourceServiceClient.WatchClusterConfig(ctx, opts, callOpts...)
	if err != nil {
		return nil, err
	}
	if _, err := stream.Header(); err != nil {
		return nil, err
	}
	select {
	case c.ready <- struct{}{}:
	default:
	}
	return stream, nil
}

func TestWatcherClusterConfig(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { tst.Destroy() })
	client := &tstClusterConfigWatchClient{
		ClientInterface:       tst.C.OcteliumC,
		ResourceServiceClient: tst.C.OcteliumC.CoreC(),
		ready:                 make(chan struct{}, 1),
	}
	cc, err := client.CoreV1Utils().GetClusterConfig(ctx)
	require.Nil(t, err)
	uid := cc.Metadata.Uid
	oldMaxPerUser := cc.GetSpec().GetDevice().GetHuman().GetMaxPerUser()
	maxPerUser := oldMaxPerUser + 1

	type update struct {
		new *corev1.ClusterConfig
		old *corev1.ClusterConfig
	}
	updates := make(chan update, 1)
	err = watchers.NewCoreV1(client).ClusterConfig(ctx, nil,
		func(ctx context.Context, new, old *corev1.ClusterConfig) error {
			if new.Metadata.Uid != uid {
				return nil
			}
			select {
			case updates <- update{new: new, old: old}:
			case <-ctx.Done():
				return ctx.Err()
			}
			return nil
		})
	require.Nil(t, err)

	select {
	case <-client.ready:
	case <-ctx.Done():
		t.Fatal("The ClusterConfig watch did not start")
	}

	cc.Spec.Device = &corev1.ClusterConfig_Spec_Device{
		Human: &corev1.ClusterConfig_Spec_Device_Human{
			MaxPerUser: maxPerUser,
		},
	}
	cc, err = client.CoreC().UpdateClusterConfig(ctx, cc)
	require.Nil(t, err)
	select {
	case ev := <-updates:
		assert.Equal(t, cc.Metadata.ResourceVersion, ev.new.Metadata.ResourceVersion)
		assert.Equal(t, uid, ev.old.Metadata.Uid)
		assert.Equal(t, maxPerUser, ev.new.GetSpec().GetDevice().GetHuman().GetMaxPerUser())
		assert.Equal(t, oldMaxPerUser, ev.old.GetSpec().GetDevice().GetHuman().GetMaxPerUser())
	case <-ctx.Done():
		t.Fatal("The ClusterConfig watch event was not handled")
	}
}

func TestWatcherResyncAfterLostEvents(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	t.Setenv("OCTELIUM_REDIS_DATABASE", fmt.Sprintf("%d", utilrand.GetRandomRangeMath(1, 15)))

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	type update struct {
		newPort uint32
		oldPort uint32
	}

	var mu sync.Mutex
	creates := make(map[string]int)
	updates := make(map[string][]update)

	err = watchers.NewCoreV1(fakeC.OcteliumC).Service(ctx, nil,
		func(ctx context.Context, item *corev1.Service) error {
			mu.Lock()
			creates[item.Metadata.Uid] = creates[item.Metadata.Uid] + 1
			mu.Unlock()
			return nil
		},
		func(ctx context.Context, new, old *corev1.Service) error {
			mu.Lock()
			updates[new.Metadata.Uid] = append(updates[new.Metadata.Uid], update{
				newPort: new.Spec.Port,
				oldPort: old.Spec.Port,
			})
			mu.Unlock()
			return nil
		}, nil)
	assert.Nil(t, err)

	svc, err := fakeC.OcteliumC.CoreC().CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			Port: 1000,
		},
		Status: &corev1.Service_Status{},
	})
	assert.Nil(t, err)

	svcList, err := fakeC.OcteliumC.CoreC().ListService(ctx, &rmetav1.ListOptions{})
	assert.Nil(t, err)

	assert.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, itm := range svcList.Items {
			if creates[itm.Metadata.Uid] != 1 {
				return false
			}
		}
		return true
	}, 30*time.Second, 50*time.Millisecond)

	db, err := postgresutils.NewDB()
	assert.Nil(t, err)
	defer db.Close()

	_, err = db.ExecContext(ctx, `UPDATE octelium_resources SET resource =
		jsonb_set(jsonb_set(jsonb_set(resource,
		'{spec,port}', '2000'::jsonb),
		'{metadata,resourceVersion}', to_jsonb($1::text)),
		'{metadata,lastResourceVersion}', to_jsonb($2::text))
		WHERE uid = $3`, vutils.UUIDv7(), svc.Metadata.ResourceVersion, svc.Metadata.Uid)
	assert.Nil(t, err, "%+v", err)

	assert.Nil(t, redisutils.NewClient().Del(ctx, "octelium:rsc:stream:core:v1:Service").Err())

	assert.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(updates[svc.Metadata.Uid]) == 1
	}, 60*time.Second, 100*time.Millisecond)

	time.Sleep(1 * time.Second)

	mu.Lock()
	defer mu.Unlock()

	assert.Equal(t, []update{{newPort: 2000, oldPort: 1000}}, updates[svc.Metadata.Uid])

	for _, itm := range svcList.Items {
		assert.Equal(t, 1, creates[itm.Metadata.Uid], itm.Metadata.Name)
		if itm.Metadata.Uid != svc.Metadata.Uid {
			assert.Equal(t, 0, len(updates[itm.Metadata.Uid]), itm.Metadata.Name)
		}
	}
}

func TestWatcherMissedDeletes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	t.Setenv("OCTELIUM_REDIS_DATABASE", fmt.Sprintf("%d", utilrand.GetRandomRangeMath(1, 15)))

	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	coreC := tst.C.OcteliumC.CoreC()

	var mu sync.Mutex
	var events []string
	add := func(typ string, itm *corev1.Service) error {
		mu.Lock()
		events = append(events, fmt.Sprintf("%s:%s", typ, itm.Metadata.Uid))
		mu.Unlock()
		return nil
	}
	getEvents := func(uids ...string) []string {
		mu.Lock()
		defer mu.Unlock()
		var ret []string
		for _, ev := range events {
			for _, uid := range uids {
				if strings.HasSuffix(ev, uid) {
					ret = append(ret, ev)
				}
			}
		}
		return ret
	}

	err = watchers.NewCoreV1(tst.C.OcteliumC).Service(ctx, nil,
		func(ctx context.Context, item *corev1.Service) error {
			return add("create", item)
		},
		func(ctx context.Context, new, old *corev1.Service) error {
			return add("update", new)
		},
		func(ctx context.Context, item *corev1.Service) error {
			return add("delete", item)
		})
	require.Nil(t, err)

	var svcs []*corev1.Service
	for range 3 {
		svc, err := coreC.CreateService(ctx, &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(6),
			},
			Spec:   &corev1.Service_Spec{},
			Status: &corev1.Service_Status{},
		})
		require.Nil(t, err)
		svcs = append(svcs, svc)
	}
	uids := []string{svcs[0].Metadata.Uid, svcs[1].Metadata.Uid, svcs[2].Metadata.Uid}

	waitFor := func(count int, uids ...string) {
		t.Helper()
		require.Eventually(t, func() bool {
			return len(getEvents(uids...)) == count
		}, 60*time.Second, 50*time.Millisecond)
	}
	waitFor(3, uids...)

	db, err := postgresutils.NewDB()
	require.Nil(t, err)
	defer db.Close()

	_, err = db.ExecContext(ctx, `DELETE FROM octelium_resources WHERE uid = $1`, uids[0])
	require.Nil(t, err)

	newUID := vutils.UUIDv4()
	_, err = db.ExecContext(ctx, `UPDATE octelium_resources SET uid = $1, resource =
		jsonb_set(jsonb_set(resource,
		'{metadata,uid}', to_jsonb($1::text)),
		'{metadata,resourceVersion}', to_jsonb($2::text))
		WHERE uid = $3`, newUID, vutils.UUIDv7(), uids[1])
	require.Nil(t, err, "%+v", err)

	assert.Nil(t, redisutils.NewClient().Del(ctx, "octelium:rsc:stream:core:v1:Service").Err())

	waitFor(6, append(uids, newUID)...)
	time.Sleep(1 * time.Second)

	assert.Equal(t, []string{"create:" + uids[0], "delete:" + uids[0]}, getEvents(uids[0]))
	assert.Equal(t, []string{"create:" + uids[1], "delete:" + uids[1], "create:" + newUID}, getEvents(uids[1], newUID))
	assert.Equal(t, []string{"create:" + uids[2]}, getEvents(uids[2]))

	_, err = coreC.DeleteService(ctx, &rmetav1.DeleteOptions{Uid: newUID})
	require.Nil(t, err)
	waitFor(2, newUID)
}

func TestWatcherSecretData(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	t.Setenv("OCTELIUM_REDIS_DATABASE", fmt.Sprintf("%d", utilrand.GetRandomRangeMath(1, 15)))

	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	name := utilrand.GetRandomStringCanonical(8)
	values := []string{utilrand.GetRandomString(32), utilrand.GetRandomString(32)}

	var mu sync.Mutex
	var creates, deletes []*corev1.Secret
	var updates [][2]*corev1.Secret

	err = watchers.NewCoreV1(fakeC.OcteliumC).Secret(ctx, nil,
		func(ctx context.Context, item *corev1.Secret) error {
			if item.Metadata.Name == name {
				mu.Lock()
				creates = append(creates, item)
				mu.Unlock()
			}
			return nil
		},
		func(ctx context.Context, new, old *corev1.Secret) error {
			if new.Metadata.Name == name {
				mu.Lock()
				updates = append(updates, [2]*corev1.Secret{new, old})
				mu.Unlock()
			}
			return nil
		},
		func(ctx context.Context, item *corev1.Secret) error {
			if item.Metadata.Name == name {
				mu.Lock()
				deletes = append(deletes, item)
				mu.Unlock()
			}
			return nil
		})
	require.Nil(t, err)

	waitFor := func(fn func() bool) {
		require.Eventually(t, func() bool {
			mu.Lock()
			defer mu.Unlock()
			return fn()
		}, 30*time.Second, 50*time.Millisecond)
	}

	time.Sleep(1 * time.Second)

	secret, err := fakeC.OcteliumC.CoreC().CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{
			Name: name,
		},
		Spec:   &corev1.Secret_Spec{},
		Status: &corev1.Secret_Status{},
		Data: &corev1.Secret_Data{
			Type: &corev1.Secret_Data_Value{
				Value: values[0],
			},
		},
	})
	require.Nil(t, err)

	waitFor(func() bool { return len(creates) == 1 })

	secret.Data = &corev1.Secret_Data{
		Type: &corev1.Secret_Data_Value{
			Value: values[1],
		},
	}
	secret, err = fakeC.OcteliumC.CoreC().UpdateSecret(ctx, secret)
	require.Nil(t, err)

	waitFor(func() bool { return len(updates) == 1 })

	_, err = fakeC.OcteliumC.CoreC().DeleteSecret(ctx, &rmetav1.DeleteOptions{Uid: secret.Metadata.Uid})
	require.Nil(t, err)

	waitFor(func() bool { return len(deletes) == 1 })

	mu.Lock()
	defer mu.Unlock()

	assert.Equal(t, values[0], creates[0].Data.GetValue())
	assert.Equal(t, values[1], updates[0][0].Data.GetValue())
	assert.Equal(t, secret.Metadata.ResourceVersion, updates[0][0].Metadata.ResourceVersion)
	assert.Nil(t, updates[0][1].Data)
	assert.Equal(t, secret.Metadata.LastResourceVersion, updates[0][1].Metadata.ResourceVersion)
	assert.Nil(t, deletes[0].Data)
	assert.Equal(t, secret.Metadata.Uid, deletes[0].Metadata.Uid)

	entries, err := redisutils.NewClient().XRange(ctx, "octelium:rsc:stream:core:v1:Secret", "-", "+").Result()
	require.Nil(t, err)
	assert.NotEmpty(t, entries)
	for _, entry := range entries {
		for _, value := range values {
			assert.NotContains(t, entry.Values["d"], value)
		}
	}
}
