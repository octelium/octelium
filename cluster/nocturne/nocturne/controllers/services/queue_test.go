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

package svccontroller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/k8sutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	k8scorev1 "k8s.io/api/core/v1"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	fakek8s "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

type tstServices struct {
	mu    sync.Mutex
	items map[string]*corev1.Service
	hook  func(name string) error
}

func newTstServices(svcs ...*corev1.Service) *tstServices {
	ret := &tstServices{items: make(map[string]*corev1.Service)}
	for _, svc := range svcs {
		ret.set(svc)
	}
	return ret
}

func (s *tstServices) set(svc *corev1.Service) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[svc.Metadata.Name] = proto.Clone(svc).(*corev1.Service)
}

func (s *tstServices) delete(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, name)
}

func (s *tstServices) getOcteliumC() *fakeOcteliumC {
	return &fakeOcteliumC{coreC: &fakeCoreC{
		getService: func(ctx context.Context, in *rmetav1.GetOptions) (*corev1.Service, error) {
			if s.hook != nil && in.Name != "" {
				if err := s.hook(in.Name); err != nil {
					return nil, err
				}
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, svc := range s.items {
				if (in.Name != "" && svc.Metadata.Name == in.Name) || (in.Uid != "" && svc.Metadata.Uid == in.Uid) {
					return proto.Clone(svc).(*corev1.Service), nil
				}
			}
			return nil, status.Error(codes.NotFound, "not found")
		},
		listService: func(ctx context.Context, in *rmetav1.ListOptions) (*corev1.ServiceList, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			items := slices.SortedFunc(maps.Values(s.items), func(a, b *corev1.Service) int {
				return cmp.Compare(a.Metadata.Name, b.Metadata.Name)
			})
			first := min(int(in.Page*in.ItemsPerPage), len(items))
			last := min(first+int(in.ItemsPerPage), len(items))
			return &corev1.ServiceList{
				Items:            items[first:last],
				ListResponseMeta: &metav1.ListResponseMeta{HasMore: last < len(items)},
			}, nil
		},
	}}
}

func newTstNamedService(name, uid string) *corev1.Service {
	ret := newTstService()
	ret.Metadata = &metav1.Metadata{Name: name, Uid: uid}
	return ret
}

func newTstK8sClient() *fakek8s.Clientset {
	ret := fakek8s.NewSimpleClientset()
	var count atomic.Int64
	ret.PrependReactor("create", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		obj := action.(k8stesting.CreateAction).GetObject().(k8smetav1.Object)
		obj.SetUID(types.UID(fmt.Sprintf("uid-%d", count.Add(1))))
		obj.SetResourceVersion("1")
		return false, nil, nil
	})
	return ret
}

func countTstActions(k8sC *fakek8s.Clientset, verb string) int {
	var ret int
	for _, action := range k8sC.Actions() {
		if action.GetVerb() == verb {
			ret++
		}
	}
	return ret
}

func TestControllerWorkers(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "default")

	synctest.Test(t, func(t *testing.T) {
		const workers = 4
		svcs := newTstServices()
		var active, maxActive int
		var mu sync.Mutex
		activeByName := make(map[string]int)
		runs := make(map[string]int)
		svcs.hook = func(name string) error {
			mu.Lock()
			active++
			maxActive = max(maxActive, active)
			activeByName[name]++
			runs[name]++
			assert.Equal(t, 1, activeByName[name], "a Service must not be reconciled concurrently")
			mu.Unlock()
			time.Sleep(time.Second)
			mu.Lock()
			active--
			activeByName[name]--
			mu.Unlock()
			return nil
		}
		k8sC := newTstK8sClient()
		c := NewController(svcs.getOcteliumC(), k8sC)
		go c.Run(t.Context(), workers)

		const count = 40
		for i := range count {
			svc := newTstNamedService(fmt.Sprintf("svc-%d.default", i), fmt.Sprintf("svc-uid-%d", i))
			svcs.set(svc)
			for range 3 {
				require.Nil(t, c.OnAdd(t.Context(), svc))
				require.Nil(t, c.OnUpdate(t.Context(), svc, svc))
			}
		}

		time.Sleep(3 * time.Minute)
		synctest.Wait()
		assert.Equal(t, workers, maxActive)
		assert.Len(t, runs, count)
		for _, n := range runs {
			assert.LessOrEqual(t, n, 2, "pending events of a Service must be merged")
		}
		deps, err := k8sC.AppsV1().Deployments(ns).List(t.Context(), k8smetav1.ListOptions{})
		require.Nil(t, err)
		assert.Len(t, deps.Items, count)
	})
}

func TestControllerRetry(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "default")

	synctest.Test(t, func(t *testing.T) {
		broken := newTstNamedService("broken.default", "broken-uid")
		healthy := newTstNamedService("healthy.default", "healthy-uid")
		svcs := newTstServices(broken, healthy)
		var isFixed atomic.Bool
		var mu sync.Mutex
		var attempts []time.Time
		getAttempts := func() []time.Time {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(attempts)
		}
		svcs.hook = func(name string) error {
			if name == broken.Metadata.Name {
				mu.Lock()
				attempts = append(attempts, time.Now())
				mu.Unlock()
				if !isFixed.Load() {
					return errors.New("could not reconcile")
				}
			}
			return nil
		}
		k8sC := newTstK8sClient()
		c := NewController(svcs.getOcteliumC(), k8sC)
		go c.Run(t.Context(), 1)

		isDeployed := func(svc *corev1.Service) bool {
			_, err := k8sC.CoreV1().Services(ns).Get(t.Context(), k8sutils.GetSvcHostname(svc), k8smetav1.GetOptions{})
			return err == nil
		}

		require.Nil(t, c.OnAdd(t.Context(), broken))
		require.Nil(t, c.OnAdd(t.Context(), healthy))
		time.Sleep(resyncInterval - time.Second)
		synctest.Wait()
		assert.True(t, isDeployed(healthy))
		assert.False(t, isDeployed(broken))
		failed := getAttempts()
		require.Greater(t, len(failed), 10)
		assert.Equal(t, retryMinInterval, failed[1].Sub(failed[0]))
		assert.Equal(t, retryMaxInterval, failed[len(failed)-1].Sub(failed[len(failed)-2]))

		isFixed.Store(true)
		time.Sleep(retryMaxInterval)
		synctest.Wait()
		assert.True(t, isDeployed(broken))
		assert.Zero(t, c.queue.NumRequeues(broken.Metadata.Name))

		count := len(getAttempts())
		time.Sleep(resyncInterval / 4)
		synctest.Wait()
		assert.Len(t, getAttempts(), count)
	})
}

func TestControllerPanic(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "default")

	synctest.Test(t, func(t *testing.T) {
		broken := newTstNamedService("broken.default", "broken-uid")
		healthy := newTstNamedService("healthy.default", "healthy-uid")
		svcs := newTstServices(broken, healthy)
		var isFixed atomic.Bool
		var attempts atomic.Int64
		svcs.hook = func(name string) error {
			if name == broken.Metadata.Name {
				attempts.Add(1)
				if !isFixed.Load() {
					panic("could not reconcile")
				}
			}
			return nil
		}
		k8sC := newTstK8sClient()
		c := NewController(svcs.getOcteliumC(), k8sC)
		assert.ErrorContains(t, c.doReconcile(t.Context(), broken.Metadata.Name), "could not reconcile")
		go c.Run(t.Context(), 1)

		isDeployed := func(svc *corev1.Service) bool {
			_, err := k8sC.CoreV1().Services(ns).Get(t.Context(), k8sutils.GetSvcHostname(svc), k8smetav1.GetOptions{})
			return err == nil
		}

		require.Nil(t, c.OnAdd(t.Context(), broken))
		require.Nil(t, c.OnAdd(t.Context(), healthy))
		time.Sleep(10 * retryMinInterval)
		synctest.Wait()
		assert.True(t, isDeployed(healthy))
		assert.False(t, isDeployed(broken))
		assert.Greater(t, attempts.Load(), int64(2))
		assert.NotZero(t, c.queue.NumRequeues(broken.Metadata.Name))

		isFixed.Store(true)
		time.Sleep(retryMaxInterval)
		synctest.Wait()
		assert.True(t, isDeployed(broken))
		assert.Zero(t, c.queue.NumRequeues(broken.Metadata.Name))
	})
}

func TestControllerRecreatedService(t *testing.T) {
	ctx := t.Context()
	t.Setenv("OCTELIUM_REGION_NAME", "default")
	old := newTstNamedService("svc.default", "old-uid")
	current := newTstNamedService("svc.default", "current-uid")
	hostname := k8sutils.GetSvcHostname(old)

	getConfigMap := func(t *testing.T, k8sC *fakek8s.Clientset) *k8scorev1.ConfigMap {
		cm, err := k8sC.CoreV1().ConfigMaps(ns).Get(ctx, hostname, k8smetav1.GetOptions{})
		require.Nil(t, err)
		return cm
	}

	t.Run("DeleteThenCreate", func(t *testing.T) {
		svcs := newTstServices(old)
		k8sC := newTstK8sClient()
		c := NewController(svcs.getOcteliumC(), k8sC)
		require.Nil(t, doTstAdd(ctx, c, old))
		oldCM := getConfigMap(t, k8sC)
		assert.Equal(t, "old-uid", oldCM.Data["uid"])

		svcs.set(current)
		require.Nil(t, c.OnDelete(ctx, old))
		require.Nil(t, c.OnAdd(ctx, current))
		require.Nil(t, doTstQueue(ctx, c))
		cm := getConfigMap(t, k8sC)
		assert.Equal(t, "current-uid", cm.Data["uid"])
		assert.NotEqual(t, oldCM.UID, cm.UID)
		assert.Equal(t, 1, countTstActions(k8sC, "delete"))
		assert.Empty(t, c.deletedServices)
	})

	t.Run("CreateBeforeDelete", func(t *testing.T) {
		svcs := newTstServices(old)
		k8sC := newTstK8sClient()
		c := NewController(svcs.getOcteliumC(), k8sC)
		require.Nil(t, doTstAdd(ctx, c, old))
		oldCM := getConfigMap(t, k8sC)

		svcs.set(current)
		require.Nil(t, doTstAdd(ctx, c, current))
		cm := getConfigMap(t, k8sC)
		assert.Equal(t, "current-uid", cm.Data["uid"])
		assert.NotEqual(t, oldCM.UID, cm.UID)

		require.Nil(t, doTstDelete(ctx, c, old))
		assert.Equal(t, cm.UID, getConfigMap(t, k8sC).UID)
		assert.Equal(t, 1, countTstActions(k8sC, "delete"))
		assert.Empty(t, c.deletedServices)
	})

	t.Run("MissedDelete", func(t *testing.T) {
		svcs := newTstServices(old)
		k8sC := newTstK8sClient()
		require.Nil(t, doTstAdd(ctx, NewController(svcs.getOcteliumC(), k8sC), old))
		oldCM := getConfigMap(t, k8sC)

		svcs.set(current)
		require.Nil(t, doTstAdd(ctx, NewController(svcs.getOcteliumC(), k8sC), current))
		cm := getConfigMap(t, k8sC)
		assert.Equal(t, "current-uid", cm.Data["uid"])
		assert.NotEqual(t, oldCM.UID, cm.UID)
	})

	t.Run("StalePrevious", func(t *testing.T) {
		k8sC := newTstK8sClient()
		require.Nil(t, doTstAdd(ctx, NewController(newTstServices(old).getOcteliumC(), k8sC), old))
		oldCM := getConfigMap(t, k8sC)

		var isExpired bool
		c := NewController(&fakeOcteliumC{coreC: &fakeCoreC{
			getService: func(ctx context.Context, in *rmetav1.GetOptions) (*corev1.Service, error) {
				switch {
				case in.Name == current.Metadata.Name:
					return proto.Clone(current).(*corev1.Service), nil
				case in.Uid == old.Metadata.Uid && !isExpired:
					return proto.Clone(old).(*corev1.Service), nil
				default:
					return nil, status.Error(codes.NotFound, "not found")
				}
			},
		}}, k8sC)
		assert.NotNil(t, doTstAdd(ctx, c, current))
		assert.Equal(t, oldCM, getConfigMap(t, k8sC))

		isExpired = true
		require.Nil(t, doTstAdd(ctx, c, current))
		assert.NotEqual(t, oldCM.UID, getConfigMap(t, k8sC).UID)
	})

	t.Run("NameCollision", func(t *testing.T) {
		first := newTstNamedService("api.team-default", "first-uid")
		second := newTstNamedService("api-team.default", "second-uid")
		require.Equal(t, k8sutils.GetSvcHostname(first), k8sutils.GetSvcHostname(second))
		k8sC := newTstK8sClient()
		c := NewController(newTstServices(first, second).getOcteliumC(), k8sC)
		require.Nil(t, doTstAdd(ctx, c, first))
		require.Nil(t, doTstAdd(ctx, c, second))
		assert.Zero(t, countTstActions(k8sC, "delete"))
	})

	t.Run("LateDelete", func(t *testing.T) {
		svcs := newTstServices(current)
		k8sC := newTstK8sClient()
		c := NewController(svcs.getOcteliumC(), k8sC)
		require.Nil(t, doTstAdd(ctx, c, current))
		cm := getConfigMap(t, k8sC)

		require.Nil(t, doTstDelete(ctx, c, old))
		assert.Equal(t, cm.UID, getConfigMap(t, k8sC).UID)
		assert.Zero(t, countTstActions(k8sC, "delete"))
		assert.Empty(t, c.deletedServices)
	})

	t.Run("StaleRead", func(t *testing.T) {
		svcs := newTstServices(old)
		k8sC := newTstK8sClient()
		c := NewController(svcs.getOcteliumC(), k8sC)
		require.Nil(t, doTstAdd(ctx, c, old))

		for range 2 {
			assert.NotNil(t, doTstDelete(ctx, c, old))
			_, err := k8sC.CoreV1().ConfigMaps(ns).Get(ctx, hostname, k8smetav1.GetOptions{})
			assert.True(t, k8serr.IsNotFound(err))
			assert.Len(t, c.deletedServices, 1)
		}

		svcs.set(current)
		c.queue.Add(old.Metadata.Name)
		require.Nil(t, doTstQueue(ctx, c))
		assert.Equal(t, "current-uid", getConfigMap(t, k8sC).Data["uid"])
		assert.Empty(t, c.deletedServices)

		svcs.delete(current.Metadata.Name)
		require.Nil(t, doTstDelete(ctx, c, current))
		_, err := k8sC.CoreV1().ConfigMaps(ns).Get(ctx, hostname, k8smetav1.GetOptions{})
		assert.True(t, k8serr.IsNotFound(err))
	})

	t.Run("FailedDelete", func(t *testing.T) {
		svcs := newTstServices(old)
		k8sC := newTstK8sClient()
		c := NewController(svcs.getOcteliumC(), k8sC)
		require.Nil(t, doTstAdd(ctx, c, old))
		errTst := errors.New("could not delete ConfigMap")
		fail := true
		k8sC.PrependReactor("delete", "configmaps", func(action k8stesting.Action) (bool, runtime.Object, error) {
			return fail, nil, errTst
		})

		svcs.set(current)
		require.Nil(t, c.OnDelete(ctx, old))
		require.Nil(t, c.OnAdd(ctx, current))
		assert.ErrorIs(t, doTstQueue(ctx, c), errTst)
		assert.Equal(t, "old-uid", getConfigMap(t, k8sC).Data["uid"])
		assert.Len(t, c.deletedServices, 1)

		fail = false
		c.queue.Add(old.Metadata.Name)
		require.Nil(t, doTstQueue(ctx, c))
		assert.Equal(t, "current-uid", getConfigMap(t, k8sC).Data["uid"])
		assert.Empty(t, c.deletedServices)
	})
}

func TestControllerListsOnce(t *testing.T) {
	ctx := t.Context()
	t.Setenv("OCTELIUM_REGION_NAME", "default")
	svcs := newTstServices()
	k8sC := newTstK8sClient()
	c := NewController(svcs.getOcteliumC(), k8sC)
	for i := range 50 {
		svc := newTstNamedService(fmt.Sprintf("svc-%d.default", i), fmt.Sprintf("svc-uid-%d", i))
		if i%5 == 0 {
			svc.Spec.Config = newTstContainerConfig("default")
		}
		svcs.set(svc)
		for range 3 {
			require.Nil(t, doTstAdd(ctx, c, svc))
		}
	}
	assert.Equal(t, 3, countTstActions(k8sC, "list"))

	deps, err := k8sC.AppsV1().Deployments(ns).List(ctx, k8smetav1.ListOptions{})
	require.Nil(t, err)
	assert.Len(t, deps.Items, 60)
}
