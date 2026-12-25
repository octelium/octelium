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
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/k8sutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestResyncRepair(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "default")

	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		svc := newTstNamedService("svc.default", "svc-uid")
		svc.Spec.Config = newTstContainerConfig("default")
		k8sC := newTstK8sClient()
		c := NewController(newTstServices(svc).getOcteliumC(), k8sC)
		go c.Run(ctx, 2)
		require.Nil(t, c.OnAdd(ctx, svc))
		time.Sleep(time.Second)
		synctest.Wait()

		hostname := k8sutils.GetSvcHostname(svc)
		upstream := k8sutils.GetSvcK8sUpstreamHostname(svc, "default")
		for _, name := range []string{hostname, upstream} {
			require.Nil(t, k8sC.CoreV1().Services(ns).Delete(ctx, name, k8smetav1.DeleteOptions{}))
			require.Nil(t, k8sC.AppsV1().Deployments(ns).Delete(ctx, name, k8smetav1.DeleteOptions{}))
		}
		require.Nil(t, k8sC.CoreV1().ConfigMaps(ns).Delete(ctx, hostname, k8smetav1.DeleteOptions{}))

		time.Sleep(resyncInterval)
		synctest.Wait()
		cm, err := k8sC.CoreV1().ConfigMaps(ns).Get(ctx, hostname, k8smetav1.GetOptions{})
		require.Nil(t, err)
		for _, name := range []string{hostname, upstream} {
			k8sSvc, err := k8sC.CoreV1().Services(ns).Get(ctx, name, k8smetav1.GetOptions{})
			require.Nil(t, err)
			assert.Equal(t, cm.UID, k8sSvc.OwnerReferences[0].UID)
			dep, err := k8sC.AppsV1().Deployments(ns).Get(ctx, name, k8smetav1.GetOptions{})
			require.Nil(t, err)
			assert.Equal(t, cm.UID, dep.OwnerReferences[0].UID)

			image := dep.Spec.Template.Spec.Containers[0].Image
			dep.Spec.Template.Spec.Containers[0].Image = "changed"
			_, err = k8sC.AppsV1().Deployments(ns).Update(ctx, dep, k8smetav1.UpdateOptions{})
			require.Nil(t, err)
			time.Sleep(resyncInterval)
			synctest.Wait()
			dep, err = k8sC.AppsV1().Deployments(ns).Get(ctx, name, k8smetav1.GetOptions{})
			require.Nil(t, err)
			assert.Equal(t, image, dep.Spec.Template.Spec.Containers[0].Image)
		}

		k8sC.ClearActions()
		time.Sleep(3 * resyncInterval)
		synctest.Wait()
		assert.Equal(t, 3, countTstActions(k8sC, "get")/5)
		for _, verb := range []string{"create", "update", "delete", "list"} {
			assert.Zero(t, countTstActions(k8sC, verb), verb)
		}
	})
}

func TestResyncPacing(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "default")

	for _, tc := range []struct {
		count    int
		interval time.Duration
	}{
		{1, resyncInterval},
		{10, resyncInterval / 10},
		{3000, resyncMinInterval},
		{6100, resyncMinInterval},
	} {
		t.Run(fmt.Sprintf("%d", tc.count), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svcs := newTstServices()
				other := newTstNamedService("other.default", "other-uid")
				other.Spec.Region = "other"
				svcs.set(other)
				for i := range tc.count {
					svcs.set(newTstNamedService(fmt.Sprintf("svc-%05d.default", i), fmt.Sprintf("svc-uid-%d", i)))
				}
				c := NewController(svcs.getOcteliumC(), newTstK8sClient())
				defer c.queue.ShutDown()

				seen := make(map[string]time.Time)
				var last time.Time
				var mu sync.Mutex
				go func() {
					for {
						svcName, shutdown := c.queue.Get()
						if shutdown {
							return
						}
						mu.Lock()
						if !last.IsZero() {
							assert.GreaterOrEqual(t, time.Since(last), tc.interval)
						}
						last = time.Now()
						seen[svcName] = last
						mu.Unlock()
						c.queue.Done(svcName)
					}
				}()

				startedAt := time.Now()
				require.Nil(t, c.resync(t.Context()))
				synctest.Wait()
				assert.Len(t, seen, tc.count)
				assert.NotContains(t, seen, other.Metadata.Name)
				assert.Equal(t, time.Duration(tc.count)*tc.interval, time.Since(startedAt))
			})
		})
	}
}

func TestResyncYieldsToEvents(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "default")

	synctest.Test(t, func(t *testing.T) {
		svcs := newTstServices()
		for i := range 5 {
			svcs.set(newTstNamedService(fmt.Sprintf("svc-%d.default", i), fmt.Sprintf("svc-uid-%d", i)))
		}
		c := NewController(svcs.getOcteliumC(), newTstK8sClient())
		defer c.queue.ShutDown()
		for i := range 10 {
			c.queue.Add(fmt.Sprintf("pending-%d.default", i))
		}

		ctx, cancel := context.WithCancel(t.Context())
		errCh := make(chan error, 1)
		go func() { errCh <- c.resync(ctx) }()
		time.Sleep(time.Hour)
		synctest.Wait()
		assert.Equal(t, 11, c.queue.Len())

		for c.queue.Len() > 0 {
			svcName, _ := c.queue.Get()
			c.queue.Done(svcName)
		}
		time.Sleep(resyncInterval)
		synctest.Wait()
		assert.Equal(t, 1, c.queue.Len())

		cancel()
		assert.ErrorIs(t, <-errCh, context.Canceled)
	})
}

type tstServiceServer struct {
	rcorev1.UnimplementedResourceServiceServer
	items []*corev1.Service
}

func (s *tstServiceServer) ListService(ctx context.Context, in *rmetav1.ListOptions) (*corev1.ServiceList, error) {
	first := min(int(in.Page*in.ItemsPerPage), len(s.items))
	last := min(first+int(in.ItemsPerPage), len(s.items))
	return &corev1.ServiceList{
		Items:            s.items[first:last],
		ListResponseMeta: &metav1.ListResponseMeta{HasMore: last < len(s.items)},
	}, nil
}

func TestResyncLargeServices(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "default")

	srv := &tstServiceServer{}
	var want []string
	for i := range resyncPageSize + 1 {
		svc := newTstNamedService(fmt.Sprintf("svc-%d.default", i), fmt.Sprintf("svc-uid-%d", i))
		svc.Metadata.Description = strings.Repeat("a", 64*1024)
		srv.items = append(srv.items, svc)
		want = append(want, svc.Metadata.Name)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.Nil(t, err)
	grpcSrv := grpc.NewServer()
	rcorev1.RegisterResourceServiceServer(grpcSrv, srv)
	go grpcSrv.Serve(lis)
	defer grpcSrv.Stop()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.Nil(t, err)
	defer conn.Close()

	c := NewController(&fakeOcteliumC{coreC: rcorev1.NewResourceServiceClient(conn)}, newTstK8sClient())
	defer c.queue.ShutDown()
	svcNames, err := c.listServiceNames(t.Context())
	require.Nil(t, err)
	assert.Equal(t, want, svcNames)
}

func TestResyncListErrors(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "default")

	synctest.Test(t, func(t *testing.T) {
		svc := newTstNamedService("svc.default", "svc-uid")
		octeliumC := newTstServices(svc).getOcteliumC()
		coreC := octeliumC.coreC.(*fakeCoreC)
		listService := coreC.listService
		errTst := errors.New("could not list Services")
		var fail atomic.Bool
		fail.Store(true)
		coreC.listService = func(ctx context.Context, in *rmetav1.ListOptions) (*corev1.ServiceList, error) {
			if fail.Load() {
				return nil, errTst
			}
			return listService(ctx, in)
		}
		k8sC := newTstK8sClient()
		c := NewController(octeliumC, k8sC)
		assert.ErrorIs(t, c.resync(t.Context()), errTst)
		go c.Run(t.Context(), 1)

		isDeployed := func() bool {
			_, err := k8sC.CoreV1().Services(ns).Get(t.Context(), k8sutils.GetSvcHostname(svc), k8smetav1.GetOptions{})
			return err == nil
		}
		time.Sleep(resyncInterval + time.Second)
		synctest.Wait()
		assert.False(t, isDeployed())

		fail.Store(false)
		time.Sleep(resyncInterval)
		synctest.Wait()
		assert.True(t, isDeployed())
	})
}
