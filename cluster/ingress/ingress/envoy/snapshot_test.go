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

package envoy

import (
	"context"
	"path"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cache "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/envoyproxy/go-control-plane/pkg/server/stream/v3"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

type tstBackend struct {
	octeliumc.ClientInterface
	grpc.ClientConnInterface
	sync.Mutex
	services []*corev1.Service
	certs    []*corev1.Secret
	fail     bool
	count    int
}

func (b *tstBackend) CoreC() rcorev1.ResourceServiceClient {
	return rcorev1.NewResourceServiceClient(b)
}

func (b *tstBackend) CoreV1Utils() octeliumc.CoreV1Utils { return b }

func (b *tstBackend) GetClusterConfig(ctx context.Context) (*corev1.ClusterConfig, error) {
	return &corev1.ClusterConfig{Spec: &corev1.ClusterConfig_Spec{}}, nil
}

func (b *tstBackend) Invoke(ctx context.Context, method string, req, resp any, opts ...grpc.CallOption) error {
	b.Lock()
	defer b.Unlock()
	switch path.Base(method) {
	case "GetRegion":
		b.count++
		if b.fail {
			return status.Error(codes.Unavailable, "backend unavailable")
		}
		proto.Merge(resp.(proto.Message), &corev1.Region{Metadata: &metav1.Metadata{Uid: "region-uid"}})
	case "ListService":
		proto.Merge(resp.(proto.Message), &corev1.ServiceList{Items: b.services})
	case "ListSecret":
		proto.Merge(resp.(proto.Message), &corev1.SecretList{Items: b.certs})
	}
	return nil
}

func (b *tstBackend) set(fail bool, names ...string) {
	b.Lock()
	defer b.Unlock()
	b.fail = fail
	b.services = nil
	for _, name := range names {
		b.services = append(b.services, &corev1.Service{
			Metadata: &metav1.Metadata{Name: name + ".default"},
			Spec:     &corev1.Service_Spec{Mode: corev1.Service_Spec_HTTP, IsPublic: true},
			Status:   &corev1.Service_Status{Port: 8080, NamespaceRef: &metav1.ObjectReference{Name: "default"}},
		})
	}
}

func (b *tstBackend) setCerts(certs ...*corev1.Secret) {
	b.Lock()
	defer b.Unlock()
	b.certs = certs
}

func (b *tstBackend) getCount() int {
	b.Lock()
	defer b.Unlock()
	return b.count
}

func newTstServer(t *testing.T, b *tstBackend) *Server {
	t.Helper()
	ret := &Server{
		domain:        "example.com",
		octeliumC:     b,
		triggerCh:     make(chan struct{}, 1),
		snapshotCache: cache.NewSnapshotCache(false, hasher{}, logger{}),
	}
	ret.observeMetrics()
	return ret
}

func (s *Server) getTstClusters(t *testing.T) (string, []string) {
	t.Helper()
	snap, err := s.snapshotCache.GetSnapshot("octelium-ingress")
	require.Nil(t, err)
	var ret []string
	for name := range snap.GetResources(resource.ClusterType) {
		ret = append(ret, name)
	}
	return snap.GetVersion(resource.ClusterType), ret
}

func TestResync(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "region")
	synctest.Test(t, func(t *testing.T) {
		b := &tstBackend{}
		s := newTstServer(t, b)
		require.Nil(t, s.doSnapshot(t.Context()))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go s.startDebouncer(ctx)

		const minInterval = resyncInterval - resyncInterval/10
		const maxInterval = resyncInterval + resyncInterval/10 + 2*time.Second
		before, names := s.getTstClusters(t)
		assert.Equal(t, []string{"octelium-health-check"}, names)

		b.set(false, "missed")
		time.Sleep(minInterval)
		synctest.Wait()
		version, _ := s.getTstClusters(t)
		assert.Equal(t, before, version)
		time.Sleep(maxInterval - minInterval)
		synctest.Wait()
		version, names = s.getTstClusters(t)
		assert.NotEqual(t, before, version)
		assert.ElementsMatch(t, []string{"svc-svc-missed-default", "octelium-health-check"}, names)

		before = version
		count := b.getCount()
		time.Sleep(time.Hour)
		synctest.Wait()
		version, _ = s.getTstClusters(t)
		assert.Equal(t, before, version)
		assert.GreaterOrEqual(t, b.getCount()-count, 10)
		assert.LessOrEqual(t, b.getCount()-count, 14)

		b.set(true)
		count = b.getCount()
		time.Sleep(maxInterval)
		synctest.Wait()
		assert.Greater(t, b.getCount(), count)
		version, _ = s.getTstClusters(t)
		assert.Equal(t, before, version)
		b.set(false)
		time.Sleep(maxInterval)
		synctest.Wait()
		_, names = s.getTstClusters(t)
		assert.Equal(t, []string{"octelium-health-check"}, names)

		cancel()
		synctest.Wait()
		count = b.getCount()
		time.Sleep(time.Hour)
		assert.Equal(t, count, b.getCount())
	})
}

func TestGetResyncInterval(t *testing.T) {
	seen := make(map[time.Duration]bool)
	for range 1000 {
		interval := getResyncInterval()
		assert.GreaterOrEqual(t, interval, 270*time.Second)
		assert.LessOrEqual(t, interval, 330*time.Second)
		seen[interval] = true
	}
	assert.Greater(t, len(seen), 900)
}

func newTstCluster(name string, timeout int64) *clusterv3.Cluster {
	return &clusterv3.Cluster{Name: name, ConnectTimeout: &durationpb.Duration{Seconds: timeout}}
}

func TestSetSnapshotFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTstServer(t, nil)
		set := func(timeout time.Duration, name string) error {
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			return s.setSnapshot(ctx, map[resource.Type][]types.Resource{resource.ClusterType: {newTstCluster(name, 1)}})
		}
		require.Nil(t, set(time.Second, "first"))
		first, _ := s.getTstClusters(t)

		responses := make(chan cache.Response)
		sub := stream.NewSotwSubscription(nil, true)
		sub.SetReturnedResources(map[string]string{"first": first})
		_, err := s.snapshotCache.CreateWatch(&discovery.DiscoveryRequest{
			Node: &core.Node{Id: "octelium-ingress"}, TypeUrl: resource.ClusterType, VersionInfo: first,
		}, sub, responses)
		require.Nil(t, err)

		require.Nil(t, set(time.Second, "first"))
		for range 2 {
			assert.NotNil(t, set(time.Second, "second"))
		}

		received := make(chan string, 1)
		go func() {
			version, err := (<-responses).GetVersion()
			assert.Nil(t, err)
			received <- version
		}()
		require.Nil(t, set(time.Second, "first"))
		version, names := s.getTstClusters(t)
		assert.Equal(t, []string{"first"}, names)
		assert.NotEqual(t, first, version)
		assert.Equal(t, version, <-received)
	})
}

func TestGetResourcesHash(t *testing.T) {
	getHash := func(items ...types.Resource) string {
		ret, err := getResourcesHash(cache.NewResources("", items).Items)
		require.Nil(t, err)
		require.Len(t, ret, 64)
		return ret
	}

	a, b := newTstCluster("a", 1), newTstCluster("b", 1)
	hash := getHash(a, b)
	for range 100 {
		assert.Equal(t, hash, getHash(b, a))
	}
	assert.Equal(t, hash, getHash(newTstCluster("a", 1), newTstCluster("b", 1)))

	seen := map[string]bool{hash: true}
	for _, items := range [][]types.Resource{
		{}, {a}, {b}, {a, newTstCluster("b", 2)}, {newTstCluster("a", 2), b}, {a, b, newTstCluster("c", 1)},
	} {
		hash := getHash(items...)
		assert.False(t, seen[hash])
		seen[hash] = true
	}
}
