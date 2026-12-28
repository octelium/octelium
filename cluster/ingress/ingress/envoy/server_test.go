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

package envoy_test

import (
	"context"
	"fmt"
	"net"
	"path"
	"sync"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	envoyhcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	clusterservice "github.com/envoyproxy/go-control-plane/envoy/service/cluster/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	listenerservice "github.com/envoyproxy/go-control-plane/envoy/service/listener/v3"
	routeservice "github.com/envoyproxy/go-control-plane/envoy/service/route/v3"
	secretservice "github.com/envoyproxy/go-control-plane/envoy/service/secret/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/postgresutils"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/urscsrv"
	"github.com/octelium/octelium/cluster/ingress/ingress"
	certcontroller "github.com/octelium/octelium/cluster/ingress/ingress/controllers/certificates"
	svccontroller "github.com/octelium/octelium/cluster/ingress/ingress/controllers/services"
	"github.com/octelium/octelium/cluster/ingress/ingress/envoy"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type tstIngressBackend struct {
	grpc.ClientConnInterface
	sync.Mutex
	calls    map[string][]proto.Message
	fail     string
	services []*corev1.Service
	secrets  []*corev1.Secret
	ingress  *corev1.ClusterConfig_Spec_Ingress
}

func (b *tstIngressBackend) Invoke(ctx context.Context, method string, req, resp any, opts ...grpc.CallOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.Lock()
	defer b.Unlock()
	method = path.Base(method)
	if b.calls == nil {
		b.calls = make(map[string][]proto.Message)
	}
	b.calls[method] = append(b.calls[method], proto.Clone(req.(proto.Message)))
	if method == b.fail {
		return status.Error(codes.Unavailable, "backend unavailable")
	}
	var data proto.Message
	switch method {
	case "GetRegion":
		data = &corev1.Region{Metadata: &metav1.Metadata{Name: "region", Uid: "region-uid"}}
	case "ListService":
		data = &corev1.ServiceList{Items: b.services}
	case "ListSecret":
		data = &corev1.SecretList{Items: b.secrets}
	case "GetClusterConfig":
		data = &corev1.ClusterConfig{Spec: &corev1.ClusterConfig_Spec{Ingress: b.ingress}}
	default:
		return status.Error(codes.Unimplemented, method)
	}
	proto.Merge(resp.(proto.Message), data)
	return nil
}

func (b *tstIngressBackend) set(fail string, services ...*corev1.Service) {
	b.Lock()
	defer b.Unlock()
	b.fail = fail
	b.services = services
}

func (b *tstIngressBackend) count(method string) int {
	b.Lock()
	defer b.Unlock()
	return len(b.calls[method])
}

type tstIngressClient struct {
	octeliumc.ClientInterface
	coreC rcorev1.ResourceServiceClient
}

func (c *tstIngressClient) CoreC() rcorev1.ResourceServiceClient { return c.coreC }

func (c *tstIngressClient) CoreV1Utils() octeliumc.CoreV1Utils { return c }

func (c *tstIngressClient) GetClusterConfig(ctx context.Context) (*corev1.ClusterConfig, error) {
	return c.coreC.GetClusterConfig(ctx, &rmetav1.GetOptions{Name: "default"})
}

func newIngressService(name string) *corev1.Service {
	return &corev1.Service{
		Metadata: &metav1.Metadata{Name: name + ".default"},
		Spec:     &corev1.Service_Spec{Mode: corev1.Service_Spec_HTTP, IsPublic: true},
		Status:   &corev1.Service_Status{Port: 8080, NamespaceRef: &metav1.ObjectReference{Name: "default"}},
	}
}

func newIngressServer(t *testing.T, b *tstIngressBackend, o *envoy.Opts) (*envoy.Server, *grpc.ClientConn) {
	t.Helper()
	t.Setenv("OCTELIUM_ENABLE_SPIFFE_CSI", "false")
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", "")
	t.Setenv("OCTELIUM_REGION_NAME", "region")
	ctx, cancel := context.WithCancel(t.Context())
	c := &tstIngressClient{coreC: rcorev1.NewResourceServiceClient(b)}
	s, err := envoy.NewServer(ctx, "example.com", c, o)
	require.Nil(t, err)
	conn, err := grpc.NewClient("localhost:8080", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.Nil(t, err)
	t.Cleanup(func() {
		cancel()
		assert.Nil(t, conn.Close())
		assert.Nil(t, s.Close())
	})
	return s, conn
}

func fetchIngress(t *testing.T, conn *grpc.ClientConn, typ string) *discovery.DiscoveryResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	resp, err := getIngress(ctx, conn, typ)
	require.Nil(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, typ, resp.TypeUrl)
	assert.Contains(t, resp.VersionInfo, "octelium-")
	return resp
}

func getIngress(ctx context.Context, conn *grpc.ClientConn, typ string) (*discovery.DiscoveryResponse, error) {
	req := &discovery.DiscoveryRequest{Node: &core.Node{Id: "octelium-ingress"}, TypeUrl: typ}
	var resp *discovery.DiscoveryResponse
	var err error
	switch typ {
	case resource.ClusterType:
		resp, err = clusterservice.NewClusterDiscoveryServiceClient(conn).FetchClusters(ctx, req)
	case resource.ListenerType:
		resp, err = listenerservice.NewListenerDiscoveryServiceClient(conn).FetchListeners(ctx, req)
	case resource.RouteType:
		req.ResourceNames = []string{"main-route-config"}
		resp, err = routeservice.NewRouteDiscoveryServiceClient(conn).FetchRoutes(ctx, req)
	case resource.SecretType:
		resp, err = secretservice.NewSecretDiscoveryServiceClient(conn).FetchSecrets(ctx, req)
	}
	return resp, err
}

func fetchIngressRoutes(t *testing.T, conn *grpc.ClientConn) *routev3.RouteConfiguration {
	t.Helper()
	resp := fetchIngress(t, conn, resource.RouteType)
	require.Len(t, resp.Resources, 1)
	ret := &routev3.RouteConfiguration{}
	require.Nil(t, resp.Resources[0].UnmarshalTo(ret))
	assert.Nil(t, ret.ValidateAll())
	return ret
}

func TestServerSnapshot(t *testing.T) {
	for _, frontProxy := range []bool{false, true} {
		t.Run(fmt.Sprint(frontProxy), func(t *testing.T) {
			svc := &corev1.Service{
				Metadata: &metav1.Metadata{Name: "app.default"},
				Spec:     &corev1.Service_Spec{Mode: corev1.Service_Spec_HTTP, IsPublic: true},
				Status:   &corev1.Service_Status{Port: 8080, NamespaceRef: &metav1.ObjectReference{Name: "default"}},
			}
			b := &tstIngressBackend{services: []*corev1.Service{svc}}
			s, conn := newIngressServer(t, b, &envoy.Opts{HasFrontProxy: frontProxy})
			require.Nil(t, s.Run(t.Context()))
			clusters := fetchIngress(t, conn, resource.ClusterType)
			listeners := fetchIngress(t, conn, resource.ListenerType)
			require.Len(t, clusters.Resources, 2)
			require.Len(t, listeners.Resources, 2)
			var clstr clusterv3.Cluster
			for _, item := range clusters.Resources {
				require.Nil(t, item.UnmarshalTo(&clstr))
				assert.Nil(t, clstr.ValidateAll())
			}
			var listener listenerv3.Listener
			for _, item := range listeners.Resources {
				require.Nil(t, item.UnmarshalTo(&listener))
				assert.Nil(t, listener.ValidateAll())
				if listener.Name == "main-listener" {
					var hcm envoyhcm.HttpConnectionManager
					require.Nil(t, listener.FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(&hcm))
					assert.Equal(t, "main-route-config", hcm.GetRds().GetRouteConfigName())
				}
			}
			routeConfig := fetchIngressRoutes(t, conn)
			require.Len(t, routeConfig.VirtualHosts, 1)
			assert.Equal(t, frontProxy, routeConfig.VirtualHosts[0].RequireTls == 0)
			b.Lock()
			assert.True(t, proto.Equal(&rmetav1.GetOptions{Name: "region"}, b.calls["GetRegion"][0]))
			assert.True(t, proto.Equal(&rmetav1.ListOptions{Filters: []*rmetav1.ListOptions_Filter{
				urscsrv.FilterFieldBooleanTrue("spec.isPublic"),
				urscsrv.FilterFieldEQValStr("status.regionRef.uid", "region-uid"),
			}}, b.calls["ListService"][0]))
			assert.True(t, proto.Equal(&rmetav1.ListOptions{SystemLabels: map[string]string{"octelium-cert": "true"}}, b.calls["ListSecret"][0]))
			assert.True(t, proto.Equal(&rmetav1.GetOptions{Name: "default"}, b.calls["GetClusterConfig"][0]))
			b.Unlock()
		})
	}
}

func TestServerSnapshotErrors(t *testing.T) {
	for _, method := range []string{"GetRegion", "ListService", "ListSecret", "GetClusterConfig"} {
		t.Run(method, func(t *testing.T) {
			b := &tstIngressBackend{fail: method}
			s, _ := newIngressServer(t, b, nil)
			assert.Equal(t, codes.Unavailable, status.Code(s.Run(t.Context())))
			assert.Equal(t, 1, b.count(method))
			passed := false
			for _, stage := range []string{"GetRegion", "ListService", "ListSecret", "GetClusterConfig"} {
				if passed {
					assert.Zero(t, b.count(stage))
				} else {
					assert.Equal(t, 1, b.count(stage))
				}
				passed = passed || stage == method
			}
		})
	}
}

func TestServerSnapshotFailurePreservesResources(t *testing.T) {
	b := &tstIngressBackend{}
	s, conn := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	before := fetchIngress(t, conn, resource.ListenerType)
	b.Lock()
	b.fail = "ListSecret"
	b.Unlock()
	require.Nil(t, s.DoSnapshot(t.Context()))
	require.Eventually(t, func() bool { return b.count("ListSecret") == 2 }, 3*time.Second, 10*time.Millisecond)
	after := fetchIngress(t, conn, resource.ListenerType)
	assert.Equal(t, before.VersionInfo, after.VersionInfo)
	require.Len(t, after.Resources, len(before.Resources))
	for _, previous := range before.Resources {
		found := false
		for _, current := range after.Resources {
			found = found || proto.Equal(previous, current)
		}
		assert.True(t, found)
	}
	b.Lock()
	b.fail = ""
	b.secrets = []*corev1.Secret{newIngressCertificate(t, "first")}
	b.Unlock()
	require.Nil(t, s.DoSnapshot(t.Context()))
	require.Eventually(t, func() bool {
		resp, err := getIngress(t.Context(), conn, resource.ListenerType)
		return err == nil && resp.VersionInfo != before.VersionInfo
	}, 3*time.Second, 20*time.Millisecond)
}

func TestServerSnapshotBurst(t *testing.T) {
	b := &tstIngressBackend{}
	s, conn := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	before := fetchIngress(t, conn, resource.ClusterType)
	b.set("", newIngressService("app"))
	var wg sync.WaitGroup
	for range 1000 {
		wg.Go(func() { assert.Nil(t, s.DoSnapshot(t.Context())) })
	}
	wg.Wait()
	require.Eventually(t, func() bool {
		resp, err := getIngress(t.Context(), conn, resource.ClusterType)
		return err == nil && resp.VersionInfo != before.VersionInfo
	}, 3*time.Second, 20*time.Millisecond)
	assert.Less(t, b.count("GetClusterConfig"), 10)
}

func TestServerSnapshotServiceLifecycle(t *testing.T) {
	b := &tstIngressBackend{}
	s, conn := newIngressServer(t, b, &envoy.Opts{HasFrontProxy: true})
	require.Nil(t, s.Run(t.Context()))
	for _, count := range []int{1, 10, 0} {
		var services []*corev1.Service
		for i := range count {
			services = append(services, &corev1.Service{
				Metadata: &metav1.Metadata{Name: fmt.Sprintf("app%d.default", i)},
				Spec:     &corev1.Service_Spec{Mode: corev1.Service_Spec_HTTP, IsPublic: true},
				Status:   &corev1.Service_Status{Port: 8080, NamespaceRef: &metav1.ObjectReference{Name: "default"}},
			})
		}
		b.Lock()
		b.services = services
		b.Unlock()
		before := fetchIngress(t, conn, resource.ClusterType)
		require.Nil(t, s.DoSnapshot(t.Context()))
		require.Eventually(t, func() bool {
			resp, err := getIngress(t.Context(), conn, resource.ClusterType)
			return err == nil && resp.VersionInfo != before.VersionInfo
		}, 3*time.Second, 20*time.Millisecond)
		assert.Len(t, fetchIngress(t, conn, resource.ClusterType).Resources, count+1)
		assert.Len(t, fetchIngressRoutes(t, conn).VirtualHosts, count)
	}
}

func TestServerDiscoveryStreams(t *testing.T) {
	b := &tstIngressBackend{}
	s, conn := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream, err := discovery.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	require.Nil(t, err)
	require.Nil(t, stream.Send(&discovery.DiscoveryRequest{Node: &core.Node{Id: "octelium-ingress"}, TypeUrl: resource.ClusterType}))
	first, err := stream.Recv()
	require.Nil(t, err)
	require.Len(t, first.Resources, 1)
	require.NotEmpty(t, first.Nonce)
	require.Nil(t, stream.Send(&discovery.DiscoveryRequest{
		TypeUrl: first.TypeUrl, VersionInfo: first.VersionInfo, ResponseNonce: first.Nonce,
	}))
	b.set("", newIngressService("app"))
	require.Nil(t, s.DoSnapshot(t.Context()))
	second, err := stream.Recv()
	require.Nil(t, err)
	require.Len(t, second.Resources, 2)
	assert.NotEqual(t, first.VersionInfo, second.VersionInfo)
	assert.NotEqual(t, first.Nonce, second.Nonce)

	delta, err := discovery.NewAggregatedDiscoveryServiceClient(conn).DeltaAggregatedResources(ctx)
	require.Nil(t, err)
	require.Nil(t, delta.Send(&discovery.DeltaDiscoveryRequest{Node: &core.Node{Id: "octelium-ingress"}, TypeUrl: resource.ClusterType}))
	response, err := delta.Recv()
	require.Nil(t, err)
	require.Len(t, response.Resources, 2)
	var names []string
	for _, item := range response.Resources {
		assert.NotEmpty(t, item.Version)
		names = append(names, item.Name)
	}
	assert.ElementsMatch(t, []string{"svc-svc-app-default", "octelium-health-check"}, names)
	require.Nil(t, delta.Send(&discovery.DeltaDiscoveryRequest{TypeUrl: resource.ClusterType, ResponseNonce: response.Nonce}))
}

func TestServerClose(t *testing.T) {
	t.Setenv("OCTELIUM_ENABLE_SPIFFE_CSI", "false")
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", "")
	t.Setenv("OCTELIUM_REGION_NAME", "region")
	r := metricstest.New(t)
	b := &tstIngressBackend{}
	s, err := envoy.NewServer(t.Context(), "example.com",
		&tstIngressClient{coreC: rcorev1.NewResourceServiceClient(b)}, nil)
	require.Nil(t, err)
	require.Nil(t, s.Run(t.Context()))
	conn, err := grpc.NewClient("localhost:8080", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.Nil(t, err)
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const idleCount = 100
	var streams []interface {
		Recv() (*discovery.DiscoveryResponse, error)
	}
	for range idleCount {
		idle, err := listenerservice.NewListenerDiscoveryServiceClient(conn).StreamListeners(ctx)
		require.Nil(t, err)
		require.Nil(t, idle.Send(&discovery.DiscoveryRequest{Node: &core.Node{Id: "octelium-ingress"}, TypeUrl: resource.ListenerType}))
		_, err = idle.Recv()
		require.Nil(t, err)
		streams = append(streams, idle)
	}

	rejected, err := clusterservice.NewClusterDiscoveryServiceClient(conn).StreamClusters(ctx)
	require.Nil(t, err)
	require.Nil(t, rejected.Send(&discovery.DiscoveryRequest{Node: &core.Node{Id: "octelium-ingress"}, TypeUrl: resource.ClusterType}))
	for range 3 {
		resp, err := rejected.Recv()
		require.Nil(t, err)
		require.Nil(t, rejected.Send(&discovery.DiscoveryRequest{
			TypeUrl: resp.TypeUrl, ResponseNonce: resp.Nonce, ErrorDetail: status.New(codes.InvalidArgument, "rejected").Proto(),
		}))
	}
	require.Eventually(t, func() bool {
		return r.GetValue(metrics.IngressXDSResponses.Definition,
			metrics.AttrIngressXDSType.String("Cluster"), metrics.AttrOutcome.String(metrics.OutcomeRejected)) == 3
	}, 3*time.Second, 10*time.Millisecond)
	assert.Equal(t, float64(idleCount+1), r.GetValue(metrics.IngressXDSStreamActive.Definition))

	startedAt := time.Now()
	assert.Nil(t, s.Close())
	assert.Zero(t, r.GetValue(metrics.IngressXDSStreamActive.Definition))
	assert.Less(t, time.Since(startedAt), 2*time.Second)
	for _, stream := range append(streams, rejected) {
		_, err := stream.Recv()
		assert.Equal(t, codes.Unavailable, status.Code(err))
	}

	l, err := net.Listen("tcp", ":8080")
	require.Nil(t, err)
	assert.Nil(t, l.Close())
}

func TestRun(t *testing.T) {
	t.Setenv("OCTELIUM_ENABLE_SPIFFE_CSI", "false")
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", "")
	t.Setenv("OCTELIUM_REGION_NAME", "default")
	originalLogger := zap.L()
	t.Cleanup(func() { zap.ReplaceGlobals(originalLogger) })
	previousProvider := otel.GetMeterProvider()
	t.Cleanup(func() { otel.SetMeterProvider(previousProvider) })
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { assert.Nil(t, tst.Destroy()) })
	conn, err := grpc.NewClient("localhost:8080", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.Nil(t, err)
	t.Cleanup(func() { assert.Nil(t, conn.Close()) })

	runCtx, cancelRun := context.WithCancel(t.Context())
	defer cancelRun()
	errCh := make(chan error, 1)
	go func() { errCh <- ingress.Run(runCtx) }()

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	stream, err := listenerservice.NewListenerDiscoveryServiceClient(conn).StreamListeners(ctx, grpc.WaitForReady(true))
	require.Nil(t, err)
	require.Nil(t, stream.Send(&discovery.DiscoveryRequest{Node: &core.Node{Id: "octelium-ingress"}, TypeUrl: resource.ListenerType}))
	resp, err := stream.Recv()
	require.Nil(t, err)
	assert.Len(t, resp.Resources, 2)

	cancelRun()
	_, err = stream.Recv()
	assert.Equal(t, codes.Unavailable, status.Code(err))
	select {
	case err := <-errCh:
		assert.Nil(t, err)
	case <-ctx.Done():
		assert.Fail(t, "the ingress did not stop")
	}
}

func TestServerNodeIsolation(t *testing.T) {
	b := &tstIngressBackend{}
	s, conn := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	for _, node := range []*core.Node{nil, {Id: ""}, {Id: "other-node"}} {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		resp, err := clusterservice.NewClusterDiscoveryServiceClient(conn).FetchClusters(ctx, &discovery.DiscoveryRequest{
			Node: node, TypeUrl: resource.ClusterType,
		})
		cancel()
		assert.NotNil(t, err)
		assert.Nil(t, resp)
	}
	assert.Len(t, fetchIngress(t, conn, resource.ClusterType).Resources, 1)
}

func TestServerNewErrors(t *testing.T) {
	t.Setenv("OCTELIUM_ENABLE_SPIFFE_CSI", "false")
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", "")
	l, err := net.Listen("tcp", ":8080")
	require.Nil(t, err)
	defer l.Close()
	s, err := envoy.NewServer(t.Context(), "example.com", nil, nil)
	assert.NotNil(t, err)
	assert.Nil(t, s)
	t.Setenv("OCTELIUM_ENABLE_SPIFFE_CSI", "true")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s, err = envoy.NewServer(ctx, "example.com", nil, nil)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, s)
}

func TestServiceControllerEvents(t *testing.T) {
	b := &tstIngressBackend{}
	s, _ := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	c := svccontroller.NewController(nil, s)
	service := func(public bool, fn func(svc *corev1.Service)) *corev1.Service {
		ret := newIngressService("app")
		ret.Spec.IsPublic = public
		if fn != nil {
			fn(ret)
		}
		return ret
	}
	update := func(fn func(svc *corev1.Service)) func() error {
		return func() error { return c.OnUpdate(t.Context(), service(true, fn), service(true, nil)) }
	}
	for _, tc := range []struct {
		name string
		call func() error
		want bool
	}{
		{"PrivateAdd", func() error { return c.OnAdd(t.Context(), service(false, nil)) }, false},
		{"PrivateDelete", func() error { return c.OnDelete(t.Context(), service(false, nil)) }, false},
		{"PrivateUpdate", func() error {
			return c.OnUpdate(t.Context(), service(false, func(svc *corev1.Service) { svc.Spec.Port = 9000 }), service(false, nil))
		}, false},
		{"PublicAdd", func() error { return c.OnAdd(t.Context(), service(true, nil)) }, true},
		{"PublicDelete", func() error { return c.OnDelete(t.Context(), service(true, nil)) }, true},
		{"Publish", func() error { return c.OnUpdate(t.Context(), service(true, nil), service(false, nil)) }, true},
		{"Withdraw", func() error { return c.OnUpdate(t.Context(), service(false, nil), service(true, nil)) }, true},
		{"Unchanged", update(nil), false},
		{"Metadata", update(func(svc *corev1.Service) {
			svc.Metadata.ResourceVersion = "new"
			svc.Metadata.DisplayName = "new"
		}), false},
		{"Addresses", update(func(svc *corev1.Service) {
			svc.Status.Addresses = []*corev1.Service_Status_Address{{PodRef: &metav1.ObjectReference{Uid: "pod"}}}
		}), false},
		{"MissingStatus", func() error {
			return c.OnUpdate(t.Context(), service(true, nil), service(true, func(svc *corev1.Service) { svc.Status = nil }))
		}, true},
		{"IsSystem", update(func(svc *corev1.Service) { svc.Metadata.IsSystem = true }), true},
		{"SystemLabels", update(func(svc *corev1.Service) {
			svc.Metadata.SystemLabels = map[string]string{"apiserver-path": "/octelium.api"}
		}), true},
		{"Spec", update(func(svc *corev1.Service) { svc.Spec.IsTLS = true }), true},
		{"Port", update(func(svc *corev1.Service) { svc.Status.Port = 9000 }), true},
		{"Namespace", update(func(svc *corev1.Service) { svc.Status.NamespaceRef.Name = "other" }), true},
		{"Region", update(func(svc *corev1.Service) { svc.Status.RegionRef = &metav1.ObjectReference{Uid: "region-uid"} }), true},
		{"ManagedService", update(func(svc *corev1.Service) {
			svc.Status.ManagedService = &corev1.Service_Status_ManagedService{HasSubdomain: true}
		}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := b.count("GetClusterConfig")
			require.Nil(t, tc.call())
			if tc.want {
				require.Eventually(t, func() bool { return b.count("GetClusterConfig") > before }, 3*time.Second, 20*time.Millisecond)
			} else {
				assert.Never(t, func() bool { return b.count("GetClusterConfig") > before }, 400*time.Millisecond, 20*time.Millisecond)
			}
		})
	}
}

func TestCertificateControllerEvents(t *testing.T) {
	b := &tstIngressBackend{}
	s, _ := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	c := certcontroller.NewController(nil, s)
	secret := func(labels map[string]string) *corev1.Secret {
		return &corev1.Secret{Metadata: &metav1.Metadata{SystemLabels: labels}}
	}
	for _, labels := range []map[string]string{nil, {}, {"octelium-cert": "false"}, {"octelium-cert": "TRUE"}, {"other": "true"}, {"octelium-cert": "true"}} {
		for _, event := range []string{"Add", "Update", "Delete"} {
			t.Run(fmt.Sprintf("%v/%s", labels, event), func(t *testing.T) {
				before := b.count("GetClusterConfig")
				crt := secret(labels)
				var err error
				switch event {
				case "Add":
					err = c.OnAdd(t.Context(), crt)
				case "Update":
					err = c.OnUpdate(t.Context(), crt, secret(nil))
				case "Delete":
					err = c.OnDelete(t.Context(), crt)
				}
				require.Nil(t, err)
				if labels["octelium-cert"] == "true" {
					require.Eventually(t, func() bool { return b.count("GetClusterConfig") > before }, 3*time.Second, 20*time.Millisecond)
				} else {
					assert.Never(t, func() bool { return b.count("GetClusterConfig") > before }, 400*time.Millisecond, 20*time.Millisecond)
				}
			})
		}
	}
}

func TestServerSnapshotRetryReadErrors(t *testing.T) {
	for _, method := range []string{"GetRegion", "ListService", "ListSecret", "GetClusterConfig"} {
		t.Run(method, func(t *testing.T) {
			b := &tstIngressBackend{}
			s, conn := newIngressServer(t, b, nil)
			require.Nil(t, s.Run(t.Context()))
			before := fetchIngress(t, conn, resource.ClusterType)
			listeners := fetchIngress(t, conn, resource.ListenerType)
			b.set(method, newIngressService("app"))
			require.Nil(t, s.DoSnapshot(t.Context()))
			require.Eventually(t, func() bool { return b.count(method) >= 2 }, 3*time.Second, 10*time.Millisecond)
			assert.Equal(t, before.VersionInfo, fetchIngress(t, conn, resource.ClusterType).VersionInfo)
			assert.Equal(t, listeners.VersionInfo, fetchIngress(t, conn, resource.ListenerType).VersionInfo)
			b.set("", newIngressService("app"))
			require.Eventually(t, func() bool {
				resp, err := getIngress(t.Context(), conn, resource.ClusterType)
				return err == nil && resp.VersionInfo != before.VersionInfo
			}, 3*time.Second, 20*time.Millisecond)
			assert.Len(t, fetchIngress(t, conn, resource.ClusterType).Resources, 2)
			assert.Equal(t, listeners.VersionInfo, fetchIngress(t, conn, resource.ListenerType).VersionInfo)
			assert.GreaterOrEqual(t, b.count(method), 3)
		})
	}
}

func TestServerSnapshotRetryBackoffReset(t *testing.T) {
	b := &tstIngressBackend{}
	s, conn := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	before := fetchIngress(t, conn, resource.ClusterType).VersionInfo
	b.set("ListSecret", newIngressService("first"))
	require.Nil(t, s.DoSnapshot(t.Context()))
	require.Eventually(t, func() bool { return b.count("ListSecret") == 3 }, 3*time.Second, 10*time.Millisecond)
	assert.Never(t, func() bool { return b.count("ListSecret") > 3 }, 1500*time.Millisecond, 20*time.Millisecond)
	require.Eventually(t, func() bool { return b.count("ListSecret") >= 4 }, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, before, fetchIngress(t, conn, resource.ClusterType).VersionInfo)
	b.set("", newIngressService("first"))
	require.Eventually(t, func() bool {
		resp, err := getIngress(t.Context(), conn, resource.ClusterType)
		return err == nil && resp.VersionInfo != before
	}, 5*time.Second, 20*time.Millisecond)
	count := b.count("GetRegion")
	assert.Never(t, func() bool { return b.count("GetRegion") != count }, 1200*time.Millisecond, 20*time.Millisecond)
	before = fetchIngress(t, conn, resource.ClusterType).VersionInfo
	b.set("ListSecret", newIngressService("second"))
	failedCount := b.count("ListSecret")
	require.Nil(t, s.DoSnapshot(t.Context()))
	require.Eventually(t, func() bool { return b.count("ListSecret") > failedCount }, 3*time.Second, 10*time.Millisecond)
	b.set("", newIngressService("second"))
	require.Eventually(t, func() bool {
		resp, err := getIngress(t.Context(), conn, resource.ClusterType)
		return err == nil && resp.VersionInfo != before
	}, 2*time.Second, 20*time.Millisecond)
}

func TestServerSnapshotRetryLatestResources(t *testing.T) {
	b := &tstIngressBackend{services: []*corev1.Service{newIngressService("original")}}
	s, conn := newIngressServer(t, b, &envoy.Opts{HasFrontProxy: true})
	require.Nil(t, s.Run(t.Context()))
	before := fetchIngress(t, conn, resource.ClusterType).VersionInfo
	b.set("GetClusterConfig", newIngressService("pending"))
	require.Nil(t, s.DoSnapshot(t.Context()))
	require.Eventually(t, func() bool { return b.count("GetClusterConfig") >= 2 }, 3*time.Second, 10*time.Millisecond)
	b.set("", newIngressService("latest"))
	require.Eventually(t, func() bool {
		resp, err := getIngress(t.Context(), conn, resource.ClusterType)
		return err == nil && resp.VersionInfo != before
	}, 3*time.Second, 20*time.Millisecond)
	clusters := fetchIngress(t, conn, resource.ClusterType)
	require.Len(t, clusters.Resources, 2)
	var names []string
	for _, item := range clusters.Resources {
		var clstr clusterv3.Cluster
		require.Nil(t, item.UnmarshalTo(&clstr))
		names = append(names, clstr.Name)
	}
	assert.ElementsMatch(t, []string{"svc-svc-latest-default", "octelium-health-check"}, names)
	routeConfig := fetchIngressRoutes(t, conn)
	require.Len(t, routeConfig.VirtualHosts, 1)
	assert.Equal(t, []string{"latest.default.example.com", "latest.example.com"}, routeConfig.VirtualHosts[0].Domains)
}

func TestServerSnapshotRetryDuringEvents(t *testing.T) {
	b := &tstIngressBackend{}
	s, conn := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	before := fetchIngress(t, conn, resource.ClusterType).VersionInfo
	b.set("GetRegion", newIngressService("app"))
	require.Nil(t, s.DoSnapshot(t.Context()))
	require.Eventually(t, func() bool { return b.count("GetRegion") >= 2 }, 3*time.Second, 10*time.Millisecond)
	b.set("", newIngressService("app"))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.DoSnapshot(ctx)
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	require.Eventually(t, func() bool {
		resp, err := getIngress(t.Context(), conn, resource.ClusterType)
		return err == nil && resp.VersionInfo != before
	}, 3*time.Second, 20*time.Millisecond)
}

func TestServerSnapshotRetryCancellation(t *testing.T) {
	b := &tstIngressBackend{}
	s, conn := newIngressServer(t, b, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	require.Nil(t, s.Run(ctx))
	before := fetchIngress(t, conn, resource.ClusterType).VersionInfo
	b.set("GetRegion", newIngressService("app"))
	require.Nil(t, s.DoSnapshot(t.Context()))
	require.Eventually(t, func() bool { return b.count("GetRegion") >= 2 }, 3*time.Second, 10*time.Millisecond)
	cancel()
	count := b.count("GetRegion")
	b.set("", newIngressService("app"))
	assert.Never(t, func() bool { return b.count("GetRegion") != count }, 1500*time.Millisecond, 20*time.Millisecond)
	assert.Equal(t, before, fetchIngress(t, conn, resource.ClusterType).VersionInfo)
}

func TestServerSnapshotRetryInvalidCertificateResource(t *testing.T) {
	t.Setenv("OCTELIUM_ENABLE_SPIFFE_CSI", "false")
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", "")
	t.Setenv("OCTELIUM_REGION_NAME", "default")
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { assert.Nil(t, tst.Destroy()) })
	db, err := postgresutils.NewDB()
	require.Nil(t, err)
	t.Cleanup(func() { assert.Nil(t, db.Close()) })
	ctx, cancel := context.WithCancel(t.Context())
	s, err := envoy.NewServer(ctx, "example.com", tst.C.OcteliumC, nil)
	require.Nil(t, err)
	conn, err := grpc.NewClient("localhost:8080", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.Nil(t, err)
	t.Cleanup(func() {
		cancel()
		assert.Nil(t, conn.Close())
		assert.Nil(t, s.Close())
	})
	require.Nil(t, s.Run(ctx))
	before := fetchIngress(t, conn, resource.ClusterType).VersionInfo
	listeners := fetchIngress(t, conn, resource.ListenerType).VersionInfo
	secret, err := tst.C.OcteliumC.CoreC().CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{Name: "snapshot-retry"},
		Spec:     &corev1.Secret_Spec{},
		Data:     &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: "snapshot-retry"}},
	})
	require.Nil(t, err)
	var original []byte
	require.Nil(t, db.QueryRowContext(ctx,
		`SELECT resource FROM octelium_resources WHERE api = $1 AND kind = $2 AND resource->'metadata'->>'uid' = $3`,
		"core", "Secret", secret.Metadata.Uid).Scan(&original))
	restore := func(ctx context.Context) error {
		_, err := db.ExecContext(ctx,
			`UPDATE octelium_resources SET resource = $1::jsonb WHERE api = $2 AND kind = $3 AND resource->'metadata'->>'uid' = $4`,
			string(original), "core", "Secret", secret.Metadata.Uid)
		return err
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		assert.Nil(t, restore(ctx))
	})
	core, observed := observer.New(zap.ErrorLevel)
	originalLogger := zap.L()
	zap.ReplaceGlobals(zap.New(core))
	t.Cleanup(func() { zap.ReplaceGlobals(originalLogger) })
	_, err = db.ExecContext(ctx,
		`UPDATE octelium_resources SET resource = jsonb_set(jsonb_set(resource, '{metadata,systemLabels}', '{"octelium-cert":"true"}'::jsonb), '{data}', '{"value":123}'::jsonb) WHERE api = $1 AND kind = $2 AND resource->'metadata'->>'uid' = $3`,
		"core", "Secret", secret.Metadata.Uid)
	require.Nil(t, err)
	_, err = tst.C.OcteliumC.CoreC().ListSecret(ctx, &rmetav1.ListOptions{SystemLabels: map[string]string{"octelium-cert": "true"}})
	require.Equal(t, codes.Internal, status.Code(err))
	rgn, err := tst.C.OcteliumC.CoreC().GetRegion(ctx, &rmetav1.GetOptions{Name: "default"})
	require.Nil(t, err)
	svc := newIngressService("snapshot-retry")
	svc.Status.RegionRef = umetav1.GetObjectReference(rgn)
	_, err = tst.C.OcteliumC.CoreC().CreateService(ctx, svc)
	require.Nil(t, err)
	require.Nil(t, s.DoSnapshot(ctx))
	require.Eventually(t, func() bool {
		return observed.FilterMessage("Failed to perform Envoy snapshot").Len() > 0
	}, 3*time.Second, 10*time.Millisecond)
	assert.Equal(t, before, fetchIngress(t, conn, resource.ClusterType).VersionInfo)
	assert.Equal(t, listeners, fetchIngress(t, conn, resource.ListenerType).VersionInfo)
	require.Nil(t, restore(ctx))
	require.Eventually(t, func() bool {
		resp, err := getIngress(t.Context(), conn, resource.ClusterType)
		return err == nil && resp.VersionInfo != before
	}, 3*time.Second, 20*time.Millisecond)
	assert.Equal(t, listeners, fetchIngress(t, conn, resource.ListenerType).VersionInfo)
}

func TestServerSnapshotContinuousEvents(t *testing.T) {
	b := &tstIngressBackend{}
	s, conn := newIngressServer(t, b, &envoy.Opts{HasFrontProxy: true})
	require.Nil(t, s.Run(t.Context()))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.DoSnapshot(ctx)
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	for _, name := range []string{"first", "second", ""} {
		before := fetchIngress(t, conn, resource.ClusterType).VersionInfo
		var services []*corev1.Service
		if name != "" {
			services = []*corev1.Service{{
				Metadata: &metav1.Metadata{Name: name + ".default"},
				Spec:     &corev1.Service_Spec{Mode: corev1.Service_Spec_HTTP, IsPublic: true},
				Status:   &corev1.Service_Status{Port: 8080, NamespaceRef: &metav1.ObjectReference{Name: "default"}},
			}}
		}
		b.Lock()
		b.services = services
		b.Unlock()
		require.Eventually(t, func() bool {
			resp, err := getIngress(t.Context(), conn, resource.ClusterType)
			if err != nil || resp.VersionInfo == before || len(resp.Resources) != len(services)+1 {
				return false
			}
			if name == "" {
				return true
			}
			for _, item := range resp.Resources {
				var clstr clusterv3.Cluster
				if item.UnmarshalTo(&clstr) == nil && clstr.Name == "svc-svc-"+name+"-default" {
					return true
				}
			}
			return false
		}, 2*time.Second, 20*time.Millisecond)
		clusters := fetchIngress(t, conn, resource.ClusterType)
		var names []string
		for _, item := range clusters.Resources {
			var clstr clusterv3.Cluster
			require.Nil(t, item.UnmarshalTo(&clstr))
			names = append(names, clstr.Name)
		}
		expected := []string{"octelium-health-check"}
		if name != "" {
			expected = append(expected, "svc-svc-"+name+"-default")
		}
		assert.ElementsMatch(t, expected, names)
		routeConfig := fetchIngressRoutes(t, conn)
		require.Len(t, routeConfig.VirtualHosts, len(services))
		if name != "" {
			assert.Equal(t, []string{name + ".default.example.com", name + ".example.com"}, routeConfig.VirtualHosts[0].Domains)
		}
	}
	cancel()
	<-done
	assert.Less(t, b.count("GetClusterConfig"), 10)
}

func TestServerSnapshotDebounceQuietPeriod(t *testing.T) {
	b := &tstIngressBackend{}
	s, _ := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	require.Nil(t, s.DoSnapshot(t.Context()))
	assert.Never(t, func() bool { return b.count("GetRegion") > 1 }, 180*time.Millisecond, 10*time.Millisecond)
	require.Nil(t, s.DoSnapshot(t.Context()))
	assert.Never(t, func() bool { return b.count("GetRegion") > 1 }, 180*time.Millisecond, 10*time.Millisecond)
	require.Eventually(t, func() bool { return b.count("GetClusterConfig") == 2 }, time.Second, 10*time.Millisecond)
	assert.Never(t, func() bool { return b.count("GetRegion") > 2 }, 1200*time.Millisecond, 20*time.Millisecond)
	require.Nil(t, s.DoSnapshot(t.Context()))
	assert.Never(t, func() bool { return b.count("GetRegion") > 2 }, 180*time.Millisecond, 10*time.Millisecond)
	require.Eventually(t, func() bool { return b.count("GetClusterConfig") == 3 }, time.Second, 10*time.Millisecond)
}

func TestServerSnapshotContinuousEventsRetry(t *testing.T) {
	b := &tstIngressBackend{}
	s, conn := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	before := fetchIngress(t, conn, resource.ClusterType).VersionInfo
	listeners := fetchIngress(t, conn, resource.ListenerType).VersionInfo
	b.set("ListSecret", newIngressService("first"))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.DoSnapshot(ctx)
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	require.Eventually(t, func() bool { return b.count("ListSecret") >= 2 }, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, before, fetchIngress(t, conn, resource.ClusterType).VersionInfo)
	assert.Equal(t, listeners, fetchIngress(t, conn, resource.ListenerType).VersionInfo)
	b.set("", newIngressService("first"))
	require.Eventually(t, func() bool {
		resp, err := getIngress(t.Context(), conn, resource.ClusterType)
		return err == nil && resp.VersionInfo != before
	}, 2*time.Second, 20*time.Millisecond)
	before = fetchIngress(t, conn, resource.ClusterType).VersionInfo
	b.set("", newIngressService("second"))
	require.Eventually(t, func() bool {
		resp, err := getIngress(t.Context(), conn, resource.ClusterType)
		return err == nil && resp.VersionInfo != before
	}, 2*time.Second, 20*time.Millisecond)
	assert.Equal(t, listeners, fetchIngress(t, conn, resource.ListenerType).VersionInfo)
}

func TestServerSnapshotDebounceCancellation(t *testing.T) {
	b := &tstIngressBackend{}
	s, conn := newIngressServer(t, b, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	require.Nil(t, s.Run(ctx))
	before := fetchIngress(t, conn, resource.ClusterType).VersionInfo
	listeners := fetchIngress(t, conn, resource.ListenerType).VersionInfo
	b.set("", newIngressService("app"))
	require.Nil(t, s.DoSnapshot(ctx))
	assert.Never(t, func() bool { return b.count("GetRegion") > 1 }, 100*time.Millisecond, 10*time.Millisecond)
	cancel()
	for range 1000 {
		require.Nil(t, s.DoSnapshot(t.Context()))
	}
	assert.Never(t, func() bool { return b.count("GetRegion") > 1 }, 1200*time.Millisecond, 20*time.Millisecond)
	assert.Equal(t, before, fetchIngress(t, conn, resource.ClusterType).VersionInfo)
	assert.Equal(t, listeners, fetchIngress(t, conn, resource.ListenerType).VersionInfo)
}

func newIngressCertificate(t *testing.T, name string) *corev1.Secret {
	t.Helper()
	crt, err := utils_cert.GenerateSelfSignedCert("example.com", []string{"example.com", "*.example.com"}, time.Hour)
	require.Nil(t, err)
	chain, err := crt.GetCertPEM()
	require.Nil(t, err)
	key, err := crt.GetPrivateKeyPEM()
	require.Nil(t, err)
	ret := &corev1.Secret{Metadata: &metav1.Metadata{Name: name}}
	ucorev1.ToSecret(ret).SetCertificate(chain, key)
	return ret
}

type tstDiscoveryStream struct {
	stream interface {
		Send(*discovery.DiscoveryRequest) error
		Recv() (*discovery.DiscoveryResponse, error)
	}
	names []string
	last  *discovery.DiscoveryResponse
}

func (s *tstDiscoveryStream) send(t *testing.T) {
	t.Helper()
	req := &discovery.DiscoveryRequest{Node: &core.Node{Id: "octelium-ingress"}, ResourceNames: s.names}
	if s.last != nil {
		req.VersionInfo = s.last.VersionInfo
		req.ResponseNonce = s.last.Nonce
	}
	require.Nil(t, s.stream.Send(req))
}

func (s *tstDiscoveryStream) recv(t *testing.T) *discovery.DiscoveryResponse {
	t.Helper()
	resp, err := s.stream.Recv()
	require.Nil(t, err)
	s.last = resp
	s.send(t)
	return resp
}

func TestServerResourceStreams(t *testing.T) {
	first, second := newIngressCertificate(t, "first"), newIngressCertificate(t, "second")
	b := &tstIngressBackend{services: []*corev1.Service{newIngressService("app")}, secrets: []*corev1.Secret{first, second}}
	s, conn := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	listenerC, err := listenerservice.NewListenerDiscoveryServiceClient(conn).StreamListeners(ctx)
	require.Nil(t, err)
	routeC, err := routeservice.NewRouteDiscoveryServiceClient(conn).StreamRoutes(ctx)
	require.Nil(t, err)
	listeners := &tstDiscoveryStream{stream: listenerC}
	routes := &tstDiscoveryStream{stream: routeC, names: []string{"main-route-config"}}
	secrets := make(map[string]*tstDiscoveryStream)
	for _, name := range []string{"first", "second"} {
		secretC, err := secretservice.NewSecretDiscoveryServiceClient(conn).StreamSecrets(ctx)
		require.Nil(t, err)
		secrets[name] = &tstDiscoveryStream{stream: secretC, names: []string{name}}
	}
	for _, stream := range []*tstDiscoveryStream{listeners, routes, secrets["first"], secrets["second"]} {
		stream.send(t)
	}
	checkRoutes := func(want ...string) {
		t.Helper()
		resp := routes.recv(t)
		require.Len(t, resp.Resources, 1)
		var cfg routev3.RouteConfiguration
		require.Nil(t, resp.Resources[0].UnmarshalTo(&cfg))
		var names []string
		for _, vh := range cfg.VirtualHosts {
			names = append(names, vh.Name)
		}
		assert.ElementsMatch(t, want, names)
	}
	checkSecret := func(crt *corev1.Secret) {
		t.Helper()
		resp := secrets[crt.Metadata.Name].recv(t)
		require.Len(t, resp.Resources, 1)
		var secret tlsv3.Secret
		require.Nil(t, resp.Resources[0].UnmarshalTo(&secret))
		assert.Equal(t, crt.Metadata.Name, secret.Name)
		chain, key, err := ucorev1.ToSecret(crt).GetCertificateChainAndKey()
		require.Nil(t, err)
		assert.Equal(t, chain, secret.GetTlsCertificate().CertificateChain.GetInlineBytes())
		assert.Equal(t, key, secret.GetTlsCertificate().PrivateKey.GetInlineBytes())
	}
	resourcesOf := func(resp *discovery.DiscoveryResponse) []string {
		var ret []string
		for _, rsc := range resp.Resources {
			ret = append(ret, string(rsc.Value))
		}
		return ret
	}
	initial := resourcesOf(listeners.recv(t))
	require.Len(t, initial, 2)
	checkRoutes("vh-svc-app-default")
	checkSecret(first)
	checkSecret(second)
	for _, tc := range []struct {
		name     string
		services []*corev1.Service
		secrets  []*corev1.Secret
		check    func(secrets []*corev1.Secret)
	}{
		{"Unchanged", []*corev1.Service{newIngressService("app")}, []*corev1.Secret{first, second}, nil},
		{"ServiceAdded", []*corev1.Service{newIngressService("app"), newIngressService("new")}, []*corev1.Secret{first, second},
			func([]*corev1.Secret) { checkRoutes("vh-svc-app-default", "vh-svc-new-default") }},
		{"CertificateRenewed", []*corev1.Service{newIngressService("app"), newIngressService("new")},
			[]*corev1.Secret{newIngressCertificate(t, "first"), second},
			func(secrets []*corev1.Secret) {
				checkSecret(secrets[0])
				checkSecret(secrets[1])
			}},
		{"ServiceRemoved", []*corev1.Service{newIngressService("new")}, nil,
			func([]*corev1.Secret) { checkRoutes("vh-svc-new-default") }},
		{"CertificateAdded", []*corev1.Service{newIngressService("new")},
			[]*corev1.Secret{newIngressCertificate(t, "first"), second, newIngressCertificate(t, "third")},
			func(secrets []*corev1.Secret) {
				resp := listeners.recv(t)
				require.Len(t, resp.Resources, 2)
				assert.NotSubset(t, initial, resourcesOf(resp))
				checkSecret(secrets[0])
				checkSecret(secrets[1])
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := b.count("GetClusterConfig")
			b.Lock()
			b.services = tc.services
			if tc.secrets != nil {
				b.secrets = tc.secrets
			}
			b.Unlock()
			require.Nil(t, s.DoSnapshot(t.Context()))
			if tc.check != nil {
				tc.check(tc.secrets)
			} else {
				require.Eventually(t, func() bool { return b.count("GetClusterConfig") > before }, 3*time.Second, 10*time.Millisecond)
			}
		})
	}
}

func TestServerSnapshotVersions(t *testing.T) {
	first := newIngressCertificate(t, "first")
	b := &tstIngressBackend{services: []*corev1.Service{newIngressService("app")}, secrets: []*corev1.Secret{first}}
	s, conn := newIngressServer(t, b, nil)
	require.Nil(t, s.Run(t.Context()))
	allTypes := []string{resource.ClusterType, resource.ListenerType, resource.RouteType, resource.SecretType}
	getVersions := func() map[string]string {
		ret := make(map[string]string)
		for _, typ := range allTypes {
			if resp, err := getIngress(t.Context(), conn, typ); err == nil {
				ret[typ] = resp.VersionInfo
			}
		}
		return ret
	}
	seen := make(map[string]bool)
	versions := getVersions()
	for _, version := range versions {
		seen[version] = true
	}
	require.Len(t, seen, len(allTypes))
	status := func(svc *corev1.Service) *corev1.Service {
		svc.Status.Addresses = []*corev1.Service_Status_Address{{PodRef: &metav1.ObjectReference{Uid: "pod"}}}
		svc.Metadata.ResourceVersion = "new"
		return svc
	}
	for _, tc := range []struct {
		name     string
		services []*corev1.Service
		secrets  []*corev1.Secret
		ingress  *corev1.ClusterConfig_Spec_Ingress
		want     []string
	}{
		{"Unchanged", []*corev1.Service{newIngressService("app")}, []*corev1.Secret{first}, nil, nil},
		{"UnusedFields", []*corev1.Service{status(newIngressService("app"))}, []*corev1.Secret{first}, nil, nil},
		{"ServiceAdded", []*corev1.Service{newIngressService("app"), newIngressService("new")}, []*corev1.Secret{first}, nil,
			[]string{resource.ClusterType, resource.RouteType}},
		{"ServiceRemoved", []*corev1.Service{newIngressService("app")}, []*corev1.Secret{first}, nil,
			[]string{resource.ClusterType, resource.RouteType}},
		{"CertificateRenewed", []*corev1.Service{newIngressService("app")}, []*corev1.Secret{newIngressCertificate(t, "first")}, nil,
			[]string{resource.SecretType}},
		{"CertificateRestored", []*corev1.Service{newIngressService("app")}, []*corev1.Secret{first}, nil,
			[]string{resource.SecretType}},
		{"CertificateAdded", []*corev1.Service{newIngressService("app")}, []*corev1.Secret{first, newIngressCertificate(t, "second")}, nil,
			[]string{resource.ListenerType, resource.SecretType}},
		{"CertificateRemoved", []*corev1.Service{newIngressService("app")}, []*corev1.Secret{first}, nil,
			[]string{resource.ListenerType, resource.SecretType}},
		{"IngressChanged", []*corev1.Service{newIngressService("app")}, []*corev1.Secret{first},
			&corev1.ClusterConfig_Spec_Ingress{XffNumTrustedHops: 1}, []string{resource.ListenerType}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count, before := b.count("GetClusterConfig"), versions
			b.Lock()
			b.services, b.secrets, b.ingress = tc.services, tc.secrets, tc.ingress
			b.Unlock()
			require.Nil(t, s.DoSnapshot(t.Context()))
			getChanged := func() []string {
				var ret []string
				for typ, version := range getVersions() {
					if version != before[typ] {
						ret = append(ret, typ)
					}
				}
				return ret
			}
			require.Eventually(t, func() bool {
				return b.count("GetClusterConfig") > count && len(getChanged()) == len(tc.want)
			}, 3*time.Second, 20*time.Millisecond)
			assert.ElementsMatch(t, tc.want, getChanged())
			versions = getVersions()
			for _, typ := range tc.want {
				assert.False(t, seen[versions[typ]])
				seen[versions[typ]] = true
			}
		})
	}
}

func TestServerFrontProxySecrets(t *testing.T) {
	for _, frontProxy := range []bool{false, true} {
		t.Run(fmt.Sprint(frontProxy), func(t *testing.T) {
			b := &tstIngressBackend{secrets: []*corev1.Secret{newIngressCertificate(t, "first"), {Metadata: &metav1.Metadata{Name: "missing"}}}}
			s, conn := newIngressServer(t, b, &envoy.Opts{HasFrontProxy: frontProxy})
			require.Nil(t, s.Run(t.Context()))
			resp := fetchIngress(t, conn, resource.SecretType)
			if frontProxy {
				assert.Empty(t, resp.Resources)
			} else {
				assert.Len(t, resp.Resources, 1)
			}
		})
	}
}
