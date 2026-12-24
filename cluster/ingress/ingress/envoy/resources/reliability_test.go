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

package resources

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	upstream_http_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

const testClientConnectKeepAliveInterval = 5 * time.Minute

func TestAPIServerConnectRouteOutlivesClientKeepAlives(t *testing.T) {
	apiSvc := newAPIServerService("default.octelium-api", "/octelium.api.main.core, /octelium.api.main.user")
	routes, err := getRoutesMain("example.com", []*corev1.Service{apiSvc})
	require.Nil(t, err, "%+v", err)
	var found bool
	for _, route := range routes {
		if route.GetMatch().GetPath() != userConnectPath {
			continue
		}
		found = true
		action := route.GetRoute()
		require.NotNil(t, action)
		assert.Equal(t, int64(0), action.GetTimeout().GetSeconds(), "the Connect stream must not have a total duration limit")
		assert.Equal(t, int32(0), action.GetTimeout().GetNanos())
		assert.Greater(t, action.GetIdleTimeout().AsDuration(), 2*testClientConnectKeepAliveInterval,
			"the Connect stream idle timeout must outlive the client keepalive interval")
		assert.Equal(t, core.RoutingPriority_HIGH, action.Priority)
		assert.Equal(t, getClusterNameFromService(apiSvc), action.GetCluster())
	}
	assert.True(t, found, "the Connect route was not found")
}

func getTestReliabilityAPIServerCluster(t *testing.T) *clusterv3.Cluster {
	t.Helper()
	apiSvc := newAPIServerService("default.octelium-api", "/octelium.api.main.core, /octelium.api.main.user")
	resources, err := GetClusters("example.com", []*corev1.Service{apiSvc})
	require.Nil(t, err, "%+v", err)
	for _, rsc := range resources {
		if clstr := rsc.(*clusterv3.Cluster); clstr.Name == getClusterNameFromService(apiSvc) {
			return clstr
		}
	}
	require.FailNow(t, "the API Server cluster was not found")
	return nil
}

func TestAPIServerClusterUsesHTTP2(t *testing.T) {
	clstr := getTestReliabilityAPIServerCluster(t)
	require.Nil(t, clstr.ValidateAll())
	var opts upstream_http_v3.HttpProtocolOptions
	require.Nil(t, clstr.TypedExtensionProtocolOptions["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"].UnmarshalTo(&opts))
	assert.NotNil(t, opts.GetExplicitHttpConfig().GetHttp2ProtocolOptions(),
		"the long-lived Connect gRPC streams need an HTTP/2 upstream")
}

func getTestHTTP2ProtocolOptions(t *testing.T, clstr *clusterv3.Cluster) *core.Http2ProtocolOptions {
	t.Helper()
	var opts upstream_http_v3.HttpProtocolOptions
	require.Nil(t, clstr.TypedExtensionProtocolOptions["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"].UnmarshalTo(&opts))
	require.Nil(t, opts.ValidateAll())
	require.NotNil(t, opts.GetExplicitHttpConfig().GetHttp2ProtocolOptions())
	return opts.GetExplicitHttpConfig().GetHttp2ProtocolOptions()
}

func TestAPIServerClusterHasHTTP2Keepalive(t *testing.T) {
	clstr := getTestReliabilityAPIServerCluster(t)
	require.Nil(t, clstr.ValidateAll())
	keepalive := getTestHTTP2ProtocolOptions(t, clstr).GetConnectionKeepalive()
	require.NotNil(t, keepalive,
		"a crashed or partitioned API Server pod leaves every Connect stream through this ingress hanging")
	assert.Equal(t, 30*time.Second, keepalive.GetInterval().AsDuration())
	assert.Equal(t, 20*time.Second, keepalive.GetTimeout().AsDuration())
	assert.Nil(t, keepalive.GetIntervalJitter())
	assert.Nil(t, keepalive.GetConnectionIdleInterval())
	assert.Less(t, keepalive.GetInterval().AsDuration()*115/100+keepalive.GetTimeout().AsDuration(), time.Minute,
		"a dead API Server upstream connection must be detected well before the client keepalive is sent")
}

func TestHTTP2KeepaliveOnlyForAPIServerClusters(t *testing.T) {
	apiSvc := newAPIServerService("default.octelium-api", "/octelium.api.main.core, /octelium.api.main.user")
	authSvc := newAPIServerService("auth.octelium-api", "/octelium.api.main.auth")
	httpAPISvc := newAPIServerService("http.octelium-api", "/octelium.api.main.http")
	httpAPISvc.Spec.Mode = corev1.Service_Spec_HTTP

	newSvc := func(name string, mode corev1.Service_Spec_Mode, cfg string) *corev1.Service {
		svc := newIngressService(name, "default")
		svc.Spec.Mode = mode
		svc.Spec.Config = &corev1.Service_Spec_Config{}
		require.Nil(t, pbutils.UnmarshalJSON([]byte(cfg), svc.Spec.Config))
		return svc
	}

	grpcSvc := newSvc("grpc", corev1.Service_Spec_GRPC, `{}`)
	http2Svc := newSvc("http2", corev1.Service_Spec_HTTP, `{"http":{"listenHTTP2":true}}`)
	mcpSvc := newSvc("mcp", corev1.Service_Spec_MCP, `{"mcp":{"listenHTTP2":true}}`)
	llmSvc := newSvc("llm", corev1.Service_Spec_LLM, `{"llm":{"listenHTTP2":true}}`)
	httpSvc := newSvc("http", corev1.Service_Spec_HTTP, `{}`)
	webSvc := newSvc("web", corev1.Service_Spec_WEB, `{}`)

	svcList := []*corev1.Service{grpcSvc, apiSvc, http2Svc, authSvc, mcpSvc, httpAPISvc, llmSvc, httpSvc, webSvc}
	before := make([]*corev1.Service, 0, len(svcList))
	for _, svc := range svcList {
		before = append(before, pbutils.Clone(svc).(*corev1.Service))
	}

	resources, err := GetClusters("example.com", svcList)
	require.Nil(t, err, "%+v", err)
	require.Len(t, resources, len(svcList)+1)

	for i, svc := range svcList {
		assert.True(t, pbutils.IsEqual(before[i], svc))
	}

	clusters := make(map[string]*clusterv3.Cluster)
	for _, rsc := range resources {
		clstr := rsc.(*clusterv3.Cluster)
		require.Nil(t, clstr.ValidateAll())
		clusters[clstr.Name] = clstr
	}

	for _, svc := range []*corev1.Service{apiSvc, authSvc} {
		t.Run(svc.Metadata.Name, func(t *testing.T) {
			clstr := clusters[getClusterNameFromService(svc)]
			require.NotNil(t, clstr)
			assert.True(t, pbutils.IsEqual(getAPIServerConnectionKeepalive(),
				getTestHTTP2ProtocolOptions(t, clstr).GetConnectionKeepalive()))
		})
	}

	for _, svc := range []*corev1.Service{grpcSvc, http2Svc, mcpSvc, llmSvc} {
		t.Run(svc.Metadata.Name, func(t *testing.T) {
			clstr := clusters[getClusterNameFromService(svc)]
			require.NotNil(t, clstr)
			assert.Nil(t, getTestHTTP2ProtocolOptions(t, clstr).GetConnectionKeepalive())
		})
	}

	for _, svc := range []*corev1.Service{httpAPISvc, httpSvc, webSvc} {
		t.Run(svc.Metadata.Name, func(t *testing.T) {
			clstr := clusters[getClusterNameFromService(svc)]
			require.NotNil(t, clstr)
			assert.Empty(t, clstr.TypedExtensionProtocolOptions)
		})
	}

	health := clusters[healthCheckCluster]
	require.NotNil(t, health)
	assert.Empty(t, health.TypedExtensionProtocolOptions)
}

type tstZeroReader struct{}

func (tstZeroReader) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

func setTstSocketAddress(address *core.Address, port int) {
	address.GetSocketAddress().Address = "127.0.0.1"
	address.GetSocketAddress().PortSpecifier = &core.SocketAddress_PortValue{PortValue: uint32(port)}
}

func runTstEnvoy(t *testing.T, svcList []*corev1.Service, upstreamPort int) string {
	t.Helper()
	binary := os.Getenv("OCTELIUM_TEST_ENVOY_PATH")
	if binary == "" {
		var err error
		binary, err = exec.LookPath("envoy")
		if err != nil {
			t.Skip("Envoy is not installed")
		}
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.Nil(t, err)
	address := lis.Addr().(*net.TCPAddr)
	require.Nil(t, lis.Close())

	req := &GetListenersReq{
		Domain:        "example.com",
		ClusterConfig: &corev1.ClusterConfig{Spec: &corev1.ClusterConfig_Spec{}},
		ServiceList:   svcList,
		HasFrontProxy: true,
	}
	listeners, err := GetListeners(t.Context(), req)
	require.Nil(t, err)
	routes, err := GetRoutes(t.Context(), req)
	require.Nil(t, err)
	clusters, err := GetClusters("example.com", svcList)
	require.Nil(t, err)

	mainListener := listeners[0].(*listenerv3.Listener)
	setTstSocketAddress(mainListener.Address, address.Port)
	setInlineResources(t, mainListener, routes[0].(*routev3.RouteConfiguration))

	cfg := &bootstrapv3.Bootstrap{
		StaticResources: &bootstrapv3.Bootstrap_StaticResources{
			Listeners: []*listenerv3.Listener{mainListener},
		},
	}
	for _, item := range clusters {
		clstr := item.(*clusterv3.Cluster)
		setTstSocketAddress(clstr.LoadAssignment.Endpoints[0].LbEndpoints[0].GetEndpoint().Address, upstreamPort)
		cfg.StaticResources.Clusters = append(cfg.StaticResources.Clusters, clstr)
	}
	data, err := protojson.Marshal(cfg)
	require.Nil(t, err)
	file := filepath.Join(t.TempDir(), "envoy.json")
	require.Nil(t, os.WriteFile(file, data, 0600))

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binary, "--concurrency", "1", "--disable-hot-restart", "-l", "off", "-c", file)
	require.Nil(t, cmd.Start())
	t.Cleanup(func() {
		cancel()
		cmd.Wait()
	})

	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp", address.String(), time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}, 10*time.Second, 50*time.Millisecond)

	return address.String()
}

func TestHTTP2StalledTransfers(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/upload":
			<-ctx.Done()
		case "/download":
			io.Copy(w, tstZeroReader{})
		default:
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil || n != r.ContentLength {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			io.WriteString(w, "ok")
		}
	}))
	upstream.Config.Protocols = &http.Protocols{}
	upstream.Config.Protocols.SetHTTP1(true)
	upstream.Config.Protocols.SetUnencryptedHTTP2(true)
	upstream.Start()
	t.Cleanup(upstream.Close)
	t.Cleanup(cancel)

	svc := newIngressService("http", "default")
	svcHTTP2 := newIngressService("http2", "default")
	svcHTTP2.Spec.Config = &corev1.Service_Spec_Config{}
	require.Nil(t, pbutils.UnmarshalJSON([]byte(`{"http":{"listenHTTP2":true}}`), svcHTTP2.Spec.Config))
	address := runTstEnvoy(t, []*corev1.Service{svc, svcHTTP2}, upstream.Listener.Addr().(*net.TCPAddr).Port)

	newClient := func(dials *atomic.Int64) *http.Client {
		transport := &http.Transport{
			Protocols: &http.Protocols{},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, network, address)
			},
		}
		transport.Protocols.SetUnencryptedHTTP2(true)
		return &http.Client{Transport: transport}
	}
	do := func(ctx context.Context, c *http.Client, host, path string, size int64) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+host+path, io.LimitReader(tstZeroReader{}, size))
		if err != nil {
			return nil, err
		}
		req.ContentLength = size
		return c.Do(req)
	}
	check := func(t *testing.T, c *http.Client, host string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		res, err := do(ctx, c, host, "/", 512*1024)
		require.Nil(t, err, "%+v", err)
		defer res.Body.Close()
		assert.Equal(t, http.StatusOK, res.StatusCode)
		body, err := io.ReadAll(res.Body)
		require.Nil(t, err, "%+v", err)
		assert.Equal(t, "ok", string(body))
	}

	t.Run("Upload", func(t *testing.T) {
		var dials atomic.Int64
		c := newClient(&dials)
		check(t, c, "http.example.com")
		for range 4 {
			go func() {
				res, err := do(ctx, c, "http.example.com", "/upload", 16*1024*1024)
				if err == nil {
					res.Body.Close()
				}
			}()
		}
		time.Sleep(time.Second)
		check(t, c, "http.example.com")
		assert.Equal(t, int64(1), dials.Load())
	})

	t.Run("Download", func(t *testing.T) {
		var dials atomic.Int64
		for range 4 {
			res, err := do(ctx, newClient(&dials), "http2.example.com", "/download", 0)
			require.Nil(t, err)
			require.Equal(t, http.StatusOK, res.StatusCode)
			t.Cleanup(func() { res.Body.Close() })
		}
		time.Sleep(2 * time.Second)
		check(t, newClient(&dials), "http2.example.com")
	})
}

func TestUpstreamRetries(t *testing.T) {
	var mu sync.Mutex
	handled := make(map[string]int)

	upstream := &http.Server{
		Protocols: &http.Protocols{},
		HTTP2:     &http.HTTP2Config{MaxConcurrentStreams: 100},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			handled[string(body)]++
			mu.Unlock()
			switch r.URL.Path {
			case "/unavailable":
				w.WriteHeader(http.StatusServiceUnavailable)
			case "/abort":
				panic(http.ErrAbortHandler)
			default:
				time.Sleep(20 * time.Millisecond)
			}
		}),
	}
	upstream.Protocols.SetHTTP1(true)
	upstream.Protocols.SetUnencryptedHTTP2(true)
	t.Cleanup(func() { upstream.Close() })

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.Nil(t, err)
	upstreamAddr := lis.Addr().(*net.TCPAddr)
	require.Nil(t, lis.Close())

	svc := newIngressService("http", "default")
	svcHTTP2 := newIngressService("http2", "default")
	svcHTTP2.Spec.Config = &corev1.Service_Spec_Config{}
	require.Nil(t, pbutils.UnmarshalJSON([]byte(`{"http":{"listenHTTP2":true}}`), svcHTTP2.Spec.Config))
	address := runTstEnvoy(t, []*corev1.Service{svc, svcHTTP2}, upstreamAddr.Port)

	newClient := func(isHTTP2 bool) *http.Client {
		transport := &http.Transport{
			Protocols: &http.Protocols{},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, address)
			},
		}
		transport.Protocols.SetHTTP1(!isHTTP2)
		transport.Protocols.SetUnencryptedHTTP2(isHTTP2)
		return &http.Client{Transport: transport, Timeout: 10 * time.Second}
	}
	do := func(c *http.Client, host, path string, body io.Reader) (int, error) {
		res, err := c.Post("http://"+host+path, "text/plain", body)
		if err != nil {
			return 0, err
		}
		defer res.Body.Close()
		return res.StatusCode, nil
	}
	getHandled := func(body string) int {
		mu.Lock()
		defer mu.Unlock()
		return handled[body]
	}
	hosts := []string{"http.example.com", "http2.example.com"}

	for _, host := range hosts {
		for _, isHTTP2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("LargeBody/%s/HTTP2/%t", host, isHTTP2), func(t *testing.T) {
				code, err := do(newClient(isHTTP2), host, "/", io.LimitReader(tstZeroReader{}, 1024*1024))
				require.Nil(t, err, "%+v", err)
				assert.Equal(t, http.StatusServiceUnavailable, code)
			})
		}
	}

	send := func(t *testing.T, name string, n int, wait func()) {
		t.Helper()
		var wg sync.WaitGroup
		for _, host := range hosts {
			c := newClient(true)
			for i := range n {
				wg.Go(func() {
					code, err := do(c, host, "/", strings.NewReader(fmt.Sprintf("%s-%s-%d", name, host, i)))
					assert.Nil(t, err, "%+v", err)
					assert.Equal(t, http.StatusOK, code)
				})
			}
		}
		wait()
		wg.Wait()
		for _, host := range hosts {
			for i := range n {
				assert.Equal(t, 1, getHandled(fmt.Sprintf("%s-%s-%d", name, host, i)))
			}
		}
	}

	t.Run("Restart", func(t *testing.T) {
		send(t, "restart", 10, func() {
			time.Sleep(20 * time.Millisecond)
			lis, err := net.Listen("tcp", upstreamAddr.String())
			require.Nil(t, err)
			go upstream.Serve(lis)
		})
	})

	t.Run("RefusedStreams", func(t *testing.T) {
		send(t, "refused", 400, func() {})
	})

	for _, host := range hosts {
		for _, path := range []string{"/unavailable", "/abort"} {
			t.Run("Once/"+host+path, func(t *testing.T) {
				body := host + path
				code, err := do(newClient(true), host, path, strings.NewReader(body))
				require.Nil(t, err, "%+v", err)
				assert.GreaterOrEqual(t, code, http.StatusInternalServerError)
				assert.Equal(t, 1, getHandled(body))
			})
		}
	}
}
