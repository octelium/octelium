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
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	gzipcompr "github.com/envoyproxy/go-control-plane/envoy/extensions/compression/gzip/compressor/v3"
	compressv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/compressor/v3"
	routerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	envoyhcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	types "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cache "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func TestGetListeners(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usr := tests.GenUser(nil)

	doCreateSvc := func() *corev1.Service {
		svc := tests.GenService("default")
		svc.Spec.IsPublic = true
		svc.Spec.Mode = corev1.Service_Spec_HTTP
		svc, err = adminSrv.CreateService(ctx, svc)
		assert.Nil(t, err, "%+v", err)
		ret, err := fakeC.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
		assert.Nil(t, err)
		return ret
	}

	usr, err = adminSrv.CreateUser(ctx, usr)
	assert.Nil(t, err)

	cc, err := adminSrv.GetClusterConfig(ctx, &corev1.GetClusterConfigRequest{})
	assert.Nil(t, err)

	_, err = GetListeners(ctx, &GetListenersReq{
		Domain:        "example.com",
		ClusterConfig: cc,
	})
	assert.Nil(t, err)
	_, err = GetListeners(ctx, &GetListenersReq{
		Domain:        "example.com",
		ClusterConfig: cc,
	})
	assert.Nil(t, err)

	var svcList []*corev1.Service
	for i := 0; i < 100; i++ {
		svcList = append(svcList, doCreateSvc())
	}

	_, err = GetListeners(ctx, &GetListenersReq{
		Domain:        "example.com",
		ClusterConfig: cc,
		ServiceList:   svcList,
	})
	assert.Nil(t, err)
	_, err = GetListeners(ctx, &GetListenersReq{
		Domain:        "example.com",
		ClusterConfig: cc,
		ServiceList:   svcList,
	})
	assert.Nil(t, err)

	doCreateCrt := func(name string) *corev1.Secret {
		ca, err := utils_cert.GenerateCARoot()
		crtPEM, err := ca.GetCertPEM()
		assert.Nil(t, err)
		crtPrivatePEM, err := ca.GetPrivateKeyPEM()
		assert.Nil(t, err)

		crt := &corev1.Secret{
			Metadata: &metav1.Metadata{
				Name: name,
			},
			Spec:   &corev1.Secret_Spec{},
			Status: &corev1.Secret_Status{},
		}

		ucorev1.ToSecret(crt).SetCertificate(crtPEM, crtPrivatePEM)

		ret, err := fakeC.OcteliumC.CoreC().CreateSecret(ctx, crt)
		assert.Nil(t, err)
		return ret
	}

	cc.Spec.Ingress = &corev1.ClusterConfig_Spec_Ingress{
		UseForwardedForHeader: true,
		XffNumTrustedHops:     1,
	}

	_, err = GetListeners(ctx, &GetListenersReq{
		Domain:        "example.com",
		ClusterConfig: cc,
		ServiceList:   svcList,
	})
	assert.Nil(t, err)
	listeners, err := GetListeners(ctx, &GetListenersReq{
		Domain:        "example.com",
		ClusterConfig: cc,
		ServiceList:   svcList,
		CertList: []*corev1.Secret{
			doCreateCrt("cluster"),
		},
	})

	for _, lis := range listeners {
		zap.L().Debug("Listener", zap.Any("lis", pbutils.MustConvertToMap(lis)))
	}
	assert.Nil(t, err)
}

func TestEnvoyResourceValidation(t *testing.T) {
	binary := os.Getenv("OCTELIUM_TEST_ENVOY_PATH")
	if binary == "" {
		var err error
		binary, err = exec.LookPath("envoy")
		if err != nil {
			t.Skip("Envoy is not installed")
		}
	}
	crt := newIngressCertificate(t, "cluster")
	var services []*corev1.Service
	for _, mode := range []corev1.Service_Spec_Mode{
		corev1.Service_Spec_HTTP, corev1.Service_Spec_GRPC, corev1.Service_Spec_WEB,
		corev1.Service_Spec_MCP, corev1.Service_Spec_LLM,
	} {
		svc := newIngressService(strings.ToLower(mode.String()), "default")
		svc.Spec.Mode = mode
		svc.Spec.IsTLS = true
		services = append(services, svc)
	}
	services = append(services, newAPIServerService("default.octelium-api", "/octelium.api.main.user, /octelium.api.main.core"))
	for _, frontProxy := range []bool{false, true} {
		for _, empty := range []bool{false, true} {
			t.Run(fmt.Sprintf("FrontProxy/%t/Empty/%t", frontProxy, empty), func(t *testing.T) {
				list := services
				if empty {
					list = nil
				}
				req := &GetListenersReq{
					Domain: "example.com", ClusterConfig: &corev1.ClusterConfig{Spec: &corev1.ClusterConfig_Spec{}},
					ServiceList: list, CertList: []*corev1.Secret{crt}, HasFrontProxy: frontProxy,
				}
				listeners, err := GetListeners(t.Context(), req)
				require.Nil(t, err)
				clusters, err := GetClusters("example.com", list)
				require.Nil(t, err)
				xdsClstr, err := getCluster(xdsCluster, true, "127.0.0.1", 8080, false, "")
				require.Nil(t, err)
				clusters = append(clusters, xdsClstr)
				routes, err := GetRoutes(t.Context(), req)
				require.Nil(t, err)
				secrets, err := GetSecrets(req)
				require.Nil(t, err)
				for _, inline := range []bool{false, true} {
					cfg := &bootstrapv3.Bootstrap{
						Node:            &core.Node{Id: "octelium-ingress", Cluster: "octelium"},
						StaticResources: &bootstrapv3.Bootstrap_StaticResources{},
					}
					for _, item := range listeners {
						listener := proto.Clone(item).(*listenerv3.Listener)
						if inline && listener.Name == "main-listener" {
							setInlineResources(t, listener, routes[0].(*routev3.RouteConfiguration))
						}
						cfg.StaticResources.Listeners = append(cfg.StaticResources.Listeners, listener)
					}
					for _, item := range clusters {
						cfg.StaticResources.Clusters = append(cfg.StaticResources.Clusters, item.(*clusterv3.Cluster))
					}
					for _, item := range secrets {
						cfg.StaticResources.Secrets = append(cfg.StaticResources.Secrets, item.(*tlsv3.Secret))
					}
					data, err := protojson.Marshal(cfg)
					require.Nil(t, err)
					file := filepath.Join(t.TempDir(), "envoy.json")
					require.Nil(t, os.WriteFile(file, data, 0600))
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					output, err := exec.CommandContext(ctx, binary, "--mode", "validate", "--disable-hot-restart", "-l", "warning", "-c", file).CombinedOutput()
					assert.Nil(t, err, "%s", output)
					assert.NotContains(t, strings.ToLower(string(output)), "deprecated", "%s", output)
				}
			})
		}
	}
}

func setInlineResources(t *testing.T, listener *listenerv3.Listener, routeConfig *routev3.RouteConfiguration) {
	t.Helper()
	chain := listener.FilterChains[0]
	var hcm envoyhcm.HttpConnectionManager
	require.Nil(t, chain.Filters[0].GetTypedConfig().UnmarshalTo(&hcm))
	hcm.RouteSpecifier = &envoyhcm.HttpConnectionManager_RouteConfig{RouteConfig: routeConfig}
	require.Nil(t, chain.Filters[0].GetTypedConfig().MarshalFrom(&hcm))
	if chain.TransportSocket == nil {
		return
	}
	var tlsContext tlsv3.DownstreamTlsContext
	require.Nil(t, chain.TransportSocket.GetTypedConfig().UnmarshalTo(&tlsContext))
	for _, secret := range tlsContext.CommonTlsContext.TlsCertificateSdsSecretConfigs {
		secret.SdsConfig = nil
	}
	require.Nil(t, chain.TransportSocket.GetTypedConfig().MarshalFrom(&tlsContext))
}

func newIngressCertificate(t *testing.T, name string) *corev1.Secret {
	t.Helper()
	ca, err := utils_cert.GenerateSelfSignedCert("example.com", []string{"example.com", "*.example.com"}, time.Hour)
	require.Nil(t, err)
	chain, err := ca.GetCertPEM()
	require.Nil(t, err)
	key, err := ca.GetPrivateKeyPEM()
	require.Nil(t, err)
	ret := &corev1.Secret{Metadata: &metav1.Metadata{Name: name}}
	ucorev1.ToSecret(ret).SetCertificate(chain, key)
	return ret
}

func TestGetListenersModes(t *testing.T) {
	crt := newIngressCertificate(t, "cluster")
	for _, frontProxy := range []bool{false, true} {
		t.Run(fmt.Sprint(frontProxy), func(t *testing.T) {
			rscs, err := GetListeners(t.Context(), &GetListenersReq{
				Domain: "example.com", HasFrontProxy: frontProxy,
				ClusterConfig: &corev1.ClusterConfig{Spec: &corev1.ClusterConfig_Spec{}},
				CertList:      []*corev1.Secret{crt},
				ServiceList:   []*corev1.Service{newIngressService("app", "default")},
			})
			require.Nil(t, err)
			require.Len(t, rscs, 2)
			main := rscs[0].(*listenerv3.Listener)
			assert.Nil(t, main.ValidateAll())
			assert.Equal(t, "main-listener", main.Name)
			assert.Equal(t, "0.0.0.0", main.Address.GetSocketAddress().Address)
			assert.Equal(t, uint32(8080), main.Address.GetSocketAddress().GetPortValue())
			require.Len(t, main.ListenerFilters, 1)
			_, err = main.ListenerFilters[0].GetTypedConfig().UnmarshalNew()
			assert.Nil(t, err)
			require.Len(t, main.FilterChains, 1)
			chain := main.FilterChains[0]
			assert.Equal(t, int64(5), chain.TransportSocketConnectTimeout.Seconds)
			require.Len(t, chain.Filters, 1)
			var hcm envoyhcm.HttpConnectionManager
			require.Nil(t, chain.Filters[0].GetTypedConfig().UnmarshalTo(&hcm))
			assert.Nil(t, hcm.GetRouteConfig())
			assert.Equal(t, routeConfigNameMain, hcm.GetRds().GetRouteConfigName())
			assert.True(t, proto.Equal(getXDSConfigSource(), hcm.GetRds().GetConfigSource()))
			if frontProxy {
				assert.Equal(t, "envoy.filters.listener.http_inspector", main.ListenerFilters[0].Name)
				assert.Empty(t, chain.FilterChainMatch.ServerNames)
				assert.Nil(t, chain.TransportSocket)
			} else {
				assert.Equal(t, "envoy.filters.listener.tls_inspector", main.ListenerFilters[0].Name)
				assert.Equal(t, []string{"example.com", "*.example.com"}, chain.FilterChainMatch.ServerNames)
				assert.NotNil(t, chain.TransportSocket)
			}
			health := rscs[1].(*listenerv3.Listener)
			assert.Nil(t, health.ValidateAll())
			assert.Equal(t, "healthcheck-listener", health.Name)
			assert.Equal(t, uint32(11012), health.Address.GetSocketAddress().GetPortValue())
			assert.Empty(t, health.ListenerFilters)
			assert.Nil(t, health.FilterChains[0].TransportSocket)
		})
	}
}

func TestGetListenerCertificates(t *testing.T) {
	valid := newIngressCertificate(t, "valid")
	second := newIngressCertificate(t, "second")
	for _, tc := range []struct {
		name string
		list []*corev1.Secret
		want []*corev1.Secret
	}{
		{"Empty", nil, nil},
		{"MissingData", []*corev1.Secret{{Metadata: &metav1.Metadata{Name: "missing"}}}, nil},
		{"MalformedChain", []*corev1.Secret{{Metadata: &metav1.Metadata{Name: "invalid"}, Spec: &corev1.Secret_Spec{Data: &corev1.Secret_Spec_Data{Type: &corev1.Secret_Spec_Data_Value{Value: "not a certificate"}}}, Data: valid.Data}}, nil},
		{"MalformedKey", []*corev1.Secret{{Metadata: &metav1.Metadata{Name: "invalid"}, Spec: valid.Spec, Data: &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: "not a key"}}}}, nil},
		{"Valid", []*corev1.Secret{valid}, []*corev1.Secret{valid}},
		{"Mixed", []*corev1.Secret{{Metadata: &metav1.Metadata{Name: "missing"}}, valid, second}, []*corev1.Secret{valid, second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secrets, err := GetSecrets(&GetListenersReq{CertList: tc.list})
			require.Nil(t, err)
			require.Len(t, secrets, len(tc.want))
			for i, crt := range tc.want {
				secret := secrets[i].(*tlsv3.Secret)
				assert.Nil(t, secret.ValidateAll())
				assert.Equal(t, crt.Metadata.Name, secret.Name)
				chain, key, err := ucorev1.ToSecret(crt).GetCertificateChainAndKey()
				require.Nil(t, err)
				assert.Equal(t, chain, secret.GetTlsCertificate().CertificateChain.GetInlineBytes())
				assert.Equal(t, key, secret.GetTlsCertificate().PrivateKey.GetInlineBytes())
			}
			secrets, err = GetSecrets(&GetListenersReq{CertList: tc.list, HasFrontProxy: true})
			require.Nil(t, err)
			assert.Empty(t, secrets)
			ts, err := getListenerTransportSocket(tc.list, []string{"h2", "http/1.1"})
			require.Nil(t, err)
			if len(tc.want) == 0 {
				assert.Nil(t, ts)
				return
			}
			require.NotNil(t, ts)
			assert.Equal(t, "envoy.transport_sockets.tls", ts.Name)
			var cfg tlsv3.DownstreamTlsContext
			require.Nil(t, ts.GetTypedConfig().UnmarshalTo(&cfg))
			assert.Nil(t, cfg.ValidateAll())
			assert.Equal(t, []string{"h2", "http/1.1"}, cfg.CommonTlsContext.AlpnProtocols)
			assert.Equal(t, tlsv3.TlsParameters_TLSv1_2, cfg.CommonTlsContext.TlsParams.TlsMinimumProtocolVersion)
			assert.Equal(t, tlsv3.TlsParameters_TLSv1_3, cfg.CommonTlsContext.TlsParams.TlsMaximumProtocolVersion)
			assert.Len(t, cfg.CommonTlsContext.TlsParams.CipherSuites, 6)
			assert.Empty(t, cfg.CommonTlsContext.TlsCertificates)
			require.Len(t, cfg.CommonTlsContext.TlsCertificateSdsSecretConfigs, len(tc.want))
			for i, crt := range tc.want {
				assert.Equal(t, crt.Metadata.Name, cfg.CommonTlsContext.TlsCertificateSdsSecretConfigs[i].Name)
				assert.True(t, proto.Equal(getXDSConfigSource(), cfg.CommonTlsContext.TlsCertificateSdsSecretConfigs[i].SdsConfig))
			}
		})
	}
}

func TestGetHttpConnManagerSettings(t *testing.T) {
	for _, hops := range []int32{-1, 0, 1, 11} {
		t.Run(fmt.Sprint(hops), func(t *testing.T) {
			cc := &corev1.ClusterConfig{Spec: &corev1.ClusterConfig_Spec{}}
			if hops != -1 {
				cc.Spec.Ingress = &corev1.ClusterConfig_Spec_Ingress{XffNumTrustedHops: hops}
			}
			filter, err := getHttpConnManagerFilterMain(t.Context(), &GetListenersReq{
				Domain: "example.com", ClusterConfig: cc,
			})
			require.Nil(t, err)
			var cfg envoyhcm.HttpConnectionManager
			require.Nil(t, filter.GetTypedConfig().UnmarshalTo(&cfg))
			assert.Nil(t, cfg.ValidateAll())
			assert.Equal(t, envoyhcm.HttpConnectionManager_AUTO, cfg.CodecType)
			assert.Equal(t, "octelium", cfg.ServerName)
			assert.True(t, cfg.GetStripAnyHostPort())
			assert.True(t, cfg.UseRemoteAddress.GetValue())
			if hops > 0 && hops < 12 {
				assert.Equal(t, uint32(hops), cfg.XffNumTrustedHops)
			} else {
				assert.Zero(t, cfg.XffNumTrustedHops)
			}
			assert.Equal(t, uint32(32), cfg.MaxRequestHeadersKb.GetValue())
			assert.Equal(t, int64(3600), cfg.StreamIdleTimeout.Seconds)
			require.NotNil(t, cfg.RequestTimeout)
			assert.Zero(t, cfg.RequestTimeout.Seconds)
			assert.Equal(t, int64(5), cfg.RequestHeadersTimeout.Seconds)
			assert.Equal(t, int64(30), cfg.Http2ProtocolOptions.ConnectionKeepalive.Interval.Seconds)
			assert.Equal(t, int64(10), cfg.Http2ProtocolOptions.ConnectionKeepalive.Timeout.Seconds)
			assert.Equal(t, uint32(2*1024*1024), cfg.Http2ProtocolOptions.InitialStreamWindowSize.GetValue())
			assert.Equal(t, uint32(16*1024*1024), cfg.Http2ProtocolOptions.InitialConnectionWindowSize.GetValue())
			require.Len(t, cfg.UpgradeConfigs, 1)
			assert.Equal(t, "websocket", cfg.UpgradeConfigs[0].UpgradeType)
			require.Len(t, cfg.LocalReplyConfig.GetMappers(), 1)
			mapper := cfg.LocalReplyConfig.Mappers[0]
			comparison := mapper.Filter.GetStatusCodeFilter().GetComparison()
			assert.Equal(t, accesslogv3.ComparisonFilter_EQ, comparison.GetOp())
			assert.Equal(t, uint32(http.StatusInsufficientStorage), comparison.GetValue().GetDefaultValue())
			assert.Equal(t, uint32(http.StatusServiceUnavailable), mapper.StatusCode.GetValue())
		})
	}
}

func TestGetHttpFiltersMainConfiguration(t *testing.T) {
	filters, err := getHttpFiltersMain()
	require.Nil(t, err)
	require.Len(t, filters, 4)
	assert.Equal(t, []string{"envoy.filters.http.compressor", "envoy.filters.http.cors", "envoy.filters.http.grpc_web", "envoy.filters.http.router"},
		[]string{filters[0].Name, filters[1].Name, filters[2].Name, filters[3].Name})
	for _, filter := range filters {
		assert.Nil(t, filter.ValidateAll())
		_, err := filter.GetTypedConfig().UnmarshalNew()
		assert.Nil(t, err)
	}
	var compressor compressv3.Compressor
	require.Nil(t, filters[0].GetTypedConfig().UnmarshalTo(&compressor))
	assert.Nil(t, compressor.ValidateAll())
	assert.Empty(t, compressor.ContentType)
	assert.Nil(t, compressor.RequestDirectionConfig)
	response := compressor.ResponseDirectionConfig
	require.NotNil(t, response)
	assert.True(t, response.DisableOnEtagHeader)
	assert.True(t, response.RemoveAcceptEncodingHeader)
	assert.Equal(t, uint32(1024), response.CommonConfig.MinContentLength.GetValue())
	assert.Empty(t, response.CommonConfig.ContentType)
	var contentTypes []string
	for _, matcher := range response.CommonConfig.ContentTypeMatcher {
		assert.True(t, matcher.IgnoreCase)
		contentTypes = append(contentTypes, matcher.GetExact())
	}
	assert.Equal(t, []string{"application/xml", "application/xhtml+xml", "application/javascript", "application/x-javascript", "text/javascript", "text/html", "text/css", "text/plain", "text/xml"}, contentTypes)
	var gzip gzipcompr.Gzip
	require.Nil(t, compressor.CompressorLibrary.TypedConfig.UnmarshalTo(&gzip))
	assert.Nil(t, gzip.ValidateAll())
	assert.Equal(t, uint32(5), gzip.MemoryLevel.GetValue())
	assert.Equal(t, gzipcompr.Gzip_BEST_SPEED, gzip.CompressionLevel)
	var router routerv3.Router
	require.Nil(t, filters[3].GetTypedConfig().UnmarshalTo(&router))
	assert.True(t, router.SuppressEnvoyHeaders)
}

func TestGetListenersOverload(t *testing.T) {
	for _, frontProxy := range []bool{false, true} {
		t.Run(fmt.Sprintf("FrontProxy/%t", frontProxy), func(t *testing.T) {
			listeners, err := GetListeners(t.Context(), &GetListenersReq{
				Domain:        "example.com",
				ClusterConfig: &corev1.ClusterConfig{Spec: &corev1.ClusterConfig_Spec{}},
				CertList:      []*corev1.Secret{newIngressCertificate(t, "cluster")},
				HasFrontProxy: frontProxy,
			})
			require.Nil(t, err)
			require.Len(t, listeners, 2)

			main := listeners[0].(*listenerv3.Listener)
			assert.Equal(t, "main-listener", main.Name)
			assert.Equal(t, uint32(256*1024), main.PerConnectionBufferLimitBytes.GetValue())
			assert.False(t, main.BypassOverloadManager)
			assert.False(t, main.IgnoreGlobalConnLimit)

			healthCheck := listeners[1].(*listenerv3.Listener)
			assert.Equal(t, "healthcheck-listener", healthCheck.Name)
			assert.True(t, healthCheck.BypassOverloadManager,
				"an overloaded Envoy must not fail its liveness probe")
			assert.True(t, healthCheck.IgnoreGlobalConnLimit,
				"an Envoy at its connection limit must not fail its liveness probe")
		})
	}
}

func TestGetHealthCheckConfiguration(t *testing.T) {
	listener, err := getListenerHealthCheck()
	require.Nil(t, err)
	require.Len(t, listener.FilterChains, 1)
	chain := listener.FilterChains[0]
	assert.Equal(t, int64(3), chain.TransportSocketConnectTimeout.Seconds)
	require.Len(t, chain.Filters, 1)
	var cfg envoyhcm.HttpConnectionManager
	require.Nil(t, chain.Filters[0].GetTypedConfig().UnmarshalTo(&cfg))
	assert.Nil(t, cfg.ValidateAll())
	assert.Equal(t, "octelium", cfg.ServerName)
	assert.Equal(t, int64(30), cfg.StreamIdleTimeout.Seconds)
	assert.Equal(t, int64(5), cfg.RequestTimeout.Seconds)
	assert.Equal(t, int64(3), cfg.RequestHeadersTimeout.Seconds)
	require.Len(t, cfg.HttpFilters, 1)
	assert.Equal(t, "envoy.filters.http.router", cfg.HttpFilters[0].Name)
	require.Len(t, cfg.GetRouteConfig().VirtualHosts, 1)
	vh := cfg.GetRouteConfig().VirtualHosts[0]
	assert.Equal(t, []string{"*"}, vh.Domains)
	require.Len(t, vh.Routes, 1)
	assert.Equal(t, "/ready", vh.Routes[0].Match.GetPath())
	assert.Equal(t, "127.0.0.1", vh.Routes[0].GetRoute().GetHostRewriteLiteral())
	assert.Equal(t, healthCheckCluster, vh.Routes[0].GetRoute().GetCluster())
	assert.Nil(t, vh.RetryPolicy)
	assert.Nil(t, vh.Routes[0].GetRoute().RetryPolicy)
}

func TestGetXDSConfigSource(t *testing.T) {
	cfg := getXDSConfigSource()
	assert.Nil(t, cfg.ValidateAll())
	assert.Equal(t, core.ApiVersion_V3, cfg.ResourceApiVersion)
	require.NotNil(t, cfg.InitialFetchTimeout,
		"without an explicit value, Envoy activates a listener without its routes and certificates after 15 seconds")
	assert.Zero(t, cfg.InitialFetchTimeout.AsDuration())
	source := cfg.GetApiConfigSource()
	require.NotNil(t, source)
	assert.Equal(t, core.ApiConfigSource_GRPC, source.ApiType)
	assert.Equal(t, core.ApiVersion_V3, source.TransportApiVersion)
	require.Len(t, source.GrpcServices, 1)
	assert.Equal(t, "xds_cluster", source.GrpcServices[0].GetEnvoyGrpc().ClusterName)
}

func TestGetListenersStability(t *testing.T) {
	newReq := func(frontProxy bool) *GetListenersReq {
		return &GetListenersReq{
			Domain: "example.com", HasFrontProxy: frontProxy,
			ClusterConfig: &corev1.ClusterConfig{Spec: &corev1.ClusterConfig_Spec{}},
			CertList:      []*corev1.Secret{newIngressCertificate(t, "cluster"), newIngressCertificate(t, "second")},
			ServiceList: []*corev1.Service{
				newAPIServerService("default.octelium-api", "/octelium.api.main.user, /octelium.api.main.core"),
				newIngressService("app", "default"), newIngressService("web", "team"),
			},
		}
	}
	marshal := func(rscs []types.Resource) string {
		var ret []byte
		for _, rsc := range rscs {
			data, err := proto.MarshalOptions{Deterministic: true}.Marshal(rsc)
			require.Nil(t, err)
			ret = append(ret, data...)
		}
		return string(ret)
	}
	build := func(r *GetListenersReq) (string, string, string) {
		listeners, err := GetListeners(t.Context(), r)
		require.Nil(t, err)
		routes, err := GetRoutes(t.Context(), r)
		require.Nil(t, err)
		secrets, err := GetSecrets(r)
		require.Nil(t, err)
		snap, err := cache.NewSnapshot("1", map[string][]types.Resource{
			resource.ListenerType: listeners, resource.RouteType: routes, resource.SecretType: secrets,
		})
		require.Nil(t, err)
		assert.Nil(t, snap.Consistent())
		return marshal(listeners), marshal(routes), marshal(secrets)
	}
	for _, frontProxy := range []bool{false, true} {
		for _, tc := range []struct {
			name      string
			fn        func(r *GetListenersReq)
			listeners bool
			routes    bool
			secrets   bool
		}{
			{"Unchanged", func(r *GetListenersReq) {}, false, false, false},
			{"ServiceAdded", func(r *GetListenersReq) {
				r.ServiceList = append(r.ServiceList, newIngressService("new", "default"))
			}, false, true, false},
			{"ServiceRemoved", func(r *GetListenersReq) { r.ServiceList = r.ServiceList[:2] }, false, true, false},
			{"ServiceRenamed", func(r *GetListenersReq) { r.ServiceList[1] = newIngressService("renamed", "default") }, false, true, false},
			{"ServicesReordered", func(r *GetListenersReq) { slices.Reverse(r.ServiceList) }, false, true, false},
			{"ServicesEmpty", func(r *GetListenersReq) { r.ServiceList = nil }, false, true, false},
			{"APIServerPaths", func(r *GetListenersReq) {
				r.ServiceList[0].Metadata.SystemLabels["apiserver-path"] = "/octelium.api.main.user"
			}, false, true, false},
			{"PortalAdded", func(r *GetListenersReq) {
				svc := newIngressService("portal", "default")
				svc.Metadata.IsSystem = true
				svc.Status.ManagedService = &corev1.Service_Status_ManagedService{HasSubdomain: true}
				r.ServiceList = append(r.ServiceList, svc)
			}, false, true, false},
			{"CertificateRenewed", func(r *GetListenersReq) { r.CertList[0] = newIngressCertificate(t, "cluster") }, false, false, !frontProxy},
			{"CertificateAdded", func(r *GetListenersReq) {
				r.CertList = append(r.CertList, newIngressCertificate(t, "third"))
			}, !frontProxy, false, !frontProxy},
			{"CertificateRemoved", func(r *GetListenersReq) { r.CertList = r.CertList[:1] }, !frontProxy, false, !frontProxy},
			{"IngressConfig", func(r *GetListenersReq) {
				r.ClusterConfig.Spec.Ingress = &corev1.ClusterConfig_Spec_Ingress{XffNumTrustedHops: 1}
			}, true, false, false},
		} {
			t.Run(fmt.Sprintf("FrontProxy/%t/%s", frontProxy, tc.name), func(t *testing.T) {
				req := newReq(frontProxy)
				listeners, routes, secrets := build(req)
				tc.fn(req)
				newListeners, newRoutes, newSecrets := build(req)
				assert.Equal(t, tc.listeners, listeners != newListeners,
					"an unexpected listener change makes Envoy drain and then cut every open connection")
				assert.Equal(t, tc.routes, routes != newRoutes)
				assert.Equal(t, tc.secrets, secrets != newSecrets)
			})
		}
	}
}
