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

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	grpcweb "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/grpc_web/v3"
	routerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	envoyhcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	types "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	wellknown "github.com/envoyproxy/go-control-plane/pkg/wellknown"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	gzipcompr "github.com/envoyproxy/go-control-plane/envoy/extensions/compression/gzip/compressor/v3"
	compressv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/compressor/v3"

	corsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/cors/v3"
	http_inspector "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/http_inspector/v3"
	tls_inspector "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/vutils"
)

const (
	connectionBufferLimitBytes = 256 * 1024
	http2StreamWindowSize      = 2 * 1024 * 1024
	http2ConnectionWindowSize  = 16 * 1024 * 1024
)

type GetListenersReq struct {
	Domain        string
	ClusterConfig *corev1.ClusterConfig
	ServiceList   []*corev1.Service
	CertList      []*corev1.Secret
	HasFrontProxy bool
}

func GetListeners(ctx context.Context, r *GetListenersReq) ([]types.Resource, error) {
	ret := []types.Resource{}

	mainListener, err := getListener(ctx, r)
	if err != nil {
		return nil, err
	}

	ret = append(ret, mainListener)

	healthCheckListener, err := getListenerHealthCheck()
	if err != nil {
		return nil, err
	}

	ret = append(ret, healthCheckListener)

	return ret, nil
}

func getListener(ctx context.Context, r *GetListenersReq) (*listenerv3.Listener, error) {

	ret := &listenerv3.Listener{
		Name: "main-listener",
		PerConnectionBufferLimitBytes: &wrapperspb.UInt32Value{
			Value: connectionBufferLimitBytes,
		},
	}

	if !r.HasFrontProxy {
		tlsInspectorFilter, err := getTLSInspector()
		if err != nil {
			return nil, err
		}

		ret.ListenerFilters = append(ret.ListenerFilters, tlsInspectorFilter)
	} else {
		httpInspectorFilter, err := getHTTPInspector()
		if err != nil {
			return nil, err
		}

		ret.ListenerFilters = append(ret.ListenerFilters, httpInspectorFilter)
	}

	ret.Address = &core.Address{Address: &core.Address_SocketAddress{
		SocketAddress: &core.SocketAddress{
			Address:  "0.0.0.0",
			Protocol: core.SocketAddress_TCP,
			PortSpecifier: &core.SocketAddress_PortValue{
				PortValue: 8080,
			},
		},
	}}

	filterChain, err := getFilterChainsMain(ctx, r)
	if err != nil {
		return nil, err
	}
	ret.FilterChains = append(ret.FilterChains, filterChain)

	return ret, nil
}

func getTLSInspector() (*listenerv3.ListenerFilter, error) {
	filter := &tls_inspector.TlsInspector{}

	toPB, err := toAny(filter)
	if err != nil {
		return nil, err
	}

	return &listenerv3.ListenerFilter{
		Name: "envoy.filters.listener.tls_inspector",
		ConfigType: &listenerv3.ListenerFilter_TypedConfig{
			TypedConfig: toPB,
		},
	}, nil
}

func getHTTPInspector() (*listenerv3.ListenerFilter, error) {
	filter := &http_inspector.HttpInspector{}

	toPB, err := toAny(filter)
	if err != nil {
		return nil, err
	}

	return &listenerv3.ListenerFilter{
		Name: "envoy.filters.listener.http_inspector",
		ConfigType: &listenerv3.ListenerFilter_TypedConfig{
			TypedConfig: toPB,
		},
	}, nil
}

func getFilterChainsMain(ctx context.Context, r *GetListenersReq) (*listenerv3.FilterChain, error) {

	domain := r.Domain

	ret := &listenerv3.FilterChain{
		FilterChainMatch: &listenerv3.FilterChainMatch{
			ServerNames: func() []string {
				if !r.HasFrontProxy {
					return []string{domain, fmt.Sprintf("*.%s", domain)}
				}

				return nil
			}(),
		},

		TransportSocketConnectTimeout: &durationpb.Duration{
			Seconds: 5,
		},
	}

	if !r.HasFrontProxy {
		ts, err := getListenerTransportSocket(r.CertList, []string{"h2", "http/1.1"})
		if err != nil {
			return nil, err
		}
		ret.TransportSocket = ts
	}

	httpConnMan, err := getHttpConnManagerFilterMain(ctx, r)
	if err != nil {
		return nil, err
	}
	ret.Filters = append(ret.Filters, httpConnMan)

	return ret, nil

}

func getListenerTransportSocket(crtList []*corev1.Secret, alpnProtocols []string) (*core.TransportSocket, error) {

	tlsContext := &tlsv3.DownstreamTlsContext{
		RequireSni: &wrapperspb.BoolValue{
			Value: true,
		},

		CommonTlsContext: &tlsv3.CommonTlsContext{
			AlpnProtocols: alpnProtocols,
			TlsParams: &tlsv3.TlsParameters{
				TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_2,
				TlsMaximumProtocolVersion: tlsv3.TlsParameters_TLSv1_3,
				CipherSuites: []string{
					"ECDHE-ECDSA-AES128-GCM-SHA256",
					"ECDHE-ECDSA-CHACHA20-POLY1305",
					"ECDHE-RSA-AES128-GCM-SHA256",
					"ECDHE-RSA-CHACHA20-POLY1305",
					"ECDHE-ECDSA-AES256-GCM-SHA384",
					"ECDHE-RSA-AES256-GCM-SHA384",
				},
			},
		},
	}

	for _, crt := range crtList {
		if !vutils.IsCertReady(crt) {
			continue
		}

		tlsContext.CommonTlsContext.TlsCertificateSdsSecretConfigs = append(
			tlsContext.CommonTlsContext.TlsCertificateSdsSecretConfigs,
			&tlsv3.SdsSecretConfig{
				Name:      crt.Metadata.Name,
				SdsConfig: getXDSConfigSource(),
			})
	}

	if len(tlsContext.CommonTlsContext.TlsCertificateSdsSecretConfigs) == 0 {
		return nil, nil
	}

	toPB, err := toAny(tlsContext)
	if err != nil {
		return nil, err
	}

	return &core.TransportSocket{
		Name: "envoy.transport_sockets.tls",
		ConfigType: &core.TransportSocket_TypedConfig{
			TypedConfig: toPB,
		},
	}, nil
}

func getHttpConnManagerFilterMain(_ context.Context, r *GetListenersReq) (*listenerv3.Filter, error) {

	cc := r.ClusterConfig

	filter := &envoyhcm.HttpConnectionManager{
		CodecType:  envoyhcm.HttpConnectionManager_AUTO,
		StatPrefix: "hcm-main",
		ServerName: "octelium",
		StripPortMode: &envoyhcm.HttpConnectionManager_StripAnyHostPort{
			StripAnyHostPort: true,
		},
		RouteSpecifier: &envoyhcm.HttpConnectionManager_Rds{
			Rds: &envoyhcm.Rds{
				ConfigSource:    getXDSConfigSource(),
				RouteConfigName: routeConfigNameMain,
			},
		},
		MaxRequestHeadersKb: &wrapperspb.UInt32Value{Value: 32},

		StreamIdleTimeout: &durationpb.Duration{
			Seconds: 3600,
		},

		RequestTimeout: &durationpb.Duration{
			Seconds: 0,
			Nanos:   0,
		},

		RequestHeadersTimeout: &durationpb.Duration{
			Seconds: 5,
			Nanos:   0,
		},

		UseRemoteAddress: &wrapperspb.BoolValue{
			Value: true,
		},
		XffNumTrustedHops: func() uint32 {
			if cc.Spec.Ingress != nil &&
				cc.Spec.Ingress.XffNumTrustedHops > 0 &&
				cc.Spec.Ingress.XffNumTrustedHops < 12 {
				return uint32(cc.Spec.Ingress.XffNumTrustedHops)
			}
			return 0
		}(),

		Http2ProtocolOptions: &core.Http2ProtocolOptions{
			ConnectionKeepalive: &core.KeepaliveSettings{
				Interval: &durationpb.Duration{
					Seconds: 30,
				},
				Timeout: &durationpb.Duration{
					Seconds: 10,
				},
			},
			InitialStreamWindowSize: &wrapperspb.UInt32Value{
				Value: http2StreamWindowSize,
			},
			InitialConnectionWindowSize: &wrapperspb.UInt32Value{
				Value: http2ConnectionWindowSize,
			},
		},

		LocalReplyConfig: getLocalReplyConfig(),
	}

	filter.UpgradeConfigs = []*envoyhcm.HttpConnectionManager_UpgradeConfig{
		{
			UpgradeType: "websocket",
		},
	}

	httpFilters, err := getHttpFiltersMain()
	if err != nil {
		return nil, err
	}

	filter.HttpFilters = httpFilters

	pbFilter, err := toAny(filter)
	if err != nil {
		return nil, err
	}

	return &listenerv3.Filter{
		Name: wellknown.HTTPConnectionManager,
		ConfigType: &listenerv3.Filter_TypedConfig{
			TypedConfig: pbFilter,
		},
	}, nil
}

func getHttpFiltersMain() ([]*envoyhcm.HttpFilter, error) {
	filters := []*envoyhcm.HttpFilter{}

	/*
		{
			zstdFilter := &zstdcompr.Zstd{}

			zstdPbFilter, err := toAny(zstdFilter)
			if err != nil {
				return nil, err
			}

			compressorFilter := &compressv3.Compressor{
				CompressorLibrary: &core.TypedExtensionConfig{
					Name:        "zstd-compressor",
					TypedConfig: zstdPbFilter,
				},
			}

			pbFilter, err := toAny(compressorFilter)
			if err != nil {
				return nil, err
			}

			filters = append(filters, &envoyhcm.HttpFilter{
				Name: "envoy.filters.http.compressor",
				ConfigType: &envoyhcm.HttpFilter_TypedConfig{
					TypedConfig: pbFilter,
				},
			})
		}

		{
			brotliFilter := &brotlicompr.Brotli{}

			brotliPbFilter, err := toAny(brotliFilter)
			if err != nil {
				return nil, err
			}

			compressorFilter := &compressv3.Compressor{
				CompressorLibrary: &core.TypedExtensionConfig{
					Name:        "brotli-compressor",
					TypedConfig: brotliPbFilter,
				},
			}

			pbFilter, err := toAny(compressorFilter)
			if err != nil {
				return nil, err
			}

			filters = append(filters, &envoyhcm.HttpFilter{
				Name: "envoy.filters.http.compressor",
				ConfigType: &envoyhcm.HttpFilter_TypedConfig{
					TypedConfig: pbFilter,
				},
			})
		}
	*/

	{
		gzipFilter := &gzipcompr.Gzip{
			MemoryLevel: &wrapperspb.UInt32Value{
				Value: 5,
			},
			CompressionLevel:    gzipcompr.Gzip_BEST_SPEED,
			CompressionStrategy: gzipcompr.Gzip_DEFAULT_STRATEGY,
		}

		gzippbFilter, err := toAny(gzipFilter)
		if err != nil {
			return nil, err
		}

		compressorFilter := &compressv3.Compressor{
			CompressorLibrary: &core.TypedExtensionConfig{
				Name:        "gzip-compressor",
				TypedConfig: gzippbFilter,
			},
			ResponseDirectionConfig: &compressv3.Compressor_ResponseDirectionConfig{
				CommonConfig: &compressv3.Compressor_CommonDirectionConfig{
					MinContentLength: &wrapperspb.UInt32Value{
						Value: 1024,
					},
					ContentTypeMatcher: func() []*matcherv3.StringMatcher {
						var ret []*matcherv3.StringMatcher
						for _, contentType := range []string{
							"application/xml", "application/xhtml+xml",
							"application/javascript", "application/x-javascript", "text/javascript",
							"text/html", "text/css", "text/plain", "text/xml",
						} {
							ret = append(ret, &matcherv3.StringMatcher{
								MatchPattern: &matcherv3.StringMatcher_Exact{Exact: contentType},
								IgnoreCase:   true,
							})
						}
						return ret
					}(),
				},

				DisableOnEtagHeader:        true,
				RemoveAcceptEncodingHeader: true,
			},
		}

		pbFilter, err := toAny(compressorFilter)
		if err != nil {
			return nil, err
		}

		filters = append(filters, &envoyhcm.HttpFilter{
			Name: "envoy.filters.http.compressor",
			ConfigType: &envoyhcm.HttpFilter_TypedConfig{
				TypedConfig: pbFilter,
			},
		})
	}
	{
		filter := &corsv3.Cors{}
		pbFilter, err := toAny(filter)
		if err != nil {
			return nil, err
		}
		filters = append(filters, &envoyhcm.HttpFilter{
			Name: "envoy.filters.http.cors",
			ConfigType: &envoyhcm.HttpFilter_TypedConfig{
				TypedConfig: pbFilter,
			},
		})
	}

	{
		filter := &grpcweb.GrpcWeb{}
		pbFilter, err := toAny(filter)
		if err != nil {
			return nil, err
		}
		filters = append(filters, &envoyhcm.HttpFilter{
			Name: "envoy.filters.http.grpc_web",
			ConfigType: &envoyhcm.HttpFilter_TypedConfig{
				TypedConfig: pbFilter,
			},
		})
	}

	{
		// Router filter must be last filter
		routerFilter := &routerv3.Router{
			SuppressEnvoyHeaders: true,
		}
		pbFilter, err := toAny(routerFilter)
		if err != nil {
			return nil, err
		}
		filters = append(filters, &envoyhcm.HttpFilter{
			Name: "envoy.filters.http.router",
			ConfigType: &envoyhcm.HttpFilter_TypedConfig{

				TypedConfig: pbFilter,
			},
		})
	}

	return filters, nil
}

func getLocalReplyConfig() *envoyhcm.LocalReplyConfig {
	return &envoyhcm.LocalReplyConfig{
		Mappers: []*envoyhcm.ResponseMapper{
			{
				Filter: &accesslogv3.AccessLogFilter{
					FilterSpecifier: &accesslogv3.AccessLogFilter_StatusCodeFilter{
						StatusCodeFilter: &accesslogv3.StatusCodeFilter{
							Comparison: &accesslogv3.ComparisonFilter{
								Op: accesslogv3.ComparisonFilter_EQ,
								Value: &core.RuntimeUInt32{
									DefaultValue: http.StatusInsufficientStorage,
									RuntimeKey:   "octelium.retry_request_body_limit_status",
								},
							},
						},
					},
				},
				StatusCode: &wrapperspb.UInt32Value{
					Value: http.StatusServiceUnavailable,
				},
			},
		},
	}
}
