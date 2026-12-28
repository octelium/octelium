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

package httpg

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	envoycore "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocsvc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	envoytypes "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/octelium/octelium/apis/cluster/cvigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcachev1"
	"github.com/octelium/octelium/apis/rsc/rratelimitv1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/cache"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/direct"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/extproc"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/jsonchema"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/lua"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/path"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/ratelimit"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type tstPluginClient struct {
	octeliumc.ClientInterface
	rateLimitC *tstRateLimitClient
	cacheC     *tstCacheClient
}

func (c *tstPluginClient) RateLimitC() rratelimitv1.MainServiceClient {
	return c.rateLimitC
}

func (c *tstPluginClient) CacheC() rcachev1.MainServiceClient {
	return c.cacheC
}

type tstRateLimitClient struct {
	rratelimitv1.MainServiceClient
	isAllowed bool
	err       error
}

func (c *tstRateLimitClient) CheckSlidingWindow(ctx context.Context,
	req *rratelimitv1.CheckSlidingWindowRequest,
	opts ...grpc.CallOption) (*rratelimitv1.CheckSlidingWindowResponse, error) {
	if c.err != nil {
		return nil, c.err
	}

	return &rratelimitv1.CheckSlidingWindowResponse{IsAllowed: c.isAllowed}, nil
}

type tstCacheClient struct {
	rcachev1.MainServiceClient
	entry *cvigilv1.CacheHTTP
	err   error
}

func (c *tstCacheClient) GetCache(ctx context.Context, req *rcachev1.GetCacheRequest,
	opts ...grpc.CallOption) (*rcachev1.GetCacheResponse, error) {
	switch {
	case c.err != nil:
		return nil, c.err
	case c.entry == nil:
		return nil, status.Error(codes.NotFound, "")
	}

	data, err := pbutils.Marshal(c.entry)
	if err != nil {
		return nil, err
	}

	return &rcachev1.GetCacheResponse{Data: data}, nil
}

func (c *tstCacheClient) SetCache(ctx context.Context, req *rcachev1.SetCacheRequest,
	opts ...grpc.CallOption) (*rcachev1.SetCacheResponse, error) {
	return &rcachev1.SetCacheResponse{}, nil
}

type tstExtProcServer struct {
	process func(req *extprocsvc.ProcessingRequest) *extprocsvc.ProcessingResponse
}

func (s *tstExtProcServer) Process(srv extprocsvc.ExternalProcessor_ProcessServer) error {
	for {
		req, err := srv.Recv()
		if err != nil {
			return nil
		}

		resp := s.process(req)
		if resp == nil {
			return status.Error(codes.Internal, "")
		}

		if err := srv.Send(resp); err != nil {
			return err
		}
	}
}

func newTstExtProc(t *testing.T,
	process func(req *extprocsvc.ProcessingRequest) *extprocsvc.ProcessingResponse) *corev1.Service_Spec_Config_HTTP_Plugin {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.Nil(t, err)

	srv := grpc.NewServer()
	extprocsvc.RegisterExternalProcessorServer(srv, &tstExtProcServer{process: process})
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)

	return &corev1.Service_Spec_Config_HTTP_Plugin{
		Type: &corev1.Service_Spec_Config_HTTP_Plugin_ExtProc_{
			ExtProc: &corev1.Service_Spec_Config_HTTP_Plugin_ExtProc{
				Type: &corev1.Service_Spec_Config_HTTP_Plugin_ExtProc_Address{
					Address: lis.Addr().String(),
				},
				ProcessingMode: &corev1.Service_Spec_Config_HTTP_Plugin_ExtProc_ProcessingMode{
					RequestHeaderMode:  corev1.Service_Spec_Config_HTTP_Plugin_ExtProc_ProcessingMode_SEND,
					ResponseHeaderMode: corev1.Service_Spec_Config_HTTP_Plugin_ExtProc_ProcessingMode_SEND,
				},
			},
		},
	}
}

func getTstExtProcHeaders(req *extprocsvc.ProcessingRequest,
	common *extprocsvc.CommonResponse) *extprocsvc.ProcessingResponse {
	resp := &extprocsvc.HeadersResponse{Response: common}
	if req.GetResponseHeaders() != nil {
		return &extprocsvc.ProcessingResponse{
			Response: &extprocsvc.ProcessingResponse_ResponseHeaders{ResponseHeaders: resp},
		}
	}

	return &extprocsvc.ProcessingResponse{
		Response: &extprocsvc.ProcessingResponse_RequestHeaders{RequestHeaders: resp},
	}
}

func getTstExtProcImmediate(statusCode envoytypes.StatusCode) *extprocsvc.ProcessingResponse {
	return &extprocsvc.ProcessingResponse{
		Response: &extprocsvc.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extprocsvc.ImmediateResponse{
				Status: &envoytypes.HttpStatus{Code: statusCode},
			},
		},
	}
}

func TestPluginResults(t *testing.T) {
	ctx := t.Context()
	postAuth := corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH

	celEngine, err := celengine.New(ctx, &celengine.Opts{})
	require.Nil(t, err)

	newLua := func(script string) *corev1.Service_Spec_Config_HTTP_Plugin {
		return &corev1.Service_Spec_Config_HTTP_Plugin{
			Type: &corev1.Service_Spec_Config_HTTP_Plugin_Lua_{
				Lua: &corev1.Service_Spec_Config_HTTP_Plugin_Lua{
					Type: &corev1.Service_Spec_Config_HTTP_Plugin_Lua_Inline{Inline: script},
				},
			},
		}
	}
	newDirect := func(statusCode int32) *corev1.Service_Spec_Config_HTTP_Plugin {
		return &corev1.Service_Spec_Config_HTTP_Plugin{
			Type: &corev1.Service_Spec_Config_HTTP_Plugin_Direct_{
				Direct: &corev1.Service_Spec_Config_HTTP_Plugin_Direct{StatusCode: statusCode},
			},
		}
	}
	newJSONSchema := func(schema string) *corev1.Service_Spec_Config_HTTP_Plugin {
		return &corev1.Service_Spec_Config_HTTP_Plugin{
			Type: &corev1.Service_Spec_Config_HTTP_Plugin_JsonSchema{
				JsonSchema: &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema{
					Type: &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema_Inline{Inline: schema},
				},
			},
		}
	}
	newRateLimit := func() *corev1.Service_Spec_Config_HTTP_Plugin {
		return &corev1.Service_Spec_Config_HTTP_Plugin{
			Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_{
				RateLimit: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit{
					Limit:  1,
					Window: &metav1.Duration{Type: &metav1.Duration_Seconds{Seconds: 1}},
				},
			},
		}
	}
	newCache := func() *corev1.Service_Spec_Config_HTTP_Plugin {
		return &corev1.Service_Spec_Config_HTTP_Plugin{
			Type: &corev1.Service_Spec_Config_HTTP_Plugin_Cache_{
				Cache: &corev1.Service_Spec_Config_HTTP_Plugin_Cache{},
			},
		}
	}

	objectSchema := `{"type":"object","required":["id"]}`

	for _, tc := range []struct {
		name       string
		plugin     *corev1.Service_Spec_Config_HTTP_Plugin
		nextPlugin *corev1.Service_Spec_Config_HTTP_Plugin
		method     string
		body       string
		rateLimitC *tstRateLimitClient
		cacheC     *tstCacheClient
		statusCode int
		results    []string
	}{
		{
			name: "Disabled",
			plugin: func() *corev1.Service_Spec_Config_HTTP_Plugin {
				ret := newDirect(200)
				ret.IsDisabled = true
				return ret
			}(),
			statusCode: 200,
		},
		{
			name: "ConditionNotMatched",
			plugin: func() *corev1.Service_Spec_Config_HTTP_Plugin {
				ret := newDirect(200)
				ret.Condition = &corev1.Condition{Type: &corev1.Condition_Match{Match: "false"}}
				return ret
			}(),
			statusCode: 200,
		},
		{
			name: "ConditionError",
			plugin: func() *corev1.Service_Spec_Config_HTTP_Plugin {
				ret := newDirect(200)
				ret.Condition = &corev1.Condition{Type: &corev1.Condition_Match{Match: "1 / 0 == 1"}}
				return ret
			}(),
			statusCode: 500,
			results:    []string{"DIRECT/REQUEST/ERROR_DENIED"},
		},
		{name: "Direct", plugin: newDirect(204), statusCode: 204, results: []string{"DIRECT/REQUEST/RESPONDED"}},
		{name: "DirectDenied", plugin: newDirect(403), statusCode: 403, results: []string{"DIRECT/REQUEST/DENIED"}},
		{
			name: "Path",
			plugin: &corev1.Service_Spec_Config_HTTP_Plugin{
				Type: &corev1.Service_Spec_Config_HTTP_Plugin_Path_{
					Path: &corev1.Service_Spec_Config_HTTP_Plugin_Path{AddPrefix: "/prefix"},
				},
			},
			statusCode: 200,
			results:    []string{"PATH/REQUEST/MODIFIED"},
		},
		{
			name: "JSONSchema", plugin: newJSONSchema(objectSchema), body: `{"id":"1"}`,
			statusCode: 200, results: []string{"JSON_SCHEMA/REQUEST/PASSED"},
		},
		{
			name: "JSONSchemaDenied", plugin: newJSONSchema(objectSchema), body: `{"name":"1"}`,
			statusCode: 400, results: []string{"JSON_SCHEMA/REQUEST/DENIED"},
		},
		{
			name: "JSONSchemaInvalid", plugin: newJSONSchema(`{`), body: `{"id":"1"}`,
			statusCode: 500, results: []string{"JSON_SCHEMA/REQUEST/ERROR_DENIED"},
		},
		{
			name: "RateLimit", plugin: newRateLimit(), rateLimitC: &tstRateLimitClient{isAllowed: true},
			statusCode: 200, results: []string{"RATE_LIMIT/REQUEST/PASSED"},
		},
		{
			name: "RateLimitDenied", plugin: newRateLimit(), rateLimitC: &tstRateLimitClient{},
			statusCode: 429, results: []string{"RATE_LIMIT/REQUEST/DENIED"},
		},
		{
			name: "RateLimitError", plugin: newRateLimit(),
			rateLimitC: &tstRateLimitClient{err: status.Error(codes.Unavailable, "")},
			statusCode: 200, results: []string{"RATE_LIMIT/REQUEST/ERROR_ALLOWED"},
		},
		{
			name: "CacheHit", plugin: newCache(), method: http.MethodGet,
			cacheC:     &tstCacheClient{entry: &cvigilv1.CacheHTTP{Code: 203}},
			statusCode: 203, results: []string{"CACHE/REQUEST/RESPONDED"},
		},
		{
			name: "CacheMiss", plugin: newCache(), method: http.MethodGet, cacheC: &tstCacheClient{},
			statusCode: 200, results: []string{"CACHE/REQUEST/PASSED"},
		},
		{
			name: "CacheBypass", plugin: newCache(), method: http.MethodPost, cacheC: &tstCacheClient{},
			statusCode: 200, results: []string{"CACHE/REQUEST/PASSED"},
		},
		{
			name: "CacheError", plugin: newCache(), method: http.MethodGet,
			cacheC:     &tstCacheClient{err: status.Error(codes.Unavailable, "")},
			statusCode: 200, results: []string{"CACHE/REQUEST/ERROR_ALLOWED"},
		},
		{
			name: "Lua",
			plugin: newLua(`
function onRequest(ctx)
end
function onResponse(ctx)
end`),
			statusCode: 200,
			results:    []string{"LUA/REQUEST/PASSED", "LUA/RESPONSE/PASSED"},
		},
		{
			name: "LuaOnRequest", plugin: newLua("function onRequest(ctx)\nend"),
			statusCode: 200, results: []string{"LUA/REQUEST/PASSED"},
		},
		{
			name: "LuaOnResponse", plugin: newLua("function onResponse(ctx)\nend"),
			statusCode: 200, results: []string{"LUA/RESPONSE/PASSED"},
		},
		{
			name: "LuaModified",
			plugin: newLua(`
function onRequest(ctx)
  octelium.req.setRequestHeader("X-Custom", "1")
end
function onResponse(ctx)
  octelium.req.setResponseBody("2")
end`),
			statusCode: 200,
			results:    []string{"LUA/REQUEST/MODIFIED", "LUA/RESPONSE/MODIFIED"},
		},
		{
			name: "LuaModifiedOnRequest",
			plugin: newLua(`
function onRequest(ctx)
  octelium.req.setPath("/custom")
end
function onResponse(ctx)
end`),
			statusCode: 200,
			results:    []string{"LUA/REQUEST/MODIFIED", "LUA/RESPONSE/PASSED"},
		},
		{
			name: "LuaExit", plugin: newLua("function onRequest(ctx)\n  octelium.req.exit(202)\nend"),
			statusCode: 202, results: []string{"LUA/REQUEST/RESPONDED"},
		},
		{
			name: "LuaExitDenied", plugin: newLua("function onRequest(ctx)\n  octelium.req.exit(401)\nend"),
			statusCode: 401, results: []string{"LUA/REQUEST/DENIED"},
		},
		{
			name: "LuaCompileError", plugin: newLua("function onRequest("),
			statusCode: 500, results: []string{"LUA/REQUEST/ERROR_DENIED"},
		},
		{
			name: "LuaRequestError", plugin: newLua("function onRequest(ctx)\n  error('1')\nend"),
			statusCode: 500, results: []string{"LUA/REQUEST/ERROR_DENIED"},
		},
		{
			name: "LuaResponseError", plugin: newLua("function onResponse(ctx)\n  error('1')\nend"),
			statusCode: 500, results: []string{"LUA/RESPONSE/ERROR_DENIED"},
		},
		{
			name: "ExtProc",
			plugin: newTstExtProc(t, func(req *extprocsvc.ProcessingRequest) *extprocsvc.ProcessingResponse {
				return getTstExtProcHeaders(req, nil)
			}),
			statusCode: 200,
			results:    []string{"EXT_PROC/REQUEST/PASSED", "EXT_PROC/RESPONSE/PASSED"},
		},
		{
			name: "ExtProcModified",
			plugin: newTstExtProc(t, func(req *extprocsvc.ProcessingRequest) *extprocsvc.ProcessingResponse {
				return getTstExtProcHeaders(req, &extprocsvc.CommonResponse{
					HeaderMutation: &extprocsvc.HeaderMutation{
						SetHeaders: []*envoycore.HeaderValueOption{{
							Header: &envoycore.HeaderValue{Key: "X-Custom", Value: "1"},
						}},
					},
				})
			}),
			statusCode: 200,
			results:    []string{"EXT_PROC/REQUEST/MODIFIED", "EXT_PROC/RESPONSE/MODIFIED"},
		},
		{
			name: "ExtProcResponded",
			plugin: newTstExtProc(t, func(req *extprocsvc.ProcessingRequest) *extprocsvc.ProcessingResponse {
				return getTstExtProcImmediate(envoytypes.StatusCode_Accepted)
			}),
			statusCode: 202,
			results:    []string{"EXT_PROC/REQUEST/RESPONDED"},
		},
		{
			name: "ExtProcDenied",
			plugin: newTstExtProc(t, func(req *extprocsvc.ProcessingRequest) *extprocsvc.ProcessingResponse {
				if req.GetRequestHeaders() != nil {
					return getTstExtProcHeaders(req, nil)
				}
				return getTstExtProcImmediate(envoytypes.StatusCode_Forbidden)
			}),
			statusCode: 403,
			results:    []string{"EXT_PROC/REQUEST/PASSED", "EXT_PROC/RESPONSE/DENIED"},
		},
		{
			name: "ExtProcNextDenied",
			plugin: newTstExtProc(t, func(req *extprocsvc.ProcessingRequest) *extprocsvc.ProcessingResponse {
				return getTstExtProcHeaders(req, &extprocsvc.CommonResponse{
					HeaderMutation: &extprocsvc.HeaderMutation{RemoveHeaders: []string{"X-Custom"}},
				})
			}),
			nextPlugin: newTstExtProc(t, func(req *extprocsvc.ProcessingRequest) *extprocsvc.ProcessingResponse {
				if req.GetRequestHeaders() != nil {
					return getTstExtProcHeaders(req, nil)
				}
				return getTstExtProcImmediate(envoytypes.StatusCode_Forbidden)
			}),
			statusCode: 403,
			results: []string{
				"EXT_PROC/REQUEST/MODIFIED", "EXT_PROC/REQUEST/PASSED",
				"EXT_PROC/RESPONSE/MODIFIED", "EXT_PROC/RESPONSE/DENIED",
			},
		},
		{
			name: "ExtProcError",
			plugin: newTstExtProc(t, func(req *extprocsvc.ProcessingRequest) *extprocsvc.ProcessingResponse {
				return nil
			}),
			statusCode: 502,
			results:    []string{"EXT_PROC/REQUEST/ERROR_DENIED"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metricsReader := metricstest.New(t)
			svc := &corev1.Service{
				Metadata: &metav1.Metadata{Name: "svc.default"},
				Spec:     &corev1.Service_Spec{Mode: corev1.Service_Spec_HTTP},
				Status: &corev1.Service_Status{
					NamespaceRef: &metav1.ObjectReference{Name: "default"},
				},
			}

			plugins := []*corev1.Service_Spec_Config_HTTP_Plugin{tc.plugin}
			if tc.nextPlugin != nil {
				plugins = append(plugins, tc.nextPlugin)
			}
			for _, plugin := range plugins {
				if plugin.Condition == nil {
					plugin.Condition = &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}}
				}
			}

			octeliumC := &tstPluginClient{rateLimitC: tc.rateLimitC, cacheC: tc.cacheC}

			var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte("body"))
			})
			for _, newFn := range []func(next http.Handler) (http.Handler, error){
				func(next http.Handler) (http.Handler, error) {
					return cache.New(ctx, next, celEngine, octeliumC, "uid", postAuth)
				},
				func(next http.Handler) (http.Handler, error) {
					return extproc.New(ctx, next, celEngine, postAuth)
				},
				func(next http.Handler) (http.Handler, error) {
					return lua.New(ctx, next, celEngine, postAuth)
				},
				func(next http.Handler) (http.Handler, error) {
					return jsonschema.New(ctx, next, celEngine, postAuth)
				},
				func(next http.Handler) (http.Handler, error) {
					return direct.New(ctx, next, celEngine, postAuth)
				},
				func(next http.Handler) (http.Handler, error) {
					return path.New(ctx, next, celEngine, postAuth)
				},
				func(next http.Handler) (http.Handler, error) {
					return ratelimit.New(ctx, next, celEngine, octeliumC, postAuth)
				},
			} {
				var err error
				handler, err = newFn(handler)
				require.Nil(t, err)
			}

			method := tc.method
			if method == "" {
				method = http.MethodPost
			}

			req := httptest.NewRequest(method, "http://localhost/", strings.NewReader(tc.body))
			req = req.WithContext(context.WithValue(ctx, middlewares.CtxRequestContext,
				&middlewares.RequestContext{
					CreatedAt: time.Now(),
					Service:   svc,
					ServiceConfig: &corev1.Service_Spec_Config{
						Type: &corev1.Service_Spec_Config_Http{
							Http: &corev1.Service_Spec_Config_HTTP{
								Plugins: plugins,
							},
						},
					},
					Body: []byte(tc.body),
					DownstreamInfo: &corev1.RequestContext{
						Session: &corev1.Session{Metadata: &metav1.Metadata{Uid: "session"}},
						User:    &corev1.User{Metadata: &metav1.Metadata{Uid: "user"}},
					},
					Metrics: metricutils.NewServiceMetrics(func() *corev1.Service { return svc }),
				}))

			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, req)
			_, err := io.ReadAll(rw.Result().Body)
			assert.Nil(t, err)
			assert.Equal(t, tc.statusCode, rw.Code)

			var results []string
			for _, point := range metricsReader.ListPoints(metrics.PluginResults.Definition) {
				typ, _ := point.Attributes.Value(metrics.AttrPluginType)
				leg, _ := point.Attributes.Value(metrics.AttrPluginLeg)
				result, _ := point.Attributes.Value(metrics.AttrPluginResult)
				assert.Equal(t, 1.0, point.Value)
				results = append(results, strings.Join([]string{
					typ.AsString(), leg.AsString(), result.AsString(),
				}, "/"))
			}
			assert.ElementsMatch(t, tc.results, results)
		})
	}
}
