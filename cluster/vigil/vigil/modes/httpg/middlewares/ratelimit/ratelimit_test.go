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

package ratelimit

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rratelimitv1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestMiddleware(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	celEngine, err := celengine.New(ctx, &celengine.Opts{})
	assert.Nil(t, err)

	mdlwr, err := New(ctx, next, celEngine, tst.C.OcteliumC, corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  tst.C.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	{
		req := httptest.NewRequest(http.MethodGet, "http://localhost/prefix/v1", nil)

		req = req.WithContext(context.WithValue(context.Background(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				CreatedAt: time.Now(),
			}))

		rw := httptest.NewRecorder()

		mdlwr.ServeHTTP(rw, req)

		assert.Equal(t, http.StatusOK, rw.Code)
	}

	{
		svcCfg := &corev1.Service_Spec_Config{
			Type: &corev1.Service_Spec_Config_Http{
				Http: &corev1.Service_Spec_Config_HTTP{
					Plugins: []*corev1.Service_Spec_Config_HTTP_Plugin{
						{
							Condition: &corev1.Condition{
								Type: &corev1.Condition_MatchAny{
									MatchAny: true,
								},
							},
							Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_{
								RateLimit: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit{

									Limit: 2,
									Window: &metav1.Duration{
										Type: &metav1.Duration_Seconds{
											Seconds: 3,
										},
									},
								},
							},
						},
					},
				},
			},
		}

		{
			// user-1
			usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, nil, nil,
				corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			assert.Nil(t, err)

			req := httptest.NewRequest(http.MethodGet, "http://localhost/prefix/v1", nil)
			req = req.WithContext(context.WithValue(context.Background(),
				middlewares.CtxRequestContext,
				&middlewares.RequestContext{
					CreatedAt:     time.Now(),
					ServiceConfig: svcCfg,
					DownstreamInfo: &corev1.RequestContext{
						Session: usrT.Session,
						User:    usrT.Usr,
					},
				}))

			{
				rw := httptest.NewRecorder()
				mdlwr.ServeHTTP(rw, req)
				assert.Equal(t, http.StatusOK, rw.Result().StatusCode)
			}

			{
				time.Sleep(1 * time.Millisecond)
				rw := httptest.NewRecorder()
				mdlwr.ServeHTTP(rw, req)
				assert.Equal(t, http.StatusOK, rw.Result().StatusCode)
			}

			{
				time.Sleep(1 * time.Millisecond)
				rw := httptest.NewRecorder()
				mdlwr.ServeHTTP(rw, req)
				assert.Equal(t, http.StatusTooManyRequests, rw.Result().StatusCode)
			}
		}

		{
			// user-2
			usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, nil, nil,
				corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			assert.Nil(t, err)

			req := httptest.NewRequest(http.MethodGet, "http://localhost/prefix/v1", nil)
			req = req.WithContext(context.WithValue(context.Background(),
				middlewares.CtxRequestContext,
				&middlewares.RequestContext{
					CreatedAt:     time.Now(),
					ServiceConfig: svcCfg,
					DownstreamInfo: &corev1.RequestContext{
						Session: usrT.Session,
						User:    usrT.Usr,
					},
				}))
			{
				rw := httptest.NewRecorder()
				mdlwr.ServeHTTP(rw, req)
				assert.Equal(t, http.StatusOK, rw.Result().StatusCode)
			}

			{
				time.Sleep(1 * time.Millisecond)
				rw := httptest.NewRecorder()
				mdlwr.ServeHTTP(rw, req)
				assert.Equal(t, http.StatusOK, rw.Result().StatusCode)
			}

			{
				time.Sleep(1 * time.Millisecond)
				rw := httptest.NewRecorder()
				mdlwr.ServeHTTP(rw, req)
				assert.Equal(t, http.StatusTooManyRequests, rw.Result().StatusCode)
			}
		}
	}

	{
		svcCfg := &corev1.Service_Spec_Config{
			Type: &corev1.Service_Spec_Config_Http{
				Http: &corev1.Service_Spec_Config_HTTP{
					Plugins: []*corev1.Service_Spec_Config_HTTP_Plugin{
						{
							Condition: &corev1.Condition{
								Type: &corev1.Condition_MatchAny{
									MatchAny: true,
								},
							},
							Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_{
								RateLimit: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit{

									Limit:      2,
									StatusCode: 407,
									Key: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key{
										Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key_Eval{
											Eval: `"some-global-key"`,
										},
									},
									Window: &metav1.Duration{
										Type: &metav1.Duration_Seconds{
											Seconds: 3,
										},
									},
								},
							},
						},
					},
				},
			},
		}

		{
			// user-1
			usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, nil, nil,
				corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			assert.Nil(t, err)

			req := httptest.NewRequest(http.MethodGet, "http://localhost/prefix/v1", nil)
			req = req.WithContext(context.WithValue(context.Background(),
				middlewares.CtxRequestContext,
				&middlewares.RequestContext{
					CreatedAt:     time.Now(),
					ServiceConfig: svcCfg,
					DownstreamInfo: &corev1.RequestContext{
						Session: usrT.Session,
						User:    usrT.Usr,
					},
				}))

			{
				rw := httptest.NewRecorder()
				mdlwr.ServeHTTP(rw, req)
				assert.Equal(t, http.StatusOK, rw.Result().StatusCode)
			}

			{
				time.Sleep(1 * time.Millisecond)
				rw := httptest.NewRecorder()
				mdlwr.ServeHTTP(rw, req)
				assert.Equal(t, http.StatusOK, rw.Result().StatusCode)
			}

			{
				time.Sleep(1 * time.Millisecond)
				rw := httptest.NewRecorder()
				mdlwr.ServeHTTP(rw, req)
				assert.Equal(t, 407, rw.Result().StatusCode)
			}
		}

		{
			// user-2
			usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, nil, nil,
				corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			assert.Nil(t, err)

			req := httptest.NewRequest(http.MethodGet, "http://localhost/prefix/v1", nil)
			req = req.WithContext(context.WithValue(context.Background(),
				middlewares.CtxRequestContext,
				&middlewares.RequestContext{
					CreatedAt:     time.Now(),
					ServiceConfig: svcCfg,
					DownstreamInfo: &corev1.RequestContext{
						Session: usrT.Session,
						User:    usrT.Usr,
					},
				}))

			{
				time.Sleep(1 * time.Millisecond)
				rw := httptest.NewRecorder()
				mdlwr.ServeHTTP(rw, req)
				assert.Equal(t, 407, rw.Result().StatusCode)
			}
		}

	}

}

type testRateLimitClient struct {
	rratelimitv1.MainServiceClient
	check func(context.Context, *rratelimitv1.CheckSlidingWindowRequest) (*rratelimitv1.CheckSlidingWindowResponse, error)
}

func (c *testRateLimitClient) CheckSlidingWindow(ctx context.Context,
	req *rratelimitv1.CheckSlidingWindowRequest, opts ...grpc.CallOption) (*rratelimitv1.CheckSlidingWindowResponse, error) {
	return c.check(ctx, req)
}

type testOcteliumClient struct {
	octeliumc.ClientInterface
	rateLimit *testRateLimitClient
}

func (c *testOcteliumClient) RateLimitC() rratelimitv1.MainServiceClient {
	return c.rateLimit
}

func newRateLimitTestPlugin() *corev1.Service_Spec_Config_HTTP_Plugin {
	return &corev1.Service_Spec_Config_HTTP_Plugin{
		Name:      "quota",
		Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}},
		Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_{
			RateLimit: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit{
				Limit:  1,
				Window: &metav1.Duration{Type: &metav1.Duration_Minutes{Minutes: 1}},
			},
		},
	}
}

func newRateLimitTestRequest(t *testing.T, user, session string,
	plugins ...*corev1.Service_Spec_Config_HTTP_Plugin) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	return req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext, &middlewares.RequestContext{
		DownstreamInfo: &corev1.RequestContext{
			User:    &corev1.User{Metadata: &metav1.Metadata{Uid: user}},
			Session: &corev1.Session{Metadata: &metav1.Metadata{Uid: session}},
		},
		ServiceConfig: &corev1.Service_Spec_Config{
			Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{Plugins: plugins}},
		},
	}))
}

func TestRateLimitPrincipalScopes(t *testing.T) {
	engine, err := celengine.New(t.Context(), nil)
	require.Nil(t, err)
	for _, tt := range []struct {
		name    string
		key     *corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key
		perUser bool
	}{
		{name: "DefaultSession"},
		{name: "ExplicitSession", key: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key{
			Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key_PerSession{PerSession: true},
		}},
		{name: "UserAcrossSessions", key: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key{
			Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key_PerUser{PerUser: true},
		}, perUser: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plugin := newRateLimitTestPlugin()
			plugin.GetRateLimit().Key = tt.key
			counts := map[string]int64{}
			var requests []*rratelimitv1.CheckSlidingWindowRequest
			client := &testOcteliumClient{rateLimit: &testRateLimitClient{
				check: func(ctx context.Context, req *rratelimitv1.CheckSlidingWindowRequest) (*rratelimitv1.CheckSlidingWindowResponse, error) {
					requests = append(requests, req)
					counts[string(req.Key)]++
					return &rratelimitv1.CheckSlidingWindowResponse{IsAllowed: counts[string(req.Key)] <= req.Limit}, nil
				},
			}}
			calls := 0
			h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.WriteHeader(http.StatusNoContent)
			}), engine, client, corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH)
			require.Nil(t, err)
			for i, principal := range []struct{ user, session string }{
				{user: "user-1", session: "session-1"},
				{user: "user-1", session: "session-2"},
				{user: "user-2", session: "session-3"},
				{user: "user-1", session: "session-1"},
			} {
				rw := httptest.NewRecorder()
				h.ServeHTTP(rw, newRateLimitTestRequest(t, principal.user, principal.session, plugin))
				want := http.StatusNoContent
				if i == 3 || (i == 1 && tt.perUser) {
					want = http.StatusTooManyRequests
				}
				assert.Equal(t, want, rw.Code, "%d", i)
			}
			require.Len(t, requests, 4)
			for _, req := range requests {
				assert.Len(t, req.Key, 32)
				assert.Equal(t, int64(1), req.Limit)
				assert.True(t, pbutils.IsEqual(plugin.GetRateLimit().Window, req.Window))
			}
			assert.Equal(t, requests[0].Key, requests[3].Key)
			assert.NotEqual(t, requests[0].Key, requests[2].Key)
			if tt.perUser {
				assert.Equal(t, requests[0].Key, requests[1].Key)
				assert.Equal(t, 2, calls)
			} else {
				assert.NotEqual(t, requests[0].Key, requests[1].Key)
				assert.Equal(t, 3, calls)
			}
		})
	}
}

func TestRateLimitDenialResponse(t *testing.T) {
	engine, err := celengine.New(t.Context(), nil)
	require.Nil(t, err)
	for _, code := range []int32{0, 199, http.StatusForbidden, 600} {
		t.Run(fmt.Sprintf("Status%d", code), func(t *testing.T) {
			for _, binary := range []bool{false, true} {
				t.Run(fmt.Sprintf("Binary%t", binary), func(t *testing.T) {
					plugin := newRateLimitTestPlugin()
					cfg := plugin.GetRateLimit()
					cfg.StatusCode = code
					cfg.Headers = []*corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_KeyValue{{Key: "Retry-After", Value: "60"}}
					body := []byte("quota exceeded")
					cfg.Body = &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Body{
						Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Body_Inline{Inline: string(body)},
					}
					if binary {
						body = []byte{0, 1, 2, 255}
						cfg.Body.Type = &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Body_InlineBytes{InlineBytes: body}
					}
					client := &testOcteliumClient{rateLimit: &testRateLimitClient{
						check: func(ctx context.Context, req *rratelimitv1.CheckSlidingWindowRequest) (*rratelimitv1.CheckSlidingWindowResponse, error) {
							return &rratelimitv1.CheckSlidingWindowResponse{IsAllowed: false}, nil
						},
					}}
					called := false
					h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						called = true
					}), engine, client, corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH)
					require.Nil(t, err)
					rw := httptest.NewRecorder()
					h.ServeHTTP(rw, newRateLimitTestRequest(t, "user", "session", plugin))
					want := http.StatusTooManyRequests
					if code == http.StatusForbidden {
						want = http.StatusForbidden
					}
					assert.Equal(t, want, rw.Code)
					assert.False(t, called)
					assert.Equal(t, body, rw.Body.Bytes())
					assert.Equal(t, "60", rw.Result().Header.Get("Retry-After"))
					assert.Equal(t, "octelium", rw.Result().Header.Get("Server"))
				})
			}
		})
	}
}

func TestGetKeyEval(t *testing.T) {
	ctx := context.Background()
	celEngine, err := celengine.New(ctx, nil)
	assert.Nil(t, err)
	m := &middleware{celEngine: celEngine}

	svc := &corev1.Service{
		Metadata: &metav1.Metadata{Name: "tst.default", Uid: "rl-svc-uid", ResourceVersion: "rl-svc-rv"},
	}
	usr := &corev1.User{
		Metadata: &metav1.Metadata{Name: "usr", Uid: "rl-usr-uid", ResourceVersion: "rl-usr-rv"},
	}
	sess := &corev1.Session{
		Metadata: &metav1.Metadata{Name: "sess", Uid: "rl-sess-uid", ResourceVersion: "rl-sess-rv"},
	}
	request := &corev1.RequestContext_Request{
		Type: &corev1.RequestContext_Request_Http{
			Http: &corev1.RequestContext_Request_HTTP{
				Path:    "/v1",
				Headers: map[string]string{"x-tenant": "tenant"},
			},
		},
	}

	authenticated := func() *middlewares.RequestContext {
		ret := &middlewares.RequestContext{
			DownstreamInfo: &corev1.RequestContext{Request: request, Service: svc, User: usr, Session: sess},
		}
		ret.SetReqCtxMap()
		return ret
	}
	preAuth := func() *middlewares.RequestContext {
		downstreamInfo := &corev1.RequestContext{Request: request, Service: svc}
		return &middlewares.RequestContext{
			DownstreamInfo: downstreamInfo,
			ReqCtxMap:      pbutils.MustConvertToMap(downstreamInfo),
		}
	}
	anonymous := func() *middlewares.RequestContext {
		return &middlewares.RequestContext{
			DownstreamInfo: &corev1.RequestContext{Request: request, Service: svc},
		}
	}
	noDownstreamInfo := func() *middlewares.RequestContext {
		return &middlewares.RequestContext{}
	}

	evalKey := func(eval string) *corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key {
		return &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key{
			Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key_Eval{
				Eval: eval,
			},
		}
	}

	for i, tc := range []struct {
		reqCtx func() *middlewares.RequestContext
		key    *corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key
		want   string
	}{
		{authenticated, nil, "rl-sess-uid"},
		{authenticated, evalKey(`ctx.user.metadata.name`), "usr"},
		{authenticated, evalKey(`ctx.request.http.headers["x-tenant"] + ":" + ctx.session.metadata.name`), "tenant:sess"},
		{authenticated, evalKey(`ctx.service.metadata.uid`), "rl-svc-uid"},
		{authenticated, evalKey(`"const"`), "const"},
		{authenticated, evalKey(`""`), "rl:rl-sess-uid"},
		{authenticated, evalKey(`ctx.missing.field`), "rl:rl-sess-uid"},
		{authenticated, evalKey(`1`), "rl:rl-sess-uid"},
		{authenticated, &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key{
			Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key_PerUser{PerUser: true},
		}, "rl-usr-uid"},
		{authenticated, &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key{
			Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key_PerSession{PerSession: true},
		}, "rl:rl-sess-uid"},
		{preAuth, evalKey(`ctx.request.http.headers["x-tenant"]`), "tenant"},
		{preAuth, evalKey(`ctx.user.metadata.name`), "rl:"},
		{anonymous, evalKey(`ctx.request.http.headers["x-tenant"] + ":" + ctx.service.metadata.name`), "tenant:tst.default"},
		{anonymous, evalKey(`ctx.session.metadata.uid`), "rl:"},
		{noDownstreamInfo, evalKey(`"const"`), "const"},
		{noDownstreamInfo, evalKey(`ctx.request.http.path`), "rl:"},
	} {
		reqCtx := tc.reqCtx()
		assert.Equal(t, tc.want, m.getKey(ctx, "rl", &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit{
			Key: tc.key,
		}, reqCtx), "%d", i)
		if tc.key.GetEval() == "" {
			assert.Nil(t, reqCtx.ReqCtxMap, "%d", i)
		}
	}
}
