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

package preauth

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/commonplugin"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestMiddleware(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  tst.C.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	})
	mdlwr, err := New(ctx, next, tst.C.OcteliumC, nil, "example.com")
	assert.Nil(t, err)

	{

		reqPath := fmt.Sprintf("/prefix/%s", utilrand.GetRandomStringCanonical(12))
		req := httptest.NewRequest(http.MethodGet, reqPath, bytes.NewBuffer(utilrand.GetRandomBytesMust(32)))

		req = req.WithContext(context.WithValue(context.Background(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				CreatedAt: time.Now(),
				Service: &corev1.Service{
					Metadata: &metav1.Metadata{
						Name: fmt.Sprintf("%s.default", utilrand.GetRandomStringCanonical(8)),
					},
					Spec: &corev1.Service_Spec{},
				},
			}))
		mdlwr.ServeHTTP(nil, req)

		reqCtx := middlewares.GetCtxRequestContext(req.Context())
		assert.Equal(t, reqPath, reqCtx.DownstreamRequest.Request.GetHttp().Path)
		assert.False(t, reqCtx.IsAuthorized)
		assert.False(t, reqCtx.IsAuthenticated)
		assert.Nil(t, reqCtx.Body)
	}

	{

		reqPath := fmt.Sprintf("/prefix/%s", utilrand.GetRandomStringCanonical(12))
		reqBody := utilrand.GetRandomBytesMust(32)
		req := httptest.NewRequest(http.MethodGet, reqPath, bytes.NewBuffer(reqBody))

		svc := &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: fmt.Sprintf("%s.default", utilrand.GetRandomStringCanonical(8)),
			},
			Spec: &corev1.Service_Spec{
				Config: &corev1.Service_Spec_Config{
					Type: &corev1.Service_Spec_Config_Http{
						Http: &corev1.Service_Spec_Config_HTTP{
							EnableRequestBuffering: true,
						},
					},
				},
			},
		}
		req = req.WithContext(context.WithValue(context.Background(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				CreatedAt: time.Now(),
				Service:   svc,
			}))
		mdlwr.ServeHTTP(nil, req)

		reqCtx := middlewares.GetCtxRequestContext(req.Context())
		assert.Equal(t, reqPath, reqCtx.DownstreamRequest.Request.GetHttp().Path)
		assert.Equal(t, reqBody, reqCtx.Body)
		assert.True(t, pbutils.IsEqual(svc.Spec.Config, reqCtx.ServiceConfig))
	}

	{

		reqPath := fmt.Sprintf("/prefix/%s", utilrand.GetRandomStringCanonical(12))
		req := httptest.NewRequest(http.MethodGet, reqPath, bytes.NewBuffer(utilrand.GetRandomBytesMust(32)))

		svc := &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: fmt.Sprintf("%s.default", utilrand.GetRandomStringCanonical(8)),
			},
			Spec: &corev1.Service_Spec{
				IsAnonymous: true,
			},
		}
		req = req.WithContext(context.WithValue(context.Background(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				CreatedAt: time.Now(),
				Service:   svc,
			}))
		mdlwr.ServeHTTP(nil, req)

		reqCtx := middlewares.GetCtxRequestContext(req.Context())
		assert.Equal(t, reqPath, reqCtx.DownstreamRequest.Request.GetHttp().Path)
		assert.True(t, pbutils.IsEqual(svc, reqCtx.DownstreamInfo.Service))
		assert.True(t, pbutils.IsEqual(svc, reqCtx.Service))
		assert.Nil(t, reqCtx.DownstreamInfo.Session)
		assert.Nil(t, reqCtx.DownstreamInfo.User)
		assert.Nil(t, reqCtx.DownstreamInfo.Device)
		// assert.True(t, reqCtx.IsAuthorized)
		assert.False(t, reqCtx.IsAuthenticated)
		assert.Nil(t, reqCtx.Body)
		assert.True(t, pbutils.IsEqual(svc.Spec.Config, reqCtx.ServiceConfig))
	}

	{

		reqPath := fmt.Sprintf("/prefix/%s", utilrand.GetRandomStringCanonical(12))

		usrT, err := tstuser.NewUser(tst.C.OcteliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		jsn, err := pbutils.MarshalJSON(usrT.Usr, false)
		assert.Nil(t, err)
		req := httptest.NewRequest(http.MethodGet, reqPath, bytes.NewBuffer(jsn))

		svc := &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: fmt.Sprintf("%s.default", utilrand.GetRandomStringCanonical(8)),
			},
			Spec: &corev1.Service_Spec{
				Config: &corev1.Service_Spec_Config{
					Type: &corev1.Service_Spec_Config_Http{
						Http: &corev1.Service_Spec_Config_HTTP{
							EnableRequestBuffering: true,
							Body: &corev1.Service_Spec_Config_HTTP_Body{
								Mode: corev1.Service_Spec_Config_HTTP_Body_JSON,
							},
						},
					},
				},
			},
		}
		req = req.WithContext(context.WithValue(context.Background(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				CreatedAt: time.Now(),
				Service:   svc,
			}))

		mdlwr.ServeHTTP(nil, req)
		reqCtx := middlewares.GetCtxRequestContext(req.Context())
		bodyUsr := &corev1.User{}
		err = pbutils.UnmarshalJSON(reqCtx.Body, bodyUsr)
		assert.Nil(t, err)
		assert.True(t, pbutils.IsEqual(bodyUsr, usrT.Usr))
		assert.Equal(t, reqCtx.BodyJSONMap, pbutils.MustConvertToMap(usrT.Usr))
	}

}

type tstBodyReader struct {
	reader io.Reader
	read   int
	closed bool
	err    error
}

func (r *tstBodyReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	n, err := r.reader.Read(p)
	r.read += n
	return n, err
}

func (r *tstBodyReader) Close() error {
	r.closed = true
	return nil
}

func TestBodySizeBoundaries(t *testing.T) {
	const limit = 1024
	for _, unknownLength := range []bool{false, true} {
		for _, size := range []int{0, limit - 1, limit, limit + 1, 64 * limit} {
			t.Run(fmt.Sprintf("unknown-%t-size-%d", unknownLength, size), func(t *testing.T) {
				body := &tstBodyReader{reader: strings.NewReader(strings.Repeat("a", size))}
				req := httptest.NewRequest(http.MethodPost, "/upload", body)
				if unknownLength {
					req.ContentLength = -1
				} else {
					req.ContentLength = int64(size)
				}
				reqCtx := &middlewares.RequestContext{
					Service: &corev1.Service{Spec: &corev1.Service_Spec{
						IsAnonymous: true,
						Config: &corev1.Service_Spec_Config{
							Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
								EnableRequestBuffering: true,
								Body:                   &corev1.Service_Spec_Config_HTTP_Body{MaxRequestSize: limit},
							}},
						},
					}},
				}
				req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext, reqCtx))
				var reached bool
				m := &middleware{bodyMemory: middlewares.NewBodyMemory(), next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reached = true
					got, err := io.ReadAll(r.Body)
					require.Nil(t, err)
					assert.Equal(t, strings.Repeat("a", size), string(got))
					assert.Equal(t, int64(size), r.ContentLength)
					assert.Equal(t, got, reqCtx.Body)
					w.WriteHeader(http.StatusNoContent)
				})}
				w := httptest.NewRecorder()
				m.ServeHTTP(w, req)
				assert.True(t, body.closed)
				assert.LessOrEqual(t, body.read, limit+1)
				if size > limit {
					assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
					assert.False(t, reached)
					assert.Nil(t, reqCtx.DownstreamRequest)
				} else {
					assert.Equal(t, http.StatusNoContent, w.Code)
					assert.True(t, reached)
				}
			})
		}
	}
}

func TestBodyReadError(t *testing.T) {
	body := &tstBodyReader{err: io.ErrUnexpectedEOF}
	req := httptest.NewRequest(http.MethodPost, "/", body)
	req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext,
		&middlewares.RequestContext{Service: &corev1.Service{Spec: &corev1.Service_Spec{
			Config: &corev1.Service_Spec_Config{
				Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{EnableRequestBuffering: true}},
			},
		}}}))
	var reached bool
	m := &middleware{bodyMemory: middlewares.NewBodyMemory(), next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, req)
	assert.False(t, reached)
	assert.True(t, body.closed)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestJSONBodyMalformed(t *testing.T) {
	for _, body := range []string{`{`, `{"key":}`, `[]`, `true`, `"text"`, `1`, `{} {}`, "{\"key\":\"\x00\"}",
		`{"role":"user","role":"admin"}`, `{"user":{"role":"user","role":"admin"}}`,
		`{"role":"user","\u0072ole":"admin"}`,
		`{"users":[{"role":"user","role":"admin"}]}`} {
		t.Run(body, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
			req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext,
				&middlewares.RequestContext{Service: &corev1.Service{Spec: &corev1.Service_Spec{
					Config: &corev1.Service_Spec_Config{
						Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
							EnableRequestBuffering: true,
							Body:                   &corev1.Service_Spec_Config_HTTP_Body{Mode: corev1.Service_Spec_Config_HTTP_Body_JSON},
						}},
					},
				}}}))
			var reached bool
			m := &middleware{bodyMemory: middlewares.NewBodyMemory(), next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })}
			w := httptest.NewRecorder()
			m.ServeHTTP(w, req)
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.False(t, reached)
		})
	}
}

func TestJSONBodyAccepted(t *testing.T) {
	for _, body := range []string{`{"role":"user","Role":"admin"}`, `{"a":{"role":"user"},"b":{"role":"admin"}}`,
		"{\"name\":\"caf\xe9\"}", `{"name":"\ud800"}`, ` {"key":"value"} `} {
		t.Run(body, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
			req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext,
				&middlewares.RequestContext{Service: &corev1.Service{Spec: &corev1.Service_Spec{
					IsAnonymous: true,
					Config: &corev1.Service_Spec_Config{
						Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
							EnableRequestBuffering: true,
							Body:                   &corev1.Service_Spec_Config_HTTP_Body{Mode: corev1.Service_Spec_Config_HTTP_Body_JSON},
						}},
					},
				}}}))
			var reached bool
			m := &middleware{bodyMemory: middlewares.NewBodyMemory(), next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				reqCtx := middlewares.GetCtxRequestContext(r.Context())
				assert.NotNil(t, reqCtx.BodyJSONMap)
				assert.Equal(t, body, string(reqCtx.Body))
				w.WriteHeader(http.StatusNoContent)
			})}
			w := httptest.NewRecorder()
			m.ServeHTTP(w, req)
			assert.Equal(t, http.StatusNoContent, w.Code)
			assert.True(t, reached)
		})
	}
}

func TestConcurrentBodyIsolation(t *testing.T) {
	m := &middleware{bodyMemory: middlewares.NewBodyMemory(), next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCtx := middlewares.GetCtxRequestContext(r.Context())
		assert.Equal(t, r.URL.Query().Get("id"), string(reqCtx.Body))
		assert.Equal(t, string(reqCtx.Body), string(reqCtx.DownstreamRequest.Request.GetHttp().Body))
		w.WriteHeader(http.StatusNoContent)
	})}
	svc := &corev1.Service{Spec: &corev1.Service_Spec{
		IsAnonymous: true,
		Config: &corev1.Service_Spec_Config{
			Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{EnableRequestBuffering: true}},
		},
	}}
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			id := fmt.Sprintf("request-%d", i)
			req := httptest.NewRequest(http.MethodPost, "/?id="+id, strings.NewReader(id))
			req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext,
				&middlewares.RequestContext{Service: svc}))
			w := httptest.NewRecorder()
			m.ServeHTTP(w, req)
			assert.Equal(t, http.StatusNoContent, w.Code)
		})
	}
	wg.Wait()
}

func TestKubernetesRequestContext(t *testing.T) {
	for _, tc := range []struct {
		method      string
		path        string
		verb        string
		resource    string
		namespace   string
		name        string
		subresource string
	}{
		{http.MethodGet, "/api/v1/namespaces/default/pods", "list", "pods", "default", "", ""},
		{http.MethodHead, "/api/v1/namespaces/default/pods/pod", "get", "pods", "default", "pod", ""},
		{http.MethodGet, "/api/v1/namespaces/default/pods?watch=true", "watch", "pods", "default", "", ""},
		{http.MethodGet, "/api/v1/namespaces/default/pods?watch=invalid", "watch", "pods", "default", "", ""},
		{http.MethodGet, "/api/v1/namespaces/default/pods?fieldSelector=metadata.name%3Dpod", "list", "pods", "default", "pod", ""},
		{http.MethodDelete, "/api/v1/namespaces/default/pods", "deletecollection", "pods", "default", "", ""},
		{http.MethodDelete, "/api/v1/namespaces/default/pods/pod", "delete", "pods", "default", "pod", ""},
		{http.MethodPost, "/api/v1/namespaces/default/pods/pod/exec", "create", "pods", "default", "pod", "exec"},
		{http.MethodGet, "/api/v1/namespaces/default/pods/pod/log?follow=true", "get", "pods", "default", "pod", "log"},
		{http.MethodPatch, "/apis/apps/v1/namespaces/default/deployments/app", "patch", "deployments", "default", "app", ""},
		{http.MethodPut, "/api/v1/namespaces/default/status", "update", "namespaces", "default", "default", "status"},
		{http.MethodGet, "/api/v1/nodes/node/proxy/metrics", "get", "nodes", "", "node", "proxy"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			var reached bool
			m := &middleware{next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				got := middlewares.GetCtxRequestContext(r.Context()).DownstreamRequest.Request.GetKubernetes()
				require.NotNil(t, got)
				assert.Equal(t, tc.verb, got.Verb)
				assert.Equal(t, tc.resource, got.Resource)
				assert.Equal(t, tc.namespace, got.Namespace)
				assert.Equal(t, tc.name, got.Name)
				assert.Equal(t, tc.subresource, got.Subresource)
				assert.Equal(t, r.URL.Path, got.Http.Path)
			})}
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext,
				&middlewares.RequestContext{Service: &corev1.Service{Spec: &corev1.Service_Spec{Mode: corev1.Service_Spec_KUBERNETES}}}))
			m.ServeHTTP(httptest.NewRecorder(), req)
			assert.True(t, reached)
		})
	}
}

func TestInvalidUTF8RequestContext(t *testing.T) {
	celEngine, err := celengine.New(t.Context(), &celengine.Opts{})
	require.Nil(t, err)

	for _, tc := range []struct {
		target      string
		header      string
		path        string
		queryParams map[string]string
		headerValue string
	}{
		{"/admin/x?q=v", "valid", "/admin/x", map[string]string{"q": "v"}, "valid"},
		{"/admin/%ff?q=v", "valid", "/admin/\uFFFD", map[string]string{"q": "v"}, "valid"},
		{"/admin/x?q=%ff", "valid", "/admin/x", map[string]string{"q": "\uFFFD"}, "valid"},
		{"/admin/x?q%ff=v", "valid", "/admin/x", map[string]string{"q\uFFFD": "v"}, "valid"},
		{"/admin/x?q=v", "a\xffb", "/admin/x", map[string]string{"q": "v"}, "a\uFFFDb"},
	} {
		t.Run(fmt.Sprintf("%s %q", tc.target, tc.header), func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req.Header.Set("X-Custom", tc.header)
			req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext,
				&middlewares.RequestContext{Service: &corev1.Service{Spec: &corev1.Service_Spec{IsAnonymous: true}}}))
			upstreamPath := req.URL.Path
			upstreamQuery := req.URL.RawQuery

			var reached bool
			m := &middleware{next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				reqCtx := middlewares.GetCtxRequestContext(r.Context())

				_, err := proto.Marshal(reqCtx.DownstreamRequest)
				assert.Nil(t, err)

				httpC := reqCtx.DownstreamInfo.Request.GetHttp()
				require.NotNil(t, httpC)
				assert.Equal(t, tc.path, httpC.Path)
				assert.Equal(t, tc.queryParams, httpC.QueryParams)
				assert.Equal(t, tc.headerValue, httpC.Headers["x-custom"])

				isEnforced, err := commonplugin.ShouldEnforcePluginErr(r.Context(), &commonplugin.ShouldEnforcePluginOpts{
					Plugin: &corev1.Service_Spec_Config_HTTP_Plugin{
						Name: "plugin",
						Condition: &corev1.Condition{
							Type: &corev1.Condition_Match{Match: `ctx.request.http.path.startsWith("/admin")`},
						},
					},
					CELEngine: celEngine,
					Phase:     corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH,
				})
				assert.Nil(t, err)
				assert.True(t, isEnforced)

				assert.Equal(t, upstreamPath, r.URL.Path)
				assert.Equal(t, upstreamQuery, r.URL.RawQuery)
				assert.Equal(t, tc.header, r.Header.Get("X-Custom"))
				w.WriteHeader(http.StatusNoContent)
			})}
			w := httptest.NewRecorder()
			m.ServeHTTP(w, req)
			assert.True(t, reached)
			assert.Equal(t, http.StatusNoContent, w.Code)
		})
	}
}

func TestInvalidUTF8KubernetesRequestContext(t *testing.T) {
	var reached bool
	m := &middleware{next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		reqCtx := middlewares.GetCtxRequestContext(r.Context())

		_, err := proto.Marshal(reqCtx.DownstreamRequest)
		assert.Nil(t, err)

		got := reqCtx.DownstreamRequest.Request.GetKubernetes()
		require.NotNil(t, got)
		assert.Equal(t, "de\uFFFDfault", got.Namespace)
		assert.Equal(t, "p\uFFFDd", got.Name)
		assert.Equal(t, "/api/v1/namespaces/de\uFFFDfault/pods/p\uFFFDd", got.Http.Path)
		assert.Equal(t, "/api/v1/namespaces/de\xfffault/pods/p\xffd", r.URL.Path)
	})}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/namespaces/de%fffault/pods/p%ffd", nil)
	req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext,
		&middlewares.RequestContext{Service: &corev1.Service{Spec: &corev1.Service_Spec{Mode: corev1.Service_Spec_KUBERNETES}}}))
	m.ServeHTTP(httptest.NewRecorder(), req)
	assert.True(t, reached)
}

func TestRemoveDotSegments(t *testing.T) {
	type entry struct {
		arg      string
		expected string
		changed  bool
	}

	entries := []entry{
		{"/public/../secret.html", "/secret.html", true},
		{"/public/./ok.html", "/public/ok.html", true},
		{"/a/b/../c", "/a/c", true},
		{"/a/b/..", "/a/", true},
		{"/a/b/.", "/a/b/", true},
		{"/a/./b/../c", "/a/c", true},
		{"/a/b/c/../../d", "/a/d", true},
		{"/../x", "/x", true},
		{"/a/../../b", "/b", true},
		{"/..", "/", true},
		{"/.", "/", true},
		{"/a/..", "/", true},
		{"/a/../", "/", true},
		{"/a/./", "/a/", true},
		{"/a/b/../..", "/", true},
		{"//.", "//", true},
		{"/public/ok.html", "/public/ok.html", false},
		{"/", "/", false},
		{"/a", "/a", false},
		{"/a/", "/a/", false},
		{"/a//b", "/a//b", false},
		{"/bucket/a//b/key", "/bucket/a//b/key", false},
		{"/proxy/http://example.com/x", "/proxy/http://example.com/x", false},
		{"/static/app.min.js", "/static/app.min.js", false},
		{"/.well-known/acme", "/.well-known/acme", false},
		{"/a/...", "/a/...", false},
	}

	for _, e := range entries {
		ret, changed := httputils.RemoveDotSegments(e.arg)
		assert.Equal(t, e.expected, ret, "%s", e.arg)
		assert.Equal(t, e.changed, changed, "%s", e.arg)
	}
}

func TestRemoveDotSegmentsIsIdempotent(t *testing.T) {
	args := []string{
		"/public/../secret.html",
		"/a/b/..",
		"/a/./b",
		"/../x",
		"/a//b",
		"/",
	}

	for _, arg := range args {
		once, _ := httputils.RemoveDotSegments(arg)

		twice, changed := httputils.RemoveDotSegments(once)
		assert.Equal(t, once, twice, "%s", arg)
		assert.False(t, changed, "%s", arg)
	}
}

func TestRemoveEscapedDotSegments(t *testing.T) {
	type entry struct {
		arg      string
		expected string
		changed  bool
	}

	entries := []entry{
		{"/objects%2Farchive/a/../b", "/objects%2Farchive/b", true},
		{"/a/%2e%2e/b", "/b", true},
		{"/a/%2E/b", "/a/b", true},
		{"/public%2f..%2fsecret", "/public%2f..%2fsecret", false},
		{"/files/report%20final.pdf/../x", "/files/x", true},
		{"/a/b", "/a/b", false},
	}

	for _, e := range entries {
		ret, changed, err := removeEscapedDotSegments(e.arg)
		assert.Nil(t, err, "%s", e.arg)
		assert.Equal(t, e.expected, ret, "%s", e.arg)
		assert.Equal(t, e.changed, changed, "%s", e.arg)
	}

	_, _, err := removeEscapedDotSegments("/a/%zz/b")
	assert.NotNil(t, err)
}

func TestHasDotSegmentCandidate(t *testing.T) {
	positives := []string{
		"/public/../secret.html",
		"/a/./b",
		"/..",
		"/a/..",
		"/public\\..\\secret",
		"/public/..\\secret",
		"/.well-known/acme",
	}

	for _, arg := range positives {
		assert.True(t, httputils.HasDotSegmentCandidate(arg), "%s", arg)
	}

	negatives := []string{
		"/static/app.min.js",
		"/v1.2.3/api",
		"/files/report.final.pdf",
		"/public/ok.html",
		"/",
		"/a//b",
	}

	for _, arg := range negatives {
		assert.False(t, httputils.HasDotSegmentCandidate(arg), "%s", arg)
	}
}

func TestHasBackslashDotSegment(t *testing.T) {
	positives := []string{
		"/public\\..\\secret",
		"/public/..\\secret",
		"/public\\../secret",
		"/public\\.\\secret",
		"/a/b\\..",
	}

	for _, arg := range positives {
		assert.True(t, httputils.HasBackslashDotSegment(arg), "%s", arg)
	}

	negatives := []string{
		"/public/../secret",
		"/a\\b/../c",
		"/a\\b/c",
		"/public/ok.html",
		"/a/./b",
	}

	for _, arg := range negatives {
		assert.False(t, httputils.HasBackslashDotSegment(arg), "%s", arg)
	}
}

func TestCheckPathChars(t *testing.T) {
	assert.Nil(t, httputils.CheckPathChars("/public/ok.html"))
	assert.Nil(t, httputils.CheckPathChars("/a b/c"))

	for _, c := range []string{"\x00", "\x1f", "\x7f"} {
		assert.NotNil(t, httputils.CheckPathChars("/public/"+c+"secret"), "%q", c)
	}
}

func TestCleanRequestRewritesTraversal(t *testing.T) {
	type entry struct {
		target       string
		expectedPath string
		expectedURI  string
	}

	entries := []entry{
		{"/public/../secret.html", "/secret.html", "/secret.html"},
		{"/a/b/../c?x=1", "/a/c", "/a/c?x=1"},
		{"/public/./ok.html", "/public/ok.html", "/public/ok.html"},
		{"/a/%2e%2e/b", "/b", "/b"},
		{"/files/report%20final.pdf/../other.pdf", "/files/other.pdf", "/files/other.pdf"},
	}

	for _, e := range entries {
		req := httptest.NewRequest(http.MethodGet, e.target, nil)

		err := cleanRequest(req)
		assert.Nil(t, err, "%s", e.target)

		assert.Equal(t, e.expectedPath, req.URL.Path, "%s", e.target)
		assert.Equal(t, e.expectedURI, req.URL.RequestURI(), "%s", e.target)
		assert.Equal(t, e.expectedURI, req.RequestURI, "%s", e.target)
	}
}

func TestCleanRequestPreservesUnambiguousEncodedSeparators(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/objects%2Farchive/a/../b", nil)

	err := cleanRequest(req)
	assert.Nil(t, err)

	assert.Equal(t, "/objects/archive/b", req.URL.Path)
	assert.Equal(t, "/objects%2Farchive/b", req.URL.RequestURI())
	assert.True(t, strings.Contains(req.RequestURI, "%2F"))
}

func TestCleanRequestRejectsAmbiguousEncodedSeparators(t *testing.T) {
	targets := []string{
		"/public%2f..%2fsecret.html",
		"/public%2F..%2Fsecret.html",
		"/api/users/a%2Fb/../c",
		"/public/%2e%2e%2fsecret",
	}

	for _, target := range targets {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		assert.NotNil(t, cleanRequest(req), "%s", target)
	}
}

func TestCleanRequestRejectsBackslashTraversal(t *testing.T) {
	paths := []string{
		"/public\\..\\secret",
		"/public/..\\secret",
		"/public\\../secret",
	}

	for _, path := range paths {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.URL.Path = path
		req.URL.RawPath = ""

		assert.NotNil(t, cleanRequest(req), "%s", path)
	}
}

func TestCleanRequestPassthrough(t *testing.T) {
	targets := []string{
		"/public/ok.html",
		"/api/v4/projects/mygroup%2Fmyproject/repository/branches",
		"/bucket/a//b/key",
		"/proxy/http://example.com/x",
		"/pkg.Service/Method",
		"/api/v1/namespaces/ns/services/svc/proxy/metrics",
		"/static/app.min.js",
		"/v1.2.3/resource",
		"/.well-known/acme-challenge/token",
		"/files/report%20final.pdf",
		"/search?q=a%2Fb",
		"/a//b",
	}

	for _, target := range targets {
		req := httptest.NewRequest(http.MethodGet, target, nil)

		beforePath := req.URL.Path
		beforeRawPath := req.URL.RawPath
		beforeURI := req.URL.RequestURI()

		err := cleanRequest(req)
		assert.Nil(t, err, "%s", target)

		assert.Equal(t, beforePath, req.URL.Path, "%s", target)
		assert.Equal(t, beforeRawPath, req.URL.RawPath, "%s", target)
		assert.Equal(t, beforeURI, req.URL.RequestURI(), "%s", target)
	}
}

func TestCleanRequestAsteriskForm(t *testing.T) {
	req := httptest.NewRequest(http.MethodOptions, "http://example.com/", nil)
	req.URL.Path = "*"
	req.RequestURI = "*"

	assert.Nil(t, cleanRequest(req))
	assert.Equal(t, "*", req.RequestURI)

	req = httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.URL.Path = "*"
	req.RequestURI = "*"

	assert.NotNil(t, cleanRequest(req))
}

func TestCleanRequestPolicyAndUpstreamAgree(t *testing.T) {
	targets := []string{
		"/public/../secret.html",
		"/public/ok.html",
		"/api/v4/projects/mygroup%2Fmyproject/repo",
		"/objects%2Farchive/a/../b",
		"/bucket/a//b/key",
		"/a/b/../../c",
		"/files/report%20final.pdf/../other.pdf",
	}

	for _, target := range targets {
		req := httptest.NewRequest(http.MethodGet, target, nil)

		if err := cleanRequest(req); err != nil {
			continue
		}

		policyPath := req.URL.Path
		policyURI := req.URL.RequestURI()

		outReq := req.Clone(context.Background())
		outReq.RequestURI = ""

		assert.Equal(t, policyPath, outReq.URL.Path, "%s", target)
		assert.Equal(t, policyURI, outReq.URL.RequestURI(), "%s", target)
	}
}

func TestPrefixPolicyIsNotBypassable(t *testing.T) {
	isAllowed := func(path string) bool {
		return strings.HasPrefix(path, "/public/")
	}

	bypasses := []string{
		"/public/../secret.html",
		"/public%2f..%2fsecret.html",
		"/public%2F..%2Fsecret.html",
		"/public/./../secret.html",
		"/public/../../secret.html",
		"/public/a/../../secret.html",
		"/public/%2e%2e/secret.html",
		"/public/a/b/../../../secret.html",
	}

	for _, target := range bypasses {
		req := httptest.NewRequest(http.MethodGet, target, nil)

		if err := cleanRequest(req); err != nil {
			continue
		}

		assert.False(t, isAllowed(req.URL.Path), "%s -> %s", target, req.URL.Path)
	}

	allowed := []string{
		"/public/ok.html",
		"/public/./ok.html",
		"/public/sub/../ok.html",
		"/public/sub/deep/../../ok.html",
	}

	for _, target := range allowed {
		req := httptest.NewRequest(http.MethodGet, target, nil)

		err := cleanRequest(req)
		assert.Nil(t, err, "%s", target)
		assert.True(t, isAllowed(req.URL.Path), "%s -> %s", target, req.URL.Path)
	}
}

func TestDenyPolicyIsNotBypassable(t *testing.T) {
	isDenied := func(path string) bool {
		return strings.HasPrefix(path, "/admin")
	}

	bypasses := []string{
		"/x/../admin",
		"/x/../admin/users",
		"/x/./../admin",
		"/x%2f..%2fadmin",
		"/x/%2e%2e/admin",
	}

	for _, target := range bypasses {
		req := httptest.NewRequest(http.MethodGet, target, nil)

		if err := cleanRequest(req); err != nil {
			continue
		}

		assert.True(t, isDenied(req.URL.Path), "%s -> %s", target, req.URL.Path)
	}
}

func TestScrubDownstreamIPHeader(t *testing.T) {

	v4Prefix := netip.MustParsePrefix("100.64.0.0/10")
	v6Prefix := netip.MustParsePrefix("fd00::/64")

	m := &middleware{
		v4Prefix: &v4Prefix,
		v6Prefix: &v6Prefix,
	}

	newReq := func(remoteAddr, hdr string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://localhost/v1", nil)
		req.RemoteAddr = remoteAddr
		if hdr != "" {
			req.Header.Set(vutils.GetDownstreamIPHeaderCanonical(), hdr)
		}
		return req
	}

	{
		req := newReq("100.64.0.9:39481", "203.0.113.7")
		m.scrubDownstreamIPHeader(req)
		assert.Equal(t, "", req.Header.Get(vutils.GetDownstreamIPHeaderCanonical()))
		assert.Empty(t, httputils.GetHeaders(req.Header)[strings.ToLower(
			vutils.GetDownstreamIPHeaderCanonical())])
	}

	{
		req := newReq("[fd00::9]:39481", "203.0.113.7")
		m.scrubDownstreamIPHeader(req)
		assert.Equal(t, "", req.Header.Get(vutils.GetDownstreamIPHeaderCanonical()))
	}

	{
		req := newReq("100.64.0.9:39481", "100.64.0.88")
		m.scrubDownstreamIPHeader(req)
		assert.Equal(t, "", req.Header.Get(vutils.GetDownstreamIPHeaderCanonical()))
	}

	{
		req := newReq("10.4.1.9:39481", "203.0.113.7")
		m.scrubDownstreamIPHeader(req)
		assert.Equal(t, "203.0.113.7", req.Header.Get(vutils.GetDownstreamIPHeaderCanonical()))
	}

	{
		req := newReq("10.4.1.9:39481", "")
		m.scrubDownstreamIPHeader(req)
		assert.Equal(t, "", req.Header.Get(vutils.GetDownstreamIPHeaderCanonical()))
	}
}
