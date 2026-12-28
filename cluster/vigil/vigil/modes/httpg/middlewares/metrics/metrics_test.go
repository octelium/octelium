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

package metrics

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestSvc(mode corev1.Service_Spec_Mode) *corev1.Service {
	return &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: "svc1.ns1",
		},
		Spec: &corev1.Service_Spec{
			Mode: mode,
		},
		Status: &corev1.Service_Status{
			NamespaceRef: &metav1.ObjectReference{Name: "ns1"},
			RegionRef:    &metav1.ObjectReference{Name: "region1"},
		},
	}
}

func newTestMiddleware(t *testing.T, svc *corev1.Service,
	next http.Handler) http.Handler {
	mdlwr, err := New(context.Background(), next, metricutils.NewServiceMetrics(func() *corev1.Service { return svc }))
	assert.Nil(t, err)

	return mdlwr
}

func newTestReq(t *testing.T, method, target string,
	body io.Reader, reqCtx *middlewares.RequestContext) *http.Request {
	req := httptest.NewRequest(method, target, body)
	return req.WithContext(
		context.WithValue(req.Context(), middlewares.CtxRequestContext, reqCtx))
}

func newAuthorizedReqCtx(svc *corev1.Service) *middlewares.RequestContext {
	return &middlewares.RequestContext{
		CreatedAt:    time.Now(),
		Service:      svc,
		IsAuthorized: true,
	}
}

func getAttributes(point *metricstest.Point) map[string]string {
	ret := make(map[string]string)
	for _, attr := range point.Attributes.ToSlice() {
		switch attr.Key {
		case metrics.AttrServiceName, metrics.AttrNamespaceName, metrics.AttrServiceMode:
		default:
			ret[string(attr.Key)] = attr.Value.Emit()
		}
	}

	return ret
}

func assertPoint(t *testing.T, reader *metricstest.Reader, def *metrics.Definition,
	val float64, attrs map[string]string) {
	t.Helper()

	points := reader.ListPoints(def)
	if !assert.Len(t, points, 1, def.Name) {
		return
	}

	assert.Equal(t, val, points[0].Value, def.Name)
	assert.Equal(t, attrs, getAttributes(points[0]), def.Name)
}

func TestServeHTTP(t *testing.T) {
	for _, tc := range []struct {
		name  string
		req   func(svc *corev1.Service, reqCtx *middlewares.RequestContext) *http.Request
		next  http.HandlerFunc
		attrs map[string]string
	}{
		{
			name: "NoWrite",
			next: func(w http.ResponseWriter, r *http.Request) {},
			attrs: map[string]string{
				"http.request.method": "GET", "http.response.status_code": "200", "url.scheme": "http",
			},
		},
		{
			name: "Informational",
			next: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusEarlyHints)
				w.WriteHeader(http.StatusNoContent)
			},
			attrs: map[string]string{
				"http.request.method": "GET", "http.response.status_code": "204", "url.scheme": "http",
			},
		},
		{
			name: "ClientError",
			next: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
			},
			attrs: map[string]string{
				"http.request.method": "GET", "http.response.status_code": "404", "url.scheme": "http",
			},
		},
		{
			name: "ServerError",
			next: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadGateway)
			},
			attrs: map[string]string{
				"http.request.method": "GET", "http.response.status_code": "502", "url.scheme": "http",
				"error.type": "502",
			},
		},
		{
			name: "PublicServiceAndUnknownMethod",
			req: func(svc *corev1.Service, reqCtx *middlewares.RequestContext) *http.Request {
				svc.Spec.IsPublic = true
				req := httptest.NewRequest("PROPFIND", "http://localhost/", nil)
				return req.WithContext(
					context.WithValue(req.Context(), middlewares.CtxRequestContext, reqCtx))
			},
			next: func(w http.ResponseWriter, r *http.Request) {},
			attrs: map[string]string{
				"http.request.method": "_OTHER", "http.response.status_code": "200", "url.scheme": "https",
			},
		},
		{
			name: "ClientClosed",
			req: func(svc *corev1.Service, reqCtx *middlewares.RequestContext) *http.Request {
				ctx, cancel := context.WithCancel(
					context.WithValue(context.Background(), middlewares.CtxRequestContext, reqCtx))
				cancel()
				return httptest.NewRequest(http.MethodGet, "http://localhost/", nil).WithContext(ctx)
			},
			next: func(w http.ResponseWriter, r *http.Request) {},
			attrs: map[string]string{
				"http.request.method": "GET", "url.scheme": "http", "error.type": "canceled",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			svc := newTestSvc(corev1.Service_Spec_HTTP)
			reqCtx := newAuthorizedReqCtx(svc)

			mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, 1.0, reader.GetValue(metrics.AccessRequestActive.Definition))
				assert.NotNil(t, reqCtx.Metrics)
				tc.next(w, r)
			}))

			var req *http.Request
			if tc.req != nil {
				req = tc.req(svc, reqCtx)
			} else {
				req = newTestReq(t, http.MethodGet, "http://localhost/", nil, reqCtx)
			}

			mdlwr.ServeHTTP(httptest.NewRecorder(), req)

			points := reader.ListPoints(metrics.HTTPServerRequestDuration.Definition)
			if assert.Len(t, points, 1) {
				assert.Equal(t, uint64(1), points[0].Count)
				assert.Equal(t, tc.attrs, getAttributes(points[0]))
			}
			assert.Equal(t, 0.0, reader.GetValue(metrics.AccessRequestActive.Definition))
			assert.Zero(t, reader.GetValue(metrics.AccessSessionActive.Definition))
			assert.Empty(t, reader.ListPoints(metrics.AccessSessionDuration.Definition))
			assert.Empty(t, reader.ListPoints(metrics.UpstreamOperations.Definition))
			assert.Empty(t, reader.ListPoints(metrics.AccessDecisions.Definition))
		})
	}
}

func TestServeHTTPUpstreamResult(t *testing.T) {
	now := time.Now()

	for _, tc := range []struct {
		name    string
		outcome middlewares.UpstreamOutcome
		attrs   map[string]string
	}{
		{name: "Unset"},
		{
			name: "Response",
			outcome: middlewares.UpstreamOutcome{
				Kind:    middlewares.UpstreamOutcomeResponse,
				EndedAt: now,
			},
			attrs: map[string]string{"octelium.outcome": "SUCCESS"},
		},
		{
			name: "Error",
			outcome: middlewares.UpstreamOutcome{
				Kind:    middlewares.UpstreamOutcomeConnectionError,
				Err:     io.ErrUnexpectedEOF,
				EndedAt: now,
			},
			attrs: map[string]string{"octelium.outcome": "FAILURE", "octelium.reason": "RESET"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			svc := newTestSvc(corev1.Service_Spec_HTTP)
			reqCtx := newAuthorizedReqCtx(svc)

			mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqCtx.UpstreamStartedAt = now.Add(-2 * time.Second)
				reqCtx.UpstreamOutcome = tc.outcome
				w.Write([]byte("1"))
				w.Write([]byte("2"))
			}))
			mdlwr.ServeHTTP(httptest.NewRecorder(),
				newTestReq(t, http.MethodGet, "http://localhost/", nil, reqCtx))

			if tc.attrs == nil {
				assert.Empty(t, reader.ListPoints(metrics.UpstreamOperations.Definition))
				assert.Empty(t, reader.ListPoints(metrics.UpstreamOperationDuration.Definition))
				return
			}

			assertPoint(t, reader, metrics.UpstreamOperations.Definition, 1, tc.attrs)
			assertPoint(t, reader, metrics.UpstreamOperationDuration.Definition, 2, map[string]string{
				"octelium.outcome": tc.attrs["octelium.outcome"],
			})
		})
	}
}

func TestServeHTTPBytes(t *testing.T) {
	reader := metricstest.New(t)
	svc := newTestSvc(corev1.Service_Spec_HTTP)

	mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("0123456789"))

		assert.Equal(t, 10.0, reader.GetValue(metrics.AccessIO.Definition,
			metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionTransmit)))
		assert.Equal(t, 4.0, reader.GetValue(metrics.AccessIO.Definition,
			metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionReceive)))
	}))

	rec := httptest.NewRecorder()
	mdlwr.ServeHTTP(rec, newTestReq(t, http.MethodPost, "http://localhost/",
		strings.NewReader("abcd"), newAuthorizedReqCtx(svc)))
	assert.Equal(t, "0123456789", rec.Body.String())
}

func TestServeHTTPStreams(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mode        corev1.Service_Spec_Mode
		target      string
		contentType string
		statusCode  int
		isStream    bool
	}{
		{name: "Plain", mode: corev1.Service_Spec_HTTP, contentType: "application/json", statusCode: 200},
		{name: "SSE", mode: corev1.Service_Spec_HTTP, contentType: "text/event-stream; charset=utf-8", statusCode: 200, isStream: true},
		{name: "SSEUpperCase", mode: corev1.Service_Spec_MCP, contentType: "TEXT/EVENT-STREAM", statusCode: 200, isStream: true},
		{name: "SSEError", mode: corev1.Service_Spec_HTTP, contentType: "text/event-stream", statusCode: 500},
		{name: "LLMEventStream", mode: corev1.Service_Spec_LLM, contentType: httputils.LLMEventStreamMediaType, statusCode: 200, isStream: true},
		{name: "KubernetesWatch", mode: corev1.Service_Spec_KUBERNETES, target: "?watch=1", statusCode: 200, isStream: true},
		{name: "KubernetesWatchDisabled", mode: corev1.Service_Spec_KUBERNETES, target: "?watch=false", statusCode: 200},
		{name: "KubernetesFollow", mode: corev1.Service_Spec_KUBERNETES, target: "?follow=true", statusCode: 200, isStream: true},
		{name: "KubernetesWatchForbidden", mode: corev1.Service_Spec_KUBERNETES, target: "?watch=1", statusCode: 403},
		{name: "HTTPWatch", mode: corev1.Service_Spec_HTTP, target: "?watch=1", statusCode: 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			svc := newTestSvc(tc.mode)

			mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				w.WriteHeader(tc.statusCode)
				w.Write([]byte("data"))

				if !tc.isStream {
					assert.Equal(t, 1.0, reader.GetValue(metrics.AccessRequestActive.Definition))
					return
				}

				assert.Equal(t, 0.0, reader.GetValue(metrics.AccessRequestActive.Definition))
				assert.Equal(t, 1.0, reader.GetValue(metrics.AccessSessionActive.Definition))
				assert.Equal(t, 1, reader.GetCount(metrics.HTTPServerRequestDuration.Definition))
			}))

			mdlwr.ServeHTTP(httptest.NewRecorder(),
				newTestReq(t, http.MethodGet, "http://localhost/"+tc.target, nil, newAuthorizedReqCtx(svc)))

			assert.Equal(t, 1, reader.GetCount(metrics.HTTPServerRequestDuration.Definition,
				metrics.AttrHTTPResponseStatusCode.Int(tc.statusCode)))
			assert.Equal(t, 0.0, reader.GetValue(metrics.AccessRequestActive.Definition))
			assert.Equal(t, 0.0, reader.GetValue(metrics.AccessSessionActive.Definition))

			sessions := 0
			if tc.isStream {
				sessions = 1
			}
			assert.Equal(t, sessions, reader.GetCount(metrics.AccessSessionDuration.Definition))
		})
	}
}

func TestServeHTTPHijack(t *testing.T) {
	reader := metricstest.New(t)
	svc := newTestSvc(corev1.Service_Spec_HTTP)
	doneCh := make(chan struct{})

	mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if !assert.Nil(t, err) {
			return
		}
		defer conn.Close()

		_, err = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n"))
		assert.Nil(t, err)

		line, err := brw.ReadString('\n')
		assert.Nil(t, err)
		assert.Equal(t, "ping\n", line)

		assert.Equal(t, 1.0, reader.GetValue(metrics.AccessSessionActive.Definition))
		assert.Equal(t, 0.0, reader.GetValue(metrics.AccessRequestActive.Definition))

		_, ok := conn.(interface{ CloseWrite() error })
		assert.True(t, ok)
	}))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(doneCh)
		mdlwr.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(),
			middlewares.CtxRequestContext, newAuthorizedReqCtx(svc))))
	}))
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	require.Nil(t, err)
	defer conn.Close()
	require.Nil(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = conn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n"))
	require.Nil(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.Nil(t, err)
	assert.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)

	_, err = conn.Write([]byte("ping\n"))
	require.Nil(t, err)
	<-doneCh

	assert.Equal(t, 1, reader.GetCount(metrics.HTTPServerRequestDuration.Definition,
		metrics.AttrHTTPResponseStatusCode.Int(http.StatusSwitchingProtocols)))
	assert.Equal(t, 1, reader.GetCount(metrics.AccessSessionDuration.Definition))
	assert.Equal(t, 0.0, reader.GetValue(metrics.AccessSessionActive.Definition))
	assert.Equal(t, 0.0, reader.GetValue(metrics.AccessRequestActive.Definition))
	assert.True(t, reader.GetValue(metrics.AccessIO.Definition,
		metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionTransmit)) > 0)
}

func TestServeHTTPPanic(t *testing.T) {
	for _, tc := range []struct {
		name       string
		err        any
		isStarted  bool
		statusCode int
		sessions   int
		panics     float64
	}{
		{name: "Abort", err: http.ErrAbortHandler},
		{name: "AbortStream", err: http.ErrAbortHandler, isStarted: true, statusCode: 200, sessions: 1},
		{name: "Error", err: "error", panics: 1},
		{name: "ErrorStream", err: "error", isStarted: true, statusCode: 200, sessions: 1, panics: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			svc := newTestSvc(corev1.Service_Spec_HTTP)

			mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.isStarted {
					w.Header().Set("Content-Type", "text/event-stream")
					w.WriteHeader(http.StatusOK)
				}
				panic(tc.err)
			}))

			assert.PanicsWithValue(t, tc.err, func() {
				mdlwr.ServeHTTP(httptest.NewRecorder(),
					newTestReq(t, http.MethodGet, "http://localhost/", nil, newAuthorizedReqCtx(svc)))
			})

			attrs := map[string]string{"http.request.method": "GET", "url.scheme": "http"}
			if tc.isStarted {
				attrs["http.response.status_code"] = strconv.Itoa(tc.statusCode)
			} else {
				attrs["error.type"] = metrics.HTTPErrorTypeAborted
			}
			points := reader.ListPoints(metrics.HTTPServerRequestDuration.Definition)
			require.Len(t, points, 1)
			assert.Equal(t, uint64(1), points[0].Count)
			assert.Equal(t, attrs, getAttributes(points[0]))
			assert.Equal(t, 0.0, reader.GetValue(metrics.AccessRequestActive.Definition))
			assert.Equal(t, 0.0, reader.GetValue(metrics.AccessSessionActive.Definition))
			assert.Equal(t, tc.sessions, reader.GetCount(metrics.AccessSessionDuration.Definition))
			assert.Equal(t, tc.panics, reader.GetValue(metrics.PanicRecoveries.Definition))
		})
	}
}

func TestServeHTTPAborted(t *testing.T) {
	for _, tc := range []struct {
		name       string
		isCanceled bool
		statusCode int
		errorType  string
	}{
		{name: "Upstream", statusCode: 200, errorType: metrics.HTTPErrorTypeAborted},
		{name: "UpstreamServerError", statusCode: 503, errorType: "503"},
		{name: "Client", isCanceled: true, statusCode: 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			svc := newTestSvc(corev1.Service_Spec_HTTP)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.statusCode)
				w.Write([]byte("partial"))
				if tc.isCanceled {
					cancel()
				}
				panic(http.ErrAbortHandler)
			}))

			req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
			assert.Panics(t, func() {
				mdlwr.ServeHTTP(httptest.NewRecorder(), req.WithContext(
					context.WithValue(ctx, middlewares.CtxRequestContext, newAuthorizedReqCtx(svc))))
			})

			points := reader.ListPoints(metrics.HTTPServerRequestDuration.Definition)
			if !assert.Len(t, points, 1) {
				return
			}

			attrs := getAttributes(points[0])
			assert.Equal(t, fmt.Sprintf("%d", tc.statusCode), attrs["http.response.status_code"])
			assert.Equal(t, tc.errorType, attrs["error.type"])
		})
	}
}

func TestStreamSessionDuration(t *testing.T) {
	reader := metricstest.New(t)
	svc := newTestSvc(corev1.Service_Spec_HTTP)

	mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		time.Sleep(50 * time.Millisecond)
	}))

	reqCtx := newAuthorizedReqCtx(svc)
	reqCtx.CreatedAt = time.Now().Add(-time.Hour)
	mdlwr.ServeHTTP(httptest.NewRecorder(),
		newTestReq(t, http.MethodGet, "http://localhost/", nil, reqCtx))

	points := reader.ListPoints(metrics.AccessSessionDuration.Definition)
	require.Len(t, points, 1)
	assert.InDelta(t, 0.05, points[0].Value, 5, "the time before the stream is not a part of its duration")
	assert.InDelta(t, 3600, reader.GetValue(metrics.HTTPServerRequestDuration.Definition), 5)
}

func newTestGRPCReqCtx(svc *corev1.Service, fullName, method string) *middlewares.RequestContext {
	ret := newAuthorizedReqCtx(svc)
	ret.DownstreamInfo = &corev1.RequestContext{
		Request: &corev1.RequestContext_Request{
			Type: &corev1.RequestContext_Request_Grpc{
				Grpc: &corev1.RequestContext_Request_GRPC{
					ServiceFullName: fullName,
					Method:          method,
				},
			},
		},
	}

	return ret
}

func TestGRPCCalls(t *testing.T) {
	for _, tc := range []struct {
		name       string
		header     string
		value      string
		statusCode int
		isCanceled bool
		rpcMethod  string
		rpcStatus  string
	}{
		{"TrailersOnly", "Grpc-Status", "0", 200, false, "acme.v1.Greeter/SayHello", "OK"},
		{"LateTrailer", http.TrailerPrefix + "Grpc-Status", "0", 200, false, "acme.v1.Greeter/SayHello", "OK"},
		{"LateTrailerError", http.TrailerPrefix + "Grpc-Status", "5", 200, false, "OTHER", "NOT_FOUND"},
		{"Unavailable", "Grpc-Status", "14", 200, false, "OTHER", "UNAVAILABLE"},
		{"Unimplemented", "Grpc-Status", "12", 200, false, "OTHER", "UNIMPLEMENTED"},
		{"UnknownCode", "Grpc-Status", "99", 200, false, "OTHER", "UNKNOWN"},
		{"InvalidCode", "Grpc-Status", "abc", 200, false, "OTHER", "UNKNOWN"},
		{"Absent", "", "", 200, false, "OTHER", "UNKNOWN"},
		{"Canceled", "", "", 200, true, "OTHER", "CANCELLED"},
		{"CanceledAfterStatus", "Grpc-Status", "0", 200, true, "acme.v1.Greeter/SayHello", "OK"},
		{"HTTPBadGateway", "", "", 502, false, "OTHER", "UNAVAILABLE"},
		{"HTTPForbidden", "", "", 403, false, "OTHER", "PERMISSION_DENIED"},
		{"HTTPNotFound", "", "", 404, false, "OTHER", "UNIMPLEMENTED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			svc := newTestSvc(corev1.Service_Spec_GRPC)

			var cancel context.CancelFunc
			mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.statusCode)
				if tc.header != "" {
					w.Header().Set(tc.header, tc.value)
				}
				if tc.isCanceled {
					cancel()
				}
			}))

			req := newTestReq(t, http.MethodPost, "http://localhost/acme.v1.Greeter/SayHello", nil,
				newTestGRPCReqCtx(svc, "acme.v1.Greeter", "SayHello"))
			ctx, cancelFn := context.WithCancel(req.Context())
			defer cancelFn()
			cancel = cancelFn
			mdlwr.ServeHTTP(httptest.NewRecorder(), req.WithContext(ctx))

			assertPoint(t, reader, metrics.GRPCCalls.Definition, 1, map[string]string{
				"rpc.method":      tc.rpcMethod,
				"rpc.status_code": tc.rpcStatus,
			})
		})
	}
}

func TestGRPCMethodsAreLearnedOnSuccess(t *testing.T) {
	reader := metricstest.New(t)
	svc := newTestSvc(corev1.Service_Spec_GRPC)
	statusCode := ""
	mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Grpc-Status", statusCode)
	}))
	serve := func(code string, count int, method string) {
		statusCode = code
		for i := range count {
			mdlwr.ServeHTTP(httptest.NewRecorder(),
				newTestReq(t, http.MethodPost, "http://localhost/", nil,
					newTestGRPCReqCtx(svc, "acme.v1.Greeter", fmt.Sprintf(method, i))))
		}
	}

	serve("13", maxGRPCMethodValues+10, "Fake%d")
	assert.Len(t, reader.ListPoints(metrics.GRPCCalls.Definition), 1)

	serve("0", 1, "Real%d")
	serve("13", 1, "Real%d")
	for _, statusCode := range []string{"OK", "INTERNAL"} {
		assert.Equal(t, 1.0, reader.GetValue(metrics.GRPCCalls.Definition,
			metrics.AttrRPCMethod.String("acme.v1.Greeter/Real0"), metrics.AttrRPCStatusCode.String(statusCode)))
	}
}

func TestGRPCMethodsAreBounded(t *testing.T) {
	reader := metricstest.New(t)
	svc := newTestSvc(corev1.Service_Spec_GRPC)
	mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Grpc-Status", "0")
	}))

	for i := range maxGRPCMethodValues * 2 {
		mdlwr.ServeHTTP(httptest.NewRecorder(),
			newTestReq(t, http.MethodPost, "http://localhost/", nil,
				newTestGRPCReqCtx(svc, fmt.Sprintf("acme.v1.Svc%d", i%64), fmt.Sprintf("Method%d", i/64))))
	}

	assert.Len(t, reader.ListPoints(metrics.GRPCCalls.Definition), maxGRPCMethodValues+1)
	assert.Equal(t, float64(maxGRPCMethodValues), reader.GetValue(metrics.GRPCCalls.Definition,
		metrics.AttrRPCMethod.String(metricutils.ValueOther)))
}

func TestKubernetesRequests(t *testing.T) {
	for _, tc := range []struct {
		name  string
		k8s   *corev1.RequestContext_Request_Kubernetes
		attrs map[string]string
	}{
		{
			name: "Resource",
			k8s:  &corev1.RequestContext_Request_Kubernetes{Verb: "list", Resource: "pods"},
			attrs: map[string]string{
				"octelium.kubernetes.verb": "list", "octelium.kubernetes.resource": "pods",
			},
		},
		{
			name: "Subresource",
			k8s:  &corev1.RequestContext_Request_Kubernetes{Verb: "create", Resource: "pods", Subresource: "exec"},
			attrs: map[string]string{
				"octelium.kubernetes.verb": "create", "octelium.kubernetes.resource": "pods",
				"octelium.kubernetes.subresource": "exec",
			},
		},
		{
			name: "Custom",
			k8s:  &corev1.RequestContext_Request_Kubernetes{Verb: "custom", Resource: "widgets", Subresource: "gears"},
			attrs: map[string]string{
				"octelium.kubernetes.verb": "OTHER", "octelium.kubernetes.resource": "OTHER",
				"octelium.kubernetes.subresource": "OTHER",
			},
		},
		{
			name:  "NonResource",
			k8s:   &corev1.RequestContext_Request_Kubernetes{Verb: "get"},
			attrs: map[string]string{"octelium.kubernetes.verb": "get"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			svc := newTestSvc(corev1.Service_Spec_KUBERNETES)
			reqCtx := newAuthorizedReqCtx(svc)
			reqCtx.DownstreamInfo = &corev1.RequestContext{
				Request: &corev1.RequestContext_Request{
					Type: &corev1.RequestContext_Request_Kubernetes_{Kubernetes: tc.k8s},
				},
			}

			mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			mdlwr.ServeHTTP(httptest.NewRecorder(),
				newTestReq(t, http.MethodGet, "http://localhost/api", nil, reqCtx))

			assertPoint(t, reader, metrics.KubernetesRequests.Definition, 1, tc.attrs)
		})
	}
}

func TestMCPOperations(t *testing.T) {
	toolsCall := func(name string) *httputils.MCPRequest {
		return &httputils.MCPRequest{Method: "tools/call", Name: name}
	}

	for _, tc := range []struct {
		name       string
		mcp        *httputils.MCPRequest
		resp       *middlewares.MCPResponseInfo
		statusCode int
		attrs      map[string]string
	}{
		{name: "NoMethod", mcp: &httputils.MCPRequest{}, statusCode: 200},
		{
			name: "ToolsList", mcp: &httputils.MCPRequest{Method: "tools/list"}, statusCode: 200,
			resp:  &middlewares.MCPResponseInfo{HasResult: true},
			attrs: map[string]string{"octelium.mcp.method": "tools/list", "octelium.mcp.error": "NONE"},
		},
		{
			name: "Notification", statusCode: 202,
			mcp:   &httputils.MCPRequest{Method: "notifications/initialized", IsNotification: true},
			attrs: map[string]string{"octelium.mcp.method": "notifications/initialized", "octelium.mcp.error": "NONE"},
		},
		{
			name: "CustomMethod", mcp: &httputils.MCPRequest{Method: "acme/custom", Name: "custom"}, statusCode: 200,
			resp:  &middlewares.MCPResponseInfo{HasResult: true},
			attrs: map[string]string{"octelium.mcp.method": "OTHER", "octelium.mcp.error": "NONE"},
		},
		{
			name: "Tool", mcp: toolsCall("search"), statusCode: 200,
			resp: &middlewares.MCPResponseInfo{HasResult: true},
			attrs: map[string]string{
				"octelium.mcp.method": "tools/call", "octelium.mcp.error": "NONE", "octelium.mcp.tool": "search",
			},
		},
		{
			name: "NoResult", mcp: toolsCall("search"), statusCode: 200,
			resp: &middlewares.MCPResponseInfo{},
			attrs: map[string]string{
				"octelium.mcp.method": "tools/call", "octelium.mcp.error": "UNKNOWN", "octelium.mcp.tool": "OTHER",
			},
		},
		{
			name: "TruncatedResult", mcp: toolsCall("search"), statusCode: 200,
			resp: &middlewares.MCPResponseInfo{IsTruncated: true},
			attrs: map[string]string{
				"octelium.mcp.method": "tools/call", "octelium.mcp.error": "UNKNOWN", "octelium.mcp.tool": "search",
			},
		},
		{
			name: "ToolError", mcp: toolsCall("search"), statusCode: 200,
			resp: &middlewares.MCPResponseInfo{HasResult: true, IsToolError: true},
			attrs: map[string]string{
				"octelium.mcp.method": "tools/call", "octelium.mcp.error": "TOOL", "octelium.mcp.tool": "OTHER",
			},
		},
		{
			name: "ProtocolError", mcp: toolsCall("unknown"), statusCode: 200,
			resp: &middlewares.MCPResponseInfo{HasResult: true, IsProtocolError: true},
			attrs: map[string]string{
				"octelium.mcp.method": "tools/call", "octelium.mcp.error": "PROTOCOL", "octelium.mcp.tool": "OTHER",
			},
		},
		{
			name: "HTTPError", mcp: toolsCall("unknown"), statusCode: 502,
			attrs: map[string]string{
				"octelium.mcp.method": "tools/call", "octelium.mcp.error": "HTTP", "octelium.mcp.tool": "OTHER",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			svc := newTestSvc(corev1.Service_Spec_MCP)
			reqCtx := newAuthorizedReqCtx(svc)
			reqCtx.MCP = tc.mcp

			mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.statusCode)
				reqCtx.MCPResponse = tc.resp
			}))
			mdlwr.ServeHTTP(httptest.NewRecorder(),
				newTestReq(t, http.MethodPost, "http://localhost/mcp", nil, reqCtx))

			if tc.attrs == nil {
				assert.Empty(t, reader.ListPoints(metrics.MCPOperations.Definition))
				return
			}
			assertPoint(t, reader, metrics.MCPOperations.Definition, 1, tc.attrs)
		})
	}
}

func TestLLMRequests(t *testing.T) {
	reader := metricstest.New(t)
	svc := newTestSvc(corev1.Service_Spec_LLM)

	var resp *middlewares.LLMResponseInfo
	statusCode := http.StatusOK
	mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statusCode)
		middlewares.GetCtxRequestContext(r.Context()).LLMResponse = resp
	}))
	serve := func() {
		reqCtx := newAuthorizedReqCtx(svc)
		reqCtx.LLM = &httputils.LLMRequest{
			Protocol: corev1.Service_Spec_Config_LLM_OPENAI,
			Route:    corev1.RequestContext_Request_LLM_CHAT_COMPLETIONS,
			Model:    "gpt-5",
		}
		mdlwr.ServeHTTP(httptest.NewRecorder(),
			newTestReq(t, http.MethodPost, "http://localhost/v1/chat/completions", nil, reqCtx))
	}

	resp = &middlewares.LLMResponseInfo{
		Model:            "gpt-5-2026-08-07",
		FinishReason:     "stop",
		UsageSource:      middlewares.LLMUsageSourceProvider,
		TimeToFirstToken: 2 * time.Second,
	}
	resp.Usage.InputTokens = 100
	resp.Usage.OutputTokens = 20
	resp.Usage.CacheReadInputTokens = 30
	resp.Usage.CacheCreationInputTokens = 1 << 62
	serve()

	modelAttrs := map[string]string{
		"octelium.llm.model":     "gpt-5-2026-08-07",
		"octelium.llm.operation": "GENERATE",
	}
	assertPoint(t, reader, metrics.LLMRequests.Definition, 1, map[string]string{
		"octelium.llm.protocol":      "OPENAI",
		"octelium.llm.operation":     "GENERATE",
		"octelium.llm.model":         "gpt-5-2026-08-07",
		"octelium.llm.finish_reason": "stop",
	})
	assertPoint(t, reader, metrics.LLMUsageInputTokens.Definition, 100, modelAttrs)
	assertPoint(t, reader, metrics.LLMUsageOutputTokens.Definition, 20, modelAttrs)
	assertPoint(t, reader, metrics.LLMUsageCacheReadInputTokens.Definition, 30, modelAttrs)
	assert.Empty(t, reader.ListPoints(metrics.LLMUsageCacheWriteInputTokens.Definition))
	assert.Empty(t, reader.ListPoints(metrics.LLMUsageReasoningOutputTokens.Definition))
	assertPoint(t, reader, metrics.LLMTimeToFirstToken.Definition, 2, map[string]string{
		"octelium.llm.model": "gpt-5-2026-08-07",
	})

	resp.UsageSource = middlewares.LLMUsageSourceCached
	serve()
	assert.Equal(t, 2.0, reader.GetValue(metrics.LLMRequests.Definition))
	assert.Equal(t, 100.0, reader.GetValue(metrics.LLMUsageInputTokens.Definition))

	resp = nil
	statusCode = http.StatusNotFound
	serve()
	assert.Equal(t, 1.0, reader.GetValue(metrics.LLMRequests.Definition,
		metrics.AttrLLMModel.String(metricutils.ValueOther),
		metrics.AttrLLMFinishReason.String(metricutils.ValueUnset)))
}

func TestUnauthorizedRequestsHaveNoProtocolDetail(t *testing.T) {
	for _, mode := range []corev1.Service_Spec_Mode{
		corev1.Service_Spec_GRPC,
		corev1.Service_Spec_KUBERNETES,
		corev1.Service_Spec_MCP,
		corev1.Service_Spec_LLM,
	} {
		t.Run(mode.String(), func(t *testing.T) {
			reader := metricstest.New(t)
			svc := newTestSvc(mode)
			mdlwr := newTestMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			}))

			for i := range 10 {
				reqCtx := newTestGRPCReqCtx(svc, "acme.v1.Greeter", strconv.Itoa(i))
				reqCtx.IsAuthorized = false
				reqCtx.MCP = &httputils.MCPRequest{Method: "tools/call", Name: strconv.Itoa(i)}
				reqCtx.LLM = &httputils.LLMRequest{Model: strconv.Itoa(i)}
				mdlwr.ServeHTTP(httptest.NewRecorder(),
					newTestReq(t, http.MethodPost, "http://localhost/", nil, reqCtx))
			}

			assert.Equal(t, 10, reader.GetCount(metrics.HTTPServerRequestDuration.Definition,
				metrics.AttrHTTPResponseStatusCode.Int(http.StatusForbidden)))
			for _, def := range []*metrics.Definition{
				metrics.GRPCCalls.Definition,
				metrics.KubernetesRequests.Definition,
				metrics.MCPOperations.Definition,
				metrics.LLMRequests.Definition,
			} {
				assert.Empty(t, reader.ListPoints(def), def.Name)
			}
		})
	}
}

func BenchmarkServeHTTP(b *testing.B) {
	metricstest.New(b)
	svc := newTestSvc(corev1.Service_Spec_HTTP)
	mdlwr, err := New(b.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("0123456789"))
	}), metricutils.NewServiceMetrics(func() *corev1.Service { return svc }))
	assert.Nil(b, err)

	req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	req = req.WithContext(context.WithValue(req.Context(),
		middlewares.CtxRequestContext, newAuthorizedReqCtx(svc)))

	b.ReportAllocs()
	for b.Loop() {
		mdlwr.ServeHTTP(httptest.NewRecorder(), req)
	}
}
