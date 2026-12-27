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

package retry

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestMiddleware(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	{
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		})
		mdlwr, err := New(ctx, next)
		assert.Nil(t, err)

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

		respBody := utilrand.GetRandomString(128)
		now := time.Now()
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			zap.L().Debug("Since====", zap.Int64("dur", time.Since(now).Milliseconds()))
			if time.Since(now) < 3*time.Second {
				w.WriteHeader(http.StatusBadGateway)
			} else {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(respBody))
			}
		})
		mdlwr, err := New(ctx, next)
		assert.Nil(t, err)

		req := httptest.NewRequest(http.MethodGet, "http://localhost/prefix/v1", nil)

		req = req.WithContext(context.WithValue(context.Background(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				CreatedAt: time.Now(),
				ServiceConfig: &corev1.Service_Spec_Config{
					Type: &corev1.Service_Spec_Config_Http{
						Http: &corev1.Service_Spec_Config_HTTP{
							Retry: &corev1.Service_Spec_Config_HTTP_Retry{},
						},
					},
				},
			}))

		rw := httptest.NewRecorder()
		mdlwr.ServeHTTP(rw, req)

		resp := rw.Result()
		body, err := io.ReadAll(resp.Body)
		assert.Nil(t, err)

		assert.Equal(t, http.StatusOK, rw.Result().StatusCode)
		assert.Equal(t, string(body), respBody)
	}

	{

		respBody := utilrand.GetRandomString(128)
		now := time.Now()
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			zap.L().Debug("Since====", zap.Int64("dur", time.Since(now).Milliseconds()))
			if time.Since(now) < 6*time.Second {
				w.WriteHeader(http.StatusBadGateway)
			} else {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(respBody))
			}
		})
		mdlwr, err := New(ctx, next)
		assert.Nil(t, err)

		req := httptest.NewRequest(http.MethodGet, "http://localhost/prefix/v1", nil)

		req = req.WithContext(context.WithValue(context.Background(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				CreatedAt: time.Now(),
				ServiceConfig: &corev1.Service_Spec_Config{
					Type: &corev1.Service_Spec_Config_Http{
						Http: &corev1.Service_Spec_Config_HTTP{
							Retry: &corev1.Service_Spec_Config_HTTP_Retry{
								MaxElapsedTime: &metav1.Duration{
									Type: &metav1.Duration_Milliseconds{
										Milliseconds: 2000,
									},
								},
							},
						},
					},
				},
			}))

		rw := httptest.NewRecorder()
		mdlwr.ServeHTTP(rw, req)

		assert.Equal(t, http.StatusBadGateway, rw.Result().StatusCode)
	}

}

func TestRetryStatusPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		custom []int32
		all5xx bool
		want   int
	}{
		{"Success", 200, nil, false, 1},
		{"ClientError", 400, nil, true, 1},
		{"NotFound", 404, nil, false, 1},
		{"InternalErrorDefault", 500, nil, false, 1},
		{"BadGateway", 502, nil, false, 4},
		{"Unavailable", 503, nil, false, 4},
		{"GatewayTimeout", 504, nil, false, 4},
		{"InternalErrorEnabled", 500, nil, true, 4},
		{"CustomRateLimit", 429, []int32{429}, false, 4},
		{"UnlistedClientError", 400, []int32{429}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reqCtx := newRetryReqCtx(nil)
			retryCfg := reqCtx.ServiceConfig.GetHttp().Retry
			retryCfg.StatusCodes = tc.custom
			retryCfg.RetryOnServerErrors = tc.all5xx
			attempts := 0
			h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts++
				w.WriteHeader(tc.status)
			}))
			assert.Nil(t, err)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext, reqCtx))
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			assert.Equal(t, tc.want, attempts)
			assert.Equal(t, tc.status, rw.Code)
		})
	}
}

func TestRetryDiscardsFailedResponse(t *testing.T) {
	reqCtx := newRetryReqCtx(nil)
	var attempts int
	h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.Header().Set("X-Failed-Attempt", "true")
			w.WriteHeader(http.StatusBadGateway)
			_, err := w.Write([]byte("failed"))
			assert.Nil(t, err)
			return
		}
		w.Header().Set("X-Success", "true")
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte("success"))
	}))
	assert.Nil(t, err)
	req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader("payload"))
	req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext, reqCtx))
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	assert.Equal(t, 2, attempts)
	assert.Equal(t, http.StatusCreated, rw.Code)
	assert.Equal(t, "success", rw.Body.String())
	assert.Empty(t, rw.Header().Get("X-Failed-Attempt"))
	assert.Equal(t, "true", rw.Header().Get("X-Success"))
}

func TestRetryDiscardsImplicitRetriableBody(t *testing.T) {
	reqCtx := newRetryReqCtx(nil)
	reqCtx.ServiceConfig.GetHttp().Retry.StatusCodes = []int32{http.StatusOK}
	var attempts int
	h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 4 {
			w.Write([]byte("discarded"))
			return
		}
		w.Write([]byte("final"))
	}))
	require.Nil(t, err)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext, reqCtx))
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	assert.Equal(t, 4, attempts)
	assert.Equal(t, "final", rw.Body.String())
}

func TestRetryPreservesImplicitResponseHeaders(t *testing.T) {
	for _, flush := range []bool{false, true} {
		t.Run(fmt.Sprintf("Flush%t", flush), func(t *testing.T) {
			h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Empty-Response", "present")
				if flush {
					w.(http.Flusher).Flush()
				}
			}))
			assert.Nil(t, err)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext, newRetryReqCtx(nil)))
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, "present", rw.Result().Header.Get("X-Empty-Response"))
			if flush {
				assert.True(t, rw.Flushed)
			}
		})
	}
}

func TestRetryCancellationStopsAttempts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var attempts int
	reqCtx := newRetryReqCtx(nil)
	h, err := New(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		reqCtx.SetUpstreamOutcome(middlewares.UpstreamOutcomeResponse, http.StatusBadGateway)
		w.WriteHeader(http.StatusBadGateway)
		cancel()
	}))
	assert.Nil(t, err)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(ctx, middlewares.CtxRequestContext, reqCtx))
	h.ServeHTTP(httptest.NewRecorder(), req)
	assert.Equal(t, 1, attempts)
	assert.Equal(t, middlewares.UpstreamOutcomeError, reqCtx.UpstreamOutcome.Kind)
	assert.ErrorIs(t, reqCtx.UpstreamOutcome.Err, context.Canceled)
}

func TestRetryBodyReadError(t *testing.T) {
	called := false
	h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	assert.Nil(t, err)
	req := httptest.NewRequest(http.MethodPut, "/", iotest.ErrReader(io.ErrUnexpectedEOF))
	req.ContentLength = 10
	req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext, newRetryReqCtx(nil)))
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	assert.False(t, called)
	assert.Equal(t, http.StatusBadRequest, rw.Code)
}

func TestRetryBodySizeLimits(t *testing.T) {
	assert.Equal(t, int64(defaultMaxBodySize), getMaxBodySize(nil))
	cfg := &corev1.Service_Spec_Config{Type: &corev1.Service_Spec_Config_Http{
		Http: &corev1.Service_Spec_Config_HTTP{Body: &corev1.Service_Spec_Config_HTTP_Body{}},
	}}
	for _, tc := range []struct {
		size uint32
		want int64
	}{{0, defaultMaxBodySize}, {1, 1}, {maxBodySize, maxBodySize}, {maxBodySize + 1, maxBodySize}, {^uint32(0), maxBodySize}} {
		cfg.GetHttp().Body.MaxRequestSize = tc.size
		assert.Equal(t, tc.want, getMaxBodySize(cfg))
	}
}

func TestRetryInformationalResponses(t *testing.T) {
	payload := strings.Repeat("request payload ", 64)
	for _, tc := range []struct {
		name     string
		info     int
		statuses []int
	}{
		{"EarlyHints", http.StatusEarlyHints, []int{http.StatusForbidden}},
		{"Processing", http.StatusProcessing, []int{http.StatusNotFound}},
		{"EarlyHintsSuccess", http.StatusEarlyHints, []int{http.StatusOK}},
		{"EarlyHintsRetried", http.StatusEarlyHints, []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusCreated}},
		{"EarlyHintsExhausted", http.StatusEarlyHints, []int{http.StatusBadGateway, http.StatusBadGateway, http.StatusBadGateway, http.StatusBadGateway}},
		{"Continue", http.StatusContinue, []int{http.StatusForbidden}},
		{"ContinueRetried", http.StatusContinue, []int{http.StatusBadGateway, http.StatusCreated}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempt := int(attempts.Add(1))
				if tc.info != http.StatusContinue {
					w.Header().Set("Link", "</style.css>; rel=preload; as=style")
					w.WriteHeader(tc.info)
					w.Header().Del("Link")
				}
				body, err := io.ReadAll(r.Body)
				assert.Nil(t, err)
				assert.Equal(t, payload, string(body))
				w.Header().Set("X-Attempt", fmt.Sprint(attempt))
				w.WriteHeader(tc.statuses[attempt-1])
				w.Write([]byte(fmt.Sprintf("body-%d", attempt)))
			}))
			t.Cleanup(upstream.Close)
			upstreamURL, err := url.Parse(upstream.URL)
			require.Nil(t, err)
			transport := &http.Transport{ExpectContinueTimeout: time.Second}
			t.Cleanup(transport.CloseIdleConnections)
			h, err := New(t.Context(), &httputil.ReverseProxy{
				Transport: transport,
				Rewrite: func(pr *httputil.ProxyRequest) {
					pr.SetURL(upstreamURL)
				},
			})
			require.Nil(t, err)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middlewares.CtxRequestContext, newRetryReqCtx(nil))))
			}))
			t.Cleanup(srv.Close)
			var infos []int
			ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
				Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
					infos = append(infos, code)
					return nil
				},
			})
			req, err := http.NewRequestWithContext(ctx, http.MethodPut, srv.URL, strings.NewReader(payload))
			require.Nil(t, err)
			if tc.info == http.StatusContinue {
				req.Header.Set("Expect", "100-continue")
			}
			client := &http.Client{
				Transport: &http.Transport{ExpectContinueTimeout: 5 * time.Second},
				Timeout:   10 * time.Second,
			}
			defer client.CloseIdleConnections()
			resp, err := client.Do(req)
			require.Nil(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			require.Nil(t, err)
			wantAttempts := len(tc.statuses)
			assert.Equal(t, int32(wantAttempts), attempts.Load())
			assert.Equal(t, tc.statuses[wantAttempts-1], resp.StatusCode)
			assert.Equal(t, fmt.Sprintf("body-%d", wantAttempts), string(body))
			assert.Equal(t, fmt.Sprint(wantAttempts), resp.Header.Get("X-Attempt"))
			assert.Empty(t, resp.Header.Get("Link"))
			if tc.info == http.StatusContinue {
				assert.Equal(t, []int{http.StatusContinue}, infos)
			} else {
				assert.Empty(t, infos)
			}
		})
	}
}

func TestRetryIgnoresInformationalStatus(t *testing.T) {
	for _, info := range []int{http.StatusContinue, http.StatusProcessing, http.StatusEarlyHints} {
		t.Run(fmt.Sprint(info), func(t *testing.T) {
			attempts := 0
			h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts++
				w.WriteHeader(info)
				if attempts == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					w.Write([]byte("discarded"))
					return
				}
				w.Header().Set("X-Final", "true")
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte("forbidden"))
			}))
			require.Nil(t, err)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext, newRetryReqCtx(nil)))
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			assert.Equal(t, 2, attempts)
			assert.Equal(t, http.StatusForbidden, rw.Code)
			assert.Equal(t, "true", rw.Result().Header.Get("X-Final"))
			assert.Equal(t, "forbidden", rw.Body.String())
		})
	}
}

func newRetryReqCtx(svc *corev1.Service) *middlewares.RequestContext {
	return &middlewares.RequestContext{
		CreatedAt: time.Now(),
		Service:   svc,
		ServiceConfig: &corev1.Service_Spec_Config{
			Type: &corev1.Service_Spec_Config_Http{
				Http: &corev1.Service_Spec_Config_HTTP{
					Retry: &corev1.Service_Spec_Config_HTTP_Retry{
						MaxRetries: 4,
						InitialInterval: &metav1.Duration{
							Type: &metav1.Duration_Milliseconds{
								Milliseconds: 1,
							},
						},
					},
				},
			},
		},
	}
}

func serveRetry(t *testing.T, reqCtx *middlewares.RequestContext,
	req *http.Request) (int, int) {
	t.Helper()

	ctx := context.Background()

	var attempts int
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusBadGateway)
	})

	mdlwr, err := New(ctx, next)
	assert.Nil(t, err)

	req = req.WithContext(context.WithValue(context.Background(),
		middlewares.CtxRequestContext, reqCtx))

	rw := httptest.NewRecorder()
	mdlwr.ServeHTTP(rw, req)

	return attempts, rw.Result().StatusCode
}

func TestNonIdempotentMethodsAreNotRetried(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodConnect} {
		req := httptest.NewRequest(method, "http://localhost/v1",
			strings.NewReader("body"))

		attempts, statusCode := serveRetry(t, newRetryReqCtx(nil), req)

		assert.Equal(t, 1, attempts, method)
		assert.Equal(t, http.StatusBadGateway, statusCode, method)
	}
}

func TestIdempotentMethodsAreRetried(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead,
		http.MethodOptions, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "http://localhost/v1",
			strings.NewReader("body"))

		attempts, statusCode := serveRetry(t, newRetryReqCtx(nil), req)

		assert.Equal(t, 4, attempts, method)
		assert.Equal(t, http.StatusBadGateway, statusCode, method)
	}
}

func TestUpgradeAndGRPCAreNotRetried(t *testing.T) {
	{
		req := httptest.NewRequest(http.MethodGet, "http://localhost/v1", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")

		attempts, _ := serveRetry(t, newRetryReqCtx(nil), req)
		assert.Equal(t, 1, attempts)
	}

	{
		req := httptest.NewRequest(http.MethodGet, "http://localhost/v1", nil)
		req.Header.Set("Content-Type", "application/grpc+proto")

		attempts, _ := serveRetry(t, newRetryReqCtx(nil), req)
		assert.Equal(t, 1, attempts)
	}

	{
		svc := &corev1.Service{
			Metadata: &metav1.Metadata{Name: "tst.default"},
			Spec:     &corev1.Service_Spec{Mode: corev1.Service_Spec_GRPC},
			Status:   &corev1.Service_Status{},
		}

		req := httptest.NewRequest(http.MethodGet, "http://localhost/v1", nil)

		attempts, _ := serveRetry(t, newRetryReqCtx(svc), req)
		assert.Equal(t, 1, attempts)
	}
}

func TestOversizedAndStreamingBodiesAreNotRetried(t *testing.T) {
	{
		req := httptest.NewRequest(http.MethodPut, "http://localhost/v1",
			strings.NewReader(strings.Repeat("a", 16)))
		req.ContentLength = -1

		attempts, _ := serveRetry(t, newRetryReqCtx(nil), req)
		assert.Equal(t, 1, attempts)
	}

	{
		reqCtx := newRetryReqCtx(nil)
		reqCtx.ServiceConfig.GetHttp().Body = &corev1.Service_Spec_Config_HTTP_Body{
			MaxRequestSize: 8,
		}

		req := httptest.NewRequest(http.MethodPut, "http://localhost/v1",
			strings.NewReader(strings.Repeat("a", 16)))

		attempts, _ := serveRetry(t, reqCtx, req)
		assert.Equal(t, 1, attempts)
	}

	{
		reqCtx := newRetryReqCtx(nil)
		reqCtx.ServiceConfig.GetHttp().Body = &corev1.Service_Spec_Config_HTTP_Body{
			MaxRequestSize: 64,
		}

		req := httptest.NewRequest(http.MethodPut, "http://localhost/v1",
			strings.NewReader(strings.Repeat("a", 16)))

		attempts, _ := serveRetry(t, reqCtx, req)
		assert.Equal(t, 4, attempts)
	}
}

func TestBufferedBodyIsReusedAndReplayed(t *testing.T) {
	ctx := context.Background()

	reqCtx := newRetryReqCtx(nil)
	reqCtx.Body = []byte("buffered-body")

	var bodies []string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.Nil(t, err)
		bodies = append(bodies, string(body))
		w.WriteHeader(http.StatusBadGateway)
	})

	mdlwr, err := New(ctx, next)
	assert.Nil(t, err)

	req := httptest.NewRequest(http.MethodPut, "http://localhost/v1",
		strings.NewReader("stale-body"))
	req = req.WithContext(context.WithValue(context.Background(),
		middlewares.CtxRequestContext, reqCtx))

	rw := httptest.NewRecorder()
	mdlwr.ServeHTTP(rw, req)

	assert.Equal(t, []string{
		"buffered-body", "buffered-body", "buffered-body", "buffered-body",
	}, bodies)
}

func TestRetryImplicitResponseModes(t *testing.T) {
	for _, policy := range []struct {
		name         string
		retryOK      bool
		firstFailure bool
		wantAttempts int
	}{
		{name: "Default", wantAttempts: 1},
		{name: "RetriableOK", retryOK: true, wantAttempts: 4},
		{name: "GatewayThenImplicit", firstFailure: true, wantAttempts: 2},
	} {
		for _, mode := range []string{"HeadersOnly", "Write", "Flush", "FlushThenWrite", "WriteThenFlush", "EmptyWrite"} {
			t.Run(policy.name+"/"+mode, func(t *testing.T) {
				reqCtx := newRetryReqCtx(nil)
				if policy.retryOK {
					reqCtx.ServiceConfig.GetHttp().Retry.StatusCodes = []int32{http.StatusOK}
				}
				rw := httptest.NewRecorder()
				attempts := 0
				h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					attempts++
					w.Header().Set("X-Attempt", fmt.Sprint(attempts))
					if attempts < policy.wantAttempts {
						w.Header().Set("X-Discarded", "true")
						w.Header().Add("Set-Cookie", "discarded=1")
					} else {
						w.Header().Set("X-Final", "true")
						w.Header().Add("Set-Cookie", "final=1")
					}
					if policy.firstFailure && attempts == 1 {
						w.WriteHeader(http.StatusBadGateway)
						_, err := w.Write([]byte("discarded"))
						assert.Nil(t, err)
						w.(http.Flusher).Flush()
						assert.False(t, rw.Flushed)
						assert.Empty(t, rw.Body.String())
						return
					}
					write := func() {
						for _, body := range []string{fmt.Sprintf("body-%d", attempts), "-tail"} {
							n, err := w.Write([]byte(body))
							assert.Nil(t, err)
							assert.Equal(t, len(body), n)
						}
					}
					switch mode {
					case "Write":
						write()
					case "Flush":
						w.(http.Flusher).Flush()
					case "FlushThenWrite":
						w.(http.Flusher).Flush()
						write()
					case "WriteThenFlush":
						write()
						w.(http.Flusher).Flush()
					case "EmptyWrite":
						n, err := w.Write(nil)
						assert.Nil(t, err)
						assert.Zero(t, n)
					}
					if attempts < policy.wantAttempts {
						assert.Empty(t, rw.Body.String())
						assert.False(t, rw.Flushed)
					} else if strings.Contains(mode, "Flush") {
						assert.True(t, rw.Flushed)
					}
				}))
				require.Nil(t, err)
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext, reqCtx))
				h.ServeHTTP(rw, req)
				assert.Equal(t, policy.wantAttempts, attempts)
				response := rw.Result()
				defer response.Body.Close()
				assert.Equal(t, http.StatusOK, response.StatusCode)
				assert.Equal(t, fmt.Sprint(policy.wantAttempts), response.Header.Get("X-Attempt"))
				assert.Equal(t, "true", response.Header.Get("X-Final"))
				assert.Empty(t, response.Header.Get("X-Discarded"))
				require.Len(t, response.Cookies(), 1)
				assert.Equal(t, "final", response.Cookies()[0].Name)
				want := ""
				if mode == "Write" || mode == "FlushThenWrite" || mode == "WriteThenFlush" {
					want = fmt.Sprintf("body-%d-tail", policy.wantAttempts)
				}
				assert.Equal(t, want, rw.Body.String())
			})
		}
	}
}

func TestRetryFlushHonorsCommittedStatus(t *testing.T) {
	for _, retryFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("RetryFirst%t", retryFirst), func(t *testing.T) {
			attempts := 0
			rw := httptest.NewRecorder()
			h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts++
				if retryFirst && attempts == 1 {
					w.Header().Set("X-Discarded", "true")
					w.WriteHeader(http.StatusServiceUnavailable)
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
					w.Write([]byte("discarded"))
					assert.False(t, rw.Flushed)
					assert.Empty(t, rw.Body.String())
					return
				}
				w.Header().Set("X-Final", "true")
				w.WriteHeader(http.StatusCreated)
				w.WriteHeader(http.StatusBadGateway)
				w.(http.Flusher).Flush()
				assert.True(t, rw.Flushed)
				w.Write([]byte("final"))
			}))
			require.Nil(t, err)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext, newRetryReqCtx(nil)))
			h.ServeHTTP(rw, req)
			wantAttempts := 1
			if retryFirst {
				wantAttempts = 2
			}
			assert.Equal(t, wantAttempts, attempts)
			assert.Equal(t, http.StatusCreated, rw.Result().StatusCode)
			assert.Equal(t, "true", rw.Result().Header.Get("X-Final"))
			assert.Empty(t, rw.Result().Header.Get("X-Discarded"))
			assert.Equal(t, "final", rw.Body.String())
		})
	}
}

type tstRetryWriteErrorWriter struct {
	http.ResponseWriter
	calls int
}

func (w *tstRetryWriteErrorWriter) Write(buf []byte) (int, error) {
	w.calls++
	return 0, io.ErrClosedPipe
}

func TestRetryImplicitWriteErrorPropagation(t *testing.T) {
	reqCtx := newRetryReqCtx(nil)
	reqCtx.ServiceConfig.GetHttp().Retry.StatusCodes = []int32{http.StatusOK}
	rw := &tstRetryWriteErrorWriter{ResponseWriter: httptest.NewRecorder()}
	attempts := 0
	h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		body := []byte("response")
		n, err := w.Write(body)
		if attempts < 4 {
			assert.Equal(t, len(body), n)
			assert.Nil(t, err)
		} else {
			assert.Zero(t, n)
			assert.ErrorIs(t, err, io.ErrClosedPipe)
		}
	}))
	require.Nil(t, err)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext, reqCtx))
	h.ServeHTTP(rw, req)
	assert.Equal(t, 4, attempts)
	assert.Equal(t, 1, rw.calls)
}

func TestRetryFlushStreamsFinalResponse(t *testing.T) {
	for _, retryOK := range []bool{false, true} {
		t.Run(fmt.Sprintf("RetriableOK%t", retryOK), func(t *testing.T) {
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			var attempts atomic.Int32
			h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempt := attempts.Add(1)
				w.Header().Set("X-Attempt", fmt.Sprint(attempt))
				if retryOK && attempt < 4 {
					w.Header().Set("X-Discarded", "true")
					w.Write([]byte("discarded"))
					w.(http.Flusher).Flush()
					return
				}
				w.Header().Set("X-Final", "true")
				w.(http.Flusher).Flush()
				select {
				case <-release:
					w.Write([]byte("streamed response"))
				case <-r.Context().Done():
				}
			}))
			require.Nil(t, err)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqCtx := newRetryReqCtx(nil)
				if retryOK {
					reqCtx.ServiceConfig.GetHttp().Retry.StatusCodes = []int32{http.StatusOK}
				}
				h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middlewares.CtxRequestContext, reqCtx)))
			}))
			t.Cleanup(func() { unblock(); srv.Close() })
			client := &http.Client{Timeout: 5 * time.Second}
			defer client.CloseIdleConnections()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
			require.Nil(t, err)
			type result struct {
				response *http.Response
				err      error
			}
			done := make(chan result, 1)
			go func() {
				response, err := client.Do(req)
				done <- result{response: response, err: err}
			}()
			var response *http.Response
			select {
			case got := <-done:
				require.Nil(t, got.err)
				response = got.response
			case <-time.After(2 * time.Second):
				t.Fatal("The response headers were not flushed before the handler returned")
			}
			defer response.Body.Close()
			wantAttempts := int32(1)
			if retryOK {
				wantAttempts = 4
			}
			assert.Equal(t, wantAttempts, attempts.Load())
			assert.Equal(t, http.StatusOK, response.StatusCode)
			assert.Equal(t, fmt.Sprint(wantAttempts), response.Header.Get("X-Attempt"))
			assert.Equal(t, "true", response.Header.Get("X-Final"))
			assert.Empty(t, response.Header.Get("X-Discarded"))
			unblock()
			body, err := io.ReadAll(response.Body)
			require.Nil(t, err)
			assert.Equal(t, "streamed response", string(body))
		})
	}
}
