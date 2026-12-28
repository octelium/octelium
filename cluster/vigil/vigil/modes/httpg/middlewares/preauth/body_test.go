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
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/octovigilc"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type tstAuthenticator struct {
	mu              sync.Mutex
	isAuthenticated bool
	err             error
	reqs            []*octovigilc.AuthenticateAndAuthorizeRequest
}

func (a *tstAuthenticator) Authenticate(ctx context.Context, req *octovigilc.AuthenticateAndAuthorizeRequest) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reqs = append(a.reqs, req)
	return a.isAuthenticated, a.err
}

func (a *tstAuthenticator) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.reqs)
}

type tstServiceType int

const (
	tstServiceHTTP tstServiceType = iota
	tstServiceJSON
	tstServiceSigV4
	tstServiceLLM
	tstServiceMCP
	tstServicePreAuth
	tstServiceAnonymous
)

func newTestBodyService(typ tstServiceType) *corev1.Service {
	httpC := &corev1.Service_Spec_Config_HTTP{EnableRequestBuffering: true}
	ret := &corev1.Service{Spec: &corev1.Service_Spec{
		Mode:   corev1.Service_Spec_HTTP,
		Config: &corev1.Service_Spec_Config{Type: &corev1.Service_Spec_Config_Http{Http: httpC}},
	}}

	switch typ {
	case tstServiceJSON:
		httpC.Body = &corev1.Service_Spec_Config_HTTP_Body{Mode: corev1.Service_Spec_Config_HTTP_Body_JSON}
	case tstServiceSigV4:
		httpC.EnableRequestBuffering = false
		httpC.Auth = &corev1.Service_Spec_Config_HTTP_Auth{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Sigv4_{Sigv4: &corev1.Service_Spec_Config_HTTP_Auth_Sigv4{}},
		}
	case tstServiceLLM:
		ret.Spec.Mode = corev1.Service_Spec_LLM
		ret.Spec.Config = &corev1.Service_Spec_Config{}
	case tstServiceMCP:
		ret.Spec.Mode = corev1.Service_Spec_MCP
		ret.Spec.Config = &corev1.Service_Spec_Config{}
	case tstServicePreAuth:
		httpC.Plugins = []*corev1.Service_Spec_Config_HTTP_Plugin{{
			Name: "plugin", Phase: corev1.Service_Spec_Config_HTTP_Plugin_PRE_AUTH,
		}}
	case tstServiceAnonymous:
		ret.Spec.IsAnonymous = true
	}

	return ret
}

func newTestBodyMiddleware(authenticator *tstAuthenticator, next http.HandlerFunc) *middleware {
	return &middleware{
		authenticator: authenticator,
		bodyMemory:    middlewares.NewBodyMemory(),
		next:          next,
	}
}

func newTestJSONBody(size int) string {
	return `{"text":"` + strings.Repeat("a", size-len(`{"text":""}`)) + `"}`
}

func TestBodyAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name       string
		typ        tstServiceType
		size       int
		isUnknown  bool
		isPreAuth  bool
		bodyFormat func(size int) string
	}{
		{name: "Empty", typ: tstServiceLLM},
		{name: "Small", typ: tstServiceLLM, size: 1024},
		{name: "SmallUnknown", typ: tstServiceLLM, size: 1024, isUnknown: true},
		{name: "Boundary", typ: tstServiceLLM, size: maxPreAuthBodySize},
		{name: "BoundaryUnknown", typ: tstServiceLLM, size: maxPreAuthBodySize, isUnknown: true},
		{name: "Large", typ: tstServiceLLM, size: maxPreAuthBodySize + 1, isPreAuth: true},
		{name: "LargeUnknown", typ: tstServiceLLM, size: maxPreAuthBodySize + 1, isUnknown: true, isPreAuth: true},
		{name: "LargeHTTP", typ: tstServiceHTTP, size: 1024 * 1024, isPreAuth: true},
		{name: "LargeJSON", typ: tstServiceJSON, size: 1024 * 1024, isPreAuth: true},
		{name: "LargeMCP", typ: tstServiceMCP, size: 1024 * 1024, isPreAuth: true},
		{name: "LargeSigV4", typ: tstServiceSigV4, size: 1024 * 1024, isPreAuth: true},
		{name: "LargePreAuthPlugin", typ: tstServicePreAuth, size: 1024 * 1024},
		{name: "LargeAnonymous", typ: tstServiceAnonymous, size: 1024 * 1024},
		{name: "ExpensiveJSON", typ: tstServiceLLM, size: 400 * 1024, isPreAuth: true, bodyFormat: func(size int) string {
			return `{"messages":[` + strings.Repeat(`{"a":0},`, size/8) + `{}]}`
		}},
		{name: "ExpensiveText", typ: tstServiceHTTP, size: 400 * 1024, bodyFormat: func(size int) string {
			return `{"messages":[` + strings.Repeat(`{"a":0},`, size/8) + `{}]}`
		}},
	} {
		for _, auth := range []struct {
			name            string
			isAuthenticated bool
			err             error
			code            int
		}{
			{name: "Authenticated", isAuthenticated: true},
			{name: "Unauthenticated"},
			{name: "Internal", err: status.Error(codes.Internal, "internal")},
			{name: "Unavailable", err: status.Error(codes.Unavailable, "unavailable"), code: http.StatusServiceUnavailable},
			{name: "DeadlineExceeded", err: status.Error(codes.DeadlineExceeded, "deadline"), code: http.StatusServiceUnavailable},
			{name: "Canceled", err: status.Error(codes.Canceled, "canceled"), code: http.StatusBadRequest},
		} {
			t.Run(tc.name+"/"+auth.name, func(t *testing.T) {
				var body string
				switch {
				case tc.bodyFormat != nil:
					body = tc.bodyFormat(tc.size)
				case tc.size > 0:
					body = newTestJSONBody(tc.size)
				}

				reader := &tstBodyReader{reader: strings.NewReader(body)}
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions?a=b", reader)
				req.Header.Set("Authorization", "Bearer token")
				req.Header.Set("X-Invalid", "\xff")
				req.ContentLength = int64(len(body))
				if tc.isUnknown {
					req.ContentLength = -1
				}
				reqCtx := &middlewares.RequestContext{Service: newTestBodyService(tc.typ)}
				req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext, reqCtx))

				isDenied := tc.isPreAuth && !auth.isAuthenticated && auth.err == nil
				var reached bool
				authenticator := &tstAuthenticator{isAuthenticated: auth.isAuthenticated, err: auth.err}
				m := newTestBodyMiddleware(authenticator, func(w http.ResponseWriter, r *http.Request) {
					reached = true
					assert.Equal(t, isDenied, reqCtx.IsPreAuthDenied)
					assert.Equal(t, tc.typ != tstServiceAnonymous && tc.typ != tstServicePreAuth && !tc.isPreAuth,
						reqCtx.BodyReservation.IsPreAuth())
					got, err := io.ReadAll(r.Body)
					assert.Nil(t, err)
					if isDenied {
						assert.Empty(t, got)
						assert.Empty(t, reqCtx.Body)
						assert.Nil(t, reqCtx.BodyJSONMap)
						assert.Zero(t, r.ContentLength)
					} else {
						assert.Equal(t, body, string(got))
						assert.Equal(t, body, string(reqCtx.Body))
						assert.Equal(t, int64(len(body)), r.ContentLength)
					}
					assert.NotNil(t, reqCtx.DownstreamRequest)
				})

				w := httptest.NewRecorder()
				m.ServeHTTP(w, req)

				assert.True(t, reader.closed)
				if !tc.isPreAuth {
					assert.True(t, reached)
					assert.Zero(t, authenticator.count())
					return
				}

				assert.Equal(t, auth.code == 0, reached)
				if auth.code != 0 {
					assert.Equal(t, auth.code, w.Code)
				}
				assert.Equal(t, len(body), reader.read)

				require.Equal(t, 1, authenticator.count())
				authReq := authenticator.reqs[0]
				assert.Same(t, reqCtx.Service, authReq.Service)
				httpC := authReq.Request.Request.GetHttp()
				assert.Equal(t, "Bearer token", httpC.Headers["authorization"])
				assert.Equal(t, "/v1/chat/completions", httpC.Path)
				assert.Equal(t, "/v1/chat/completions?a=b", httpC.Uri)
				assert.True(t, httpC.IsBodyOmitted)
				assert.Empty(t, httpC.Body)
				assert.True(t, utf8.ValidString(httpC.Headers["x-invalid"]))
			})
		}
	}
}

func TestBodyMemoryIsReleased(t *testing.T) {
	authenticator := &tstAuthenticator{isAuthenticated: true}
	size := maxPreAuthBodySize
	m := newTestBodyMiddleware(authenticator, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/panic" {
			panic(http.ErrAbortHandler)
		}
	})

	for i := range 1000 {
		req := httptest.NewRequest(http.MethodPost, []string{"/", "/panic"}[i%2], bytes.NewReader(make([]byte, size)))
		req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext,
			&middlewares.RequestContext{Service: newTestBodyService(tstServiceHTTP)}))
		w := httptest.NewRecorder()
		func() {
			defer func() { recover() }()
			m.ServeHTTP(w, req)
		}()
		require.Equal(t, http.StatusOK, w.Code)
	}
	assert.Zero(t, authenticator.count())
}

func TestBodyPreAuthMemoryExhausted(t *testing.T) {
	const requests = 200
	authenticator := &tstAuthenticator{isAuthenticated: true}
	unblockCh := make(chan struct{})
	reachedCh := make(chan bool, requests)
	m := newTestBodyMiddleware(authenticator, func(w http.ResponseWriter, r *http.Request) {
		reachedCh <- middlewares.GetCtxRequestContext(r.Context()).BodyReservation.IsPreAuth()
		<-unblockCh
	})

	var wg sync.WaitGroup
	for range requests {
		wg.Go(func() {
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, maxPreAuthBodySize)))
			req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext,
				&middlewares.RequestContext{Service: newTestBodyService(tstServiceHTTP)}))
			w := httptest.NewRecorder()
			m.ServeHTTP(w, req)
			assert.Equal(t, http.StatusOK, w.Code)
		})
	}

	var preAuth int
	for range requests {
		if <-reachedCh {
			preAuth++
		}
	}
	close(unblockCh)
	wg.Wait()

	assert.Greater(t, preAuth, 0)
	assert.LessOrEqual(t, preAuth, 128)
	assert.Equal(t, requests-preAuth, authenticator.count())
}

func TestBodyUploadIsKeptUntilParsed(t *testing.T) {
	const (
		mib  = 1024 * 1024
		size = 7 * mib
	)

	synctest.Test(t, func(t *testing.T) {
		var reached bool
		var m *middleware
		m = newTestBodyMiddleware(&tstAuthenticator{isAuthenticated: true}, func(w http.ResponseWriter, r *http.Request) {
			reached = true
			assert.Nil(t, m.bodyMemory.NewReservation(false).GrowUpload(r.Context(), size))
		})

		upload := m.bodyMemory.NewReservation(false)
		require.Nil(t, upload.GrowUpload(t.Context(), 212*mib))
		retained := m.bodyMemory.NewReservation(false)
		require.Nil(t, retained.Grow(t.Context(), 200*mib))

		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(newTestJSONBody(size)))
		req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext,
			&middlewares.RequestContext{Service: newTestBodyService(tstServiceLLM)}))
		w := httptest.NewRecorder()
		var wg sync.WaitGroup
		wg.Go(func() { m.ServeHTTP(w, req) })
		synctest.Wait()
		assert.False(t, reached)

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		other := m.bodyMemory.NewReservation(false)
		assert.ErrorIs(t, other.GrowUpload(ctx, 2*mib), middlewares.ErrBodyMemoryExhausted)

		retained.Release()
		wg.Wait()
		assert.True(t, reached)
		assert.Equal(t, http.StatusOK, w.Code)
	})
}

type tstPipeListener struct {
	connCh  chan net.Conn
	closeCh chan struct{}
	once    sync.Once
}

func (l *tstPipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.connCh:
		return conn, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *tstPipeListener) Close() error {
	l.once.Do(func() { close(l.closeCh) })
	return nil
}

func (l *tstPipeListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *tstPipeListener) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.connCh <- server:
		return client, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

type tstBodyChunk struct {
	delay time.Duration
	size  int
}

type tstChunkedReader struct {
	ctx    context.Context
	chunks []tstBodyChunk
}

func (r *tstChunkedReader) Read(p []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, io.EOF
	}
	chunk := &r.chunks[0]
	select {
	case <-r.ctx.Done():
		return 0, r.ctx.Err()
	case <-time.After(chunk.delay):
	}
	chunk.delay = 0
	n := min(len(p), chunk.size)
	clear(p[:n])
	chunk.size -= n
	if chunk.size == 0 {
		r.chunks = r.chunks[1:]
	}
	return n, nil
}

func repeatBodyChunks(n int, chunk tstBodyChunk) []tstBodyChunk {
	ret := make([]tstBodyChunk, n)
	for i := range ret {
		ret[i] = chunk
	}
	return ret
}

func TestBodyTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name            string
		chunks          []tstBodyChunk
		isPreAuth       bool
		isUnauth        bool
		isUnderPressure bool
		code            int
		elapsed         time.Duration
	}{
		{name: "Fast", chunks: []tstBodyChunk{{size: 1000}}, code: http.StatusOK},
		{name: "ShortDelay", chunks: []tstBodyChunk{{size: 1000}, {delay: time.Second, size: 1000}},
			code: http.StatusOK, elapsed: time.Second},
		{name: "LongDelay", chunks: []tstBodyChunk{{size: 1000}, {delay: 3 * time.Second, size: 1000}},
			isPreAuth: true, code: http.StatusOK, elapsed: 3 * time.Second},
		{name: "LongDelayUnauthenticated", chunks: []tstBodyChunk{{size: 1000}, {delay: 3 * time.Second, size: 1000}, {delay: time.Second, size: 1000}},
			isPreAuth: true, isUnauth: true, code: http.StatusUnauthorized, elapsed: 4 * time.Second},
		{name: "SlowUnauthenticated", chunks: repeatBodyChunks(100, tstBodyChunk{delay: 3 * time.Second, size: 1000}),
			isPreAuth: true, isUnauth: true, code: http.StatusUnauthorized, elapsed: 3*time.Second + bodyDiscardTimeout},
		{name: "StalledUnauthenticated", chunks: []tstBodyChunk{{size: maxPreAuthBodySize + 1}, {delay: time.Hour, size: 1000}},
			isPreAuth: true, isUnauth: true, code: http.StatusUnauthorized, elapsed: bodyDiscardTimeout},
		{name: "SlowUpload", chunks: repeatBodyChunks(20, tstBodyChunk{delay: 20 * time.Second, size: 1000}),
			isPreAuth: true, code: http.StatusOK, elapsed: 400 * time.Second},
		{name: "Stalled", chunks: []tstBodyChunk{{size: 1000}, {delay: time.Hour, size: 1000}},
			code: http.StatusRequestTimeout, elapsed: bodyIdleTimeout},
		{name: "SlowUnderPressure", chunks: repeatBodyChunks(100, tstBodyChunk{delay: time.Second, size: 1000}),
			isPreAuth: true, isUnderPressure: true, code: http.StatusRequestTimeout},
		{name: "FastUnderPressure", chunks: repeatBodyChunks(30, tstBodyChunk{delay: time.Second, size: 5000}),
			isPreAuth: true, isUnderPressure: true, code: http.StatusOK, elapsed: 30 * time.Second},
	} {
		for _, isHTTP2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/HTTP2-%t", tc.name, isHTTP2), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					authenticator := &tstAuthenticator{isAuthenticated: !tc.isUnauth}
					m := newTestBodyMiddleware(authenticator, func(w http.ResponseWriter, r *http.Request) {
						if middlewares.GetCtxRequestContext(r.Context()).IsPreAuthDenied {
							w.WriteHeader(http.StatusUnauthorized)
							return
						}
						time.Sleep(time.Minute)
						assert.Nil(t, r.Context().Err())
					})
					if tc.isUnderPressure {
						r := m.bodyMemory.NewReservation(false)
						defer r.Release()
						require.Nil(t, r.Grow(t.Context(), 400*1024*1024))
					}

					svc := newTestBodyService(tstServiceHTTP)
					lis := &tstPipeListener{connCh: make(chan net.Conn), closeCh: make(chan struct{})}
					protocols := &http.Protocols{}
					protocols.SetHTTP1(!isHTTP2)
					protocols.SetUnencryptedHTTP2(isHTTP2)
					srv := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						m.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middlewares.CtxRequestContext,
							&middlewares.RequestContext{Service: svc})))
					})}
					var wg sync.WaitGroup
					wg.Go(func() { srv.Serve(lis) })
					tr := &http.Transport{Protocols: protocols, DialContext: lis.dial}
					ctx, cancel := context.WithCancel(t.Context())
					defer func() {
						cancel()
						tr.CloseIdleConnections()
						srv.Close()
						wg.Wait()
						time.Sleep(time.Second)
					}()

					startedAt := time.Now()
					req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/",
						&tstChunkedReader{ctx: ctx, chunks: slices.Clone(tc.chunks)})
					require.Nil(t, err)
					resp, err := tr.RoundTrip(req)
					require.Nil(t, err, "%+v", err)
					defer resp.Body.Close()
					assert.Equal(t, tc.code, resp.StatusCode)
					elapsed := time.Since(startedAt)
					if tc.code == http.StatusOK {
						elapsed -= time.Minute
					}
					if tc.elapsed > 0 {
						assert.InDelta(t, tc.elapsed.Seconds(), elapsed.Seconds(), 6)
					} else {
						assert.Less(t, elapsed, 45*time.Second)
					}
					assert.Equal(t, tc.isPreAuth, authenticator.count() == 1)
				})
			})
		}
	}
}

func TestBodyDeadlineIsCleared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newTestBodyMiddleware(&tstAuthenticator{}, func(w http.ResponseWriter, r *http.Request) {
			w.Write(middlewares.GetCtxRequestContext(r.Context()).Body)
		})
		svc := newTestBodyService(tstServiceHTTP)
		lis := &tstPipeListener{connCh: make(chan net.Conn), closeCh: make(chan struct{})}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middlewares.CtxRequestContext,
				&middlewares.RequestContext{Service: svc})))
		})}
		var wg sync.WaitGroup
		wg.Go(func() { srv.Serve(lis) })
		defer func() {
			srv.Close()
			wg.Wait()
		}()

		conn, err := lis.dial(t.Context(), "", "")
		require.Nil(t, err)
		defer conn.Close()
		reader := bufio.NewReader(conn)
		for i := range 3 {
			body := fmt.Sprintf("body-%d", i)
			_, err := fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			require.Nil(t, err)
			resp, err := http.ReadResponse(reader, nil)
			require.Nil(t, err, "%+v", err)
			got, err := io.ReadAll(resp.Body)
			require.Nil(t, err)
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, body, string(got))
			time.Sleep(10 * time.Minute)
		}
	})
}

func TestBodyIsDiscarded(t *testing.T) {
	const limit = 1024 * 1024

	for _, tc := range []struct {
		name string
		size int
		code int
	}{
		{name: "Unauthenticated", size: limit, code: http.StatusUnauthorized},
		{name: "TooLarge", size: limit + 1, code: http.StatusRequestEntityTooLarge},
		{name: "FarTooLarge", size: 16 * limit, code: http.StatusRequestEntityTooLarge},
		{name: "MemoryExhausted", size: limit, code: http.StatusServiceUnavailable},
	} {
		for _, isUnknown := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", tc.name, isUnknown), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					body := &tstBodyReader{reader: bytes.NewReader(make([]byte, tc.size))}
					req := httptest.NewRequest(http.MethodPost, "/", body)
					req.ContentLength = int64(tc.size)
					if isUnknown {
						req.ContentLength = -1
					}
					svc := newTestBodyService(tstServiceHTTP)
					svc.Spec.Config.GetHttp().Body = &corev1.Service_Spec_Config_HTTP_Body{MaxRequestSize: limit}
					req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext,
						&middlewares.RequestContext{Service: svc}))

					authenticator := &tstAuthenticator{isAuthenticated: tc.code != http.StatusUnauthorized}
					m := newTestBodyMiddleware(authenticator, func(w http.ResponseWriter, r *http.Request) {
						assert.True(t, middlewares.GetCtxRequestContext(r.Context()).IsPreAuthDenied)
						w.WriteHeader(http.StatusUnauthorized)
					})
					if tc.code == http.StatusServiceUnavailable {
						r := m.bodyMemory.NewReservation(false)
						defer r.Release()
						for size := int64(1024 * 1024); r.Grow(t.Context(), size) == nil; size += 256 * 1024 {
						}
					}

					w := httptest.NewRecorder()
					m.ServeHTTP(w, req)
					assert.Equal(t, tc.code, w.Code)
					assert.Equal(t, min(tc.size, limit+1), body.read)
					assert.True(t, body.closed)
				})
			})
		}
	}
}

func TestBodyLengthMismatch(t *testing.T) {
	for _, contentLength := range []int64{1, 100, 8191, 8192, 20000} {
		body := strings.Repeat("a", 20000)
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req.ContentLength = contentLength
		reqCtx := &middlewares.RequestContext{Service: newTestBodyService(tstServiceHTTP)}
		req = req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext, reqCtx))
		newTestBodyMiddleware(&tstAuthenticator{}, func(w http.ResponseWriter, r *http.Request) {}).
			ServeHTTP(httptest.NewRecorder(), req)
		assert.Equal(t, body, string(reqCtx.Body))
	}
}

func TestWriteBodyError(t *testing.T) {
	metricsReader := metricstest.New(t)
	svc := newTestBodyService(tstServiceHTTP)
	svc.Metadata = &metav1.Metadata{Name: "svc.default"}
	svc.Status = &corev1.Service_Status{NamespaceRef: &metav1.ObjectReference{Name: "default"}}
	serviceMetrics := metricutils.NewServiceMetrics(func() *corev1.Service { return svc })

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	for _, tc := range []struct {
		ctx  context.Context
		err  error
		code int
	}{
		{err: errBodyTooLarge, code: http.StatusRequestEntityTooLarge},
		{err: middlewares.ErrBodyMemoryTooLarge, code: http.StatusRequestEntityTooLarge},
		{err: errBodyTimeout, code: http.StatusRequestTimeout},
		{err: middlewares.ErrBodyMemoryExhausted, code: http.StatusServiceUnavailable},
		{err: status.Error(codes.Unavailable, ""), code: http.StatusServiceUnavailable},
		{err: status.Error(codes.DeadlineExceeded, ""), code: http.StatusServiceUnavailable},
		{err: status.Error(codes.Canceled, ""), code: http.StatusBadRequest},
		{err: errors.New("error"), ctx: canceledCtx, code: http.StatusBadRequest},
		{err: errors.New("error"), code: http.StatusInternalServerError},
	} {
		ctx := tc.ctx
		if ctx == nil {
			ctx = t.Context()
		}
		w := httptest.NewRecorder()
		writeBodyError(ctx, w, serviceMetrics, tc.err)
		assert.Equal(t, tc.code, w.Code, tc.err.Error())
		assert.Equal(t, errors.Is(tc.err, middlewares.ErrBodyMemoryExhausted), w.Header().Get("Retry-After") != "")
	}

	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.AccessRejections.Definition, metrics.AttrReason.String(metrics.AccessRejectionReasonBodyBudget)))
	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.AccessRejections.Definition))
}

func TestHasPreAuthPlugin(t *testing.T) {
	assert.False(t, hasPreAuthPlugin(nil))
	assert.False(t, hasPreAuthPlugin(newTestBodyService(tstServiceHTTP).Spec.Config))
	cfg := newTestBodyService(tstServicePreAuth).Spec.Config
	assert.True(t, hasPreAuthPlugin(cfg))
	cfg.GetHttp().Plugins[0].IsDisabled = true
	assert.False(t, hasPreAuthPlugin(cfg))
	cfg.GetHttp().Plugins[0].IsDisabled = false
	cfg.GetHttp().Plugins[0].Phase = corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH
	assert.False(t, hasPreAuthPlugin(cfg))
}
