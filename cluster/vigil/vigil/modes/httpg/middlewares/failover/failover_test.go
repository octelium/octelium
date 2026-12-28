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

package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/llm"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tstConfig(t testing.TB, value string) *corev1.Service_Spec_Config {
	t.Helper()
	ret := &corev1.Service_Spec_Config{}
	require.Nil(t, pbutils.UnmarshalJSONStrict([]byte(value), ret))
	return ret
}

func tstService(t testing.TB, mode corev1.Service_Spec_Mode, defaultCfg string, named ...string) *corev1.Service {
	t.Helper()
	ret := &corev1.Service{
		Metadata: &metav1.Metadata{Name: "svc", Uid: "svc"},
		Spec: &corev1.Service_Spec{
			Mode:   mode,
			Config: tstConfig(t, defaultCfg),
		},
		Status: &corev1.Service_Status{},
	}
	if len(named) > 0 {
		ret.Spec.DynamicConfig = &corev1.Service_Spec_DynamicConfig{}
		for _, itm := range named {
			ret.Spec.DynamicConfig.Configs = append(ret.Spec.DynamicConfig.Configs, tstConfig(t, itm))
		}
	}
	return ret
}

func tstMiddleware(t *testing.T, svc *corev1.Service, next http.Handler) *middleware {
	t.Helper()
	vCache, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	vCache.SetService(svc)

	ret, err := New(t.Context(), next, vCache, loadbalancer.NewLbManager(nil, vCache, nil))
	require.Nil(t, err)
	return ret.(*middleware)
}

func tstRequest(svc *corev1.Service, cfg *corev1.Service_Spec_Config,
	method string, body io.Reader) (*http.Request, *middlewares.RequestContext) {
	reqCtx := &middlewares.RequestContext{
		CreatedAt:     time.Now(),
		Service:       svc,
		ServiceConfig: cfg,
		AuthResponse:  &coctovigilv1.AuthenticateAndAuthorizeResponse{},
	}

	req := httptest.NewRequest(method, "/path", body)
	return req.WithContext(context.WithValue(req.Context(), middlewares.CtxRequestContext, reqCtx)), reqCtx
}

type tstAttempt struct {
	config string
	body   string
	cfg    *corev1.Service_Spec_Config
}

type tstResult struct {
	kind       middlewares.UpstreamOutcomeKind
	statusCode int
	isSent     bool
	header     string
	body       string
}

type tstTerminal struct {
	results  map[string][]*tstResult
	attempts []*tstAttempt
	onServe  func(reqCtx *middlewares.RequestContext)
}

func (h *tstTerminal) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	reqCtx := middlewares.GetCtxRequestContext(req.Context())
	name := reqCtx.UpstreamAttempt.ConfigName

	if h.onServe != nil {
		h.onServe(reqCtx)
	}

	res := h.results[name][0]
	if len(h.results[name]) > 1 {
		h.results[name] = h.results[name][1:]
	}

	reqCtx.ResetUpstreamOutcome()

	if res.kind == middlewares.UpstreamOutcomeNoUpstream {
		h.attempts = append(h.attempts, &tstAttempt{config: name, cfg: reqCtx.ServiceConfig})
		reqCtx.SetUpstreamOutcome(res.kind, 0)
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	body, _ := io.ReadAll(req.Body)
	h.attempts = append(h.attempts, &tstAttempt{config: name, body: string(body), cfg: reqCtx.ServiceConfig})

	if res.isSent {
		reqCtx.SetUpstreamSent()
	}

	switch res.kind {
	case middlewares.UpstreamOutcomeResponse:
		if reqCtx.SetUpstreamOutcome(res.kind, res.statusCode) {
			w.WriteHeader(res.statusCode)
			return
		}
	default:
		reqCtx.SetUpstreamOutcome(res.kind, 0)
	}

	w.Header().Set("X-Upstream", res.header)
	w.WriteHeader(res.statusCode)
	w.Write([]byte(res.body))
}

func respond(code int, name string) *tstResult {
	return &tstResult{
		kind:       middlewares.UpstreamOutcomeResponse,
		statusCode: code,
		isSent:     true,
		header:     name,
		body:       fmt.Sprintf("%s-%d", name, code),
	}
}

func TestGetPlan(t *testing.T) {
	svc := tstService(t, corev1.Service_Spec_HTTP,
		`{"upstream":{"url":"https://a.example.com"},"http":{"failover":{"configs":["backup","missing","backup","default","other"]}}}`,
		`{"name":"backup","parent":"default","upstream":{"url":"https://b.example.com"}}`,
		`{"name":"other","upstream":{"url":"https://c.example.com"},"http":{"failover":{"configs":["backup"],"statusCodes":[429],"responseHeaderTimeout":{"milliseconds":250},"nonIdempotentReplayMode":"ENABLED"}}}`,
		`{"name":"disabled","upstream":{"url":"https://d.example.com"},"http":{"failover":{"configs":["backup"],"isDisabled":true}}}`,
		`{"name":"none","upstream":{"url":"https://e.example.com"}}`,
	)
	m := tstMiddleware(t, svc, nil)
	uncached := svc
	svc = m.vCache.GetServiceReadOnly()

	{
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodGet, nil)
		p := m.getPlan(req, reqCtx)
		require.NotNil(t, p)

		var names []string
		for _, cand := range p.candidates {
			names = append(names, cand.name)
		}
		assert.Equal(t, []string{"default", "backup", "other"}, names)
		assert.Same(t, svc.Spec.Config, p.candidates[0].cfg)
		assert.Equal(t, "https://b.example.com", p.candidates[1].cfg.Upstream.GetUrl())
		assert.Nil(t, p.candidates[1].cfg.GetHttp().GetFailover())

		cached, ok := m.vCache.GetServiceConfig(svc, "backup")
		assert.True(t, ok)
		assert.Same(t, cached, p.candidates[1].cfg)

		fallback, ok := m.getConfig(uncached, "backup")
		assert.True(t, ok)
		assert.NotSame(t, cached, fallback)
		assert.Equal(t, "https://b.example.com", fallback.Upstream.GetUrl())

		_, ok = m.getConfig(uncached, "missing")
		assert.False(t, ok)

		assert.Equal(t, defaultStatusCodes, p.statusCodes)
		assert.Equal(t, time.Duration(0), p.timeout)
		assert.True(t, p.isReplaySafe)

		req, reqCtx = tstRequest(svc, svc.Spec.Config, http.MethodPost, nil)
		assert.False(t, m.getPlan(req, reqCtx).isReplaySafe)
	}

	{
		cfg, _ := m.getConfig(svc, "other")
		req, reqCtx := tstRequest(svc, cfg, http.MethodPost, nil)
		reqCtx.AuthResponse.ServiceConfigName = "other"
		p := m.getPlan(req, reqCtx)
		require.NotNil(t, p)
		assert.Equal(t, "other", p.candidates[0].name)
		assert.Equal(t, "backup", p.candidates[1].name)
		assert.Len(t, p.candidates, 2)
		assert.Equal(t, []int32{429}, p.statusCodes)
		assert.Equal(t, 250*time.Millisecond, p.timeout)
		assert.True(t, p.isReplaySafe)
	}

	for _, name := range []string{"disabled", "none"} {
		cfg, _ := m.getConfig(svc, name)
		req, reqCtx := tstRequest(svc, cfg, http.MethodGet, nil)
		assert.Nil(t, m.getPlan(req, reqCtx), name)
	}

	{
		cfg := tstConfig(t, `{"upstream":{"url":"https://g.example.com"},"http":{"failover":{"configs":["default","backup"]}}}`)
		req, reqCtx := tstRequest(svc, cfg, http.MethodGet, nil)
		reqCtx.AuthResponse.Config = cfg
		p := m.getPlan(req, reqCtx)
		require.NotNil(t, p)
		assert.Equal(t, "", p.candidates[0].name)
		assert.Equal(t, "default", p.candidates[1].name)
		assert.Equal(t, "backup", p.candidates[2].name)
	}

	{
		req, reqCtx := tstRequest(svc, nil, http.MethodGet, nil)
		assert.Nil(t, m.getPlan(req, reqCtx))

		tcpSvc := tstService(t, corev1.Service_Spec_TCP, `{"http":{"failover":{"configs":["backup"]}}}`)
		req, reqCtx = tstRequest(tcpSvc, tcpSvc.Spec.Config, http.MethodGet, nil)
		assert.Nil(t, m.getPlan(req, reqCtx))
	}

	{
		var named []string
		var targets []string
		for i := range 10 {
			named = append(named, fmt.Sprintf(`{"name":"b%d","upstream":{"url":"https://b%d.example.com"}}`, i, i))
			targets = append(targets, fmt.Sprintf(`"b%d"`, i))
		}
		svc := tstService(t, corev1.Service_Spec_HTTP,
			`{"http":{"failover":{"configs":[`+strings.Join(targets, ",")+`]}}}`, named...)
		m := tstMiddleware(t, svc, nil)
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodGet, nil)
		p := m.getPlan(req, reqCtx)
		require.NotNil(t, p)
		assert.Len(t, p.candidates, maxConfigs+1)
		assert.Equal(t, "b7", p.candidates[maxConfigs].name)
	}
}

func TestGetPlanLLM(t *testing.T) {
	svc := tstService(t, corev1.Service_Spec_LLM,
		`{"upstream":{"url":"https://a.example.com"},"llm":{"failover":{"configs":["same","translated","anthropic","explicit"]}}}`,
		`{"name":"same","parent":"default"}`,
		`{"name":"translated","llm":{"translation":{"upstreamProtocol":"ANTHROPIC"}}}`,
		`{"name":"anthropic","llm":{"protocol":"ANTHROPIC"}}`,
		`{"name":"explicit","llm":{"protocol":"OPENAI"}}`,
	)
	m := tstMiddleware(t, svc, nil)

	getNames := func(p *plan) []string {
		var ret []string
		for _, cand := range p.candidates {
			ret = append(ret, cand.name)
		}
		return ret
	}

	{
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodPost, nil)
		reqCtx.LLM = &httputils.LLMRequest{
			Protocol: corev1.Service_Spec_Config_LLM_OPENAI,
			Route:    corev1.RequestContext_Request_LLM_CHAT_COMPLETIONS,
		}
		p := m.getPlan(req, reqCtx)
		require.NotNil(t, p)
		assert.Equal(t, []string{"default", "same", "translated", "explicit"}, getNames(p))
		assert.Equal(t, defaultLLMStatusCodes, p.statusCodes)
		assert.True(t, p.isReplaySafe)

		reqCtx.ServiceConfig = tstConfig(t, `{"llm":{"failover":{"configs":["same"],"nonIdempotentReplayMode":"DISABLED"}}}`)
		p = m.getPlan(req, reqCtx)
		require.NotNil(t, p)
		assert.False(t, p.isReplaySafe)
	}

	{
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodPost, nil)
		reqCtx.LLM = &httputils.LLMRequest{
			Protocol: corev1.Service_Spec_Config_LLM_OPENAI,
			Route:    corev1.RequestContext_Request_LLM_EMBEDDINGS,
		}
		p := m.getPlan(req, reqCtx)
		require.NotNil(t, p)
		assert.Equal(t, []string{"default", "same", "explicit"}, getNames(p))
		assert.True(t, p.isReplaySafe)
	}

	{
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodPost, nil)
		reqCtx.LLM = &httputils.LLMRequest{
			Protocol: corev1.Service_Spec_Config_LLM_OPENAI,
			Route:    corev1.RequestContext_Request_LLM_RESPONSES,
		}
		p := m.getPlan(req, reqCtx)
		require.NotNil(t, p)
		assert.Equal(t, []string{"default", "same", "explicit"}, getNames(p))
		assert.True(t, p.isReplaySafe)

		reqCtx.LLM = &httputils.LLMRequest{
			Protocol: corev1.Service_Spec_Config_LLM_OPENAI,
		}
		p = m.getPlan(req, reqCtx)
		require.NotNil(t, p)
		assert.False(t, p.isReplaySafe)
	}
}

func TestIsReplaySafe(t *testing.T) {
	for _, tc := range []struct {
		method     string
		replayMode corev1.Service_Spec_Config_HTTP_Failover_NonIdempotentReplayMode
		isLLM      bool
		operation  corev1.RequestContext_Request_LLM_Route
		res        bool
	}{
		{method: http.MethodGet, res: true},
		{method: http.MethodHead, res: true},
		{method: http.MethodOptions, res: true},
		{method: http.MethodTrace, res: true},
		{method: http.MethodPut, res: true},
		{method: http.MethodDelete, res: true},
		{method: http.MethodGet, replayMode: corev1.Service_Spec_Config_HTTP_Failover_DISABLED, res: true},
		{method: http.MethodPost},
		{method: http.MethodPatch},
		{method: http.MethodPost, replayMode: corev1.Service_Spec_Config_HTTP_Failover_ENABLED, res: true},
		{method: http.MethodPatch, replayMode: corev1.Service_Spec_Config_HTTP_Failover_ENABLED, res: true},
		{method: http.MethodPost, replayMode: corev1.Service_Spec_Config_HTTP_Failover_DISABLED},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_CHAT_COMPLETIONS, res: true},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_MESSAGES, res: true},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_EMBEDDINGS, res: true},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_MODERATIONS, res: true},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_COUNT_TOKENS, res: true},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_RESPONSES, res: true},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_GENERATE_CONTENT, res: true},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_CONVERSE, res: true},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_EMBED_CONTENT, res: true},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_INVOKE_MODEL},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_MODELS_LIST},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_ROUTE_UNSET},
		{method: http.MethodPost, isLLM: true},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_CHAT_COMPLETIONS,
			replayMode: corev1.Service_Spec_Config_HTTP_Failover_DISABLED},
		{method: http.MethodPost, isLLM: true, operation: corev1.RequestContext_Request_LLM_INVOKE_MODEL,
			replayMode: corev1.Service_Spec_Config_HTTP_Failover_ENABLED, res: true},
	} {
		reqCtx := &middlewares.RequestContext{}
		if tc.operation != corev1.RequestContext_Request_LLM_ROUTE_UNSET {
			reqCtx.LLM = &httputils.LLMRequest{Route: tc.operation}
		}
		assert.Equal(t, tc.res, isReplaySafe(httptest.NewRequest(tc.method, "/", nil), reqCtx,
			&corev1.Service_Spec_Config_HTTP_Failover{NonIdempotentReplayMode: tc.replayMode}, tc.isLLM),
			"%s %s %v %s", tc.method, tc.replayMode, tc.isLLM, tc.operation)
	}
}

func TestNewBaseRequest(t *testing.T) {
	cfg := tstConfig(t, `{"http":{"body":{"maxRequestSize":8}}}`)

	{
		req, reqCtx := tstRequest(nil, cfg, http.MethodPost, strings.NewReader("ignored"))
		reqCtx.Body = []byte("buffered")
		b, err := newBaseRequest(req, reqCtx)
		require.Nil(t, err)
		assert.True(t, b.isReusable)
		assert.True(t, b.isUnread())

		for range 2 {
			attemptReq := b.newRequest()
			body, err := io.ReadAll(attemptReq.Body)
			assert.Nil(t, err)
			assert.Equal(t, "buffered", string(body))
			assert.Equal(t, int64(8), attemptReq.ContentLength)
			assert.NotSame(t, req, attemptReq)
		}
	}

	{
		req, reqCtx := tstRequest(nil, cfg, http.MethodGet, nil)
		b, err := newBaseRequest(req, reqCtx)
		require.Nil(t, err)
		assert.True(t, b.isReusable)
		assert.Equal(t, http.NoBody, b.newRequest().Body)
	}

	{
		req, reqCtx := tstRequest(nil, cfg, http.MethodPost, strings.NewReader("12345678"))
		b, err := newBaseRequest(req, reqCtx)
		require.Nil(t, err)
		assert.True(t, b.isReusable)
		for range 2 {
			body, err := io.ReadAll(b.newRequest().Body)
			assert.Nil(t, err)
			assert.Equal(t, "12345678", string(body))
		}
	}

	{
		req, reqCtx := tstRequest(nil, cfg, http.MethodPost, strings.NewReader("123456789"))
		b, err := newBaseRequest(req, reqCtx)
		require.Nil(t, err)
		assert.False(t, b.isReusable)
		assert.True(t, b.isUnread())

		attemptReq := b.newRequest()
		assert.True(t, b.isUnread())
		body, err := io.ReadAll(attemptReq.Body)
		assert.Nil(t, err)
		assert.Equal(t, "123456789", string(body))
		assert.False(t, b.isUnread())
	}

	{
		req, reqCtx := tstRequest(nil, cfg, http.MethodPost, strings.NewReader("1234"))
		req.ContentLength = -1
		b, err := newBaseRequest(req, reqCtx)
		require.Nil(t, err)
		assert.False(t, b.isReusable)
		assert.Nil(t, b.newRequest().Body.Close())
		assert.False(t, b.isUnread())
	}

	{
		req, reqCtx := tstRequest(nil, cfg, http.MethodPost, strings.NewReader("1234"))
		req.ContentLength = 6
		_, err := newBaseRequest(req, reqCtx)
		assert.NotNil(t, err)
	}

	{
		req, reqCtx := tstRequest(nil, cfg, http.MethodPost, iotest.ErrReader(errors.New("read error")))
		req.ContentLength = 4
		_, err := newBaseRequest(req, reqCtx)
		assert.NotNil(t, err)
	}

	assert.Equal(t, int64(defaultMaxBodySize), getMaxBodySize(nil))
	assert.Equal(t, int64(maxBodySize),
		getMaxBodySize(tstConfig(t, `{"http":{"body":{"maxRequestSize":1000000000}}}`)))
}

func TestGatedWriter(t *testing.T) {
	{
		rec := httptest.NewRecorder()
		rec.Header().Set("X-Before", "1")
		rec.Header().Set("X-Removed", "1")
		reqCtx := &middlewares.RequestContext{}
		gw := newGatedWriter(rec, reqCtx)

		gw.Header().Set("X-Attempt", "1")
		gw.Header().Del("X-Removed")
		assert.Empty(t, rec.Header().Get("X-Attempt"))

		gw.WriteHeader(http.StatusEarlyHints)
		gw.Flush()
		assert.False(t, rec.Flushed)
		assert.Equal(t, gatePending, gw.state)

		gw.WriteHeader(http.StatusCreated)
		assert.Equal(t, gateCommitted, gw.state)
		gw.Header().Set("X-Trailer", "1")
		n, err := gw.Write([]byte("body"))
		assert.Nil(t, err)
		assert.Equal(t, 4, n)
		gw.Flush()

		assert.False(t, gw.finish())
		assert.Equal(t, http.StatusCreated, rec.Code)
		assert.Equal(t, "body", rec.Body.String())
		assert.True(t, rec.Flushed)
		assert.Equal(t, "1", rec.Header().Get("X-Before"))
		assert.Equal(t, "1", rec.Header().Get("X-Attempt"))
		assert.Equal(t, "1", rec.Header().Get("X-Trailer"))
		assert.Empty(t, rec.Header().Get("X-Removed"))
		assert.Same(t, rec, gw.Unwrap())
	}

	{
		rec := httptest.NewRecorder()
		reqCtx := &middlewares.RequestContext{}
		reqCtx.UpstreamOutcome.IsFailover = true
		gw := newGatedWriter(rec, reqCtx)

		gw.Header().Set("X-Attempt", "1")
		gw.WriteHeader(http.StatusServiceUnavailable)
		n, err := gw.Write([]byte("discarded"))
		assert.Nil(t, err)
		assert.Equal(t, 9, n)
		gw.Flush()
		gw.WriteHeader(http.StatusOK)

		_, _, err = gw.Hijack()
		assert.ErrorIs(t, err, http.ErrNotSupported)

		assert.True(t, gw.finish())
		assert.False(t, rec.Flushed)
		assert.Empty(t, rec.Body.String())
		assert.Empty(t, rec.Header().Get("X-Attempt"))
	}

	{
		rec := httptest.NewRecorder()
		reqCtx := &middlewares.RequestContext{}
		gw := newGatedWriter(rec, reqCtx)
		gw.Write([]byte("implicit"))
		assert.False(t, gw.finish())
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "implicit", rec.Body.String())
	}

	{
		rec := httptest.NewRecorder()
		reqCtx := &middlewares.RequestContext{}
		gw := newGatedWriter(rec, reqCtx)
		gw.Header().Set("X-Attempt", "1")
		assert.False(t, gw.finish())
		assert.Equal(t, "1", rec.Header().Get("X-Attempt"))
	}

	{
		rec := httptest.NewRecorder()
		reqCtx := &middlewares.RequestContext{}
		gw := newGatedWriter(rec, reqCtx)
		reqCtx.UpstreamOutcome.IsFailover = true
		assert.True(t, gw.finish())
		assert.True(t, gw.finish())
	}

	{
		rec := httptest.NewRecorder()
		reqCtx := &middlewares.RequestContext{}
		gw := newGatedWriter(rec, reqCtx)
		gw.Header().Set("Upgrade", "websocket")
		_, _, err := gw.Hijack()
		assert.NotNil(t, err)
		assert.Equal(t, gateCommitted, gw.state)
		assert.Equal(t, "websocket", rec.Header().Get("Upgrade"))
	}

	{
		rec := httptest.NewRecorder()
		reqCtx := &middlewares.RequestContext{}
		reqCtx.UpstreamOutcome.IsFailover = true
		gw := newGatedWriter(rec, reqCtx)
		gw.WriteHeader(http.StatusSwitchingProtocols)
		assert.Equal(t, gateDiscarded, gw.state)
	}
}

func TestServeHTTP(t *testing.T) {
	svc := tstService(t, corev1.Service_Spec_HTTP,
		`{"upstream":{"url":"https://a.example.com"},"http":{"failover":{"configs":["backup","third"]}}}`,
		`{"name":"backup","upstream":{"url":"https://b.example.com"}}`,
		`{"name":"third","upstream":{"url":"https://c.example.com"}}`,
	)

	run := func(t *testing.T, h *tstTerminal, method, body string) (*httptest.ResponseRecorder, *middlewares.RequestContext) {
		m := tstMiddleware(t, svc, h)
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		req, reqCtx := tstRequest(svc, svc.Spec.Config, method, reader)
		rec := httptest.NewRecorder()
		rec.Header().Set("X-Downstream", "1")
		m.ServeHTTP(rec, req)
		return rec, reqCtx
	}

	getConfigs := func(h *tstTerminal) []string {
		var ret []string
		for _, itm := range h.attempts {
			ret = append(ret, itm.config)
		}
		return ret
	}

	t.Run("status code", func(t *testing.T) {
		h := &tstTerminal{results: map[string][]*tstResult{
			"default": {respond(503, "a")},
			"backup":  {respond(200, "b")},
		}}
		rec, reqCtx := run(t, h, http.MethodPut, "payload")

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "b-200", rec.Body.String())
		assert.Equal(t, "b", rec.Header().Get("X-Upstream"))
		assert.Equal(t, "1", rec.Header().Get("X-Downstream"))
		assert.Equal(t, []string{"default", "backup"}, getConfigs(h))
		assert.Equal(t, "payload", h.attempts[0].body)
		assert.Equal(t, "payload", h.attempts[1].body)
		assert.Equal(t, "https://b.example.com", h.attempts[1].cfg.Upstream.GetUrl())
		assert.Equal(t, "https://b.example.com", reqCtx.ServiceConfig.Upstream.GetUrl())

		assert.True(t, pbutils.IsEqual(&corev1.AccessLog_Entry_Common_Upstream{
			ConfigName: "backup",
			FailedAttempts: []*corev1.AccessLog_Entry_Common_Upstream_Attempt{
				{
					ConfigName: "default",
					Result:     corev1.AccessLog_Entry_Common_Upstream_Attempt_STATUS_CODE,
					StatusCode: 503,
				},
			},
		}, reqCtx.Upstream), "%v", reqCtx.Upstream)
	})

	t.Run("last failure passes through", func(t *testing.T) {
		h := &tstTerminal{results: map[string][]*tstResult{
			"default": {respond(503, "a")},
			"backup":  {respond(502, "b")},
			"third":   {respond(504, "c")},
		}}
		rec, reqCtx := run(t, h, http.MethodGet, "")

		assert.Equal(t, http.StatusGatewayTimeout, rec.Code)
		assert.Equal(t, "c-504", rec.Body.String())
		assert.Equal(t, "c", rec.Header().Get("X-Upstream"))
		assert.Equal(t, []string{"default", "backup", "third"}, getConfigs(h))
		assert.Equal(t, "third", reqCtx.Upstream.ConfigName)
		assert.Len(t, reqCtx.Upstream.FailedAttempts, 2)
	})

	t.Run("status code not listed", func(t *testing.T) {
		h := &tstTerminal{results: map[string][]*tstResult{
			"default": {respond(500, "a")},
		}}
		rec, reqCtx := run(t, h, http.MethodGet, "")

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, "a-500", rec.Body.String())
		assert.Equal(t, []string{"default"}, getConfigs(h))
		assert.Equal(t, "default", reqCtx.Upstream.ConfigName)
		assert.Empty(t, reqCtx.Upstream.FailedAttempts)
	})

	t.Run("non idempotent", func(t *testing.T) {
		h := &tstTerminal{results: map[string][]*tstResult{
			"default": {respond(503, "a")},
		}}
		rec, _ := run(t, h, http.MethodPost, "payload")

		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "a-503", rec.Body.String())
		assert.Equal(t, []string{"default"}, getConfigs(h))
	})

	t.Run("non idempotent not sent", func(t *testing.T) {
		h := &tstTerminal{results: map[string][]*tstResult{
			"default": {{kind: middlewares.UpstreamOutcomeConnectionError, statusCode: 502}},
			"backup":  {respond(200, "b")},
		}}
		rec, reqCtx := run(t, h, http.MethodPost, "payload")

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, []string{"default", "backup"}, getConfigs(h))
		assert.Equal(t, "payload", h.attempts[1].body)
		assert.Equal(t, corev1.AccessLog_Entry_Common_Upstream_Attempt_CONNECTION_ERROR,
			reqCtx.Upstream.FailedAttempts[0].Result)
	})

	t.Run("non idempotent sent", func(t *testing.T) {
		h := &tstTerminal{results: map[string][]*tstResult{
			"default": {{kind: middlewares.UpstreamOutcomeTimeout, statusCode: 504, isSent: true}},
		}}
		rec, _ := run(t, h, http.MethodPost, "payload")

		assert.Equal(t, http.StatusGatewayTimeout, rec.Code)
		assert.Equal(t, []string{"default"}, getConfigs(h))
	})

	t.Run("timeout", func(t *testing.T) {
		h := &tstTerminal{results: map[string][]*tstResult{
			"default": {{kind: middlewares.UpstreamOutcomeTimeout, statusCode: 504, isSent: true}},
			"backup":  {{kind: middlewares.UpstreamOutcomeNoUpstream}},
			"third":   {respond(200, "c")},
		}}
		rec, reqCtx := run(t, h, http.MethodGet, "")

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "c-200", rec.Body.String())
		assert.Equal(t, []string{"default", "backup", "third"}, getConfigs(h))
		assert.Equal(t, corev1.AccessLog_Entry_Common_Upstream_Attempt_TIMEOUT,
			reqCtx.Upstream.FailedAttempts[0].Result)
		assert.Equal(t, corev1.AccessLog_Entry_Common_Upstream_Attempt_UNAVAILABLE,
			reqCtx.Upstream.FailedAttempts[1].Result)
	})

	t.Run("local error", func(t *testing.T) {
		h := &tstTerminal{results: map[string][]*tstResult{
			"default": {{kind: middlewares.UpstreamOutcomeError, statusCode: 502, body: "local"}},
		}}
		rec, _ := run(t, h, http.MethodGet, "")

		assert.Equal(t, http.StatusBadGateway, rec.Code)
		assert.Equal(t, "local", rec.Body.String())
		assert.Equal(t, []string{"default"}, getConfigs(h))
	})

	t.Run("local response", func(t *testing.T) {
		h := &tstTerminal{results: map[string][]*tstResult{
			"default": {{kind: middlewares.UpstreamOutcomeUnset, statusCode: 403, body: "denied"}},
		}}
		rec, _ := run(t, h, http.MethodGet, "")

		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "denied", rec.Body.String())
		assert.Equal(t, []string{"default"}, getConfigs(h))
	})

	t.Run("state", func(t *testing.T) {
		var seen []string
		h := &tstTerminal{
			results: map[string][]*tstResult{
				"default": {respond(503, "a")},
				"backup":  {respond(200, "b")},
			},
			onServe: func(reqCtx *middlewares.RequestContext) {
				seen = append(seen, string(reqCtx.Body))
				assert.NotNil(t, reqCtx.UpstreamAttempt)
				assert.Equal(t, middlewares.UpstreamOutcome{}, reqCtx.UpstreamOutcome)
				reqCtx.Body = []byte("mutated")
				reqCtx.LLMResponseDenied = true
			},
		}
		m := tstMiddleware(t, svc, h)
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodGet, nil)
		reqCtx.Body = []byte("original")
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, []string{"original", "original"}, seen)
		assert.Equal(t, "original", h.attempts[1].body)
	})

	t.Run("hooks", func(t *testing.T) {
		type hookCall struct {
			config      string
			usageSource *middlewares.LLMUsageSource
		}
		var calls []hookCall

		h := &tstTerminal{
			results: map[string][]*tstResult{
				"default": {{kind: middlewares.UpstreamOutcomeConnectionError, statusCode: 502, isSent: true}},
				"backup":  {respond(429, "b")},
				"third":   {respond(200, "c")},
			},
			onServe: func(reqCtx *middlewares.RequestContext) {
				name := reqCtx.UpstreamAttempt.ConfigName
				reqCtx.AddOnResponse(func() {
					call := hookCall{config: name}
					if reqCtx.LLMResponse != nil {
						src := reqCtx.LLMResponse.UsageSource
						call.usageSource = &src
					}
					calls = append(calls, call)
				})
			},
		}

		svc := tstService(t, corev1.Service_Spec_HTTP,
			`{"upstream":{"url":"https://a.example.com"},"http":{"failover":{"configs":["backup","third"],"statusCodes":[429]}}}`,
			`{"name":"backup","upstream":{"url":"https://b.example.com"}}`,
			`{"name":"third","upstream":{"url":"https://c.example.com"}}`,
		)
		m := tstMiddleware(t, svc, h)
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodGet, nil)
		reqCtx.AddOnResponse(func() {
			calls = append(calls, hookCall{config: "before"})
		})
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		unset := middlewares.LLMUsageSourceUnset
		assert.Equal(t, []hookCall{
			{config: "default"},
			{config: "backup", usageSource: &unset},
		}, calls)

		reqCtx.RunOnResponse()
		assert.Equal(t, []hookCall{
			{config: "default"},
			{config: "backup", usageSource: &unset},
			{config: "before"},
			{config: "third"},
		}, calls)
	})

	t.Run("stream body", func(t *testing.T) {
		h := &tstTerminal{results: map[string][]*tstResult{
			"default": {{kind: middlewares.UpstreamOutcomeNoUpstream}},
			"backup":  {{kind: middlewares.UpstreamOutcomeConnectionError, statusCode: 502, body: "b"}},
		}}
		m := tstMiddleware(t, svc, h)
		req, _ := tstRequest(svc, svc.Spec.Config, http.MethodPut, strings.NewReader("streamed"))
		req.ContentLength = -1
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusBadGateway, rec.Code)
		assert.Equal(t, "b", rec.Body.String())
		assert.Equal(t, []string{"default", "backup"}, getConfigs(h))
		assert.Equal(t, "streamed", h.attempts[1].body)
	})

	t.Run("bad body", func(t *testing.T) {
		h := &tstTerminal{}
		m := tstMiddleware(t, svc, h)
		req, _ := tstRequest(svc, svc.Spec.Config, http.MethodPut, strings.NewReader("short"))
		req.ContentLength = 10
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Empty(t, h.attempts)
	})

	t.Run("canceled", func(t *testing.T) {
		h := &tstTerminal{results: map[string][]*tstResult{
			"default": {respond(503, "a")},
		}}
		m := tstMiddleware(t, svc, h)
		req, _ := tstRequest(svc, svc.Spec.Config, http.MethodGet, nil)
		ctx, cancel := context.WithCancel(req.Context())
		h.onServe = func(reqCtx *middlewares.RequestContext) {
			cancel()
		}
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req.WithContext(ctx))

		assert.Equal(t, []string{"default"}, getConfigs(h))
		assert.Empty(t, rec.Body.String())
	})

	t.Run("no plan", func(t *testing.T) {
		svc := tstService(t, corev1.Service_Spec_HTTP, `{"upstream":{"url":"https://a.example.com"}}`)
		var writer http.ResponseWriter
		m := tstMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writer = w
			assert.Nil(t, middlewares.GetCtxRequestContext(r.Context()).UpstreamAttempt)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodGet, nil)
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)

		assert.Same(t, rec, writer)
		assert.Nil(t, reqCtx.Upstream)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
}

func TestServeHTTPAvailability(t *testing.T) {
	t.Run("skip unavailable", func(t *testing.T) {
		svc := tstService(t, corev1.Service_Spec_HTTP,
			`{"upstream":{"user":"john","url":"http://localhost:8080"},"http":{"failover":{"configs":["offline","direct"]}}}`,
			`{"name":"offline","upstream":{"user":"jane","url":"http://localhost:8081"}}`,
			`{"name":"direct","http":{"response":{"direct":{"inline":"direct"}}}}`,
		)

		var writer http.ResponseWriter
		h := &tstTerminal{
			results: map[string][]*tstResult{
				"direct": {{kind: middlewares.UpstreamOutcomeUnset, statusCode: 200, body: "direct"}},
			},
		}
		m := tstMiddleware(t, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writer = w
			h.ServeHTTP(w, r)
		}))
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodPost, strings.NewReader("payload"))
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "direct", rec.Body.String())
		assert.Same(t, rec, writer)
		assert.Len(t, h.attempts, 1)
		assert.Equal(t, "direct", h.attempts[0].config)
		assert.Equal(t, "payload", h.attempts[0].body)
		assert.Equal(t, "direct", reqCtx.Upstream.ConfigName)
		assert.Len(t, reqCtx.Upstream.FailedAttempts, 2)
		for _, itm := range reqCtx.Upstream.FailedAttempts {
			assert.Equal(t, corev1.AccessLog_Entry_Common_Upstream_Attempt_UNAVAILABLE, itm.Result)
		}
	})

	t.Run("none available", func(t *testing.T) {
		svc := tstService(t, corev1.Service_Spec_HTTP,
			`{"upstream":{"user":"john","url":"http://localhost:8080"},"http":{"failover":{"configs":["offline"]}}}`,
			`{"name":"offline","upstream":{"user":"jane","url":"http://localhost:8081"}}`,
		)
		h := &tstTerminal{}
		m := tstMiddleware(t, svc, h)
		metricsReader := metricstest.New(t)
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodGet, nil)
		reqCtx.Metrics = metricutils.NewServiceMetrics(func() *corev1.Service {
			return &corev1.Service{
				Metadata: &metav1.Metadata{Name: "svc.default"},
				Spec:     &corev1.Service_Spec{Mode: corev1.Service_Spec_HTTP},
				Status: &corev1.Service_Status{
					NamespaceRef: &metav1.ObjectReference{Name: "default"},
				},
			}
		})
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "octelium", rec.Header().Get("Server"))
		assert.Empty(t, h.attempts)
		assert.Equal(t, "", reqCtx.Upstream.ConfigName)
		assert.Len(t, reqCtx.Upstream.FailedAttempts, 2)
		assert.Equal(t, 1.0, metricsReader.GetValue(metrics.UpstreamFailovers.Definition))
		assert.Equal(t, 1.0, metricsReader.GetValue(metrics.UpstreamFailovers.Definition,
			metrics.AttrServiceConfig.String("default"), metrics.AttrReason.String("UNAVAILABLE")))
	})

	t.Run("none available LLM OpenAI", func(t *testing.T) {
		svc := tstService(t, corev1.Service_Spec_LLM,
			`{"upstream":{"user":"john","url":"http://localhost:8080"},"llm":{"failover":{"configs":["offline"]}}}`,
			`{"name":"offline","upstream":{"user":"jane","url":"http://localhost:8081"}}`,
		)
		h := &tstTerminal{}
		m := tstMiddleware(t, svc, h)
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodPost, strings.NewReader(`{}`))
		reqCtx.LLM = &httputils.LLMRequest{
			Protocol: corev1.Service_Spec_Config_LLM_OPENAI,
			Route:    corev1.RequestContext_Request_LLM_CHAT_COMPLETIONS,
		}
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Empty(t, h.attempts)

		res := &struct {
			Error struct {
				Type string `json:"type"`
				Code string `json:"code"`
			} `json:"error"`
		}{}
		require.Nil(t, json.Unmarshal(rec.Body.Bytes(), res))
		assert.Equal(t, llm.ErrTypeAPI, res.Error.Type)
		assert.Equal(t, llm.ErrCodeUnavailable, res.Error.Code)
	})

	t.Run("none available LLM", func(t *testing.T) {
		svc := tstService(t, corev1.Service_Spec_LLM,
			`{"upstream":{"user":"john","url":"http://localhost:8080"},"llm":{"protocol":"ANTHROPIC","failover":{"configs":["offline"]}}}`,
			`{"name":"offline","upstream":{"user":"jane","url":"http://localhost:8081"},"llm":{"protocol":"ANTHROPIC"}}`,
		)
		h := &tstTerminal{}
		m := tstMiddleware(t, svc, h)
		req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodPost, strings.NewReader(`{}`))
		reqCtx.LLM = &httputils.LLMRequest{
			Protocol: corev1.Service_Spec_Config_LLM_ANTHROPIC,
			Route:    corev1.RequestContext_Request_LLM_MESSAGES,
		}
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Empty(t, h.attempts)

		assert.JSONEq(t, `{"type":"error","error":{"type":"api_error","message":"Octelium: no upstream is available"}}`,
			rec.Body.String())
		assert.Equal(t, "octelium", rec.Header().Get("Server"))
	})
}

func TestServeHTTPRepeated(t *testing.T) {
	svc := tstService(t, corev1.Service_Spec_HTTP,
		`{"upstream":{"url":"https://a.example.com"},"http":{"failover":{"configs":["backup"]}}}`,
		`{"name":"backup","upstream":{"url":"https://b.example.com"}}`,
	)

	h := &tstTerminal{results: map[string][]*tstResult{
		"default": {respond(503, "a")},
		"backup":  {respond(200, "b")},
	}}
	m := tstMiddleware(t, svc, h)

	for range 3 {
		req, _ := tstRequest(svc, svc.Spec.Config, http.MethodGet, bytes.NewReader(nil))
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
	}
	assert.Len(t, h.attempts, 6)
}

func BenchmarkServeHTTP(b *testing.B) {
	body := bytes.Repeat([]byte("a"), 100*1024)

	for _, tc := range []struct {
		name string
		cfg  string
	}{
		{
			name: "without failover",
			cfg:  `{"upstream":{"url":"https://a.example.com"}}`,
		},
		{
			name: "with failover",
			cfg:  `{"upstream":{"url":"https://a.example.com"},"http":{"failover":{"configs":["backup"],"responseHeaderTimeout":{"seconds":30}}}}`,
		},
	} {
		b.Run(tc.name, func(b *testing.B) {
			svc := tstService(b, corev1.Service_Spec_HTTP, tc.cfg,
				`{"name":"backup","upstream":{"url":"https://b.example.com"}}`)
			vCache, _ := vcache.NewCache(b.Context())
			vCache.SetService(svc)
			svc = vCache.GetServiceReadOnly()

			mdlwr, _ := New(b.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqCtx := middlewares.GetCtxRequestContext(r.Context())
				reqCtx.SetUpstreamOutcome(middlewares.UpstreamOutcomeResponse, http.StatusOK)
				w.WriteHeader(http.StatusOK)
			}), vCache, loadbalancer.NewLbManager(nil, vCache, nil))

			b.ReportAllocs()
			for b.Loop() {
				req, reqCtx := tstRequest(svc, svc.Spec.Config, http.MethodPost, bytes.NewReader(body))
				reqCtx.Body = body
				mdlwr.ServeHTTP(httptest.NewRecorder(), req)
			}
		})
	}
}
