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

package middlewares

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestUpstreamAttemptShouldFailover(t *testing.T) {
	unread := true
	newAttempt := func(fn func(a *UpstreamAttempt)) *UpstreamAttempt {
		ret := &UpstreamAttempt{
			StatusCodes:    []int32{429, 503},
			IsReplaySafe:   true,
			IsBodyReusable: true,
			HasNext:        true,
			IsBodyUnread: func() bool {
				return unread
			},
		}
		if fn != nil {
			fn(ret)
		}
		return ret
	}

	for _, tc := range []struct {
		name    string
		attempt *UpstreamAttempt
		outcome *UpstreamOutcome
		unread  bool
		res     bool
	}{
		{
			name:    "nil",
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeConnectionError},
		},
		{
			name:    "nil outcome",
			attempt: newAttempt(nil),
		},
		{
			name:    "last",
			attempt: newAttempt(func(a *UpstreamAttempt) { a.HasNext = false }),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeConnectionError},
		},
		{
			name:    "unset",
			attempt: newAttempt(nil),
			outcome: &UpstreamOutcome{},
		},
		{
			name:    "local error",
			attempt: newAttempt(nil),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeError, StatusCode: 503},
		},
		{
			name:    "no upstream",
			attempt: newAttempt(nil),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeNoUpstream},
			res:     true,
		},
		{
			name: "no upstream unread stream",
			attempt: newAttempt(func(a *UpstreamAttempt) {
				a.IsBodyReusable = false
				a.IsReplaySafe = false
			}),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeNoUpstream},
			unread:  true,
			res:     true,
		},
		{
			name:    "no upstream read stream",
			attempt: newAttempt(func(a *UpstreamAttempt) { a.IsBodyReusable = false }),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeNoUpstream},
		},
		{
			name:    "no upstream stream without tracker",
			attempt: newAttempt(func(a *UpstreamAttempt) { a.IsBodyReusable = false; a.IsBodyUnread = nil }),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeNoUpstream},
			unread:  true,
		},
		{
			name:    "connection error not sent",
			attempt: newAttempt(func(a *UpstreamAttempt) { a.IsReplaySafe = false }),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeConnectionError},
			res:     true,
		},
		{
			name:    "connection error sent",
			attempt: newAttempt(func(a *UpstreamAttempt) { a.IsReplaySafe = false }),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeConnectionError, IsSent: true},
		},
		{
			name:    "connection error sent replay safe",
			attempt: newAttempt(nil),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeConnectionError, IsSent: true},
			res:     true,
		},
		{
			name:    "connection error stream",
			attempt: newAttempt(func(a *UpstreamAttempt) { a.IsBodyReusable = false }),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeConnectionError},
			unread:  true,
		},
		{
			name:    "timeout sent replay safe",
			attempt: newAttempt(nil),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeTimeout, IsSent: true},
			res:     true,
		},
		{
			name:    "timeout sent",
			attempt: newAttempt(func(a *UpstreamAttempt) { a.IsReplaySafe = false }),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeTimeout, IsSent: true},
		},
		{
			name:    "status code",
			attempt: newAttempt(nil),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeResponse, StatusCode: 503, IsSent: true},
			res:     true,
		},
		{
			name:    "status code not listed",
			attempt: newAttempt(nil),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeResponse, StatusCode: 500, IsSent: true},
		},
		{
			name:    "status code success",
			attempt: newAttempt(nil),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeResponse, StatusCode: 200, IsSent: true},
		},
		{
			name:    "status code not replay safe",
			attempt: newAttempt(func(a *UpstreamAttempt) { a.IsReplaySafe = false }),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeResponse, StatusCode: 503, IsSent: true},
		},
		{
			name:    "status code stream",
			attempt: newAttempt(func(a *UpstreamAttempt) { a.IsBodyReusable = false }),
			outcome: &UpstreamOutcome{Kind: UpstreamOutcomeResponse, StatusCode: 503, IsSent: true},
			unread:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unread = tc.unread
			assert.Equal(t, tc.res, tc.attempt.ShouldFailover(tc.outcome))
		})
	}
}

func TestSetUpstreamOutcome(t *testing.T) {
	reqCtx := &RequestContext{}

	assert.False(t, reqCtx.SetUpstreamOutcome(UpstreamOutcomeConnectionError, 0))
	assert.Equal(t, UpstreamOutcomeConnectionError, reqCtx.UpstreamOutcome.Kind)
	assert.False(t, reqCtx.UpstreamOutcome.IsFailover)
	assert.Equal(t, time.Duration(0), reqCtx.UpstreamAttempt.GetResponseHeaderTimeout())

	reqCtx.UpstreamAttempt = &UpstreamAttempt{
		StatusCodes:           []int32{503},
		ResponseHeaderTimeout: time.Second,
		IsReplaySafe:          true,
		IsBodyReusable:        true,
		HasNext:               true,
	}
	assert.Equal(t, time.Second, reqCtx.UpstreamAttempt.GetResponseHeaderTimeout())

	reqCtx.SetUpstreamSent()
	assert.True(t, reqCtx.SetUpstreamOutcome(UpstreamOutcomeResponse, 503))
	assert.False(t, reqCtx.UpstreamOutcome.EndedAt.IsZero())
	assert.Equal(t, UpstreamOutcome{
		Kind:       UpstreamOutcomeResponse,
		StatusCode: 503,
		IsSent:     true,
		IsFailover: true,
		EndedAt:    reqCtx.UpstreamOutcome.EndedAt,
	}, reqCtx.UpstreamOutcome)

	assert.False(t, reqCtx.SetUpstreamOutcome(UpstreamOutcomeError, 503))
	assert.False(t, reqCtx.UpstreamOutcome.IsFailover)

	reqCtx.ResetUpstreamOutcome()
	assert.Equal(t, UpstreamOutcome{}, reqCtx.UpstreamOutcome)

	for kind, str := range map[UpstreamOutcomeKind]string{
		UpstreamOutcomeUnset:           "UNSET",
		UpstreamOutcomeResponse:        "RESPONSE",
		UpstreamOutcomeNoUpstream:      "NO_UPSTREAM",
		UpstreamOutcomeConnectionError: "CONNECTION_ERROR",
		UpstreamOutcomeTimeout:         "TIMEOUT",
		UpstreamOutcomeError:           "ERROR",
	} {
		assert.Equal(t, str, kind.String())
	}
}

func TestRunOnResponseFrom(t *testing.T) {
	reqCtx := &RequestContext{}
	var calls []int

	for i := range 3 {
		reqCtx.AddOnResponse(func() {
			calls = append(calls, i)
		})
	}

	reqCtx.RunOnResponseFrom(3)
	reqCtx.RunOnResponseFrom(-1)
	assert.Empty(t, calls)
	assert.Len(t, reqCtx.OnResponse, 3)

	reqCtx.RunOnResponseFrom(1)
	assert.Equal(t, []int{1, 2}, calls)
	assert.Len(t, reqCtx.OnResponse, 1)

	reqCtx.AddOnResponse(func() {
		calls = append(calls, 3)
	})

	reqCtx.RunOnResponse()
	assert.Equal(t, []int{1, 2, 0, 3}, calls)

	reqCtx.RunOnResponse()
	assert.Equal(t, []int{1, 2, 0, 3}, calls)
}

func TestAttemptState(t *testing.T) {
	httpC := &corev1.RequestContext_Request_HTTP{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Uri:    "/v1/chat/completions",
		Size:   15,
		Body:   []byte(`{"model":"a"}`),
	}
	llmReq := &corev1.RequestContext_Request{
		Type: &corev1.RequestContext_Request_Llm{
			Llm: &corev1.RequestContext_Request_LLM{
				Http:  httpC,
				Model: "a",
			},
		},
	}
	infoReq := &corev1.RequestContext_Request{
		Type: llmReq.Type,
	}

	network := &corev1.AccessLog_Entry_Common_Network{ForwardedClientIP: "203.0.113.1"}
	llmInfo := &httputils.LLMRequest{Model: "a"}
	guardrail := &LLMGuardrailInfo{}

	reqCtx := &RequestContext{
		DownstreamRequest: &coctovigilv1.DownstreamRequest{Request: llmReq},
		DownstreamInfo:    &corev1.RequestContext{Request: infoReq},
		Body:              []byte(`{"model":"a"}`),
		BodyJSONMap:       map[string]any{"model": "a"},
		LLM:               llmInfo,
		LLMEmbeddings:     map[string][]float32{"a": {1}},
		LLMGuardrails:     make([]*LLMGuardrailInfo, 1, 4),
	}
	reqCtx.LLMGuardrails[0] = guardrail
	reqCtx.SetNetwork(network)
	reqCtx.BodyDigest[0] = 1

	state := reqCtx.SaveAttemptState()

	reqCtx.SetNetwork(&corev1.AccessLog_Entry_Common_Network{ForwardedClientIP: "203.0.113.2"})
	reqCtx.Body = []byte(`{"model":"b"}`)
	reqCtx.BodyJSONMap = map[string]any{"model": "b"}
	reqCtx.UpstreamBody = []byte(`{"model":"c"}`)
	reqCtx.BodyDigest[0] = 2
	reqCtx.IsUpstreamResponse = true
	reqCtx.UpstreamAttempt = &UpstreamAttempt{}
	reqCtx.UpstreamOutcome = UpstreamOutcome{Kind: UpstreamOutcomeResponse, StatusCode: 429}
	reqCtx.MCP = &httputils.MCPRequest{}
	reqCtx.MCPResponse = &MCPResponseInfo{}
	reqCtx.LLM = &httputils.LLMRequest{Model: "b"}
	reqCtx.LLMResponse = &LLMResponseInfo{}
	reqCtx.LLMTranslation = &LLMTranslationInfo{}
	reqCtx.LLMUpstreamResponse = &LLMResponseInfo{}
	reqCtx.LLMEmbeddings["b"] = []float32{2}
	reqCtx.LLMSemanticCache = &LLMSemanticCacheInfo{}
	reqCtx.LLMSemanticRouter = &LLMSemanticRouterInfo{}
	reqCtx.LLMResponseDenied = true
	reqCtx.LLMModel = &LLMModelInfo{}
	reqCtx.LLMReasoning = &LLMReasoningInfo{}
	reqCtx.LLMTools = &LLMToolsInfo{}
	reqCtx.LLMGuardrails = append(reqCtx.LLMGuardrails, &LLMGuardrailInfo{})
	reqCtx.LLMTokenRateLimit = &LLMTokenRateLimitInfo{}
	reqCtx.ReqCtxMap = map[string]any{"stale": true}

	httpC.Method = "PUT"
	httpC.Path = "/v1/messages"
	httpC.Uri = "/v1/messages?a=b"
	httpC.Size = 1
	httpC.Body = []byte(`{"model":"b"}`)
	httpC.BodyMap = &structpb.Struct{}
	httpC.IsBodyOmitted = true
	updated := &corev1.RequestContext_Request_Llm{
		Llm: &corev1.RequestContext_Request_LLM{Http: httpC, Model: "b"},
	}
	llmReq.Type = updated
	infoReq.Type = updated

	reqCtx.RestoreAttemptState(state)

	assert.Same(t, network, reqCtx.GetNetwork())
	assert.Equal(t, []byte(`{"model":"a"}`), reqCtx.Body)
	assert.Equal(t, map[string]any{"model": "a"}, reqCtx.BodyJSONMap)
	assert.Nil(t, reqCtx.UpstreamBody)
	assert.Equal(t, byte(1), reqCtx.BodyDigest[0])
	assert.False(t, reqCtx.IsUpstreamResponse)
	assert.Nil(t, reqCtx.UpstreamAttempt)
	assert.Equal(t, UpstreamOutcome{}, reqCtx.UpstreamOutcome)
	assert.Nil(t, reqCtx.MCP)
	assert.Nil(t, reqCtx.MCPResponse)
	assert.Same(t, llmInfo, reqCtx.LLM)
	assert.Nil(t, reqCtx.LLMResponse)
	assert.Nil(t, reqCtx.LLMTranslation)
	assert.Nil(t, reqCtx.LLMUpstreamResponse)
	assert.Equal(t, map[string][]float32{"a": {1}}, reqCtx.LLMEmbeddings)
	assert.Nil(t, reqCtx.LLMSemanticCache)
	assert.Nil(t, reqCtx.LLMSemanticRouter)
	assert.False(t, reqCtx.LLMResponseDenied)
	assert.Nil(t, reqCtx.LLMModel)
	assert.Nil(t, reqCtx.LLMReasoning)
	assert.Nil(t, reqCtx.LLMTools)
	assert.Equal(t, []*LLMGuardrailInfo{guardrail}, reqCtx.LLMGuardrails)
	assert.Nil(t, reqCtx.LLMTokenRateLimit)
	assert.Nil(t, reqCtx.ReqCtxMap)

	assert.Equal(t, "a", llmReq.GetLlm().Model)
	assert.Equal(t, "a", infoReq.GetLlm().Model)
	assert.Equal(t, "POST", httpC.Method)
	assert.Equal(t, "/v1/chat/completions", httpC.Path)
	assert.Equal(t, "/v1/chat/completions", httpC.Uri)
	assert.Equal(t, int64(15), httpC.Size)
	assert.Equal(t, []byte(`{"model":"a"}`), httpC.Body)
	assert.Nil(t, httpC.BodyMap)
	assert.False(t, httpC.IsBodyOmitted)

	reqCtx.LLMGuardrails = append(reqCtx.LLMGuardrails, &LLMGuardrailInfo{})
	reqCtx.RestoreAttemptState(state)
	assert.Equal(t, []*LLMGuardrailInfo{guardrail}, reqCtx.LLMGuardrails)

	reqCtx.LLMEmbeddings["c"] = []float32{3}
	reqCtx.RestoreAttemptState(state)
	assert.Equal(t, map[string][]float32{"a": {1}}, reqCtx.LLMEmbeddings)

	{
		reqCtx := &RequestContext{
			Body: []byte(`not json`),
		}
		state := reqCtx.SaveAttemptState()
		reqCtx.BodyJSONMap = map[string]any{}
		reqCtx.RestoreAttemptState(state)
		assert.Nil(t, reqCtx.BodyJSONMap)
		assert.Nil(t, reqCtx.ReqCtxMap)
	}
}

func TestRequestContextAttemptFields(t *testing.T) {
	restored := []string{
		"network", "Body", "BodyJSONMap", "UpstreamBody", "BodyDigest",
		"IsUpstreamResponse", "UpstreamAttempt", "UpstreamOutcome",
		"MCP", "MCPResponse", "LLM", "LLMResponse", "LLMTranslation", "LLMUpstreamResponse",
		"LLMEmbeddings", "LLMSemanticCache", "LLMSemanticRouter", "LLMResponseDenied",
		"LLMModel", "LLMReasoning", "LLMTools", "LLMGuardrails", "LLMTokenRateLimit",
		"ReqCtxMap", "isReqCtxMapSet", "DownstreamRequest", "DownstreamInfo",
	}

	kept := []string{
		"Service", "CreatedAt", "IsAuthorized", "IsAuthenticated", "ServiceConfig",
		"DecisionReason", "AuthResponse", "Upstream", "OnResponse", "onResponseRan",
		"IsPreAuthDenied", "BodyReservation", "UpstreamStartedAt", "Metrics",
	}

	typ := reflect.TypeFor[RequestContext]()
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		assert.True(t, slices.Contains(restored, name) || slices.Contains(kept, name),
			"RequestContext field %s must be classified for failover attempts", name)
	}
}

func TestGetServiceConfigName(t *testing.T) {
	defaultCfg := &corev1.Service_Spec_Config{}
	svc := &corev1.Service{
		Spec: &corev1.Service_Spec{
			Config: defaultCfg,
		},
	}
	namedCfg := &corev1.Service_Spec_Config{Name: "named"}

	assert.Equal(t, "default", (&RequestContext{}).GetServiceConfigName())

	assert.Equal(t, "default", (&RequestContext{
		Service:       svc,
		ServiceConfig: defaultCfg,
		AuthResponse:  &coctovigilv1.AuthenticateAndAuthorizeResponse{ServiceConfigName: "named"},
	}).GetServiceConfigName())

	assert.Equal(t, "named", (&RequestContext{
		Service:       svc,
		ServiceConfig: namedCfg,
		AuthResponse:  &coctovigilv1.AuthenticateAndAuthorizeResponse{ServiceConfigName: "named"},
	}).GetServiceConfigName())

	assert.Equal(t, "default", (&RequestContext{
		Service:       svc,
		ServiceConfig: namedCfg,
		AuthResponse:  &coctovigilv1.AuthenticateAndAuthorizeResponse{},
	}).GetServiceConfigName())

	assert.Equal(t, "", (&RequestContext{
		Service:       svc,
		ServiceConfig: namedCfg,
		AuthResponse: &coctovigilv1.AuthenticateAndAuthorizeResponse{
			ServiceConfigName: "named",
			Config:            namedCfg,
		},
	}).GetServiceConfigName())

	assert.Equal(t, "backup", (&RequestContext{
		Service:         svc,
		ServiceConfig:   defaultCfg,
		AuthResponse:    &coctovigilv1.AuthenticateAndAuthorizeResponse{Config: namedCfg},
		UpstreamAttempt: &UpstreamAttempt{ConfigName: "backup"},
	}).GetServiceConfigName())

	assert.Equal(t, "", (&RequestContext{
		Service:         svc,
		ServiceConfig:   defaultCfg,
		UpstreamAttempt: &UpstreamAttempt{},
	}).GetServiceConfigName())
}
