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
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"google.golang.org/protobuf/types/known/structpb"
)

type UpstreamOutcomeKind int

const (
	UpstreamOutcomeUnset UpstreamOutcomeKind = iota
	UpstreamOutcomeResponse
	UpstreamOutcomeNoUpstream
	UpstreamOutcomeConnectionError
	UpstreamOutcomeTimeout
	UpstreamOutcomeError
)

func (k UpstreamOutcomeKind) String() string {
	switch k {
	case UpstreamOutcomeResponse:
		return "RESPONSE"
	case UpstreamOutcomeNoUpstream:
		return "NO_UPSTREAM"
	case UpstreamOutcomeConnectionError:
		return "CONNECTION_ERROR"
	case UpstreamOutcomeTimeout:
		return "TIMEOUT"
	case UpstreamOutcomeError:
		return "ERROR"
	default:
		return "UNSET"
	}
}

type UpstreamOutcome struct {
	Kind       UpstreamOutcomeKind
	StatusCode int
	IsSent     bool
	IsFailover bool
	Err        error
	EndedAt    time.Time
}

type UpstreamAttempt struct {
	ConfigName            string
	StatusCodes           []int32
	ResponseHeaderTimeout time.Duration
	IsReplaySafe          bool
	IsBodyReusable        bool
	HasNext               bool
	IsBodyUnread          func() bool
}

func (a *UpstreamAttempt) ShouldFailover(o *UpstreamOutcome) bool {
	if a == nil || o == nil || !a.HasNext {
		return false
	}

	switch o.Kind {
	case UpstreamOutcomeNoUpstream:
		return a.IsBodyReusable || (a.IsBodyUnread != nil && a.IsBodyUnread())
	case UpstreamOutcomeConnectionError, UpstreamOutcomeTimeout:
		return a.IsBodyReusable && (!o.IsSent || a.IsReplaySafe)
	case UpstreamOutcomeResponse:
		return a.IsBodyReusable && a.IsReplaySafe &&
			slices.Contains(a.StatusCodes, int32(o.StatusCode))
	default:
		return false
	}
}

func (a *UpstreamAttempt) GetResponseHeaderTimeout() time.Duration {
	if a == nil {
		return 0
	}

	return a.ResponseHeaderTimeout
}

func (r *RequestContext) GetServiceConfigName() string {
	if r.UpstreamAttempt != nil {
		return r.UpstreamAttempt.ConfigName
	}

	authResp := r.AuthResponse
	if authResp != nil && authResp.Config != nil {
		return ""
	}

	if r.Service != nil && r.Service.Spec != nil && r.ServiceConfig == r.Service.Spec.Config {
		return "default"
	}

	switch name := authResp.GetServiceConfigName(); name {
	case "":
		return "default"
	default:
		return name
	}
}

func (r *RequestContext) ResetUpstreamOutcome() {
	r.UpstreamOutcome = UpstreamOutcome{}
}

func (r *RequestContext) SetUpstreamStarted() {
	r.ResetUpstreamOutcome()
	if r.UpstreamStartedAt.IsZero() {
		r.UpstreamStartedAt = time.Now()
	}
}

func (r *RequestContext) SetUpstreamError(kind UpstreamOutcomeKind, err error) {
	r.SetUpstreamOutcome(kind, 0)
	r.UpstreamOutcome.Err = err
}

func (r *RequestContext) SetUpstreamOutcome(kind UpstreamOutcomeKind, statusCode int) bool {
	r.UpstreamOutcome.EndedAt = time.Now()
	r.UpstreamOutcome.Kind = kind
	r.UpstreamOutcome.StatusCode = statusCode
	r.UpstreamOutcome.IsFailover = r.UpstreamAttempt.ShouldFailover(&r.UpstreamOutcome)

	return r.UpstreamOutcome.IsFailover
}

func (r *RequestContext) SetUpstreamSent() {
	r.UpstreamOutcome.IsSent = true
}

type AttemptState struct {
	network     *corev1.AccessLog_Entry_Common_Network
	request     *requestState
	body        []byte
	hasBodyMap  bool
	bodyDigest  [32]byte
	mcp         *httputils.MCPRequest
	mcpResponse *MCPResponseInfo
	llm         *httputils.LLMRequest

	llmResponse         *LLMResponseInfo
	llmTranslation      *LLMTranslationInfo
	llmUpstreamResponse *LLMResponseInfo
	llmEmbeddings       map[string][]float32
	llmSemanticCache    *LLMSemanticCacheInfo
	llmSemanticRouter   *LLMSemanticRouterInfo
	llmResponseDenied   bool
	llmModel            *LLMModelInfo
	llmReasoning        *LLMReasoningInfo
	llmTools            *LLMToolsInfo
	llmGuardrails       []*LLMGuardrailInfo
	llmTokenRateLimit   *LLMTokenRateLimitInfo
}

func (r *RequestContext) SaveAttemptState() *AttemptState {
	return &AttemptState{
		network:     r.network.Load(),
		request:     saveRequestState(r),
		body:        r.Body,
		hasBodyMap:  r.BodyJSONMap != nil,
		bodyDigest:  r.BodyDigest,
		mcp:         r.MCP,
		mcpResponse: r.MCPResponse,
		llm:         r.LLM,

		llmResponse:         r.LLMResponse,
		llmTranslation:      r.LLMTranslation,
		llmUpstreamResponse: r.LLMUpstreamResponse,
		llmEmbeddings:       maps.Clone(r.LLMEmbeddings),
		llmSemanticCache:    r.LLMSemanticCache,
		llmSemanticRouter:   r.LLMSemanticRouter,
		llmResponseDenied:   r.LLMResponseDenied,
		llmModel:            r.LLMModel,
		llmReasoning:        r.LLMReasoning,
		llmTools:            r.LLMTools,
		llmGuardrails:       slices.Clip(r.LLMGuardrails),
		llmTokenRateLimit:   r.LLMTokenRateLimit,
	}
}

func (r *RequestContext) RestoreAttemptState(s *AttemptState) {
	r.network.Store(s.network)
	s.request.restore()

	r.IsUpstreamResponse = false
	r.UpstreamOutcome = UpstreamOutcome{}
	r.UpstreamAttempt = nil

	r.Body = s.body
	r.BodyJSONMap = nil
	if s.hasBodyMap && len(s.body) > 0 {
		bodyMap := make(map[string]any)
		if err := json.Unmarshal(s.body, &bodyMap); err == nil {
			r.BodyJSONMap = bodyMap
		}
	}
	r.UpstreamBody = nil
	r.BodyDigest = s.bodyDigest

	r.MCP = s.mcp
	r.MCPResponse = s.mcpResponse
	r.LLM = s.llm

	r.LLMResponse = s.llmResponse
	r.LLMTranslation = s.llmTranslation
	r.LLMUpstreamResponse = s.llmUpstreamResponse
	r.LLMEmbeddings = maps.Clone(s.llmEmbeddings)
	r.LLMSemanticCache = s.llmSemanticCache
	r.LLMSemanticRouter = s.llmSemanticRouter
	r.LLMResponseDenied = s.llmResponseDenied
	r.LLMModel = s.llmModel
	r.LLMReasoning = s.llmReasoning
	r.LLMTools = s.llmTools
	r.LLMGuardrails = s.llmGuardrails
	r.LLMTokenRateLimit = s.llmTokenRateLimit

	r.SetReqCtxMap()
}

func (r *RequestContext) RunOnResponseFrom(mark int) {
	if mark < 0 || mark >= len(r.OnResponse) {
		return
	}

	hooks := r.OnResponse[mark:]
	for _, fn := range hooks {
		fn()
	}

	clear(hooks)
	r.OnResponse = r.OnResponse[:mark]
}

type requestState struct {
	restoreDownstream func()
	restoreInfo       func()
	http              *corev1.RequestContext_Request_HTTP

	method        string
	path          string
	uri           string
	size          int64
	body          []byte
	bodyMap       *structpb.Struct
	isBodyOmitted bool
}

func saveRequestState(r *RequestContext) *requestState {
	ret := &requestState{
		restoreDownstream: saveRequestType(r.DownstreamRequest.GetRequest()),
		restoreInfo:       saveRequestType(r.DownstreamInfo.GetRequest()),
		http:              getRequestHTTP(r.DownstreamRequest.GetRequest()),
	}

	if httpC := ret.http; httpC != nil {
		ret.method = httpC.Method
		ret.path = httpC.Path
		ret.uri = httpC.Uri
		ret.size = httpC.Size
		ret.body = httpC.Body
		ret.bodyMap = httpC.BodyMap
		ret.isBodyOmitted = httpC.IsBodyOmitted
	}

	return ret
}

func (s *requestState) restore() {
	if s == nil {
		return
	}

	s.restoreDownstream()
	s.restoreInfo()

	if httpC := s.http; httpC != nil {
		httpC.Method = s.method
		httpC.Path = s.path
		httpC.Uri = s.uri
		httpC.Size = s.size
		httpC.Body = s.body
		httpC.BodyMap = s.bodyMap
		httpC.IsBodyOmitted = s.isBodyOmitted
	}
}

func saveRequestType(req *corev1.RequestContext_Request) func() {
	if req == nil {
		return func() {}
	}

	typ := req.Type
	return func() {
		req.Type = typ
	}
}

func getRequestHTTP(req *corev1.RequestContext_Request) *corev1.RequestContext_Request_HTTP {
	switch {
	case req.GetLlm() != nil:
		return req.GetLlm().GetHttp()
	case req.GetMcp() != nil:
		return req.GetMcp().GetHttp()
	default:
		return req.GetHttp()
	}
}
