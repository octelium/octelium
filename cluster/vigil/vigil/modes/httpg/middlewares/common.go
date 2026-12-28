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
	"context"
	"crypto/sha256"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/vigil/vigil/logentry"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/pkg/common/pbutils"
)

type Constructor func(http.Handler) (http.Handler, error)

type Chain struct {
	constructors []Constructor
}

func New(constructors ...Constructor) Chain {
	return Chain{constructors: constructors}
}

func (c Chain) Then(h http.Handler) (http.Handler, error) {
	if h == nil {
		h = http.DefaultServeMux
	}

	for i := range c.constructors {
		handler, err := c.constructors[len(c.constructors)-1-i](h)
		if err != nil {
			return nil, err
		}
		h = handler
	}

	return h, nil
}

func (c Chain) ThenFunc(fn http.HandlerFunc) (http.Handler, error) {
	if fn == nil {
		return c.Then(nil)
	}
	return c.Then(fn)
}

func (c Chain) Append(constructors ...Constructor) Chain {
	newCons := make([]Constructor, 0, len(c.constructors)+len(constructors))
	newCons = append(newCons, c.constructors...)
	newCons = append(newCons, constructors...)

	return Chain{newCons}
}

func (c Chain) Extend(chain Chain) Chain {
	return c.Append(chain.constructors...)
}

type CtxKey string

const (
	CtxRequestContext CtxKey = "c-req-ctx"
)

type RequestContext struct {
	network atomic.Pointer[corev1.AccessLog_Entry_Common_Network]

	Service *corev1.Service
	// Conn      net.Conn
	CreatedAt time.Time

	IsAuthorized       bool
	IsAuthenticated    bool
	IsPreAuthDenied    bool
	IsUpstreamResponse bool
	DownstreamInfo     *corev1.RequestContext
	DownstreamRequest  *coctovigilv1.DownstreamRequest
	ServiceConfig      *corev1.Service_Spec_Config

	DecisionReason *corev1.AccessLog_Entry_Common_Reason
	AuthResponse   *coctovigilv1.AuthenticateAndAuthorizeResponse

	Body        []byte
	BodyJSONMap map[string]any

	BodyReservation *BodyReservation

	UpstreamBody []byte

	ReqCtxMap      map[string]any
	isReqCtxMapSet bool

	MCP *httputils.MCPRequest

	LLM *httputils.LLMRequest

	MCPResponse *MCPResponseInfo
	LLMResponse *LLMResponseInfo

	LLMTranslation      *LLMTranslationInfo
	LLMUpstreamResponse *LLMResponseInfo

	LLMEmbeddings     map[string][]float32
	LLMSemanticCache  *LLMSemanticCacheInfo
	LLMSemanticRouter *LLMSemanticRouterInfo
	LLMResponseDenied bool

	LLMModel          *LLMModelInfo
	LLMReasoning      *LLMReasoningInfo
	LLMTools          *LLMToolsInfo
	LLMGuardrails     []*LLMGuardrailInfo
	LLMTokenRateLimit *LLMTokenRateLimitInfo

	BodyDigest [sha256.Size]byte

	UpstreamAttempt   *UpstreamAttempt
	UpstreamOutcome   UpstreamOutcome
	UpstreamStartedAt time.Time
	Upstream          *corev1.AccessLog_Entry_Common_Upstream

	OnResponse    []func()
	onResponseRan bool

	Metrics *metricutils.ServiceMetrics
}

func (r *RequestContext) GetNetwork() *corev1.AccessLog_Entry_Common_Network {
	return r.network.Load()
}

func (r *RequestContext) SetNetwork(network *corev1.AccessLog_Entry_Common_Network) {
	r.network.Store(network)
}

func (r *RequestContext) SetUpstreamConnection(conn net.Conn) {
	r.network.Store(logentry.WithUpstream(r.network.Load(), conn))
}

type MCPResponseInfo struct {
	HasResult       bool
	IsTruncated     bool
	IsProtocolError bool
	IsToolError     bool
	ErrorCode       int32
	EventCount      uint64
}

type LLMTranslationInfo struct {
	UpstreamProtocol corev1.Service_Spec_Config_LLM_Protocol
	UpstreamRoute    corev1.RequestContext_Request_LLM_Route
}

type LLMResponseInfo struct {
	ResponseID   string
	Model        string
	FinishReason string

	Usage       httputils.LLMUsage
	UsageSource LLMUsageSource

	EventCount       uint64
	TimeToFirstToken time.Duration
}

type LLMUsageSource int

const (
	LLMUsageSourceUnset LLMUsageSource = iota
	LLMUsageSourceProvider
	LLMUsageSourcePartial
	LLMUsageSourceEstimated
	LLMUsageSourceCached
)

func (s LLMUsageSource) String() string {
	switch s {
	case LLMUsageSourceProvider:
		return "PROVIDER"
	case LLMUsageSourcePartial:
		return "PARTIAL"
	case LLMUsageSourceEstimated:
		return "ESTIMATED"
	case LLMUsageSourceCached:
		return "CACHED"
	default:
		return "UNSET"
	}
}

type LLMSemanticCacheResult int

const (
	LLMSemanticCacheUnset LLMSemanticCacheResult = iota
	LLMSemanticCacheExactHit
	LLMSemanticCacheSemanticHit
	LLMSemanticCacheMiss
	LLMSemanticCacheBypass
	LLMSemanticCacheError
)

type LLMSemanticRouterResult int

const (
	LLMSemanticRouterUnset LLMSemanticRouterResult = iota
	LLMSemanticRouterMatch
	LLMSemanticRouterNoMatch
	LLMSemanticRouterBypass
	LLMSemanticRouterError
)

type LLMSemanticCacheInfo struct {
	Result     LLMSemanticCacheResult
	Similarity float32
	IsStored   bool
	Plugin     string
}

func (r *LLMSemanticCacheInfo) IsHit() bool {
	if r == nil {
		return false
	}
	switch r.Result {
	case LLMSemanticCacheExactHit, LLMSemanticCacheSemanticHit:
		return true
	default:
		return false
	}
}

type LLMSemanticRouterInfo struct {
	Result     LLMSemanticRouterResult
	Route      string
	Similarity float32
	Model      string
	Plugin     string
}

type LLMModelInfo struct {
	Effective string
	Source    corev1.AccessLog_Entry_Info_LLM_Model_Source
	Plugin    string
}

type LLMReasoningInfo struct {
	IsDisabled  bool
	Effort      string
	TokenBudget uint64
}

type LLMToolsInfo struct {
	Count        uint32
	Names        []string
	RemovedCount uint32
	RemovedNames []string
}

type LLMGuardrailInfo struct {
	Result corev1.AccessLog_Entry_Info_LLM_Guardrail_Result
	Leg    corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Leg
	Plugin string
}

type LLMTokenRateLimitInfo struct {
	Result corev1.AccessLog_Entry_Info_LLM_TokenRateLimit_Result
	Plugin string
	Scope  corev1.Service_Spec_Config_LLM_Plugin_TokenRateLimit_Scope
}

func (r *LLMSemanticRouterInfo) GetModel() string {
	if r == nil {
		return ""
	}
	return r.Model
}

func (r *LLMResponseInfo) GetModel() string {
	if r == nil {
		return ""
	}
	return r.Model
}

func (r *LLMResponseInfo) GetUsageSource() LLMUsageSource {
	if r == nil {
		return LLMUsageSourceUnset
	}
	return r.UsageSource
}

func (r *LLMResponseInfo) GetFinishReason() string {
	if r == nil {
		return ""
	}
	return r.FinishReason
}

func (r *LLMResponseInfo) GetResponseID() string {
	if r == nil {
		return ""
	}
	return r.ResponseID
}

func (r *LLMResponseInfo) GetUsage() httputils.LLMUsage {
	if r == nil {
		return httputils.LLMUsage{}
	}
	return r.Usage
}

func (r *RequestContext) SetLLMGuardrail(
	result corev1.AccessLog_Entry_Info_LLM_Guardrail_Result,
	leg corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Leg, plugin string) {

	for _, cur := range r.LLMGuardrails {
		if cur.Plugin != plugin || cur.Leg != leg {
			continue
		}
		if cur.Result < result {
			cur.Result = result
		}
		return
	}

	r.LLMGuardrails = append(r.LLMGuardrails, &LLMGuardrailInfo{
		Result: result,
		Leg:    leg,
		Plugin: plugin,
	})
}

func (r *RequestContext) SetReqCtxMap() {
	r.ReqCtxMap = nil
	r.isReqCtxMapSet = r.DownstreamInfo != nil
}

func (r *RequestContext) GetReqCtxMap() map[string]any {
	if r.ReqCtxMap == nil && r.isReqCtxMapSet {
		r.ReqCtxMap, _ = GetRequestContextMap(r.DownstreamInfo)
	}

	return r.ReqCtxMap
}

func (r *RequestContext) GetInputMap() map[string]any {
	if r.ReqCtxMap == nil {
		r.SetReqCtxMap()
	}

	return map[string]any{
		"ctx": r.GetReqCtxMap(),
	}
}

func (r *RequestContext) GetServiceConfig() *corev1.Service_Spec_Config {
	if r == nil {
		return nil
	}

	return r.ServiceConfig
}

func SetRequestContextBody(httpC *corev1.RequestContext_Request_HTTP,
	body []byte, bodyMap map[string]any) {

	httpC.Body = body
	httpC.BodyMap = nil
	httpC.IsBodyOmitted = false

	if len(body) > MaxReqCtxBodySize {
		httpC.Body = nil
		httpC.IsBodyOmitted = true
		return
	}

	if len(body) == 0 || bodyMap == nil {
		return
	}

	httpC.BodyMap, _ = pbutils.MapToStruct(bodyMap)
}

func (r *RequestContext) GetUpstreamBody() []byte {
	if r.UpstreamBody != nil {
		return r.UpstreamBody
	}

	return r.Body
}

func (r *RequestContext) SetBodyDigest() {
	r.BodyDigest = sha256.Sum256(r.Body)
}

func (r *RequestContext) IsBodyChanged() bool {
	return sha256.Sum256(r.Body) != r.BodyDigest
}

func (r *RequestContext) AddOnResponse(fn func()) {
	r.OnResponse = append(r.OnResponse, fn)
}

func (r *RequestContext) RunOnResponse() {
	if r.onResponseRan {
		return
	}
	r.onResponseRan = true

	for _, fn := range r.OnResponse {
		fn()
	}
}

func GetCtxRequestContext(ctx context.Context) *RequestContext {
	return ctx.Value(CtxRequestContext).(*RequestContext)
}

func IsAnonymousMode(req *http.Request) bool {
	svc := GetCtxRequestContext(req.Context()).Service
	return svc.Spec.IsAnonymous
}
