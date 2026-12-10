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
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/llm"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/cluster/vigil/vigil/vigilutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"go.uber.org/zap"
)

const maxConfigs = 8

var defaultStatusCodes = []int32{
	http.StatusBadGateway,
	http.StatusServiceUnavailable,
	http.StatusGatewayTimeout,
}

var defaultLLMStatusCodes = []int32{
	http.StatusRequestTimeout,
	http.StatusTooManyRequests,
	http.StatusInternalServerError,
	http.StatusBadGateway,
	http.StatusServiceUnavailable,
	http.StatusGatewayTimeout,
	529,
}

type middleware struct {
	next      http.Handler
	vCache    *vcache.Cache
	lbManager *loadbalancer.LBManager
	metrics   *metricutils.CommonMetrics
}

func New(ctx context.Context, next http.Handler, vCache *vcache.Cache,
	lbManager *loadbalancer.LBManager, metrics *metricutils.CommonMetrics) (http.Handler, error) {
	return &middleware{
		next:      next,
		vCache:    vCache,
		lbManager: lbManager,
		metrics:   metrics,
	}, nil
}

type candidate struct {
	name string
	cfg  *corev1.Service_Spec_Config
}

type plan struct {
	candidates   []*candidate
	statusCodes  []int32
	timeout      time.Duration
	isReplaySafe bool
}

func (m *middleware) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	reqCtx := middlewares.GetCtxRequestContext(ctx)

	p := m.getPlan(req, reqCtx)
	if p == nil {
		m.next.ServeHTTP(w, req)
		return
	}

	b, err := newBaseRequest(req, reqCtx)
	if err != nil {
		zap.L().Debug("Could not read the request body for failover", zap.Error(err))
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	reqCtx.Upstream = &corev1.AccessLog_Entry_Common_Upstream{}
	state := reqCtx.SaveAttemptState()
	hasRun := false
	isLLM := ucorev1.ToService(reqCtx.Service).IsLLM()

	for i, cand := range p.candidates {
		if ctx.Err() != nil {
			return
		}

		if !m.isAvailable(reqCtx.Service, cand.cfg) {
			m.addFailedAttempt(reqCtx, cand,
				corev1.AccessLog_Entry_Common_Upstream_Attempt_UNAVAILABLE, 0)
			continue
		}

		reqCtx.ServiceConfig = cand.cfg
		if hasRun {
			reqCtx.RestoreAttemptState(state)
		}
		hasRun = true

		hasNext := m.hasAvailableAfter(reqCtx.Service, p, i)
		reqCtx.ResetUpstreamOutcome()
		reqCtx.UpstreamAttempt = &middlewares.UpstreamAttempt{
			ConfigName:            cand.name,
			StatusCodes:           p.statusCodes,
			ResponseHeaderTimeout: p.timeout,
			IsReplaySafe:          p.isReplaySafe,
			IsBodyReusable:        b.isReusable,
			HasNext:               hasNext,
			IsBodyUnread:          b.isUnread,
		}
		reqCtx.Upstream.ConfigName = cand.name

		attemptReq := b.newRequest()

		if !hasNext {
			m.next.ServeHTTP(w, attemptReq)
			return
		}

		mark := len(reqCtx.OnResponse)
		gw := newGatedWriter(w, reqCtx)
		m.next.ServeHTTP(gw, attemptReq)
		if !gw.finish() {
			return
		}

		outcome := reqCtx.UpstreamOutcome
		finishFailedAttempt(reqCtx, mark, &outcome)

		zap.L().Debug("Failing over the request to the next Config",
			zap.String("config", cand.name),
			zap.String("outcome", outcome.Kind.String()),
			zap.Int("statusCode", outcome.StatusCode))

		m.addFailedAttempt(reqCtx, cand, getAttemptResult(&outcome), outcome.StatusCode)
	}

	reqCtx.Upstream.ConfigName = ""
	writeUnavailable(w, reqCtx, isLLM)
}

func (m *middleware) getPlan(req *http.Request, reqCtx *middlewares.RequestContext) *plan {
	svc := reqCtx.Service
	if svc == nil || svc.Spec == nil || reqCtx.ServiceConfig == nil {
		return nil
	}

	failover := getFailover(svc, reqCtx.ServiceConfig)
	if failover == nil {
		return nil
	}

	name := getConfigName(reqCtx)
	isLLM := ucorev1.ToService(svc).IsLLM()

	ret := &plan{
		candidates: []*candidate{
			{
				name: name,
				cfg:  reqCtx.ServiceConfig,
			},
		},
		statusCodes:  getStatusCodes(failover, isLLM),
		timeout:      umetav1.ToDuration(failover.ResponseHeaderTimeout).ToGo(),
		isReplaySafe: isReplaySafe(req, reqCtx, failover, isLLM),
	}

	for _, target := range failover.Configs {
		if len(ret.candidates) > maxConfigs {
			break
		}

		if target == "" || slices.ContainsFunc(ret.candidates, func(c *candidate) bool {
			return c.name == target
		}) {
			continue
		}

		cfg, ok := m.getConfig(svc, target)
		if !ok || cfg == nil {
			continue
		}

		if isLLM && !isLLMCompatible(reqCtx, cfg) {
			continue
		}

		ret.candidates = append(ret.candidates, &candidate{
			name: target,
			cfg:  cfg,
		})
	}

	return ret
}

func (m *middleware) getConfig(svc *corev1.Service, name string) (*corev1.Service_Spec_Config, bool) {
	if m.vCache != nil {
		if cfg, ok := m.vCache.GetServiceConfig(svc, name); ok {
			return cfg, true
		}
	}

	return vigilutils.GetServiceConfigByName(svc, name)
}

func (m *middleware) isAvailable(svc *corev1.Service, cfg *corev1.Service_Spec_Config) bool {
	if cfg.GetHttp().GetResponse().GetDirect() != nil {
		return true
	}

	return m.lbManager.IsAvailable(&loadbalancer.GetUpstreamRequest{
		Service: svc,
		Config:  cfg,
	})
}

func (m *middleware) hasAvailableAfter(svc *corev1.Service, p *plan, idx int) bool {
	for _, cand := range p.candidates[idx+1:] {
		if m.isAvailable(svc, cand.cfg) {
			return true
		}
	}

	return false
}

func (m *middleware) addFailedAttempt(reqCtx *middlewares.RequestContext, cand *candidate,
	result corev1.AccessLog_Entry_Common_Upstream_Attempt_Result, statusCode int) {
	reqCtx.Upstream.FailedAttempts = append(reqCtx.Upstream.FailedAttempts,
		&corev1.AccessLog_Entry_Common_Upstream_Attempt{
			ConfigName: cand.name,
			Result:     result,
			StatusCode: int32(statusCode),
		})

	if m.metrics != nil {
		m.metrics.AddUpstreamFailover(cand.name, result.String())
	}
}

func getFailover(svc *corev1.Service,
	cfg *corev1.Service_Spec_Config) *corev1.Service_Spec_Config_HTTP_Failover {
	var ret *corev1.Service_Spec_Config_HTTP_Failover

	switch svc.Spec.Mode {
	case corev1.Service_Spec_HTTP, corev1.Service_Spec_WEB, corev1.Service_Spec_GRPC:
		ret = cfg.GetHttp().GetFailover()
	case corev1.Service_Spec_LLM:
		ret = cfg.GetLlm().GetFailover()
	default:
		return nil
	}

	if ret == nil || ret.IsDisabled {
		return nil
	}

	return ret
}

func getConfigName(reqCtx *middlewares.RequestContext) string {
	authResp := reqCtx.AuthResponse
	if authResp != nil && authResp.Config != nil {
		return ""
	}

	if reqCtx.ServiceConfig == reqCtx.Service.Spec.Config {
		return "default"
	}

	switch name := authResp.GetServiceConfigName(); name {
	case "":
		return "default"
	default:
		return name
	}
}

func getStatusCodes(failover *corev1.Service_Spec_Config_HTTP_Failover, isLLM bool) []int32 {
	switch {
	case len(failover.StatusCodes) > 0:
		return failover.StatusCodes
	case isLLM:
		return defaultLLMStatusCodes
	default:
		return defaultStatusCodes
	}
}

func isReplaySafe(req *http.Request, reqCtx *middlewares.RequestContext,
	failover *corev1.Service_Spec_Config_HTTP_Failover, isLLM bool) bool {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions,
		http.MethodTrace, http.MethodPut, http.MethodDelete:
		return true
	}

	switch failover.AllowNonIdempotent {
	case corev1.Service_Spec_Config_HTTP_Failover_ENABLED:
		return true
	case corev1.Service_Spec_Config_HTTP_Failover_DISABLED:
		return false
	}

	if !isLLM {
		return false
	}

	switch reqCtx.LLM.GetOperation() {
	case corev1.Service_Spec_Config_LLM_GENERATE,
		corev1.Service_Spec_Config_LLM_EMBED,
		corev1.Service_Spec_Config_LLM_MODERATE,
		corev1.Service_Spec_Config_LLM_COUNT_TOKENS:
		return true
	default:
		return false
	}
}

func isLLMCompatible(reqCtx *middlewares.RequestContext, cfg *corev1.Service_Spec_Config) bool {
	if ucorev1.ToServiceConfig(cfg).GetLLMProtocol() !=
		ucorev1.ToServiceConfig(reqCtx.ServiceConfig).GetLLMProtocol() {
		return false
	}

	return llm.CanTranslate(reqCtx, cfg)
}

func getAttemptResult(outcome *middlewares.UpstreamOutcome) corev1.AccessLog_Entry_Common_Upstream_Attempt_Result {
	switch outcome.Kind {
	case middlewares.UpstreamOutcomeResponse:
		return corev1.AccessLog_Entry_Common_Upstream_Attempt_STATUS_CODE
	case middlewares.UpstreamOutcomeNoUpstream:
		return corev1.AccessLog_Entry_Common_Upstream_Attempt_UNAVAILABLE
	case middlewares.UpstreamOutcomeTimeout:
		return corev1.AccessLog_Entry_Common_Upstream_Attempt_TIMEOUT
	default:
		return corev1.AccessLog_Entry_Common_Upstream_Attempt_CONNECTION_ERROR
	}
}

func finishFailedAttempt(reqCtx *middlewares.RequestContext, mark int,
	outcome *middlewares.UpstreamOutcome) {
	if outcome.Kind == middlewares.UpstreamOutcomeResponse || !outcome.IsSent {
		reqCtx.LLMResponse = &middlewares.LLMResponseInfo{
			UsageSource: middlewares.LLMUsageSourceUnset,
		}
	}

	reqCtx.RunOnResponseFrom(mark)
}

func writeUnavailable(w http.ResponseWriter, reqCtx *middlewares.RequestContext, isLLM bool) {
	if isLLM {
		llm.WriteError(w, &llm.WriteErrorOpts{
			Protocol:   reqCtx.LLM.GetProtocol(),
			HTTPStatus: http.StatusServiceUnavailable,
			Type:       llm.ErrTypeAPI,
			Code:       llm.ErrCodeUnavailable,
			Message:    "Octelium: no upstream is available",
		})
		return
	}

	w.Header().Set("Server", "octelium")
	w.WriteHeader(http.StatusServiceUnavailable)
}
