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

package auth

import (
	"context"
	"net/http"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/rscutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/octovigilc"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/cluster/vigil/vigil/vigilutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

type middleware struct {
	octeliumC  octeliumc.ClientInterface
	octovigilC *octovigilc.Client
	vCache     *vcache.Cache
	next       http.Handler
	domain     string
	celEngine  *celengine.CELEngine
	coreSrv    *admin.Server
}

func New(ctx context.Context, next http.Handler, octeliumC octeliumc.ClientInterface,
	octovigilC *octovigilc.Client, vCache *vcache.Cache, domain string) (http.Handler, error) {

	celEngine, err := celengine.New(ctx, &celengine.Opts{})
	if err != nil {
		return nil, err
	}

	coreSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  octeliumC,
		IsEmbedded: true,
	})
	if err != nil {
		return nil, err
	}

	return &middleware{
		next:       next,
		octeliumC:  octeliumC,
		octovigilC: octovigilC,
		vCache:     vCache,
		domain:     domain,
		celEngine:  celEngine,
		coreSrv:    coreSrv,
	}, nil
}

func (m *middleware) ServeHTTP(w http.ResponseWriter, req *http.Request) {

	ctx := req.Context()
	reqCtx := middlewares.GetCtxRequestContext(ctx)
	svc := reqCtx.Service

	var err error

	if middlewares.IsAnonymousMode(req) {
		if svc.Spec.Authorization == nil || !svc.Spec.Authorization.EnableAnonymous {
			if reqCtx.AuthResponse == nil {
				// AuthResponse is already set by preauth
				reqCtx.AuthResponse = &coctovigilv1.AuthenticateAndAuthorizeResponse{
					IsAuthorized:   true,
					RequestContext: reqCtx.DownstreamInfo,
				}
			}

			reqCtx.AuthResponse.IsAuthorized = true
			reqCtx.IsAuthorized = true
			reqCtx.Metrics.AddDecision(metrics.AccessStageRequest, reqCtx.AuthResponse, nil)
			if err := m.setServiceConfig(ctx, reqCtx); err != nil {
				zap.L().Warn("Could not setServiceConfig", zap.Error(err))
				w.WriteHeader(http.StatusInternalServerError)
				return
			}

			m.next.ServeHTTP(w, req)
			return
		}
	}

	auth, err := m.authenticateAndAuthorize(ctx, reqCtx)
	if err != nil {
		if ctx.Err() != nil || grpcerr.IsCanceled(err) ||
			grpcerr.IsResourceChanged(err) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		reqCtx.Metrics.AddDecision(metrics.AccessStageRequest, nil, err)

		if grpcerr.IsDeadlineExceeded(err) || grpcerr.IsUnavailable(err) {
			zap.L().Warn("Could not reach Octovigil to do AuthenticateAndAuthorize", zap.Error(err))
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}

		zap.L().Error("Could not do AuthenticateAndAuthorize", zap.Error(err))
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	reqCtx.Metrics.AddDecision(metrics.AccessStageRequest, auth, nil)

	reqCtx.IsAuthenticated = auth.IsAuthenticated
	reqCtx.IsAuthorized = auth.IsAuthorized
	reqCtx.DownstreamInfo = auth.RequestContext
	reqCtx.DecisionReason = auth.AuthorizationDecisionReason
	reqCtx.AuthResponse = auth
	reqCtx.ServiceConfig = m.getServiceConfig(ctx, auth)

	reqCtx.SetReqCtxMap()

	if reqCtx.IsAuthenticated {
		reqCtx.BodyReservation.SetAuthenticated()
	}

	if !reqCtx.IsAuthorized {
		m.handleUnauthorized(w, req, reqCtx)
		return
	}

	m.next.ServeHTTP(w, req)
}

func (m *middleware) authenticateAndAuthorize(ctx context.Context,
	reqCtx *middlewares.RequestContext) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
	if reqCtx.IsPreAuthDenied {
		return &coctovigilv1.AuthenticateAndAuthorizeResponse{}, nil
	}

	return m.octovigilC.AuthenticateAndAuthorize(ctx, &octovigilc.AuthenticateAndAuthorizeRequest{
		Request: reqCtx.DownstreamRequest,
		Service: reqCtx.Service,
	})
}

func (s *middleware) setServiceConfig(ctx context.Context, req *middlewares.RequestContext) error {

	reqCtx := req.DownstreamInfo
	svc := reqCtx.Service
	if svc.Spec.DynamicConfig == nil || len(svc.Spec.DynamicConfig.Rules) < 1 {
		return nil
	}

	reqCtxMap, err := middlewares.GetRequestContextMap(reqCtx)
	if err != nil {
		return err
	}

	inputMap := map[string]any{
		"ctx": reqCtxMap,
	}

	isBodyOmitted := ucorev1.GetRequestHTTP(reqCtx.GetRequest()).GetIsBodyOmitted()

	for _, rule := range svc.Spec.DynamicConfig.Rules {
		if isBodyOmitted && celengine.IsBodyCondition(rule.Condition) {
			return errors.Errorf("Cannot evaluate the DynamicConfig rule condition without the request body")
		}

		isMatch, err := s.celEngine.EvalCondition(ctx, rule.Condition, inputMap)
		if err != nil {
			return err
		}
		if isMatch {
			if isBodyOmitted && (celengine.IsBodyExpression(rule.GetEval()) ||
				celengine.IsBodyExpression(rule.GetOpa())) {
				return errors.Errorf("Cannot evaluate the DynamicConfig rule without the request body")
			}

			switch rule.Type.(type) {
			case *corev1.Service_Spec_DynamicConfig_Rule_ConfigName:
				req.AuthResponse.ServiceConfigName = rule.GetConfigName()
				req.ServiceConfig = s.getServiceConfig(ctx, req.AuthResponse)
				return nil
			case *corev1.Service_Spec_DynamicConfig_Rule_Eval:
				cfgMap, err := s.celEngine.EvalPolicyMapStrAny(ctx, rule.GetEval(), inputMap)
				if err != nil {
					return err
				}
				cfg := &corev1.Service_Spec_Config{}
				if err := pbutils.UnmarshalFromMap(cfgMap, cfg); err != nil {
					return err
				}
				if err := s.coreSrv.ValidateServiceConfig(ctx, cfg, svc, true); err != nil {
					return err
				}
				req.AuthResponse.Config = rscutils.GetMergedServiceConfig(cfg, svc)
				req.ServiceConfig = req.AuthResponse.Config
				return nil
			case *corev1.Service_Spec_DynamicConfig_Rule_Opa:
				cfgMap, err := s.celEngine.OPAEvalPolicyMapStrAny(ctx, rule.GetOpa(), inputMap)
				if err != nil {
					return err
				}
				cfg := &corev1.Service_Spec_Config{}
				if err := pbutils.UnmarshalFromMap(cfgMap, cfg); err != nil {
					return err
				}
				if err := s.coreSrv.ValidateServiceConfig(ctx, cfg, svc, true); err != nil {
					return err
				}
				req.AuthResponse.Config = rscutils.GetMergedServiceConfig(cfg, svc)
				req.ServiceConfig = req.AuthResponse.Config
				return nil
			}
		}
	}

	return nil
}

func (m *middleware) getServiceConfig(ctx context.Context,
	authResp *coctovigilv1.AuthenticateAndAuthorizeResponse) *corev1.Service_Spec_Config {
	if m.vCache != nil && authResp != nil && authResp.Config == nil &&
		authResp.RequestContext != nil {
		if cfg, ok := m.vCache.GetServiceConfig(
			authResp.RequestContext.Service, authResp.ServiceConfigName); ok {
			return cfg
		}
	}

	return vigilutils.GetServiceConfig(ctx, authResp)
}
