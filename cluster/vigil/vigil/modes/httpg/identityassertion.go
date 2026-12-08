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

package httpg

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/identityassertion"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/pkg/errors"
)

func (r *roundTripper) setIdentityAssertion(req *http.Request, reqCtx *middlewares.RequestContext) (*http.Request, error) {
	if !identityassertion.IsEnabled(reqCtx.GetServiceConfig()) {
		return req, nil
	}

	cfg := reqCtx.ServiceConfig.GetHttp().GetIdentityAssertion()

	token, err := r.issueIdentityAssertion(req.Context(), reqCtx, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUpstreamCredentials, err)
	}

	ret := req.Clone(req.Context())

	hdr := identityassertion.GetHeader(cfg)
	for k := range ret.Header {
		if strings.EqualFold(k, hdr) {
			delete(ret.Header, k)
		}
	}
	for k := range ret.Trailer {
		if strings.EqualFold(k, hdr) {
			delete(ret.Trailer, k)
		}
	}

	ret.Header.Set(hdr, identityassertion.GetHeaderValue(cfg, token))

	return ret, nil
}

func (r *roundTripper) issueIdentityAssertion(ctx context.Context,
	reqCtx *middlewares.RequestContext, cfg *corev1.Service_Spec_Config_HTTP_IdentityAssertion) (string, error) {
	if r.identityAssertionCtl == nil {
		return "", errors.Errorf("Identity assertions are not available")
	}

	if !reqCtx.IsAuthenticated || !reqCtx.IsAuthorized {
		return "", errors.Errorf("Cannot issue an identity assertion for an unauthenticated request")
	}

	info := reqCtx.DownstreamInfo
	usr := info.GetUser()
	sess := info.GetSession()
	if usr.GetMetadata().GetUid() == "" || sess.GetStatus().GetUserRef().GetUid() != usr.Metadata.Uid {
		return "", errors.Errorf("Cannot issue an identity assertion without a valid User and Session")
	}

	if info.GetService() == nil {
		return "", errors.Errorf("Cannot issue an identity assertion without a Service")
	}

	if info.Service.GetSpec().GetIsAnonymous() || reqCtx.Service.GetSpec().GetIsAnonymous() {
		return "", errors.Errorf("Cannot issue an identity assertion for an anonymous Service")
	}

	switch info.Service.GetSpec().GetMode() {
	case corev1.Service_Spec_HTTP, corev1.Service_Spec_WEB, corev1.Service_Spec_GRPC:
	default:
		return "", errors.Errorf("Cannot issue an identity assertion for the Service mode: %s",
			info.Service.GetSpec().GetMode())
	}

	now := time.Now()
	expiresAt := now.Add(identityassertion.GetDuration(cfg))
	if sessExpiresAt := sess.GetSpec().GetExpiresAt(); sessExpiresAt != nil && sessExpiresAt.AsTime().Before(expiresAt) {
		expiresAt = sessExpiresAt.AsTime()
	}

	claims, err := r.getIdentityAssertionClaims(ctx, reqCtx, cfg)
	if err != nil {
		return "", err
	}

	req := &identityassertion.IssueRequest{
		Subject:   usr.Metadata.Uid,
		Audience:  r.identityAssertionCtl.GetAudience(info.Service),
		IssuedAt:  now,
		ExpiresAt: expiresAt,
		Claims:    claims,
	}

	if cfg.IncludeEmail {
		req.Email = usr.GetSpec().GetEmail()
	}

	if cfg.IncludeGroups {
		req.Groups = make([]string, 0, len(info.Groups))
		for _, grp := range info.Groups {
			req.Groups = append(req.Groups, grp.Metadata.Name)
		}
	}

	return r.identityAssertionCtl.Issue(req)
}

func (r *roundTripper) getIdentityAssertionClaims(ctx context.Context,
	reqCtx *middlewares.RequestContext, cfg *corev1.Service_Spec_Config_HTTP_IdentityAssertion) (map[string]any, error) {
	if len(cfg.Claims) < 1 {
		return nil, nil
	}

	isBodyOmitted := ucorev1.GetRequestHTTP(reqCtx.DownstreamInfo.GetRequest()).GetIsBodyOmitted()

	ctx = celengine.WithOPAInputCache(ctx)

	ret := make(map[string]any, len(cfg.Claims))
	for _, claim := range cfg.Claims {
		var val any
		var err error

		switch claim.Type.(type) {
		case *corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Value:
			val = claim.GetValue()
		case *corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Eval:
			if isBodyOmitted && celengine.IsBodyExpression(claim.GetEval()) {
				return nil, errors.Errorf("Cannot evaluate the identity assertion claim %s without the request body", claim.Name)
			}

			val, err = r.celEngine.EvalPolicyAny(ctx, claim.GetEval(), reqCtx.GetInputMap())
			if err != nil {
				return nil, errors.Errorf("Could not evaluate the identity assertion claim %s: %+v", claim.Name, err)
			}
		case *corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Opa:
			if isBodyOmitted && celengine.IsBodyExpression(claim.GetOpa()) {
				return nil, errors.Errorf("Cannot evaluate the identity assertion claim %s without the request body", claim.Name)
			}

			val, err = r.celEngine.OPAEvalPolicyAny(ctx, claim.GetOpa(), reqCtx.GetInputMap())
			if err != nil {
				if errors.Is(err, celengine.ErrOPAUndefined) {
					continue
				}
				return nil, errors.Errorf("Could not evaluate the identity assertion claim %s: %+v", claim.Name, err)
			}
		default:
			return nil, errors.Errorf("Invalid identity assertion claim type: %s", claim.Name)
		}

		if val == nil {
			continue
		}

		ret[claim.Name] = val
	}

	return ret, nil
}
