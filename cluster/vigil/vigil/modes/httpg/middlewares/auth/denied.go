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
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/asaskevich/govalidator"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/apivalidation"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/llm"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/mcp"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func (m *middleware) handleUnauthorized(w http.ResponseWriter, req *http.Request, reqCtx *middlewares.RequestContext) {
	w.Header().Set("X-Octelium-Unauthorized", "true")
	svc := reqCtx.Service

	isAnonymousAuthorizationMode := svc.Spec.IsAnonymous &&
		svc.Spec.Authorization != nil &&
		svc.Spec.Authorization.EnableAnonymous

	httpStatusCode := func() int {
		if isAnonymousAuthorizationMode {
			return http.StatusForbidden
		}

		if !reqCtx.IsAuthenticated {
			return http.StatusUnauthorized
		}
		return http.StatusForbidden
	}()

	switch {
	case ucorev1.ToService(svc).IsMCP():
		if httpStatusCode == http.StatusUnauthorized && svc.Spec.IsPublic {
			w.Header().Set("WWW-Authenticate",
				mcp.GetWWWAuthenticate(vutils.GetServicePublicFQDN(svc, m.domain)))
		}

		code, message := func() (int, string) {
			switch {
			case isAnonymousAuthorizationMode:
				return mcp.ErrCodeUnauthorized, "Octelium: unauthorized request"
			case !reqCtx.IsAuthenticated:
				return mcp.ErrCodeUnauthenticated, "Octelium: unauthenticated request"
			default:
				return mcp.ErrCodeUnauthorized, "Octelium: unauthorized request"
			}
		}()

		mcp.WriteError(w, &mcp.WriteErrorOpts{
			HTTPStatus: httpStatusCode,
			Code:       code,
			Message:    getUnauthorizedMessage(reqCtx, message),
			RequestID:  reqCtx.MCP.GetRequestIDRaw(),
		})
		return
	case ucorev1.ToService(svc).IsLLM():
		errType, code, message := func() (string, string, string) {
			switch {
			case isAnonymousAuthorizationMode:
				return llm.ErrTypePermission, llm.ErrCodeUnauthorized,
					"Octelium: unauthorized request"
			case !reqCtx.IsAuthenticated:
				return llm.ErrTypeAuthentication, llm.ErrCodeUnauthenticated,
					"Octelium: unauthenticated request"
			default:
				return llm.ErrTypePermission, llm.ErrCodeUnauthorized,
					"Octelium: unauthorized request"
			}
		}()

		llm.WriteError(w, &llm.WriteErrorOpts{
			Protocol:   reqCtx.LLM.GetProtocol(),
			HTTPStatus: httpStatusCode,
			Type:       errType,
			Code:       code,
			Message:    getUnauthorizedMessage(reqCtx, message),
		})
		return
	case ucorev1.ToService(svc).IsGRPC():
		w.Header().Set("Content-Type", "application/grpc")

		switch {
		case isAnonymousAuthorizationMode:
			w.Header().Set("Grpc-Status", fmt.Sprintf("%d", codes.PermissionDenied))
			w.Header().Set("Grpc-Message", "Octelium: Unauthorized")
		case !reqCtx.IsAuthenticated:
			w.Header().Set("Grpc-Status", fmt.Sprintf("%d", codes.Unauthenticated))
			w.Header().Set("Grpc-Message", "Octelium: Unauthenticated")
		default:
			w.Header().Set("Grpc-Status", fmt.Sprintf("%d", codes.PermissionDenied))
			w.Header().Set("Grpc-Message", getUnauthorizedMessage(reqCtx, "Octelium: Unauthorized"))
		}

		return
	case ucorev1.ToService(svc).IsKubernetes():
		w.WriteHeader(httpStatusCode)
		reason := k8smetav1.StatusReasonForbidden

		switch {
		case isAnonymousAuthorizationMode:
		case !reqCtx.IsAuthenticated:
			reason = k8smetav1.StatusReasonUnauthorized
		}

		status := k8smetav1.Status{
			Reason:  reason,
			Message: getUnauthorizedMessage(reqCtx, "Octelium: Unauthorized request"),
			Code:    int32(httpStatusCode),
		}
		resBytes, _ := json.Marshal(status)
		w.Write(resBytes)
		return
	}

	if !isAnonymousAuthorizationMode && httputils.IsHTMLPage(req) {

		if reqCtx.IsAuthenticated &&
			reqCtx.DownstreamInfo != nil &&
			reqCtx.DownstreamInfo.User != nil &&
			reqCtx.DownstreamInfo.User.Spec.Type == corev1.User_Spec_HUMAN {

			http.Redirect(w, req, m.getDeniedURL(req, reqCtx), http.StatusSeeOther)
			return
		}

		if !reqCtx.IsAuthenticated {

			if err := apivalidation.ValidateBrowserUserAgent(req.UserAgent()); err == nil {
				loginURL, err := url.Parse(fmt.Sprintf("https://%s/login", m.domain))
				if err != nil {
					w.WriteHeader(httpStatusCode)
					return
				}

				if svc.Spec.IsPublic {
					q := loginURL.Query()
					u := m.getRequestURL(req, svc)
					zap.L().Debug("Adding redirect URL to login", zap.String("redirectURL", u))
					q.Set("redirect", u)
					loginURL.RawQuery = q.Encode()
				}

				lgnURL := loginURL.String()
				zap.L().Debug("Redirecting to login URL", zap.String("loginURL", lgnURL))
				http.Redirect(w, req, lgnURL, http.StatusSeeOther)
				return
			}
		}
	}

	w.WriteHeader(httpStatusCode)

}

func (m *middleware) getRequestURL(req *http.Request, svc *corev1.Service) string {
	host := vutils.GetServicePublicFQDN(svc, m.domain)

	forwardedHost := req.Header.Get("X-Forwarded-Host")
	if ucorev1.ToService(svc).IsManagedService() &&
		svc.Status.ManagedService != nil &&
		svc.Status.ManagedService.ForwardHost &&
		isClusterHost(forwardedHost, m.domain) {
		host = forwardedHost
	}

	return fmt.Sprintf("https://%s%s", host, getEscapedPathWithQuery(req.URL))
}

func (m *middleware) getDeniedURL(req *http.Request, reqCtx *middlewares.RequestContext) string {
	deniedURL := &url.URL{
		Scheme: "https",
		Host:   m.domain,
		Path:   "/denied",
	}

	if !reqCtx.Service.Spec.IsPublic ||
		!reqCtx.DownstreamInfo.Session.GetStatus().GetIsBrowser() {
		return deniedURL.String()
	}

	q := deniedURL.Query()

	switch reqCtx.DecisionReason.GetType() {
	case corev1.AccessLog_Entry_Common_Reason_AUTHENTICATOR_AUTHENTICATION_REQUIRED:
		deniedURL.Path = "/authenticators/authenticate"
	case corev1.AccessLog_Entry_Common_Reason_AUTHENTICATOR_REGISTRATION_REQUIRED:
		deniedURL.Path = "/authenticators/register"
	default:
		stepUp := getStepUp(reqCtx)
		if stepUp == nil {
			return deniedURL.String()
		}

		var types []string
		for _, typ := range stepUp.Types {
			types = append(types, typ.String())
		}

		deniedURL.Path = "/authenticators/authenticate"
		q.Set("octelium_step_up", strings.Join(types, ","))
	}

	q.Set("redirect", m.getRequestURL(req, reqCtx.Service))
	deniedURL.RawQuery = q.Encode()

	return deniedURL.String()
}

func getStepUp(reqCtx *middlewares.RequestContext) *corev1.Policy_Spec_Rule_Action_StepUp {
	return reqCtx.DecisionReason.GetDetails().GetPolicyMatch().GetStepUp()
}

func getUnauthorizedMessage(reqCtx *middlewares.RequestContext, message string) string {
	if !reqCtx.IsAuthenticated {
		return message
	}

	switch {
	case reqCtx.DecisionReason.GetType() == corev1.AccessLog_Entry_Common_Reason_AUTHENTICATOR_REGISTRATION_REQUIRED:
		return "Octelium: Authenticator registration is required"
	case reqCtx.DecisionReason.GetType() == corev1.AccessLog_Entry_Common_Reason_AUTHENTICATOR_AUTHENTICATION_REQUIRED,
		getStepUp(reqCtx) != nil:
		return "Octelium: Authenticator authentication is required"
	default:
		return message
	}
}

func isClusterHost(host, domain string) bool {
	return govalidator.IsDNSName(host) &&
		(host == domain || strings.HasSuffix(host, "."+domain))
}

func getEscapedPathWithQuery(u *url.URL) string {
	path := u.EscapedPath()
	if u.RawQuery == "" && !u.ForceQuery {
		return path
	}
	return path + "?" + u.RawQuery
}
