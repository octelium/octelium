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

package authserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/asaskevich/govalidator"
	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/apivalidation"
	"github.com/octelium/octelium/cluster/common/authevents"
	"github.com/octelium/octelium/cluster/common/grpcutils"
	"github.com/octelium/octelium/cluster/common/oscope"
	"github.com/octelium/octelium/cluster/common/sessionc"
	"github.com/octelium/octelium/cluster/common/urscsrv"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

const assertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

func (s *server) handleOAuth2Token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 100*1024)

	if err := r.ParseForm(); err != nil {
		s.returnOAuth2Err(w, r, "invalid_request", 400)
		return
	}

	grantType := r.Form.Get("grant_type")

	switch grantType {
	case "client_credentials":
		s.handleOAuth2TokenClientCredentials(w, r)
	default:
		s.returnOAuth2Err(w, r, "unsupported_grant_type", 400)
		return
	}
}

func (s *server) handleOAuth2TokenClientCredentials(w http.ResponseWriter, r *http.Request) {

	if r.Form.Get("client_assertion_type") == assertionTypeJWTBearer {
		s.handleOAuth2TokenClientCredentialsOIDC(w, r)
		return
	}

	var err error
	r, attempt := s.newAuthAttemptHTTP(r, corev1.Session_Status_Authentication_Info_CREDENTIAL)
	ctx := r.Context()
	s.setOAuth2TokenHeaders(w)

	clientID := r.Form.Get("client_id")
	clientSecret := r.Form.Get("client_secret")

	tkn, err := s.getCredentialFromToken(ctx, clientSecret)
	if err != nil {
		zap.L().Debug("Could not get authentication Token", zap.Error(err))
		s.returnOAuth2Err(w, r, "invalid_client", 401)
		return
	}

	if tkn.Spec.Type != corev1.Credential_Spec_OAUTH2 {
		zap.L().Debug("Credential is not OAUTH2")
		attempt.SetReason(authevents.ReasonNotAllowed)
		s.returnOAuth2Err(w, r, "invalid_client", 401)
		return
	}

	if tkn.Status.Id != clientID {
		zap.L().Debug("oauth2 clientID mismatch", zap.Error(err))
		attempt.SetReason(authevents.ReasonInvalidCredential)
		s.returnOAuth2Err(w, r, "invalid_client", 401)
		return
	}

	scopeStr := r.Form.Get("scope")
	scopes, err := checkAndGetOAuthScopeStr(scopeStr)
	if err != nil {
		attempt.SetReason(authevents.ReasonNotAllowed)
		s.returnOAuth2Err(w, r, "invalid_scope", 400)
		return
	}

	usr, err := s.octeliumC.CoreC().GetUser(ctx, apivalidation.ObjectReferenceToRGetOptions(tkn.Status.UserRef))
	if err != nil {
		if grpcerr.IsNotFound(err) {
			attempt.SetReason(authevents.ReasonUserNotFound)
			s.returnOAuth2Err(w, r, "invalid_client", 400)
			return
		}
		s.returnOAuth2Err(w, r, "server_error", 500)
		return
	}

	attempt.SetUser(usr)

	if usr.Spec.Type != corev1.User_Spec_WORKLOAD {
		attempt.SetReason(authevents.ReasonNotAllowed)
		s.returnOAuth2Err(w, r, "invalid_request", 400)
		return
	}

	if usr.Spec.IsDisabled || usr.Status.IsLocked {
		attempt.SetReason(getUserStateReason(usr))
		s.returnOAuth2Err(w, r, "invalid_request", 400)
		return
	}

	cc, err := s.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		s.returnOAuth2Err(w, r, "server_error", 500)
		return
	}

	sessList, err := s.octeliumC.CoreC().ListSession(ctx, &rmetav1.ListOptions{
		Filters: []*rmetav1.ListOptions_Filter{
			urscsrv.FilterFieldEQValStr("status.credentialRef.uid", tkn.Metadata.Uid),
		},
	})
	if err != nil {
		s.returnOAuth2Err(w, r, "server_error", 500)
		return
	}
	var sess *corev1.Session
	for _, itm := range sessList.Items {
		if ucorev1.ToSession(itm).IsExpired() {
			zap.L().Debug("Skipping expired Credential Session",
				zap.String("sess", itm.Metadata.Name))
			continue
		}

		sess = itm
		break
	}

	if sess != nil {
		attempt.SetSession(sess)

		if sess.Status.IsLocked {
			attempt.SetReason(authevents.ReasonRevokedCredential)
			s.returnOAuth2Err(w, r, "invalid_client", 400)
			return
		}

		if sess.Spec.State == corev1.Session_Spec_REJECTED {
			attempt.SetReason(authevents.ReasonRevokedCredential)
			s.returnOAuth2Err(w, r, "invalid_client", 400)
			return
		}

		s.setCurrAuthentication(sess, &corev1.Session_Status_Authentication_Info{
			Type: corev1.Session_Status_Authentication_Info_CREDENTIAL,
			Details: &corev1.Session_Status_Authentication_Info_Credential_{
				Credential: &corev1.Session_Status_Authentication_Info_Credential{
					CredentialRef: umetav1.GetObjectReference(tkn),
					Type:          tkn.Spec.Type,
					TokenID:       tkn.Status.TokenID,
				},
			},
		}, r.Header.Get("User-Agent"), cc, r.Header.Get(vutils.GetDownstreamIPHeaderCanonical()))

		sess, err = s.octeliumC.CoreC().UpdateSession(ctx, sess)
		if err != nil {
			s.returnOAuth2Err(w, r, "server_error", 500)
			return
		}

		attempt.Commit()
	} else {

		if err := s.checkMaxSessionsPerUser(ctx, usr, cc); err != nil {
			s.returnOAuth2Err(w, r, "invalid_request", 400)
			return
		}
		sess, err = sessionc.CreateSession(ctx, &sessionc.CreateSessionOpts{
			OcteliumC:     s.octeliumC,
			ClusterConfig: cc,
			Usr:           usr,
			SessType:      corev1.Session_Status_CLIENTLESS,
			Scopes:        scopes,
			GeoIPCtl:      s.geoipCtl,
			Authorization: func() *corev1.Session_Spec_Authorization {
				if tkn.Spec.Authorization == nil {
					return nil
				}
				return &corev1.Session_Spec_Authorization{
					Policies:       tkn.Spec.Authorization.Policies,
					InlinePolicies: tkn.Spec.Authorization.InlinePolicies,
				}
			}(),
			AuthenticationInfo: &corev1.Session_Status_Authentication_Info{
				Type: corev1.Session_Status_Authentication_Info_CREDENTIAL,
				Details: &corev1.Session_Status_Authentication_Info_Credential_{
					Credential: &corev1.Session_Status_Authentication_Info_Credential{
						CredentialRef: umetav1.GetObjectReference(tkn),
						Type:          tkn.Spec.Type,
						TokenID:       tkn.Status.TokenID,
					},
				},
			},
			CredentialRef: umetav1.GetObjectReference(tkn),
			UserAgent:     r.Header.Get("User-Agent"),
			ClientAddr:    r.Header.Get(vutils.GetDownstreamIPHeaderCanonical()),
		})
		if err != nil {
			s.returnOAuth2Err(w, r, "server_error", 500)
			return
		}

		attempt.Commit()
	}

	if err := s.updateAndAutoDeleteCredential(ctx, tkn); err != nil {
		s.returnOAuth2Err(w, r, "server_error", 500)
		return
	}

	accessToken, err := s.generateAccessToken(sess)
	if err != nil {
		s.returnOAuth2Err(w, r, "server_error", 500)
		return
	}

	resp := &oauthAccessTokenResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int(umetav1.ToDuration(sess.Status.Authentication.AccessTokenDuration).ToSeconds()),
	}

	respBytes, err := json.Marshal(resp)
	if err != nil {
		s.returnOAuth2Err(w, r, "server_error", 500)
		return
	}

	s.finishAuthAttempt(ctx, attempt, nil)

	w.Write(respBytes)
}

func checkAndGetOAuthScopeStr(arg string) ([]*corev1.Scope, error) {
	argLen := len(arg)
	if argLen == 0 {
		return nil, nil
	}
	if argLen > 2048 {
		return nil, errors.Errorf("Too long scopes")
	}
	if !govalidator.IsASCII(arg) {
		return nil, errors.Errorf("Invalid scope argument")
	}

	scopeStrs := strings.Split(arg, " ")

	return oscope.GetScopes(scopeStrs)

}

type oauth2ErrorResponse struct {
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"error_description,omitempty"`
}

func getOAuth2ErrDescription(errCode string) string {
	switch errCode {
	case "invalid_request":
		return "The request is missing a required parameter or is otherwise malformed"
	case "invalid_client":
		return "Client authentication failed"
	case "invalid_scope":
		return "The requested scope is invalid or malformed"
	case "unsupported_grant_type":
		return "The grant type is not supported by the Authorization Server"
	case "server_error":
		return "The Authorization Server encountered an unexpected condition"
	default:
		return ""
	}
}

func (s *server) setOAuth2TokenHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func (s *server) returnOAuth2Err(w http.ResponseWriter,
	r *http.Request, errCode string, statusCode int) {

	ctx := r.Context()

	if statusCode == http.StatusInternalServerError {
		s.finishAuthAttempt(ctx, authevents.GetAttempt(ctx), grpcutils.Internal("%s", errCode))
	} else {
		s.finishAuthAttempt(ctx, authevents.GetAttempt(ctx), grpcutils.Unauthenticated("%s", errCode))
	}

	resp := &oauth2ErrorResponse{
		Error:            errCode,
		ErrorDescription: getOAuth2ErrDescription(errCode),
	}
	respBytes, err := json.Marshal(resp)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	s.setOAuth2TokenHeaders(w)

	if statusCode == http.StatusUnauthorized && r.Header.Get("Authorization") != "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="octelium", charset="UTF-8"`)
	}

	w.WriteHeader(statusCode)
	w.Write(respBytes)
}

type oauthAccessTokenResponse struct {
	AccessToken  string `json:"access_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type,omitempty"`
	ExpiresIn    int    `json:"expires_in,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

type oauth2Metadata struct {
	Issuer                            string   `json:"issuer"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
}

func (s *server) handleOAuth2Metadata(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(oauth2Metadata{
		Issuer:                 s.rootURL,
		TokenEndpoint:          fmt.Sprintf("%s/oauth2/token", s.rootURL),
		ResponseTypesSupported: []string{"code"},
		GrantTypesSupported: []string{
			"client_credentials",
		},
		TokenEndpointAuthMethodsSupported: []string{
			"client_secret_post",
		},
	})
}

func (s *server) handleOAuth2TokenClientCredentialsOIDC(w http.ResponseWriter, r *http.Request) {
	r, attempt := s.newAuthAttemptHTTP(r, corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER)
	ctx := r.Context()
	s.setOAuth2TokenHeaders(w)
	assertion := r.Form.Get("client_assertion")

	provider, err := s.getAssertionProviderFromAssertion(assertion)
	if err != nil {
		zap.L().Debug("Could not getAssertionProviderFromAssertion", zap.Error(err))
		s.returnOAuth2Err(w, r, "invalid_client", 401)
		return
	}

	attempt.SetEligible()
	attempt.SetIdentityProvider(getAttemptIdentityProvider(provider.Provider()))

	usr, info, err := provider.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
		Assertion: assertion,
	})
	if err != nil {
		zap.L().Debug("Could not authenticateAssertion", zap.Error(err))
		attempt.SetReason(authevents.ReasonInvalidCredential)
		s.returnOAuth2Err(w, r, "invalid_client", 401)
		return
	}

	attempt.SetVerified()
	attempt.SetIdentityProvider(info.GetIdentityProvider())
	attempt.SetUser(usr)

	if usr.Spec.Type != corev1.User_Spec_WORKLOAD {
		attempt.SetReason(authevents.ReasonNotAllowed)
		s.returnOAuth2Err(w, r, "invalid_request", 400)
		return
	}

	if usr.Spec.IsDisabled || usr.Status.IsLocked {
		attempt.SetReason(getUserStateReason(usr))
		s.returnOAuth2Err(w, r, "invalid_request", 400)
		return
	}

	scopeStr := r.Form.Get("scope")
	scopes, err := checkAndGetOAuthScopeStr(scopeStr)
	if err != nil {
		attempt.SetReason(authevents.ReasonNotAllowed)
		s.returnOAuth2Err(w, r, "invalid_scope", 400)
		return
	}

	cc, err := s.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		s.returnOAuth2Err(w, r, "server_error", 500)
		return
	}

	if err := s.checkMaxSessionsPerUser(ctx, usr, cc); err != nil {
		s.returnOAuth2Err(w, r, "invalid_request", 400)
		return
	}

	if err := s.doPostAuthenticationRules(ctx, provider.Provider(), usr, info); err != nil {
		s.returnOAuth2Err(w, r, "invalid_request", 400)
		return
	}

	sess, err := sessionc.CreateSession(ctx, &sessionc.CreateSessionOpts{
		OcteliumC:          s.octeliumC,
		ClusterConfig:      cc,
		Usr:                usr,
		SessType:           corev1.Session_Status_CLIENTLESS,
		Scopes:             scopes,
		GeoIPCtl:           s.geoipCtl,
		AuthenticationInfo: info,
		UserAgent:          r.Header.Get("User-Agent"),
		ClientAddr:         r.Header.Get(vutils.GetDownstreamIPHeaderCanonical()),
	})
	if err != nil {
		s.returnOAuth2Err(w, r, "server_error", 500)
		return
	}

	attempt.Commit()

	accessToken, err := s.generateAccessToken(sess)
	if err != nil {
		s.returnOAuth2Err(w, r, "server_error", 500)
		return
	}

	resp := &oauthAccessTokenResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int(umetav1.ToDuration(sess.Status.Authentication.AccessTokenDuration).ToSeconds()),
	}

	respBytes, err := json.Marshal(resp)
	if err != nil {
		s.returnOAuth2Err(w, r, "server_error", 500)
		return
	}

	s.finishAuthAttempt(ctx, attempt, nil)

	w.Write(respBytes)
}
