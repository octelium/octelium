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
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcachev1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/authserver/authserver/providers/utils"
	"github.com/octelium/octelium/cluster/common/authevents"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type metricsTestClient struct {
	octeliumc.ClientInterface
	getCredentialErr error
	getUserErr       error
	listSessionErr   error
	getCacheErr      error
}

func (c *metricsTestClient) CoreC() rcorev1.ResourceServiceClient {
	return &metricsTestCoreClient{
		ResourceServiceClient: c.ClientInterface.CoreC(),
		c:                     c,
	}
}

func (c *metricsTestClient) CacheC() rcachev1.MainServiceClient {
	return &metricsTestCacheClient{
		MainServiceClient: c.ClientInterface.CacheC(),
		c:                 c,
	}
}

type metricsTestCoreClient struct {
	rcorev1.ResourceServiceClient
	c *metricsTestClient
}

func (c *metricsTestCoreClient) GetCredential(ctx context.Context,
	req *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Credential, error) {
	if c.c.getCredentialErr != nil {
		return nil, c.c.getCredentialErr
	}
	return c.ResourceServiceClient.GetCredential(ctx, req, opts...)
}

func (c *metricsTestCoreClient) GetUser(ctx context.Context,
	req *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.User, error) {
	if c.c.getUserErr != nil {
		return nil, c.c.getUserErr
	}
	return c.ResourceServiceClient.GetUser(ctx, req, opts...)
}

func (c *metricsTestCoreClient) ListSession(ctx context.Context,
	req *rmetav1.ListOptions, opts ...grpc.CallOption) (*corev1.SessionList, error) {
	if c.c.listSessionErr != nil {
		return nil, c.c.listSessionErr
	}
	return c.ResourceServiceClient.ListSession(ctx, req, opts...)
}

type metricsTestCacheClient struct {
	rcachev1.MainServiceClient
	c *metricsTestClient
}

func (c *metricsTestCacheClient) GetCache(ctx context.Context,
	req *rcachev1.GetCacheRequest, opts ...grpc.CallOption) (*rcachev1.GetCacheResponse, error) {
	if c.c.getCacheErr != nil {
		return nil, c.c.getCacheErr
	}
	return c.MainServiceClient.GetCache(ctx, req, opts...)
}

type attemptResult struct {
	typ     string
	method  string
	outcome string
	reason  string
}

type attemptReader struct {
	*metricstest.Reader
	last map[attemptResult]float64
}

func newAttemptReader(t *testing.T) *attemptReader {
	return &attemptReader{
		Reader: metricstest.New(t),
		last:   make(map[attemptResult]float64),
	}
}

func (r *attemptReader) next(t *testing.T) attemptResult {
	t.Helper()

	var ret []attemptResult
	for _, point := range r.ListPoints(metrics.AuthenticationAttempts.Definition) {
		res := attemptResult{}
		for _, attr := range point.Attributes.ToSlice() {
			switch attr.Key {
			case metrics.AttrAuthenticationType:
				res.typ = attr.Value.AsString()
			case metrics.AttrAuthenticationMethod:
				res.method = attr.Value.AsString()
			case metrics.AttrOutcome:
				res.outcome = attr.Value.AsString()
			case metrics.AttrReason:
				res.reason = attr.Value.AsString()
			}
		}

		for range int(point.Value - r.last[res]) {
			ret = append(ret, res)
		}
		r.last[res] = point.Value
	}

	if len(ret) != 1 {
		t.Fatalf("Expected one attempt, got %+v", ret)
	}

	return ret[0]
}

func (r *attemptReader) none(t *testing.T) {
	t.Helper()

	var count, last float64
	for _, point := range r.ListPoints(metrics.AuthenticationAttempts.Definition) {
		count += point.Value
	}
	for _, val := range r.last {
		last += val
	}
	assert.Equal(t, last, count)
}

func TestAttemptMetricsToken(t *testing.T) {
	ctx := context.Background()
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	authSrv := &authMainSvc{s: srv}
	c := &metricsTestClient{ClientInterface: srv.octeliumC}
	srv.octeliumC = c
	reader := newAttemptReader(t)

	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)
		testInvalidateAccessToken(t, srv.octeliumC, usrT.Session)

		req := &authv1.AuthenticateWithRefreshTokenRequest{}

		_, err = authSrv.AuthenticateWithRefreshToken(getAuthFailureCtx("invalid"), req)
		assert.NotNil(t, err)
		assert.Equal(t, attemptResult{
			typ: "REFRESH_TOKEN", outcome: "REJECTED", reason: "INVALID_CREDENTIAL",
		}, reader.next(t))

		_, err = authSrv.AuthenticateWithRefreshToken(getAuthFailureCtx(usrT.GetAccessToken().RefreshToken), req)
		assert.Nil(t, err)
		assert.Equal(t, attemptResult{typ: "REFRESH_TOKEN", outcome: "SUCCESS"}, reader.next(t))

		_, err = authSrv.AuthenticateWithRefreshToken(getAuthFailureCtx(usrT.GetAccessToken().RefreshToken), req)
		assert.NotNil(t, err)
		assert.Equal(t, attemptResult{
			typ: "REFRESH_TOKEN", outcome: "REJECTED", reason: "REVOKED_CREDENTIAL",
		}, reader.next(t))
	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_WORKLOAD, corev1.Session_Status_CLIENTLESS)
		assert.Nil(t, err)

		cred, err := adminSrv.CreateCredential(ctx, &corev1.Credential{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Credential_Spec{
				User:        usrT.Usr.Metadata.Name,
				Type:        corev1.Credential_Spec_AUTH_TOKEN,
				SessionType: corev1.Session_Status_CLIENT,
				ExpiresAt:   pbutils.Timestamp(time.Now().Add(1 * time.Hour)),
			},
		})
		assert.Nil(t, err)

		tknResp, err := adminSrv.GenerateCredentialToken(ctx, &corev1.GenerateCredentialTokenRequest{
			CredentialRef: umetav1.GetObjectReference(cred),
		})
		assert.Nil(t, err)

		req := &authv1.AuthenticateWithAuthenticationTokenRequest{
			AuthenticationToken: tknResp.GetAuthenticationToken().AuthenticationToken,
		}

		_, err = authSrv.AuthenticateWithAuthenticationToken(ctx, req)
		assert.Nil(t, err)
		assert.Equal(t, attemptResult{typ: "CREDENTIAL", method: "AUTH_TOKEN", outcome: "SUCCESS"}, reader.next(t))

		_, err = authSrv.AuthenticateWithAuthenticationToken(ctx, &authv1.AuthenticateWithAuthenticationTokenRequest{
			AuthenticationToken: utilrand.GetRandomString(64),
		})
		assert.NotNil(t, err)
		assert.Equal(t, attemptResult{
			typ: "CREDENTIAL", outcome: "REJECTED", reason: "INVALID_CREDENTIAL",
		}, reader.next(t))

		c.getCredentialErr = status.Error(codes.Unavailable, "")
		_, err = authSrv.AuthenticateWithAuthenticationToken(ctx, req)
		assert.NotNil(t, err)
		assert.Equal(t, attemptResult{
			typ: "CREDENTIAL", outcome: "FAILURE", reason: "INTERNAL_ERROR",
		}, reader.next(t))
		c.getCredentialErr = nil

		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		_, err = authSrv.AuthenticateWithAuthenticationToken(canceledCtx, req)
		assert.NotNil(t, err)
		assert.Equal(t, attemptResult{typ: "CREDENTIAL", outcome: "CANCELLED"}, reader.next(t))
	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_WORKLOAD, corev1.Session_Status_CLIENTLESS)
		assert.Nil(t, err)

		_, clientID, clientSecret := newOAuth2Credential(t, ctx, adminSrv, usrT.Usr.Metadata.Name)

		doReq := func(clientID, clientSecret string) int {
			return doOAuth2TokenReq(t, srv, url.Values{
				"grant_type":    {"client_credentials"},
				"client_id":     {clientID},
				"client_secret": {clientSecret},
			}).statusCode
		}

		assert.Equal(t, http.StatusUnauthorized, doReq(clientID, utilrand.GetRandomString(64)))
		assert.Equal(t, attemptResult{
			typ: "CREDENTIAL", outcome: "REJECTED", reason: "INVALID_CREDENTIAL",
		}, reader.next(t))

		assert.Equal(t, http.StatusUnauthorized, doReq("invalid", clientSecret))
		assert.Equal(t, attemptResult{
			typ: "CREDENTIAL", method: "OAUTH2", outcome: "REJECTED", reason: "INVALID_CREDENTIAL",
		}, reader.next(t))

		c.getCredentialErr = status.Error(codes.Internal, "")
		assert.Equal(t, http.StatusUnauthorized, doReq(clientID, clientSecret))
		assert.Equal(t, attemptResult{
			typ: "CREDENTIAL", outcome: "FAILURE", reason: "INTERNAL_ERROR",
		}, reader.next(t))
		c.getCredentialErr = nil

		assert.Equal(t, http.StatusOK, doReq(clientID, clientSecret))
		assert.Equal(t, attemptResult{typ: "CREDENTIAL", method: "OAUTH2", outcome: "SUCCESS"}, reader.next(t))

		assert.Equal(t, http.StatusOK, doReq(clientID, clientSecret))
		assert.Equal(t, attemptResult{typ: "CREDENTIAL", method: "OAUTH2", outcome: "SUCCESS"}, reader.next(t))
	}
}

func TestAttemptMetricsOAuth2Assertion(t *testing.T) {
	ctx := context.Background()
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	c := &metricsTestClient{ClientInterface: srv.octeliumC}
	srv.octeliumC = c
	reader := newAttemptReader(t)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.Nil(t, err)
	jwks, err := json.Marshal(jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				Key:       &priv.PublicKey,
				Algorithm: string(jose.RS256),
			},
		},
	})
	assert.Nil(t, err)

	issuer := "https://auth-issuer.example.com"
	idp, err := adminSrv.CreateIdentityProvider(ctx, &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.IdentityProvider_Spec{
			Type: &corev1.IdentityProvider_Spec_OidcIdentityToken{
				OidcIdentityToken: &corev1.IdentityProvider_Spec_OIDCIdentityToken{
					Type: &corev1.IdentityProvider_Spec_OIDCIdentityToken_JwksContent{
						JwksContent: string(jwks),
					},
					Issuer:   issuer,
					Audience: srv.domain,
				},
			},
		},
	})
	assert.Nil(t, err)
	assert.Nil(t, srv.setIdentityProviders(ctx))

	usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
		corev1.User_Spec_WORKLOAD, corev1.Session_Status_CLIENTLESS)
	assert.Nil(t, err)
	usrT.Usr.Spec.Authentication = &corev1.User_Spec_Authentication{
		Identities: []*corev1.User_Spec_Authentication_Identity{
			{
				IdentityProvider: idp.Metadata.Name,
				Identifier:       utilrand.GetRandomStringCanonical(8),
			},
		},
	}
	usrT.Usr, err = adminSrv.UpdateUser(ctx, usrT.Usr)
	assert.Nil(t, err)

	doReq := func(audience string) int {
		assertion, err := jwt.NewWithClaims(jwt.SigningMethodRS256, &jwt.RegisteredClaims{
			Subject:   usrT.Usr.Spec.Authentication.Identities[0].Identifier,
			Issuer:    issuer,
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
			Audience:  jwt.ClaimStrings{audience},
		}).SignedString(priv)
		assert.Nil(t, err)

		return doOAuth2TokenReq(t, srv, url.Values{
			"grant_type":            {"client_credentials"},
			"client_assertion_type": {assertionTypeJWTBearer},
			"client_assertion":      {assertion},
		}).statusCode
	}

	assert.Equal(t, http.StatusOK, doReq(srv.domain))
	assert.Equal(t, attemptResult{
		typ: "IDENTITY_PROVIDER", method: "OIDC_IDENTITY_TOKEN", outcome: "SUCCESS",
	}, reader.next(t))

	assert.Equal(t, http.StatusUnauthorized, doReq("invalid"))
	assert.Equal(t, attemptResult{
		typ: "IDENTITY_PROVIDER", method: "OIDC_IDENTITY_TOKEN", outcome: "REJECTED", reason: "INVALID_CREDENTIAL",
	}, reader.next(t))

	c.listSessionErr = status.Error(codes.Unavailable, "")
	assert.Equal(t, http.StatusBadRequest, doReq(srv.domain))
	assert.Equal(t, attemptResult{
		typ: "IDENTITY_PROVIDER", method: "OIDC_IDENTITY_TOKEN", outcome: "FAILURE", reason: "INTERNAL_ERROR",
	}, reader.next(t))

	assert.Empty(t, reader.ListPoints(metrics.AuthenticationProviderOperationDuration.Definition))
}

func TestAttemptMetricsCallback(t *testing.T) {
	ctx := context.Background()
	srv, adminSrv := newCallbackTestEnv(t)
	c := &metricsTestClient{ClientInterface: srv.octeliumC}
	srv.octeliumC = c
	reader := newAttemptReader(t)

	usrReq := tstuser.GenUserHuman(nil)
	usrReq.Spec.Email = usrReq.Metadata.Name + "@example.com"
	usr, err := adminSrv.CreateUser(ctx, usrReq)
	assert.Nil(t, err)

	idp := &corev1.IdentityProvider{
		ApiVersion: "core/v1",
		Kind:       "IdentityProvider",
		Metadata:   &metav1.Metadata{Name: "test-idp", Uid: utilrand.GetRandomStringCanonical(36)},
		Spec:       &corev1.IdentityProvider_Spec{},
		Status:     &corev1.IdentityProvider_Status{Type: corev1.IdentityProvider_Status_OIDC},
	}
	p := &callbackTestProvider{
		idp: idp,
		info: &corev1.Session_Status_Authentication_Info{
			Type: corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER,
			Details: &corev1.Session_Status_Authentication_Info_IdentityProvider_{
				IdentityProvider: &corev1.Session_Status_Authentication_Info_IdentityProvider{
					IdentityProviderRef: umetav1.GetObjectReference(idp),
					Identifier:          usr.Metadata.Name,
					Email:               usr.Spec.Email,
					Type:                corev1.IdentityProvider_Status_OIDC,
				},
			},
		},
	}
	srv.webProvidersC.connectors = []utils.Provider{p}

	doCallback := func(ctx context.Context, state *loginState, query url.Values) {
		query.Set("state", state.ID)
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/callback?"+query.Encode(), nil)
		req.AddCookie(&http.Cookie{Name: "octelium_login_state", Value: state.ID})
		w := httptest.NewRecorder()
		srv.handleAuthCallback(w, req)
		assert.Equal(t, http.StatusSeeOther, w.Code)
	}

	newState := func() *loginState {
		state := &loginState{
			ID:    newStateID(),
			UID:   idp.Metadata.Uid,
			Login: &utils.GetLoginResponse{},
		}
		assert.Nil(t, srv.saveLoginState(ctx, state))
		return state
	}

	doCallback(ctx, newState(), url.Values{})
	assert.Equal(t, attemptResult{typ: "IDENTITY_PROVIDER", method: "OIDC", outcome: "SUCCESS"}, reader.next(t))

	doCallback(ctx, &loginState{ID: newStateID()}, url.Values{})
	assert.Equal(t, attemptResult{
		typ: "IDENTITY_PROVIDER", outcome: "REJECTED", reason: "INVALID_REQUEST",
	}, reader.next(t))

	{
		w := httptest.NewRecorder()
		srv.handleAuthCallback(w, httptest.NewRequest(http.MethodGet, "https://example.com/callback", nil))
		assert.Equal(t, http.StatusSeeOther, w.Code)
		assert.Equal(t, attemptResult{
			typ: "IDENTITY_PROVIDER", outcome: "REJECTED", reason: "INVALID_REQUEST",
		}, reader.next(t))
	}

	{
		state := newState()
		c.getCacheErr = status.Error(codes.Unavailable, "")
		doCallback(ctx, state, url.Values{})
		c.getCacheErr = nil
		assert.Equal(t, attemptResult{
			typ: "IDENTITY_PROVIDER", outcome: "FAILURE", reason: "INTERNAL_ERROR",
		}, reader.next(t))
	}

	for _, errCode := range []string{"access_denied", "login_required", "consent_required"} {
		doCallback(ctx, newState(), url.Values{"error": {errCode}})
		assert.Equal(t, attemptResult{
			typ: "IDENTITY_PROVIDER", method: "OIDC", outcome: "REJECTED", reason: "IDENTITY_PROVIDER_ERROR",
		}, reader.next(t))
	}

	for _, errCode := range []string{"server_error", "temporarily_unavailable", "invalid_scope"} {
		doCallback(ctx, newState(), url.Values{"error": {errCode}})
		assert.Equal(t, attemptResult{
			typ: "IDENTITY_PROVIDER", method: "OIDC", outcome: "FAILURE", reason: "IDENTITY_PROVIDER_ERROR",
		}, reader.next(t))
	}

	doCallback(ctx, &loginState{ID: newStateID()}, url.Values{"error": {"server_error"}})
	assert.Equal(t, attemptResult{
		typ: "IDENTITY_PROVIDER", outcome: "REJECTED", reason: "INVALID_REQUEST",
	}, reader.next(t))

	c.listSessionErr = status.Error(codes.Unavailable, "")
	doCallback(ctx, newState(), url.Values{})
	c.listSessionErr = nil
	assert.Equal(t, attemptResult{
		typ: "IDENTITY_PROVIDER", method: "OIDC", outcome: "FAILURE", reason: "INTERNAL_ERROR",
	}, reader.next(t))

	p.err = errors.New("invalid ID Token")
	doCallback(ctx, newState(), url.Values{})
	assert.Equal(t, attemptResult{
		typ: "IDENTITY_PROVIDER", method: "OIDC", outcome: "REJECTED", reason: "INVALID_CREDENTIAL",
	}, reader.next(t))
}

func newUnavailableURL() string {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	return srv.URL
}

func TestAttemptMetricsProviderUnavailable(t *testing.T) {
	ctx := context.Background()
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	authSrv := &authMainSvc{s: srv}
	sub := newAuthFailureSub(t, srv)
	reader := newAttemptReader(t)

	getRequestCount := func(typ, outcome string) int {
		return reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
			metrics.AttrAuthenticationProviderType.String(typ), metrics.AttrOutcome.String(outcome))
	}

	githubIDP := newTestIdentityProvider(t, ctx, srv, corev1.IdentityProvider_Status_GITHUB)
	oidcIDP, err := srv.octeliumC.CoreC().CreateIdentityProvider(ctx, &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.IdentityProvider_Spec{
			Type: &corev1.IdentityProvider_Spec_Oidc{
				Oidc: &corev1.IdentityProvider_Spec_OIDC{
					ClientID:  "xxx",
					IssuerURL: newUnavailableURL(),
					ClientSecret: &corev1.IdentityProvider_Spec_OIDC_ClientSecret{
						Type: &corev1.IdentityProvider_Spec_OIDC_ClientSecret_FromSecret{
							FromSecret: githubIDP.Spec.GetGithub().ClientSecret.GetFromSecret(),
						},
					},
				},
			},
		},
		Status: &corev1.IdentityProvider_Status{
			Type: corev1.IdentityProvider_Status_OIDC,
		},
	})
	assert.Nil(t, err)

	doBegin := func(idp *corev1.IdentityProvider) int {
		reqBody, err := json.Marshal(&postAuthReq{
			UID:       idp.Metadata.Uid,
			UserAgent: testBrowserUserAgent,
		})
		assert.Nil(t, err)

		req := httptest.NewRequest(http.MethodPost, "https://example.com/begin", bytes.NewReader(reqBody))
		req.Header.Set("X-Octelium-Origin", srv.rootURL)
		req.Header.Set("User-Agent", testBrowserUserAgent)
		w := httptest.NewRecorder()
		srv.handleAuth(w, req)
		return w.Code
	}

	assert.Nil(t, srv.setIdentityProviders(ctx))

	assert.Equal(t, http.StatusOK, doBegin(githubIDP))
	reader.none(t)

	assert.Equal(t, http.StatusInternalServerError, doBegin(oidcIDP))
	assert.Equal(t, attemptResult{
		typ: "IDENTITY_PROVIDER", method: "OIDC", outcome: "FAILURE", reason: "IDENTITY_PROVIDER_ERROR",
	}, reader.next(t))
	assert.Equal(t, 1, getRequestCount("OIDC", metrics.OutcomeFailure))

	{
		usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)
		usrT.Session.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(
			-umetav1.ToDuration(usrT.Session.Status.Authentication.AccessTokenDuration).ToGo()))
		usrT.Session.Status.InitialAuthentication = &corev1.Session_Status_Authentication{
			Info: &corev1.Session_Status_Authentication_Info{
				Type: corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER,
				Details: &corev1.Session_Status_Authentication_Info_IdentityProvider_{
					IdentityProvider: getAttemptIdentityProvider(oidcIDP),
				},
			},
		}
		usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
		assert.Nil(t, err)

		req := httptest.NewRequest(http.MethodGet, "https://example.com/login", nil)
		req.AddCookie(&http.Cookie{
			Name:  "octelium_rt",
			Value: usrT.GetAccessToken().RefreshToken,
		})
		w := httptest.NewRecorder()
		srv.handleLogin(w, req)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, attemptResult{
			typ: "IDENTITY_PROVIDER", method: "OIDC", outcome: "FAILURE", reason: "IDENTITY_PROVIDER_ERROR",
		}, reader.next(t))
		assert.Equal(t, 2, getRequestCount("OIDC", metrics.OutcomeFailure))
	}

	sub.none(t)

	assertionIDP, err := adminSrv.CreateIdentityProvider(ctx, &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.IdentityProvider_Spec{
			Type: &corev1.IdentityProvider_Spec_OidcIdentityToken{
				OidcIdentityToken: &corev1.IdentityProvider_Spec_OIDCIdentityToken{
					Type: &corev1.IdentityProvider_Spec_OIDCIdentityToken_IssuerURL{
						IssuerURL: newUnavailableURL(),
					},
				},
			},
		},
	})
	assert.Nil(t, err)
	assert.Nil(t, srv.setIdentityProviders(ctx))

	_, err = authSrv.AuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
		IdentityProviderRef: umetav1.GetObjectReference(assertionIDP),
		Assertion:           "aaa.bbb.ccc",
	})
	assert.True(t, grpcerr.IsUnauthenticated(err))
	assert.Equal(t, attemptResult{
		typ: "IDENTITY_PROVIDER", method: "OIDC_IDENTITY_TOKEN", outcome: "FAILURE", reason: "IDENTITY_PROVIDER_ERROR",
	}, reader.next(t))
	assert.Equal(t, 1, getRequestCount("OIDC_IDENTITY_TOKEN", metrics.OutcomeFailure))
	assert.Equal(t, authevents.ReasonIdentityProviderError, sub.next(t).Reason)

	_, err = authSrv.AuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
		Assertion: "aaa.bbb.ccc",
	})
	assert.True(t, grpcerr.IsUnauthenticated(err))
	assert.Equal(t, attemptResult{
		typ: "IDENTITY_PROVIDER", outcome: "REJECTED", reason: "INVALID_CREDENTIAL",
	}, reader.next(t))
	sub.none(t)
}

func TestAttemptMetricsPasskey(t *testing.T) {
	srv, _, _, dev := newPasskeyEnv(t, nil)
	c := &metricsTestClient{ClientInterface: srv.octeliumC}
	srv.octeliumC = c
	authSrv := &authMainSvc{s: srv}
	reader := newAttemptReader(t)

	doLogin := func(before func()) error {
		begin, err := srv.doAuthenticateWithPasskeyBegin(newWebCtx(srv), &authv1.AuthenticateWithPasskeyBeginRequest{})
		assert.Nil(t, err)
		if before != nil {
			before()
		}
		_, err = authSrv.AuthenticateWithPasskey(newWebCtx(srv), &authv1.AuthenticateWithPasskeyRequest{
			Response: dev.assertion(t, begin.Request),
		})
		return err
	}

	assert.Nil(t, doLogin(nil))
	assert.Equal(t, attemptResult{typ: "AUTHENTICATOR", method: "PASSKEY", outcome: "SUCCESS"}, reader.next(t))

	assert.NotNil(t, doLogin(func() {
		c.getUserErr = status.Error(codes.Unavailable, "")
	}))
	c.getUserErr = nil
	assert.Equal(t, attemptResult{
		typ: "AUTHENTICATOR", method: "PASSKEY", outcome: "FAILURE", reason: "INTERNAL_ERROR",
	}, reader.next(t))

	assert.NotNil(t, doLogin(func() {
		c.getCacheErr = status.Error(codes.NotFound, "")
	}))
	assert.Equal(t, attemptResult{
		typ: "AUTHENTICATOR", outcome: "REJECTED", reason: "INVALID_REQUEST",
	}, reader.next(t))

	assert.NotNil(t, doLogin(func() {
		c.getCacheErr = status.Error(codes.Internal, "")
	}))
	c.getCacheErr = nil
	assert.Equal(t, attemptResult{
		typ: "AUTHENTICATOR", outcome: "FAILURE", reason: "INTERNAL_ERROR",
	}, reader.next(t))

	_, err := authSrv.AuthenticateWithPasskey(newWebCtx(srv), &authv1.AuthenticateWithPasskeyRequest{
		Response: "invalid",
	})
	assert.NotNil(t, err)
	assert.Equal(t, attemptResult{
		typ: "AUTHENTICATOR", outcome: "REJECTED", reason: "INVALID_REQUEST",
	}, reader.next(t))

	disabledSrv, _, _ := newWebAuthnTestEnv(t)
	_, err = (&authMainSvc{s: disabledSrv}).AuthenticateWithPasskey(newWebCtx(disabledSrv),
		&authv1.AuthenticateWithPasskeyRequest{
			Response: "invalid",
		})
	assert.NotNil(t, err)
	assert.Equal(t, attemptResult{
		typ: "AUTHENTICATOR", outcome: "REJECTED", reason: "NOT_ALLOWED",
	}, reader.next(t))
}

func TestRegistrationMetrics(t *testing.T) {
	ctx := context.Background()
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	c := &metricsTestClient{ClientInterface: srv.octeliumC}
	srv.octeliumC = c
	reader := metricstest.New(t)

	check := func(typ string, success, rejected, failure int) {
		t.Helper()

		for outcome, count := range map[string]int{
			metrics.OutcomeSuccess:   success,
			metrics.OutcomeRejected:  rejected,
			metrics.OutcomeFailure:   failure,
			metrics.OutcomeCancelled: 0,
		} {
			assert.Equal(t, float64(count), reader.GetValue(metrics.AuthenticationRegistrations.Definition,
				metrics.AttrAuthenticationRegistrationType.String(typ), metrics.AttrOutcome.String(outcome)), "%s", outcome)
		}
	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		newSession := func() *tstuser.User {
			ret, err := tstuser.WithUser(srv.octeliumC, adminSrv, nil, usrT.Usr, corev1.Session_Status_CLIENT)
			assert.Nil(t, err)
			ret.Session.Status.DeviceRef = nil
			ret.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, ret.Session)
			assert.Nil(t, err)
			_, err = srv.octeliumC.CoreC().DeleteDevice(ctx, &rmetav1.DeleteOptions{Uid: ret.Device.Metadata.Uid})
			assert.Nil(t, err)
			return ret
		}

		newInfo := func() *authv1.RegisterDeviceRequest_Info {
			return &authv1.RegisterDeviceRequest_Info{
				Id:           fmt.Sprintf("%x", sha256.Sum256([]byte(utilrand.GetRandomBytesMust(32)))),
				SerialNumber: utilrand.GetRandomString(12),
				Hostname:     utilrand.GetRandomString(6),
				OsType:       authv1.RegisterDeviceRequest_Info_LINUX,
			}
		}

		info := newInfo()

		_, err = srv.doRegisterDevice(getAuthFailureCtx("invalid"), &authv1.RegisterDeviceRequest{Info: info})
		assert.True(t, grpcerr.IsUnauthenticated(err))
		check("DEVICE", 0, 0, 0)

		sessT := newSession()
		_, err = srv.doRegisterDevice(getCtxRT(sessT), &authv1.RegisterDeviceRequest{Info: info})
		assert.Nil(t, err)
		check("DEVICE", 1, 0, 0)

		_, err = srv.doRegisterDevice(getCtxRT(sessT), &authv1.RegisterDeviceRequest{Info: info})
		assert.True(t, grpcerr.AlreadyExists(err))
		check("DEVICE", 1, 0, 0)

		_, err = srv.doRegisterDevice(getCtxRT(newSession()), &authv1.RegisterDeviceRequest{Info: info})
		assert.Nil(t, err)
		_, err = srv.doRegisterDeviceBegin(getCtxRT(newSession()), &authv1.RegisterDeviceBeginRequest{Info: info})
		assert.True(t, grpcerr.AlreadyExists(err))
		check("DEVICE", 1, 0, 0)

		sessT = newSession()
		begin, err := srv.doRegisterDeviceBegin(getCtxRT(sessT), &authv1.RegisterDeviceBeginRequest{Info: newInfo()})
		assert.Nil(t, err)
		check("DEVICE", 1, 0, 0)

		_, err = srv.doRegisterDeviceFinish(getCtxRT(sessT), &authv1.RegisterDeviceFinishRequest{Uid: begin.Uid})
		assert.Nil(t, err)
		check("DEVICE", 2, 0, 0)

		_, err = srv.doRegisterDeviceFinish(getCtxRT(newSession()), &authv1.RegisterDeviceFinishRequest{Uid: begin.Uid})
		assert.True(t, grpcerr.IsNotFound(err))
		check("DEVICE", 2, 1, 0)

		otherT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		otherT.Session.Status.DeviceRef = nil
		_, err = srv.octeliumC.CoreC().UpdateSession(ctx, otherT.Session)
		assert.Nil(t, err)
		_, err = srv.doRegisterDevice(getCtxRT(otherT), &authv1.RegisterDeviceRequest{Info: info})
		assert.True(t, grpcerr.IsInvalidArg(err))
		check("DEVICE", 2, 2, 0)

		sessT = newSession()
		c.getUserErr = status.Error(codes.Unavailable, "")
		_, err = srv.doRegisterDevice(getCtxRT(sessT), &authv1.RegisterDeviceRequest{Info: newInfo()})
		assert.NotNil(t, err)
		c.getUserErr = nil
		check("DEVICE", 2, 2, 1)
	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		authn, err := srv.doCreateAuthenticator(getCtxRT(usrT), &authv1.CreateAuthenticatorRequest{
			Type: authv1.Authenticator_Status_TOTP,
		})
		assert.Nil(t, err)

		doBegin := func() string {
			begin, err := srv.doRegisterAuthenticatorBegin(getCtxRT(usrT), &authv1.RegisterAuthenticatorBeginRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
			})
			assert.Nil(t, err)
			key, err := otp.NewKeyFromURL(begin.ChallengeRequest.GetTotp().Url)
			assert.Nil(t, err)
			code, err := totp.GenerateCode(key.Secret(), time.Now())
			assert.Nil(t, err)
			return code
		}

		doFinish := func(code string) error {
			_, err := srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), &authv1.RegisterAuthenticatorFinishRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
				ChallengeResponse: &authv1.ChallengeResponse{Type: &authv1.ChallengeResponse_Totp{
					Totp: &authv1.ChallengeResponse_TOTP{Response: code},
				}},
			})
			return err
		}

		code := doBegin()
		check("TOTP", 0, 0, 0)

		invalidCode := "000000"
		if code == invalidCode {
			invalidCode = "111111"
		}
		assert.True(t, grpcerr.IsPermissionDenied(doFinish(invalidCode)))
		check("TOTP", 0, 1, 0)

		assert.Nil(t, doFinish(doBegin()))
		check("TOTP", 1, 1, 0)

		assert.NotNil(t, doFinish(code))
		check("TOTP", 1, 2, 0)
	}

	{
		usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		authn := createFIDOAuthenticator(t, srv, usrT)
		check("FIDO", 0, 0, 0)
		assert.Nil(t, registerFIDO(t, srv, usrT, authn, newPasskeyFIDO(srv.domain, usrT.Usr)))
		check("FIDO", 1, 0, 0)
	}

	assert.Equal(t, float64(9), reader.GetValue(metrics.AuthenticationRegistrations.Definition))
	assert.Empty(t, reader.ListPoints(metrics.AuthenticationAttempts.Definition))
}

func TestFailingProvidersMetric(t *testing.T) {
	ctx := context.Background()
	reader := metricstest.New(t)
	srv, _, _ := newWebAuthnTestEnv(t)

	check := func(count int) {
		t.Helper()
		points := reader.ListPoints(metrics.AuthenticationProviderFailingCount.Definition)
		if assert.Len(t, points, 1) {
			assert.Equal(t, float64(count), points[0].Value)
			assert.Equal(t, 0, points[0].Attributes.Len())
		}
	}

	check(0)

	newTestIdentityProvider(t, ctx, srv, corev1.IdentityProvider_Status_GITHUB)

	idp, err := srv.octeliumC.CoreC().CreateIdentityProvider(ctx, &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.IdentityProvider_Spec{
			Type: &corev1.IdentityProvider_Spec_Saml{
				Saml: &corev1.IdentityProvider_Spec_SAML{
					MetadataType: &corev1.IdentityProvider_Spec_SAML_MetadataURL{
						MetadataURL: newUnavailableURL(),
					},
				},
			},
		},
		Status: &corev1.IdentityProvider_Status{
			Type: corev1.IdentityProvider_Status_SAML,
		},
	})
	assert.Nil(t, err)

	assert.Nil(t, srv.setIdentityProviders(ctx))
	check(1)
	assert.Equal(t, 1, len(srv.webProvidersC.connectors))

	idp.Spec.IsDisabled = true
	idp, err = srv.octeliumC.CoreC().UpdateIdentityProvider(ctx, idp)
	assert.Nil(t, err)
	assert.Nil(t, srv.setIdentityProviders(ctx))
	check(0)

	idp.Spec.IsDisabled = false
	_, err = srv.octeliumC.CoreC().UpdateIdentityProvider(ctx, idp)
	assert.Nil(t, err)
	assert.Nil(t, srv.setIdentityProviders(ctx))
	check(1)

	_, err = srv.octeliumC.CoreC().DeleteIdentityProvider(ctx, &rmetav1.DeleteOptions{Uid: idp.Metadata.Uid})
	assert.Nil(t, err)
	assert.Nil(t, srv.setIdentityProviders(ctx))
	check(0)
}

func TestConcurrentProviderUpdates(t *testing.T) {
	ctx := t.Context()
	reader := metricstest.New(t)
	srv, _, _ := newWebAuthnTestEnv(t)

	startedCh, releaseCh := make(chan struct{}, 1), make(chan struct{})
	var count atomic.Int64
	metadataSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if count.Add(1) == 1 {
			startedCh <- struct{}{}
			<-releaseCh
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer metadataSrv.Close()

	idp := newTestIdentityProvider(t, ctx, srv, corev1.IdentityProvider_Status_GITHUB)
	_, err := srv.octeliumC.CoreC().CreateIdentityProvider(ctx, &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.IdentityProvider_Spec{
			Type: &corev1.IdentityProvider_Spec_Saml{
				Saml: &corev1.IdentityProvider_Spec_SAML{
					MetadataType: &corev1.IdentityProvider_Spec_SAML_MetadataURL{
						MetadataURL: metadataSrv.URL,
					},
				},
			},
		},
		Status: &corev1.IdentityProvider_Status{
			Type: corev1.IdentityProvider_Status_SAML,
		},
	})
	assert.Nil(t, err)

	var wg sync.WaitGroup
	set := func() {
		assert.Nil(t, srv.setIdentityProviders(ctx))
	}
	wg.Go(set)
	<-startedCh

	_, err = srv.octeliumC.CoreC().DeleteIdentityProvider(ctx, &rmetav1.DeleteOptions{Uid: idp.Metadata.Uid})
	assert.Nil(t, err)
	requested := srv.providersC.requested.Load()
	const updates = 10
	for range updates {
		wg.Go(set)
	}
	assert.Eventually(t, func() bool {
		return srv.providersC.requested.Load() == requested+updates
	}, 5*time.Second, time.Millisecond)
	close(releaseCh)
	wg.Wait()

	assert.Empty(t, srv.webProvidersC.connectors, "an old list must not replace the latest one")
	assert.Equal(t, int64(2), count.Load(), "waiting updates must share one rebuild")
	assert.Equal(t, 1.0, reader.GetValue(metrics.AuthenticationProviderFailingCount.Definition))

	set()
	assert.Equal(t, int64(3), count.Load())
}

func TestPanicMetrics(t *testing.T) {
	reader := metricstest.New(t)

	check := func(count int) {
		t.Helper()
		assert.Equal(t, float64(count), reader.GetValue(metrics.PanicRecoveries.Definition))
	}

	doReq := func(fn http.HandlerFunc) (ret any) {
		defer func() {
			ret = recover()
		}()
		countPanics(fn).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://example.com", nil))
		return nil
	}

	assert.Nil(t, doReq(func(w http.ResponseWriter, r *http.Request) {}))
	check(0)

	assert.Equal(t, http.ErrAbortHandler, doReq(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	check(0)

	assert.Equal(t, "boom", doReq(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}))
	check(1)

	srv := &server{}
	_, err := srv.unaryServerInterceptor(t.Context(), &authv1.LogoutRequest{},
		&grpc.UnaryServerInfo{
			FullMethod: "/octelium.api.main.auth.v1.MainService/Logout",
		}, func(ctx context.Context, req any) (any, error) {
			panic("boom")
		})
	assert.True(t, grpcerr.IsInternal(err))
	check(2)
}

func TestShutdownPublishesAuthFailures(t *testing.T) {
	subSrv, tst, _ := newWebAuthnTestEnv(t)
	sub := newAuthFailureSub(t, subSrv)
	srv := newWebAuthnServer(t, tst)
	reader := metricstest.New(t)

	for range 3 {
		_, attempt := authevents.NewAttempt(t.Context(), corev1.Session_Status_Authentication_Info_REFRESH_TOKEN, nil)
		attempt.SetVerified()
		attempt.SetReason(authevents.ReasonRevokedCredential)
		srv.finishAuthAttempt(t.Context(), attempt, status.Error(codes.Unauthenticated, ""))
	}

	sub.none(t)

	srv.shutdown()

	for range 3 {
		assert.Equal(t, authevents.ReasonRevokedCredential, sub.next(t).Reason)
	}
	assert.Empty(t, reader.ListPoints(metrics.AuthenticationEventDrops.Definition))
}
