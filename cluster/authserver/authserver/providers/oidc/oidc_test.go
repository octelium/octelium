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

package oidc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/authserver/authserver/providers/utils"
	"github.com/octelium/octelium/cluster/common/authevents"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestProvider(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	oidcSrv, err := mockoidc.Run()
	assert.Nil(t, err)

	defer oidcSrv.Shutdown()

	time.Sleep(1 * time.Second)

	sec, err := adminSrv.CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Secret_Spec{},
		Data: &corev1.Secret_Data{
			Type: &corev1.Secret_Data_Value{
				Value: oidcSrv.ClientSecret,
			},
		},
	})
	assert.Nil(t, err)

	idp, err := adminSrv.CreateIdentityProvider(ctx, &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.IdentityProvider_Spec{
			Type: &corev1.IdentityProvider_Spec_Oidc{
				Oidc: &corev1.IdentityProvider_Spec_OIDC{
					ClientID:  oidcSrv.ClientID,
					IssuerURL: fmt.Sprintf("%s/oidc", oidcSrv.Addr()),
					ClientSecret: &corev1.IdentityProvider_Spec_OIDC_ClientSecret{
						Type: &corev1.IdentityProvider_Spec_OIDC_ClientSecret_FromSecret{
							FromSecret: sec.Metadata.Name,
						},
					},
				},
			},
		},
	})
	assert.Nil(t, err)

	provider, err := NewConnector(ctx, &utils.ProviderOpts{
		OcteliumC:     fakeC.OcteliumC,
		Provider:      idp,
		ClusterConfig: cc,
	})
	assert.Nil(t, err)

	{
		myUsr := &mockoidc.MockUser{
			Subject:       utilrand.GetRandomStringCanonical(16),
			Email:         fmt.Sprintf("%s@example.com", utilrand.GetRandomStringCanonical(8)),
			EmailVerified: true,
		}
		oidcSrv.QueueUser(myUsr)

		state := utilrand.GetRandomStringCanonical(32)
		loginResp, err := provider.GetLogin(httptest.NewRequest("GET", "/", nil), state)
		assert.Nil(t, err)
		codeURL := loginResp.LoginURL

		var redirectURL string
		{
			req := httptest.NewRequest(http.MethodGet, codeURL, nil)
			rw := httptest.NewRecorder()
			oidcSrv.Authorize(rw, req)

			resp := rw.Result()
			assert.Equal(t, http.StatusFound, resp.StatusCode)

			redirURL, err := url.Parse(rw.Header().Get("Location"))
			assert.Nil(t, err)
			assert.Equal(t, state, redirURL.Query().Get("state"))

			redirectURL = redirURL.String()
		}

		{
			req := httptest.NewRequest(http.MethodGet, redirectURL, nil)

			usr, err := provider.HandleCallback(req, loginResp)
			assert.Nil(t, err)

			assert.Equal(t, myUsr.Email, usr.GetIdentityProvider().Email)
			assert.Equal(t, myUsr.Email, usr.GetIdentityProvider().Identifier)
			assert.Equal(t, idp.Metadata.Uid, usr.GetIdentityProvider().IdentityProviderRef.Uid)
		}
	}

	{
		// With subject as the identifier
		idp.Spec.GetOidc().IdentifierClaim = "sub"
		myUsr := &mockoidc.MockUser{
			Subject:       utilrand.GetRandomStringCanonical(16),
			Email:         fmt.Sprintf("%s@example.com", utilrand.GetRandomStringCanonical(8)),
			EmailVerified: true,
		}
		oidcSrv.QueueUser(myUsr)

		state := utilrand.GetRandomStringCanonical(32)
		loginResp, err := provider.GetLogin(httptest.NewRequest("GET", "/", nil), state)
		assert.Nil(t, err)
		codeURL := loginResp.LoginURL

		var redirectURL string
		{
			req := httptest.NewRequest(http.MethodGet, codeURL, nil)
			rw := httptest.NewRecorder()
			oidcSrv.Authorize(rw, req)

			resp := rw.Result()
			assert.Equal(t, http.StatusFound, resp.StatusCode)

			redirURL, err := url.Parse(rw.Header().Get("Location"))
			assert.Nil(t, err)
			assert.Equal(t, state, redirURL.Query().Get("state"))

			redirectURL = redirURL.String()
		}

		{
			req := httptest.NewRequest(http.MethodGet, redirectURL, nil)

			usr, err := provider.HandleCallback(req, loginResp)
			assert.Nil(t, err)

			assert.Equal(t, myUsr.Email, usr.GetIdentityProvider().Email)
			assert.Equal(t, myUsr.Subject, usr.GetIdentityProvider().Identifier)
			assert.Equal(t, idp.Metadata.Uid, usr.GetIdentityProvider().IdentityProviderRef.Uid)
		}
		idp.Spec.GetOidc().IdentifierClaim = ""
	}

	{
		// Without EmailVerified
		myUsr := &mockoidc.MockUser{
			Subject: utilrand.GetRandomStringCanonical(16),
			Email:   fmt.Sprintf("%s@example.com", utilrand.GetRandomStringCanonical(8)),
		}
		oidcSrv.QueueUser(myUsr)

		state := utilrand.GetRandomStringCanonical(32)
		loginResp, err := provider.GetLogin(httptest.NewRequest("GET", "/", nil), state)
		assert.Nil(t, err)
		codeURL := loginResp.LoginURL

		var redirectURL string
		{
			req := httptest.NewRequest(http.MethodGet, codeURL, nil)
			rw := httptest.NewRecorder()
			oidcSrv.Authorize(rw, req)

			resp := rw.Result()
			assert.Equal(t, http.StatusFound, resp.StatusCode)

			redirURL, err := url.Parse(rw.Header().Get("Location"))
			assert.Nil(t, err)
			assert.Equal(t, state, redirURL.Query().Get("state"))

			redirectURL = redirURL.String()
		}

		{
			req := httptest.NewRequest(http.MethodGet, redirectURL, nil)

			usr, err := provider.HandleCallback(req, loginResp)
			assert.Nil(t, err)

			assert.Equal(t, myUsr.Email, usr.GetIdentityProvider().Email)
			assert.Equal(t, myUsr.Email, usr.GetIdentityProvider().Identifier)
			assert.Equal(t, idp.Metadata.Uid, usr.GetIdentityProvider().IdentityProviderRef.Uid)
		}
	}

	{
		// Now check for EmailVerified while the email is not verified
		idp.Spec.GetOidc().CheckEmailVerified = true
		myUsr := &mockoidc.MockUser{
			Subject: utilrand.GetRandomStringCanonical(16),
			Email:   fmt.Sprintf("%s@example.com", utilrand.GetRandomStringCanonical(8)),
		}
		oidcSrv.QueueUser(myUsr)

		state := utilrand.GetRandomStringCanonical(32)
		loginResp, err := provider.GetLogin(httptest.NewRequest("GET", "/", nil), state)
		assert.Nil(t, err)
		codeURL := loginResp.LoginURL

		var redirectURL string
		{
			req := httptest.NewRequest(http.MethodGet, codeURL, nil)
			rw := httptest.NewRecorder()
			oidcSrv.Authorize(rw, req)

			resp := rw.Result()
			assert.Equal(t, http.StatusFound, resp.StatusCode)

			redirURL, err := url.Parse(rw.Header().Get("Location"))
			assert.Nil(t, err)
			assert.Equal(t, state, redirURL.Query().Get("state"))

			redirectURL = redirURL.String()
		}

		{
			req := httptest.NewRequest(http.MethodGet, redirectURL, nil)

			_, err := provider.HandleCallback(req, loginResp)
			assert.NotNil(t, err)

		}
		idp.Spec.GetOidc().CheckEmailVerified = false
	}

}

type oidcCallbackUser struct {
	*mockoidc.MockUser
	claims   map[string]any
	userInfo map[string]any
}

func (u *oidcCallbackUser) Claims(scopes []string, base *mockoidc.IDTokenClaims) (jwt.Claims, error) {
	claims, err := u.MockUser.Claims(scopes, base)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	ret := jwt.MapClaims{}
	if err := json.Unmarshal(data, &ret); err != nil {
		return nil, err
	}
	for key, value := range u.claims {
		ret[key] = value
	}
	return ret, nil
}

func (u *oidcCallbackUser) Userinfo(scopes []string) ([]byte, error) {
	if u.userInfo == nil {
		return u.MockUser.Userinfo(scopes)
	}
	return json.Marshal(u.userInfo)
}

func newCallbackTestConnector(t *testing.T) (*Connector, *mockoidc.MockOIDC) {
	t.Helper()
	oidcSrv, err := mockoidc.Run()
	require.Nil(t, err)
	t.Cleanup(func() {
		assert.Nil(t, oidcSrv.Shutdown())
	})

	engine, err := celengine.New(context.Background(), nil)
	require.Nil(t, err)
	return &Connector{
		c: &corev1.IdentityProvider{
			Metadata: &metav1.Metadata{Name: "oidc", Uid: utilrand.GetRandomStringCanonical(32)},
			Spec: &corev1.IdentityProvider_Spec{
				Type: &corev1.IdentityProvider_Spec_Oidc{
					Oidc: &corev1.IdentityProvider_Spec_OIDC{ClientID: oidcSrv.ClientID, IssuerURL: oidcSrv.Issuer()},
				},
			},
		},
		cc: &corev1.ClusterConfig{
			Status: &corev1.ClusterConfig_Status{Domain: "example.com"},
		},
		scopes:    []string{"openid", "profile", "email"},
		secret:    oidcSrv.ClientSecret,
		issuerURL: oidcSrv.Issuer(),
		celEngine: engine,
	}, oidcSrv
}

func newCallbackTestRequest(t *testing.T, provider *Connector,
	oidcSrv *mockoidc.MockOIDC, usr mockoidc.User) (*http.Request, *utils.GetLoginResponse) {
	t.Helper()
	oidcSrv.QueueUser(usr)
	login, err := provider.GetLogin(httptest.NewRequest(http.MethodGet, "/", nil), "login-state")
	require.Nil(t, err)
	rw := httptest.NewRecorder()
	oidcSrv.Authorize(rw, httptest.NewRequest(http.MethodGet, login.LoginURL, nil))
	require.Equal(t, http.StatusFound, rw.Code)
	return httptest.NewRequest(http.MethodGet, rw.Header().Get("Location"), nil), login
}

func TestGetLoginBindsNonceAndPKCE(t *testing.T) {
	provider, _ := newCallbackTestConnector(t)
	var previous *utils.GetLoginResponse
	for i := 0; i < 2; i++ {
		login, err := provider.GetLogin(httptest.NewRequest(http.MethodGet, "/", nil), "login-state")
		require.Nil(t, err)
		u, err := url.Parse(login.LoginURL)
		require.Nil(t, err)
		q := u.Query()
		assert.NotEmpty(t, login.ReqID)
		assert.NotEmpty(t, login.Verifier)
		assert.Equal(t, "login-state", q.Get("state"))
		assert.Equal(t, login.ReqID, q.Get("nonce"))
		assert.Equal(t, "S256", q.Get("code_challenge_method"))
		assert.Equal(t, oauth2.S256ChallengeFromVerifier(login.Verifier), q.Get("code_challenge"))
		assert.Equal(t, "https://example.com/callback", q.Get("redirect_uri"))
		assert.Equal(t, "openid profile email", q.Get("scope"))
		assert.Empty(t, q.Get("code_verifier"))
		assert.Empty(t, q.Get("client_secret"))
		if previous != nil {
			assert.NotEqual(t, previous.ReqID, login.ReqID)
			assert.NotEqual(t, previous.Verifier, login.Verifier)
		}
		previous = login
	}
}

func TestNewProviderIssuerNormalization(t *testing.T) {
	provider, oidcSrv := newCallbackTestConnector(t)
	for _, issuer := range []string{"  " + oidcSrv.Issuer() + "  ", oidcSrv.Issuer() + "/", "  " + oidcSrv.Issuer() + "/  "} {
		t.Run(issuer, func(t *testing.T) {
			provider.issuerURL = issuer
			login, err := provider.GetLogin(httptest.NewRequest(http.MethodGet, "/", nil), "login-state")
			require.Nil(t, err)
			u, err := url.Parse(login.LoginURL)
			require.Nil(t, err)
			assert.Equal(t, oidcSrv.AuthorizationEndpoint(), u.Scheme+"://"+u.Host+u.Path)
			assert.Equal(t, "login-state", u.Query().Get("state"))
		})
	}
}

func TestHandleCallbackLoginBinding(t *testing.T) {
	provider, oidcSrv := newCallbackTestConnector(t)
	tests := []struct {
		name   string
		change func(*utils.GetLoginResponse) *utils.GetLoginResponse
		err    string
	}{
		{name: "MissingState", change: func(login *utils.GetLoginResponse) *utils.GetLoginResponse { return nil }, err: "Nil login state"},
		{
			name: "MissingNonce",
			change: func(login *utils.GetLoginResponse) *utils.GetLoginResponse {
				login.ReqID = ""
				return login
			},
			err: "Empty OIDC nonce",
		},
		{
			name: "MissingVerifier",
			change: func(login *utils.GetLoginResponse) *utils.GetLoginResponse {
				login.Verifier = ""
				return login
			},
			err: "Empty OIDC PKCE verifier",
		},
		{
			name: "WrongNonce",
			change: func(login *utils.GetLoginResponse) *utils.GetLoginResponse {
				login.ReqID = "another-login-nonce"
				return login
			},
			err: "Nonce mismatch",
		},
		{
			name: "WrongVerifier",
			change: func(login *utils.GetLoginResponse) *utils.GetLoginResponse {
				login.Verifier = oauth2.GenerateVerifier()
				return login
			},
			err: "Could not get token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, login := newCallbackTestRequest(t, provider, oidcSrv, mockoidc.DefaultUser())
			info, err := provider.HandleCallback(r, tt.change(login))
			assert.Nil(t, info)
			assert.ErrorContains(t, err, tt.err)
		})
	}
}

func TestHandleCallbackClaimValidation(t *testing.T) {
	provider, oidcSrv := newCallbackTestConnector(t)
	provider.c.Spec.GetOidc().CheckEmailVerified = true
	tests := []struct {
		name       string
		claims     map[string]any
		identifier string
		err        string
	}{
		{name: "TrimmedIdentifier", claims: map[string]any{"email": "  jane@example.com  "}, identifier: "jane@example.com"},
		{name: "EmptyIdentifier", claims: map[string]any{"email": ""}, err: "missing or empty"},
		{name: "WhitespaceIdentifier", claims: map[string]any{"email": " \t\n "}, err: "missing or empty"},
		{name: "NonStringIdentifier", claims: map[string]any{"email": 42}, err: "missing or empty"},
		{name: "VerifiedString", claims: map[string]any{"email_verified": "TrUe"}, identifier: "jane.doe@example.com"},
		{name: "UnverifiedString", claims: map[string]any{"email_verified": "false"}, err: "email is not verified"},
		{name: "NonBooleanVerification", claims: map[string]any{"email_verified": 1}, err: "email is not verified"},
		{name: "MissingNonce", claims: map[string]any{"nonce": ""}, err: "Nonce mismatch"},
		{name: "WrongAudience", claims: map[string]any{"aud": []string{"another-client"}}, err: "Could not verify the ID Token"},
		{name: "ExpiredToken", claims: map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}, err: "Could not verify the ID Token"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, login := newCallbackTestRequest(t, provider, oidcSrv, &oidcCallbackUser{
				MockUser: mockoidc.DefaultUser(),
				claims:   tt.claims,
			})
			info, err := provider.HandleCallback(r, login)
			if tt.err != "" {
				assert.Nil(t, info)
				assert.ErrorContains(t, err, tt.err)
				return
			}
			require.Nil(t, err)
			assert.Equal(t, tt.identifier, info.GetIdentityProvider().Identifier)
			assert.Equal(t, provider.c.Metadata.Uid, info.GetIdentityProvider().IdentityProviderRef.Uid)
		})
	}
}

func TestHandleCallbackUserInfoSubject(t *testing.T) {
	provider, oidcSrv := newCallbackTestConnector(t)
	provider.c.Spec.GetOidc().UseUserInfoEndpoint = true
	for _, subject := range []string{"", "another-user"} {
		t.Run(fmt.Sprintf("Subject%q", subject), func(t *testing.T) {
			r, login := newCallbackTestRequest(t, provider, oidcSrv, &oidcCallbackUser{
				MockUser: mockoidc.DefaultUser(),
				userInfo: map[string]any{"sub": subject, "email": "jane.doe@example.com"},
			})
			info, err := provider.HandleCallback(r, login)
			assert.Nil(t, info)
			assert.ErrorContains(t, err, "UserInfo subject mismatch")
		})
	}
}

func TestHandleCallbackUserInfoPreservesAuthenticationClaims(t *testing.T) {
	provider, oidcSrv := newCallbackTestConnector(t)
	provider.c.Spec.GetOidc().UseUserInfoEndpoint = true
	usr := mockoidc.DefaultUser()
	r, login := newCallbackTestRequest(t, provider, oidcSrv, &oidcCallbackUser{
		MockUser: usr,
		claims: map[string]any{
			"azp":       "trusted-party",
			"auth_time": 1234567890,
			"acr":       "aal2",
			"amr":       []string{"pwd", "otp"},
		},
		userInfo: map[string]any{
			"sub":            usr.Subject,
			"email":          "updated@example.com",
			"email_verified": true,
			"picture":        "https://example.com/avatar.png",
			"iss":            "https://another-issuer.example.com",
			"aud":            []string{"another-client"},
			"exp":            0,
			"iat":            0,
			"nbf":            0,
			"nonce":          "another-nonce",
			"azp":            "another-party",
			"auth_time":      0,
			"acr":            "aal3",
			"amr":            []string{"hwk"},
		},
	})
	provider.c.Spec.AalRules = []*corev1.IdentityProvider_Spec_AALRule{
		{
			Condition: &corev1.Condition{
				Type: &corev1.Condition_Match{
					Match: fmt.Sprintf(`ctx.assertionMap.iss == %q && ctx.assertionMap.sub == %q && ctx.assertionMap.aud == [%q] && ctx.assertionMap.exp > 0 && ctx.assertionMap.iat > 0 && ctx.assertionMap.nbf > 0 && ctx.assertionMap.nonce == %q && ctx.assertionMap.azp == "trusted-party" && ctx.assertionMap.auth_time == 1234567890 && ctx.assertionMap.acr == "aal2" && ctx.assertionMap.amr == ["pwd", "otp"]`,
						oidcSrv.Issuer(), usr.Subject, oidcSrv.ClientID, login.ReqID),
				},
			},
			Aal: corev1.IdentityProvider_Spec_AALRule_AAL2,
		},
	}

	info, err := provider.HandleCallback(r, login)
	require.Nil(t, err)
	assert.Equal(t, "updated@example.com", info.GetIdentityProvider().Identifier)
	assert.Equal(t, "updated@example.com", info.GetIdentityProvider().Email)
	assert.Equal(t, "https://example.com/avatar.png", info.GetIdentityProvider().PicURL)
	assert.Equal(t, corev1.Session_Status_Authentication_Info_AAL2, info.Aal)
}

type oidcTestTransport func(r *http.Request) (*http.Response, error)

func (f oidcTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestProviderRequestMetrics(t *testing.T) {
	provider, oidcSrv := newCallbackTestConnector(t)
	provider.c.Spec.GetOidc().UseUserInfoEndpoint = true
	provider.c.Status = &corev1.IdentityProvider_Status{Type: corev1.IdentityProvider_Status_OIDC}

	doTest := func(t *testing.T, path string, code string) (*metricstest.Reader, error) {
		reader := metricstest.New(t)
		r, login := newCallbackTestRequest(t, provider, oidcSrv, mockoidc.DefaultUser())
		assert.Equal(t, 1, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
			metrics.AttrOutcome.String(metrics.OutcomeSuccess)))

		if code != "" {
			q := r.URL.Query()
			q.Set("code", code)
			r.URL.RawQuery = q.Encode()
		}

		ctx, attempt := authevents.NewAttempt(r.Context(),
			corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER, nil)
		ctx = context.WithValue(ctx, oauth2.HTTPClient, &http.Client{
			Transport: oidcTestTransport(func(r *http.Request) (*http.Response, error) {
				if path != "" && strings.HasSuffix(r.URL.Path, path) {
					return nil, errors.New("connection refused")
				}
				return http.DefaultTransport.RoundTrip(r)
			}),
		})

		_, err := provider.HandleCallback(r.WithContext(ctx), login)

		attempt.SetReason(authevents.ReasonInvalidCredential)
		var publisher *authevents.Publisher
		publisher.Finish(ctx, attempt, err)

		return reader, err
	}

	t.Run("success", func(t *testing.T) {
		reader, err := doTest(t, "", "")
		assert.Nil(t, err)
		assert.Equal(t, 5, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
			metrics.AttrAuthenticationProviderType.String("OIDC"), metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
		assert.Equal(t, 5, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition))
		for operation, count := range map[string]int{
			metrics.AuthenticationProviderOperationDiscovery:    2,
			metrics.AuthenticationProviderOperationCodeExchange: 1,
			metrics.AuthenticationProviderOperationVerification: 1,
			metrics.AuthenticationProviderOperationUserInfo:     1,
		} {
			assert.Equal(t, count, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
				metrics.AttrOperation.String(operation)), operation)
		}
		assert.Equal(t, float64(1), reader.GetValue(metrics.AuthenticationAttempts.Definition,
			metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
	})

	for i, tc := range []struct {
		path      string
		operation string
	}{
		{"/.well-known/openid-configuration", metrics.AuthenticationProviderOperationDiscovery},
		{"/token", metrics.AuthenticationProviderOperationCodeExchange},
		{"/.well-known/jwks.json", metrics.AuthenticationProviderOperationVerification},
		{"/userinfo", metrics.AuthenticationProviderOperationUserInfo},
	} {
		t.Run(tc.path, func(t *testing.T) {
			reader, err := doTest(t, tc.path, "")
			assert.NotNil(t, err)
			assert.Equal(t, 1, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
				metrics.AttrOutcome.String(metrics.OutcomeFailure)))
			assert.Equal(t, 1, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
				metrics.AttrOperation.String(tc.operation), metrics.AttrOutcome.String(metrics.OutcomeFailure)))
			assert.Equal(t, i+1, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
				metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
			assert.Equal(t, float64(1), reader.GetValue(metrics.AuthenticationAttempts.Definition,
				metrics.AttrOutcome.String(metrics.OutcomeFailure),
				metrics.AttrReason.String(string(authevents.ReasonIdentityProviderError))))
		})
	}

	t.Run("invalid code", func(t *testing.T) {
		reader, err := doTest(t, "", "invalid")
		assert.NotNil(t, err)
		assert.Equal(t, 1, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
			metrics.AttrOperation.String(metrics.AuthenticationProviderOperationCodeExchange),
			metrics.AttrOutcome.String(metrics.OutcomeRejected)))
		assert.Equal(t, 0, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
			metrics.AttrOutcome.String(metrics.OutcomeFailure)))
		assert.Equal(t, float64(1), reader.GetValue(metrics.AuthenticationAttempts.Definition,
			metrics.AttrOutcome.String(metrics.OutcomeRejected),
			metrics.AttrReason.String(string(authevents.ReasonInvalidCredential))))
	})
}
