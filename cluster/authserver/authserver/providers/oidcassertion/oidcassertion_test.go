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

package oidcassertion

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v4"
	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/authserver/authserver/providers/utils"
	"github.com/octelium/octelium/cluster/common/authevents"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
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

	type tknClaims struct {
		jwt.RegisteredClaims
		ClaimA string `json:"cla,omitempty"`
	}

	{
		// Various typical flows
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		assert.Nil(t, err)
		k1 := jose.JSONWebKey{
			Key:       priv,
			KeyID:     utilrand.GetRandomStringCanonical(6),
			Algorithm: string(jose.RS256),
		}
		jwks := jose.JSONWebKeySet{}
		jwks.Keys = append(jwks.Keys, k1)

		jwksJSON, err := json.Marshal(jwks)
		assert.Nil(t, err, "%+v", err)

		zap.L().Debug("JWKS", zap.String("jwks", string(jwksJSON)))

		issuer := "https://auth-issuer.example.com"

		idp, err := fakeC.OcteliumC.CoreC().CreateIdentityProvider(ctx, &corev1.IdentityProvider{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.IdentityProvider_Spec{
				Type: &corev1.IdentityProvider_Spec_OidcIdentityToken{
					OidcIdentityToken: &corev1.IdentityProvider_Spec_OIDCIdentityToken{
						Type: &corev1.IdentityProvider_Spec_OIDCIdentityToken_JwksContent{
							JwksContent: string(jwksJSON),
						},
						Issuer:   issuer,
						Audience: cc.Status.Domain,
					},
				},
			},
		})
		assert.Nil(t, err)

		provider, err := NewConnector(ctx, &utils.ProviderOpts{
			OcteliumC:     fakeC.OcteliumC,
			ClusterConfig: cc,
			Provider:      idp,
		})
		assert.Nil(t, err)

		{
			usr, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, nil, nil)
			assert.Nil(t, err)

			usr.Usr.Spec.Type = corev1.User_Spec_WORKLOAD
			usr.Usr.Spec.Authentication = &corev1.User_Spec_Authentication{
				Identities: []*corev1.User_Spec_Authentication_Identity{
					{
						IdentityProvider: idp.Metadata.Name,
						Identifier:       utilrand.GetRandomStringCanonical(8),
					},
				},
			}
			usr.Usr, err = adminSrv.UpdateUser(ctx, usr.Usr)
			assert.Nil(t, err, "%+v", err)

			{
				// Correctly
				tkn := jwt.NewWithClaims(jwt.SigningMethodRS256, &tknClaims{
					RegisteredClaims: jwt.RegisteredClaims{
						Subject:   usr.Usr.Spec.Authentication.Identities[0].Identifier,
						Issuer:    issuer,
						IssuedAt:  jwt.NewNumericDate(time.Now()),
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
						Audience:  jwt.ClaimStrings{cc.Status.Domain},
					},
				})
				tkn.Header["kid"] = k1.KeyID

				tknStr, err := tkn.SignedString(priv)
				assert.Nil(t, err)

				authUsr, _, err := provider.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
					IdentityProviderRef: &metav1.ObjectReference{
						Name: idp.Metadata.Name,
					},
					Assertion: tknStr,
				})
				assert.Nil(t, err)
				assert.Equal(t, usr.Usr.Metadata.Uid, authUsr.Metadata.Uid)
			}

			{
				// Without audience
				tkn := jwt.NewWithClaims(jwt.SigningMethodRS256, &tknClaims{
					RegisteredClaims: jwt.RegisteredClaims{
						Subject:   usr.Usr.Spec.Authentication.Identities[0].Identifier,
						Issuer:    issuer,
						IssuedAt:  jwt.NewNumericDate(time.Now()),
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
					},
				})
				tkn.Header["kid"] = k1.KeyID

				tknStr, err := tkn.SignedString(priv)
				assert.Nil(t, err)

				_, _, err = provider.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
					IdentityProviderRef: &metav1.ObjectReference{
						Name: idp.Metadata.Name,
					},
					Assertion: tknStr,
				})
				assert.NotNil(t, err)
			}

			{
				// Invalid audience
				tkn := jwt.NewWithClaims(jwt.SigningMethodRS256, &tknClaims{
					RegisteredClaims: jwt.RegisteredClaims{
						Subject:   usr.Usr.Spec.Authentication.Identities[0].Identifier,
						Issuer:    issuer,
						IssuedAt:  jwt.NewNumericDate(time.Now()),
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
						Audience:  jwt.ClaimStrings{"invalid-audience"},
					},
				})
				tkn.Header["kid"] = k1.KeyID

				tknStr, err := tkn.SignedString(priv)
				assert.Nil(t, err)

				_, _, err = provider.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
					IdentityProviderRef: &metav1.ObjectReference{
						Name: idp.Metadata.Name,
					},
					Assertion: tknStr,
				})
				assert.NotNil(t, err)
			}

			{
				// Empty issuer
				tkn := jwt.NewWithClaims(jwt.SigningMethodRS256, &tknClaims{
					RegisteredClaims: jwt.RegisteredClaims{
						Subject:   usr.Usr.Spec.Authentication.Identities[0].Identifier,
						IssuedAt:  jwt.NewNumericDate(time.Now()),
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
						Audience:  jwt.ClaimStrings{cc.Status.Domain},
					},
				})
				tkn.Header["kid"] = k1.KeyID

				tknStr, err := tkn.SignedString(priv)
				assert.Nil(t, err)

				_, _, err = provider.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
					IdentityProviderRef: &metav1.ObjectReference{
						Name: idp.Metadata.Name,
					},
					Assertion: tknStr,
				})
				assert.NotNil(t, err)
			}

			{
				// Invalid issuer
				tkn := jwt.NewWithClaims(jwt.SigningMethodRS256, &tknClaims{
					RegisteredClaims: jwt.RegisteredClaims{
						Subject:   usr.Usr.Spec.Authentication.Identities[0].Identifier,
						Issuer:    "https://some-other-issuer.org",
						IssuedAt:  jwt.NewNumericDate(time.Now()),
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
						Audience:  jwt.ClaimStrings{cc.Status.Domain},
					},
				})
				tkn.Header["kid"] = k1.KeyID

				tknStr, err := tkn.SignedString(priv)
				assert.Nil(t, err)

				_, _, err = provider.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
					IdentityProviderRef: &metav1.ObjectReference{
						Name: idp.Metadata.Name,
					},
					Assertion: tknStr,
				})
				assert.NotNil(t, err)
			}

			{
				// No subject
				tkn := jwt.NewWithClaims(jwt.SigningMethodRS256, &tknClaims{
					RegisteredClaims: jwt.RegisteredClaims{
						Issuer:    issuer,
						IssuedAt:  jwt.NewNumericDate(time.Now()),
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
						Audience:  jwt.ClaimStrings{cc.Status.Domain},
					},
				})
				tkn.Header["kid"] = k1.KeyID

				tknStr, err := tkn.SignedString(priv)
				assert.Nil(t, err)

				_, _, err = provider.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
					IdentityProviderRef: &metav1.ObjectReference{
						Name: idp.Metadata.Name,
					},
					Assertion: tknStr,
				})
				assert.NotNil(t, err)
			}

			{
				// Non-existent subject
				tkn := jwt.NewWithClaims(jwt.SigningMethodRS256, &tknClaims{
					RegisteredClaims: jwt.RegisteredClaims{
						Subject:   "non-existent-subject",
						Issuer:    issuer,
						IssuedAt:  jwt.NewNumericDate(time.Now()),
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
						Audience:  jwt.ClaimStrings{cc.Status.Domain},
					},
				})
				tkn.Header["kid"] = k1.KeyID

				tknStr, err := tkn.SignedString(priv)
				assert.Nil(t, err)

				_, _, err = provider.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
					IdentityProviderRef: &metav1.ObjectReference{
						Name: idp.Metadata.Name,
					},
					Assertion: tknStr,
				})
				assert.NotNil(t, err)
			}

			{
				// Another key
				anotherPriv, err := rsa.GenerateKey(rand.Reader, 2048)
				assert.Nil(t, err)
				tkn := jwt.NewWithClaims(jwt.SigningMethodRS256, &tknClaims{
					RegisteredClaims: jwt.RegisteredClaims{
						Subject:   usr.Usr.Spec.Authentication.Identities[0].Identifier,
						Issuer:    issuer,
						IssuedAt:  jwt.NewNumericDate(time.Now()),
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
						Audience:  jwt.ClaimStrings{cc.Status.Domain},
					},
				})
				tkn.Header["kid"] = k1.KeyID

				tknStr, err := tkn.SignedString(anotherPriv)
				assert.Nil(t, err)

				_, _, err = provider.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
					IdentityProviderRef: &metav1.ObjectReference{
						Name: idp.Metadata.Name,
					},
					Assertion: tknStr,
				})
				assert.NotNil(t, err)
			}

		}

	}

	/*
		{
			// Test conditions
			priv, err := rsa.GenerateKey(rand.Reader, 2048)
			assert.Nil(t, err)
			k1 := jose.JSONWebKey{
				Key:       priv,
				KeyID:     utilrand.GetRandomStringCanonical(6),
				Algorithm: string(jose.RS256),
			}
			jwks := jose.JSONWebKeySet{}
			jwks.Keys = append(jwks.Keys, k1)

			jwksJSON, err := json.Marshal(jwks)
			assert.Nil(t, err, "%+v", err)

			zap.L().Debug("JWKS", zap.String("jwks", string(jwksJSON)))

			issuer := "https://auth-issuer.example.com"

			idp, err := fakeC.OcteliumC.CoreC().CreateIdentityProvider(ctx, &corev1.IdentityProvider{
				Metadata: &metav1.Metadata{
					Name: utilrand.GetRandomStringCanonical(8),
				},
				Spec: &corev1.IdentityProvider_Spec{
					Type: &corev1.IdentityProvider_Spec_OidcIdentityToken{
						OidcIdentityToken: &corev1.IdentityProvider_Spec_OIDCIdentityToken{
							Type: &corev1.IdentityProvider_Spec_OIDCIdentityToken_JwksContent{
								JwksContent: string(jwksJSON),
							},
							Issuer:   issuer,
							Audience: cc.Status.Domain,
							Conditions: []string{
								`claims.cla == "val1"`,
							},
						},
					},
				},
			})
			assert.Nil(t, err)

			provider, err := NewConnector(ctx, &utils.ProviderOpts{
				OcteliumC:     fakeC.OcteliumC,
				ClusterConfig: cc,
				Provider:      idp,
			})
			assert.Nil(t, err)

			{
				usr, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, nil, nil)
				assert.Nil(t, err)

				usr.Usr.Spec.Type = corev1.User_Spec_WORKLOAD

				usr.Usr.Spec.Authentication = &corev1.User_Spec_Authentication{
					Identities: []*corev1.User_Spec_Authentication_Identity{
						{
							IdentityProvider: idp.Metadata.Name,
							Identifier:       utilrand.GetRandomStringCanonical(8),
						},
					},
				}
				usr.Usr, err = adminSrv.UpdateUser(ctx, usr.Usr)
				assert.Nil(t, err, "%+v", err)

				{
					// Correctly
					tkn := jwt.NewWithClaims(jwt.SigningMethodRS256, &tknClaims{
						ClaimA: "val1",
						RegisteredClaims: jwt.RegisteredClaims{
							Subject:   usr.Usr.Spec.Authentication.Identities[0].Identifier,
							Issuer:    issuer,
							IssuedAt:  jwt.NewNumericDate(time.Now()),
							ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
							Audience:  jwt.ClaimStrings{cc.Status.Domain},
						},
					})
					tkn.Header["kid"] = k1.KeyID

					tknStr, err := tkn.SignedString(priv)
					assert.Nil(t, err)

					authUsr, _, err := provider.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
						IdentityProviderRef: &metav1.ObjectReference{
							Name: idp.Metadata.Name,
						},
						Assertion: tknStr,
					})
					assert.Nil(t, err)
					assert.Equal(t, usr.Usr.Metadata.Uid, authUsr.Metadata.Uid)
				}

				{
					// Invalid condition
					tkn := jwt.NewWithClaims(jwt.SigningMethodRS256, &tknClaims{
						ClaimA: "invalid-val",
						RegisteredClaims: jwt.RegisteredClaims{
							Subject:   usr.Usr.Spec.Authentication.Identities[0].Identifier,
							Issuer:    issuer,
							IssuedAt:  jwt.NewNumericDate(time.Now()),
							ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
							Audience:  jwt.ClaimStrings{cc.Status.Domain},
						},
					})
					tkn.Header["kid"] = k1.KeyID

					tknStr, err := tkn.SignedString(priv)
					assert.Nil(t, err)

					_, _, err = provider.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
						IdentityProviderRef: &metav1.ObjectReference{
							Name: idp.Metadata.Name,
						},
						Assertion: tknStr,
					})
					assert.NotNil(t, err)
				}
			}

		}
	*/
}

func TestAuthenticateAssertionInvalidTokens(t *testing.T) {
	ctx := context.Background()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.Nil(t, err)
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &priv.PublicKey, Algorithm: string(jose.RS256)}}})
	assert.Nil(t, err)

	newConnector := func() *Connector {
		c, err := NewConnector(ctx, &utils.ProviderOpts{
			ClusterConfig: &corev1.ClusterConfig{Status: &corev1.ClusterConfig_Status{Domain: "example.com"}},
			Provider: &corev1.IdentityProvider{
				Metadata: &metav1.Metadata{Name: "oidc", Uid: "provider-uid"},
				Status:   &corev1.IdentityProvider_Status{Type: corev1.IdentityProvider_Status_OIDC_IDENTITY_TOKEN},
				Spec: &corev1.IdentityProvider_Spec{
					Type: &corev1.IdentityProvider_Spec_OidcIdentityToken{
						OidcIdentityToken: &corev1.IdentityProvider_Spec_OIDCIdentityToken{
							Issuer: "https://issuer.example.com",
							Type:   &corev1.IdentityProvider_Spec_OIDCIdentityToken_JwksContent{JwksContent: string(jwks)},
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		return c
	}

	tests := []struct {
		name   string
		method jwt.SigningMethod
		key    any
		mutate func(*jwt.RegisteredClaims)
	}{
		{name: "Unsigned", method: jwt.SigningMethodNone, key: jwt.UnsafeAllowNoneSignatureType},
		{name: "HMAC", method: jwt.SigningMethodHS256, key: []byte("malicious-shared-secret")},
		{name: "UnsupportedRSAAlgorithm", method: jwt.SigningMethodRS512, key: priv},
		{name: "Expired", method: jwt.SigningMethodRS256, key: priv, mutate: func(claims *jwt.RegisteredClaims) {
			claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
		}},
		{name: "MissingExpiry", method: jwt.SigningMethodRS256, key: priv, mutate: func(claims *jwt.RegisteredClaims) {
			claims.ExpiresAt = nil
		}},
		{name: "ForeignIssuer", method: jwt.SigningMethodRS256, key: priv, mutate: func(claims *jwt.RegisteredClaims) {
			claims.Issuer = "https://evil.example.com"
		}},
		{name: "ForeignAudience", method: jwt.SigningMethodRS256, key: priv, mutate: func(claims *jwt.RegisteredClaims) {
			claims.Audience = jwt.ClaimStrings{"https://evil.example.com"}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := &jwt.RegisteredClaims{
				Issuer:    "https://issuer.example.com",
				Subject:   "workload",
				Audience:  jwt.ClaimStrings{"https://example.com"},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			}
			if tt.mutate != nil {
				tt.mutate(claims)
			}
			token, err := jwt.NewWithClaims(tt.method, claims).SignedString(tt.key)
			assert.Nil(t, err)
			usr, info, err := newConnector().AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
				IdentityProviderRef: &metav1.ObjectReference{Name: "oidc"}, Assertion: token,
			})
			assert.Nil(t, usr)
			assert.Nil(t, info)
			assert.NotNil(t, err)
		})
	}

	for _, ref := range []*metav1.ObjectReference{{Name: "foreign"}, {Uid: "foreign"}} {
		usr, info, err := newConnector().AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
			IdentityProviderRef: ref, Assertion: "invalid",
		})
		assert.Nil(t, usr)
		assert.Nil(t, info)
		assert.NotNil(t, err)
	}
	for _, token := range []string{"", "a.b.c", "e30.e30.", "日"} {
		usr, info, err := newConnector().AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{Assertion: token})
		assert.Nil(t, usr)
		assert.Nil(t, info)
		assert.NotNil(t, err)
	}
}

func TestProviderRequestMetrics(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.Nil(t, err)
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &priv.PublicKey, Algorithm: string(jose.RS256)}}})
	assert.Nil(t, err)

	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/jwks":
			w.Write(jwks)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(idpSrv.Close)

	claims := &jwt.RegisteredClaims{
		Issuer:    idpSrv.URL,
		Subject:   "workload",
		Audience:  jwt.ClaimStrings{"https://evil.example.com"},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(priv)
	assert.Nil(t, err)

	for _, tt := range []struct {
		name    string
		spec    *corev1.IdentityProvider_Spec_OIDCIdentityToken
		request string
		outcome string
		reason  authevents.Reason
	}{
		{
			name: "JWKSContent",
			spec: &corev1.IdentityProvider_Spec_OIDCIdentityToken{
				Type: &corev1.IdentityProvider_Spec_OIDCIdentityToken_JwksContent{JwksContent: string(jwks)},
			},
			outcome: metrics.OutcomeRejected,
			reason:  authevents.ReasonInvalidCredential,
		},
		{
			name: "JWKSURL",
			spec: &corev1.IdentityProvider_Spec_OIDCIdentityToken{
				Type: &corev1.IdentityProvider_Spec_OIDCIdentityToken_JwksURL{JwksURL: idpSrv.URL + "/jwks"},
			},
			request: metrics.OutcomeSuccess,
			outcome: metrics.OutcomeRejected,
			reason:  authevents.ReasonInvalidCredential,
		},
		{
			name: "UnavailableJWKSURL",
			spec: &corev1.IdentityProvider_Spec_OIDCIdentityToken{
				Type: &corev1.IdentityProvider_Spec_OIDCIdentityToken_JwksURL{JwksURL: idpSrv.URL + "/unavailable"},
			},
			request: metrics.OutcomeFailure,
			outcome: metrics.OutcomeFailure,
			reason:  authevents.ReasonIdentityProviderError,
		},
		{
			name: "UnavailableIssuer",
			spec: &corev1.IdentityProvider_Spec_OIDCIdentityToken{
				Type: &corev1.IdentityProvider_Spec_OIDCIdentityToken_IssuerURL{IssuerURL: idpSrv.URL},
			},
			request: metrics.OutcomeFailure,
			outcome: metrics.OutcomeFailure,
			reason:  authevents.ReasonIdentityProviderError,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reader := metricstest.New(t)

			tt.spec.Issuer = idpSrv.URL
			c, err := NewConnector(t.Context(), &utils.ProviderOpts{
				ClusterConfig: &corev1.ClusterConfig{Status: &corev1.ClusterConfig_Status{Domain: "example.com"}},
				Provider: &corev1.IdentityProvider{
					Metadata: &metav1.Metadata{Name: "oidc", Uid: "provider-uid"},
					Status:   &corev1.IdentityProvider_Status{Type: corev1.IdentityProvider_Status_OIDC_IDENTITY_TOKEN},
					Spec: &corev1.IdentityProvider_Spec{
						Type: &corev1.IdentityProvider_Spec_OidcIdentityToken{
							OidcIdentityToken: tt.spec,
						},
					},
				},
			})
			assert.Nil(t, err)

			ctx, attempt := authevents.NewAttempt(t.Context(),
				corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER, nil)
			_, _, err = c.AuthenticateAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{Assertion: token})
			assert.NotNil(t, err)
			attempt.SetReason(authevents.ReasonInvalidCredential)
			var publisher *authevents.Publisher
			publisher.Finish(ctx, attempt, err)

			if tt.request == "" {
				assert.Empty(t, reader.ListPoints(metrics.AuthenticationProviderOperationDuration.Definition))
			} else {
				assert.Equal(t, 1, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition))
				assert.Equal(t, 1, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
					metrics.AttrAuthenticationProviderType.String("OIDC_IDENTITY_TOKEN"),
					metrics.AttrOutcome.String(tt.request)))
			}
			assert.Equal(t, float64(1), reader.GetValue(metrics.AuthenticationAttempts.Definition,
				metrics.AttrOutcome.String(tt.outcome), metrics.AttrReason.String(string(tt.reason))))
		})
	}
}
