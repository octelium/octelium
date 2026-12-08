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

package suite

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/go-resty/resty/v2"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/e2e/harness"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const identityAssertionJWKSPath = "/.well-known/identity/jwks.json"

type identityAssertionClaims struct {
	jwt.Claims
	Email  string   `json:"email,omitempty"`
	Groups []string `json:"groups,omitempty"`
	Role   string   `json:"role,omitempty"`
	Name   string   `json:"name,omitempty"`
}

func getIdentityAssertionJWKS(t *testing.T, h *harness.H) *jose.JSONWebKeySet {
	t.Helper()

	ret := &jose.JSONWebKeySet{}

	h.Eventually(t, "the identity assertion JWKS to be served", harness.DecisionBudget,
		func(ctx context.Context) error {
			res, err := h.HTTP().R().SetContext(ctx).Get(h.RootURL() + identityAssertionJWKSPath)
			if err != nil {
				return err
			}
			if res.StatusCode() != http.StatusOK {
				return errUnexpectedStatus(res.StatusCode(), http.StatusOK)
			}
			if !strings.HasPrefix(res.Header().Get("Content-Type"), "application/json") {
				return errors.Errorf("unexpected Content-Type: %s", res.Header().Get("Content-Type"))
			}
			if strings.Contains(res.String(), `"d"`) {
				return errors.New("the JWKS must never contain private key material")
			}
			jwks := &jose.JSONWebKeySet{}
			if err := json.Unmarshal(res.Body(), jwks); err != nil {
				return err
			}
			if len(jwks.Keys) < 1 {
				return errors.New("the JWKS has no keys")
			}
			for _, key := range jwks.Keys {
				if !key.IsPublic() || key.Algorithm != string(jose.ES384) || key.Use != "sig" {
					return errors.Errorf("invalid JWKS key: %s", key.KeyID)
				}
			}
			ret = jwks
			return nil
		})

	return ret
}

func verifyIdentityAssertion(t *testing.T, h *harness.H,
	token string, svc *corev1.Service, usr *corev1.User) *identityAssertionClaims {
	t.Helper()

	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES384})
	require.Nil(t, err)
	require.Equal(t, 1, len(parsed.Headers))
	assert.Equal(t, "JWT", parsed.Headers[0].ExtraHeaders[jose.HeaderType])

	jwks := getIdentityAssertionJWKS(t, h)
	keys := jwks.Key(parsed.Headers[0].KeyID)
	require.Equal(t, 1, len(keys), "the signing key must be published in the JWKS")

	ret := &identityAssertionClaims{}
	require.Nil(t, parsed.Claims(keys[0].Key, ret))

	assert.Nil(t, ret.Claims.Validate(jwt.Expected{
		Issuer:      h.RootURL(),
		Subject:     usr.Metadata.Uid,
		AnyAudience: jwt.Audience{h.ServiceURL(svc)},
		Time:        time.Now(),
	}))

	assert.Nil(t, ret.NotBefore)
	assert.Empty(t, ret.ID)

	if assert.NotNil(t, ret.IssuedAt) && assert.NotNil(t, ret.Expiry) {
		assert.Equal(t, time.Minute, ret.Expiry.Time().Sub(ret.IssuedAt.Time()))
	}

	return ret
}

func testVigilIdentityAssertion(t *testing.T, h *harness.H) {
	upstream := h.StartHTTPUpstream(t, nil)

	var seen atomic.Pointer[seenRequest]

	upstream.SetServeFn(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(&seenRequest{
			Method: r.Method,
			Path:   r.URL.Path,
			Header: r.Header.Clone(),
		})
		w.Write([]byte("ok"))
	})

	grp := h.CreateGroup(t, nil)

	usr := h.CreateUser(t, &corev1.User{
		Spec: &corev1.User_Spec{
			Type:   corev1.User_Spec_WORKLOAD,
			Groups: []string{grp.Metadata.Name},
			Authorization: &corev1.User_Spec_Authorization{
				InlinePolicies: harness.InlineAllowAny("allow"),
			},
		},
	})
	token := h.AccessToken(t, usr)

	newSvc := func(ia *corev1.Service_Spec_Config_HTTP_IdentityAssertion) *corev1.Service {
		return h.CreateService(t, &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: fmt.Sprintf("%s.default", utilrand.GetRandomStringCanonical(8)),
			},
			Spec: &corev1.Service_Spec{
				Mode:     corev1.Service_Spec_HTTP,
				IsPublic: true,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{
							Url: fmt.Sprintf("http://localhost:%d", upstream.Port),
						},
						User: "root",
					},
					Type: &corev1.Service_Spec_Config_Http{
						Http: &corev1.Service_Spec_Config_HTTP{
							IdentityAssertion: ia,
						},
					},
				},
			},
		})
	}

	headerSvc := newSvc(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{
		IncludeEmail:  true,
		IncludeGroups: true,
		Claims: []*corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim{
			{
				Name: "role",
				Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Value{Value: "e2e"},
			},
			{
				Name: "name",
				Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Eval{Eval: `ctx.user.metadata.name`},
			},
		},
	})

	bearerSvc := newSvc(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{
		Mode: corev1.Service_Spec_Config_HTTP_IdentityAssertion_BEARER,
	})

	h.MustWaitService(t, headerSvc.Metadata.Name, bearerSvc.Metadata.Name)

	port := h.Port()
	conn := h.Connect(t, harness.ConnectOpts{
		Publish: map[string]int{headerSvc.Metadata.Name: port},
		Serve:   []string{headerSvc.Metadata.Name, bearerSvc.Metadata.Name},
	})

	get := func(t *testing.T, c *resty.Client, url string, hdrs map[string]string) http.Header {
		t.Helper()

		var ret http.Header

		h.Eventually(t, "the request to reach the upstream", harness.DecisionBudget,
			func(ctx context.Context) error {
				seen.Store(nil)

				res, err := c.R().SetContext(ctx).SetHeaders(hdrs).Get(url)
				if err != nil {
					return err
				}
				if res.StatusCode() != http.StatusOK {
					return errUnexpectedStatus(res.StatusCode(), http.StatusOK)
				}
				up := seen.Load()
				if up == nil {
					return errors.New("the upstream has not been reached yet")
				}
				ret = up.Header
				return nil
			})

		return ret
	}

	assertHeaderMode := func(t *testing.T, hdr http.Header, usr *corev1.User) {
		t.Helper()

		values := hdr.Values("X-Octelium-Jwt-Assertion")
		require.Equal(t, 1, len(values), "the upstream must receive exactly one identity assertion")
		assert.NotEqual(t, "forged", values[0])

		claims := verifyIdentityAssertion(t, h, values[0], headerSvc, usr)
		assert.Equal(t, usr.Spec.Email, claims.Email)
		assert.ElementsMatch(t, usr.Spec.Groups, claims.Groups)
		assert.Equal(t, "e2e", claims.Role)
		assert.Equal(t, usr.Metadata.Name, claims.Name)
	}

	forged := map[string]string{
		"X-Octelium-Jwt-Assertion": "forged",
	}

	t.Run("JWKS", func(t *testing.T) {
		h.Require(t, capHostPortIngress)

		res, err := h.HTTP().R().SetContext(t.Context()).Get(h.RootURL() + identityAssertionJWKSPath)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, res.StatusCode())
		assert.Equal(t, "public, max-age=300", res.Header().Get("Cache-Control"))
		getIdentityAssertionJWKS(t, h)
	})

	t.Run("Clientless", func(t *testing.T) {
		h.Require(t, capHostPortIngress)

		assertHeaderMode(t, get(t, h.ServiceClient(headerSvc, token), h.ServiceURL(headerSvc), forged), usr)
	})

	t.Run("ClientBased", func(t *testing.T) {
		h.Require(t, capHostPortIngress)

		sess := h.GetSession(t, h.Status(t).Session.Metadata.Name)

		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		connUsr, err := h.CoreC().GetUser(ctx, &metav1.GetOptions{Uid: sess.Status.UserRef.Uid})
		require.Nil(t, err)

		assertHeaderMode(t, get(t, h.HTTP(), conn.URL(headerSvc.Metadata.Name), forged), connUsr)
	})

	t.Run("Bearer", func(t *testing.T) {
		h.Require(t, capHostPortIngress)

		hdr := get(t, h.ServiceClient(bearerSvc, token), h.ServiceURL(bearerSvc), nil)

		require.Equal(t, 1, len(hdr.Values("Authorization")))
		assertion, ok := strings.CutPrefix(hdr.Get("Authorization"), "Bearer ")
		require.True(t, ok)
		assert.NotEqual(t, token, assertion, "the upstream must never receive the Octelium access token")

		claims := verifyIdentityAssertion(t, h, assertion, bearerSvc, usr)
		assert.Empty(t, claims.Email)
		assert.Empty(t, claims.Groups)
		assert.Empty(t, hdr.Values("X-Octelium-Jwt-Assertion"))
	})

	t.Run("Disabled", func(t *testing.T) {
		h.Require(t, capHostPortIngress)

		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cur, err := h.CoreC().GetService(ctx, &metav1.GetOptions{Uid: headerSvc.Metadata.Uid})
		require.Nil(t, err)
		cur.Spec.Config.GetHttp().IdentityAssertion.IsDisabled = true
		h.UpdateService(t, cur)

		h.Eventually(t, "the identity assertion to be disabled", harness.DecisionBudget,
			func(ctx context.Context) error {
				seen.Store(nil)

				res, err := h.ServiceClient(headerSvc, token).R().SetContext(ctx).
					SetHeaders(forged).Get(h.ServiceURL(headerSvc))
				if err != nil {
					return err
				}
				if res.StatusCode() != http.StatusOK {
					return errUnexpectedStatus(res.StatusCode(), http.StatusOK)
				}
				up := seen.Load()
				if up == nil {
					return errors.New("the upstream has not been reached yet")
				}
				if len(up.Header.Values("X-Octelium-Jwt-Assertion")) > 0 {
					return errors.New("the upstream still receives the identity assertion")
				}
				return nil
			})
	})

	t.Run("Validation", func(t *testing.T) {
		base := &corev1.Service{
			Metadata: &metav1.Metadata{},
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "http://localhost:8080"},
					},
					Type: &corev1.Service_Spec_Config_Http{
						Http: &corev1.Service_Spec_Config_HTTP{
							IdentityAssertion: &corev1.Service_Spec_Config_HTTP_IdentityAssertion{},
						},
					},
				},
			},
		}

		for _, tc := range []struct {
			name string
			set  func(*corev1.Service)
		}{
			{"Anonymous", func(svc *corev1.Service) {
				svc.Spec.IsPublic = true
				svc.Spec.IsAnonymous = true
			}},
			{"BearerWithUpstreamAuth", func(svc *corev1.Service) {
				httpCfg := svc.Spec.Config.GetHttp()
				httpCfg.IdentityAssertion.Mode = corev1.Service_Spec_Config_HTTP_IdentityAssertion_BEARER
				httpCfg.Auth = &corev1.Service_Spec_Config_HTTP_Auth{
					Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_{
						Bearer: &corev1.Service_Spec_Config_HTTP_Auth_Bearer{
							Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_FromSecret{FromSecret: "missing"},
						},
					},
				}
			}},
			{"ReservedClaim", func(svc *corev1.Service) {
				svc.Spec.Config.GetHttp().IdentityAssertion.Claims = []*corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim{
					{
						Name: "sub",
						Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Value{Value: "admin"},
					},
				}
			}},
			{"ReservedHeader", func(svc *corev1.Service) {
				svc.Spec.Config.GetHttp().IdentityAssertion.Header = "Authorization"
			}},
			{"Duration", func(svc *corev1.Service) {
				svc.Spec.Config.GetHttp().IdentityAssertion.Duration = &metav1.Duration{
					Type: &metav1.Duration_Hours{Hours: 1},
				}
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				svc := proto.Clone(base).(*corev1.Service)
				svc.Metadata.Name = fmt.Sprintf("%s.default", utilrand.GetRandomStringCanonical(8))
				tc.set(svc)

				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				_, err := h.CoreC().CreateService(ctx, svc)
				assert.Equal(t, codes.InvalidArgument, status.Code(err), "%+v", err)
			})
		}
	})
}
