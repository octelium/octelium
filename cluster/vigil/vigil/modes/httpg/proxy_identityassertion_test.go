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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/identityassertion"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tstIdentityAssertionUpstream struct {
	mu      sync.Mutex
	hits    int
	header  http.Header
	trailer http.Header
	srv     *httptest.Server
}

func newTstIdentityAssertionUpstream(t *testing.T) *tstIdentityAssertionUpstream {
	ret := &tstIdentityAssertionUpstream{}
	ret.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		ret.mu.Lock()
		ret.hits++
		ret.header = r.Header.Clone()
		ret.trailer = r.Trailer.Clone()
		ret.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ret.srv.Close)
	return ret
}

func (u *tstIdentityAssertionUpstream) get() (int, http.Header, http.Header) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits, u.header, u.trailer
}

type tstIdentityAssertionEnv struct {
	octeliumC octeliumc.ClientInterface
	ctl       *identityassertion.Controller
	celEngine *celengine.CELEngine
	domain    string
}

func newTstIdentityAssertionReqCtx(svc *corev1.Service, cfg *corev1.Service_Spec_Config) *middlewares.RequestContext {
	usr := &corev1.User{
		Metadata: &metav1.Metadata{Uid: vutils.UUIDv4(), Name: "john", ResourceVersion: vutils.UUIDv4()},
		Spec: &corev1.User_Spec{
			Email:  "john@example.com",
			Groups: []string{"admins", "devs"},
		},
	}
	sess := &corev1.Session{
		Metadata: &metav1.Metadata{Uid: vutils.UUIDv4(), Name: "john-sess", ResourceVersion: vutils.UUIDv4()},
		Spec: &corev1.Session_Spec{
			ExpiresAt: pbutils.Timestamp(time.Now().Add(time.Hour)),
		},
		Status: &corev1.Session_Status{
			UserRef: &metav1.ObjectReference{Uid: usr.Metadata.Uid, Name: usr.Metadata.Name},
		},
	}
	info := &corev1.RequestContext{
		User:    usr,
		Session: sess,
		Service: svc,
		Groups: []*corev1.Group{
			{Metadata: &metav1.Metadata{Uid: vutils.UUIDv4(), Name: "admins", ResourceVersion: vutils.UUIDv4()}},
			{Metadata: &metav1.Metadata{Uid: vutils.UUIDv4(), Name: "devs", ResourceVersion: vutils.UUIDv4()}},
		},
		Request: &corev1.RequestContext_Request{
			Type: &corev1.RequestContext_Request_Http{
				Http: &corev1.RequestContext_Request_HTTP{Path: "/v1", Method: http.MethodPost},
			},
		},
	}
	ret := &middlewares.RequestContext{
		Service:         svc,
		ServiceConfig:   cfg,
		IsAuthenticated: true,
		IsAuthorized:    true,
		DownstreamInfo:  info,
		AuthResponse: &coctovigilv1.AuthenticateAndAuthorizeResponse{
			IsAuthenticated: true,
			IsAuthorized:    true,
			RequestContext:  info,
			Config:          cfg,
		},
	}
	ret.SetReqCtxMap()
	return ret
}

func (e *tstIdentityAssertionEnv) do(t *testing.T,
	ctl *identityassertion.Controller, upstream *tstIdentityAssertionUpstream,
	cfg *corev1.Service_Spec_Config, setReqCtx func(*middlewares.RequestContext),
	setReq func(*http.Request)) int {
	cfg.Upstream = &corev1.Service_Spec_Config_Upstream{
		Type: &corev1.Service_Spec_Config_Upstream_Url{Url: upstream.srv.URL},
	}

	svc := newForwardedSvc(false)
	svc.Spec.Mode = corev1.Service_Spec_HTTP
	svc.Spec.Config = cfg

	cache, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	cache.SetService(svc)
	secrets, err := secretman.New(t.Context(), e.octeliumC, cache)
	require.Nil(t, err)

	s := &Server{
		secretMan:            secrets,
		lbManager:            loadbalancer.NewLbManager(e.octeliumC, cache, nil),
		transports:           newTransportCache(),
		identityAssertionCtl: ctl,
		celEngine:            e.celEngine,
	}
	defer s.transports.closeAll()

	reqCtx := newTstIdentityAssertionReqCtx(svc, cfg)
	if setReqCtx != nil {
		setReqCtx(reqCtx)
	}

	ctx := context.WithValue(t.Context(), middlewares.CtxRequestContext, reqCtx)
	proxy, err := s.getProxy(ctx)
	require.Nil(t, err)

	req := httptest.NewRequest(http.MethodPost, "https://tst.example.com/v1", strings.NewReader("body")).WithContext(ctx)
	if setReq != nil {
		setReq(req)
	}

	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	return rec.Code
}

func (e *tstIdentityAssertionEnv) verify(t *testing.T, token string) map[string]any {
	jwksBytes, err := e.ctl.GetJWKS()
	require.Nil(t, err)
	jwks := &jose.JSONWebKeySet{}
	require.Nil(t, json.Unmarshal(jwksBytes, jwks))

	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES384})
	require.Nil(t, err)
	require.Equal(t, 1, len(parsed.Headers))
	assert.Equal(t, "JWT", parsed.Headers[0].ExtraHeaders[jose.HeaderType])

	keys := jwks.Key(parsed.Headers[0].KeyID)
	require.Equal(t, 1, len(keys))

	claims := &jwt.Claims{}
	ret := make(map[string]any)
	require.Nil(t, parsed.Claims(keys[0].Key, claims, &ret))
	require.Nil(t, claims.ValidateWithLeeway(jwt.Expected{
		Issuer:      fmt.Sprintf("https://%s", e.domain),
		AnyAudience: jwt.Audience{fmt.Sprintf("https://tst.%s", e.domain)},
		Time:        time.Now(),
	}, 0))

	return ret
}

func TestProxyIdentityAssertion(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	keylessCtl, err := identityassertion.NewController(ctx, tst.C.OcteliumC, nil)
	require.Nil(t, err)

	require.Nil(t, identityassertion.Rotate(ctx, tst.C.OcteliumC, time.Now()))

	ctl, err := identityassertion.NewController(ctx, tst.C.OcteliumC, nil)
	require.Nil(t, err)

	celEngine, err := celengine.New(ctx, &celengine.Opts{})
	require.Nil(t, err)

	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	require.Nil(t, err)

	e := &tstIdentityAssertionEnv{
		octeliumC: tst.C.OcteliumC,
		ctl:       ctl,
		celEngine: celEngine,
		domain:    cc.Status.Domain,
	}

	newCfg := func(ia *corev1.Service_Spec_Config_HTTP_IdentityAssertion) *corev1.Service_Spec_Config {
		return &corev1.Service_Spec_Config{
			Type: &corev1.Service_Spec_Config_Http{
				Http: &corev1.Service_Spec_Config_HTTP{
					IdentityAssertion: ia,
				},
			},
		}
	}

	t.Run("header", func(t *testing.T) {
		upstream := newTstIdentityAssertionUpstream(t)
		var usrUID string
		code := e.do(t, ctl, upstream, newCfg(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{
			IncludeEmail:  true,
			IncludeGroups: true,
			Claims: []*corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim{
				{
					Name: "role",
					Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Value{Value: "admin"},
				},
				{
					Name: "name",
					Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Eval{Eval: `ctx.user.metadata.name`},
				},
				{
					Name: "tenant",
					Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Eval{
						Eval: `{"id": 7, "admin": "admins" in ctx.user.spec.groups}`,
					},
				},
				{
					Name: "upperName",
					Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Opa{
						Opa: "package octelium.eval\nresult := upper(input.ctx.user.metadata.name)",
					},
				},
				{
					Name: "undefined",
					Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Opa{
						Opa: "package octelium.eval\nresult := input.ctx.user.metadata.missing",
					},
				},
				{
					Name: "null",
					Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Eval{Eval: `null`},
				},
			},
		}), func(reqCtx *middlewares.RequestContext) {
			usrUID = reqCtx.DownstreamInfo.User.Metadata.Uid
		}, func(req *http.Request) {
			req.Header["x-octelium-jwt-assertion"] = []string{"forged-1"}
			req.Header["X-Octelium-Jwt-Assertion"] = []string{"forged-2", "forged-3"}
			req.Header.Set("X-Custom", "value")
			req.ContentLength = -1
			req.Trailer = http.Header{"X-Octelium-Jwt-Assertion": {"forged-4"}}
		})
		require.Equal(t, http.StatusOK, code)

		hits, hdr, trailer := upstream.get()
		assert.Equal(t, 1, hits)
		assert.Equal(t, "value", hdr.Get("X-Custom"))
		assert.Empty(t, trailer.Values("X-Octelium-Jwt-Assertion"))

		var values []string
		for k, v := range hdr {
			if strings.EqualFold(k, "X-Octelium-Jwt-Assertion") {
				values = append(values, v...)
			}
		}
		require.Equal(t, 1, len(values))

		claims := e.verify(t, values[0])
		assert.Equal(t, usrUID, claims["sub"])
		assert.Equal(t, float64(60), claims["exp"].(float64)-claims["iat"].(float64))
		assert.Equal(t, "john@example.com", claims["email"])
		assert.Equal(t, []any{"admins", "devs"}, claims["groups"])
		assert.Equal(t, "admin", claims["role"])
		assert.Equal(t, "john", claims["name"])
		assert.Equal(t, map[string]any{"id": float64(7), "admin": true}, claims["tenant"])
		assert.Equal(t, "JOHN", claims["upperName"])
		assert.NotContains(t, claims, "undefined")
		assert.NotContains(t, claims, "null")
		assert.NotContains(t, claims, "nbf")
		assert.NotContains(t, claims, "jti")
	})

	t.Run("bearer", func(t *testing.T) {
		upstream := newTstIdentityAssertionUpstream(t)
		var sessExpiresAt time.Time
		code := e.do(t, ctl, upstream, newCfg(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{
			Mode:     corev1.Service_Spec_Config_HTTP_IdentityAssertion_BEARER,
			Duration: &metav1.Duration{Type: &metav1.Duration_Minutes{Minutes: 3}},
		}), func(reqCtx *middlewares.RequestContext) {
			sessExpiresAt = time.Now().Add(90 * time.Second)
			reqCtx.DownstreamInfo.Session.Spec.ExpiresAt = pbutils.Timestamp(sessExpiresAt)
		}, func(req *http.Request) {
			req.Header.Set("Authorization", "Bearer downstream")
		})
		require.Equal(t, http.StatusOK, code)

		_, hdr, _ := upstream.get()
		require.Equal(t, 1, len(hdr.Values("Authorization")))
		token, ok := strings.CutPrefix(hdr.Get("Authorization"), "Bearer ")
		require.True(t, ok)

		claims := e.verify(t, token)
		assert.Equal(t, float64(sessExpiresAt.Unix()), claims["exp"],
			"the identity assertion must not outlive the Session")
		assert.NotContains(t, claims, "email")
		assert.NotContains(t, claims, "groups")
		assert.Empty(t, hdr.Values("X-Octelium-Jwt-Assertion"))
	})

	t.Run("custom header", func(t *testing.T) {
		upstream := newTstIdentityAssertionUpstream(t)
		code := e.do(t, ctl, upstream, newCfg(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{
			Header:        "X-App-Identity",
			Duration:      &metav1.Duration{Type: &metav1.Duration_Minutes{Minutes: 3}},
			IncludeGroups: true,
		}), func(reqCtx *middlewares.RequestContext) {
			reqCtx.DownstreamInfo.Groups = nil
		}, func(req *http.Request) {
			req.Header.Set("Authorization", "Bearer downstream")
			req.Header.Set("X-App-Identity", "forged")
		})
		require.Equal(t, http.StatusOK, code)

		_, hdr, _ := upstream.get()
		assert.Equal(t, "Bearer downstream", hdr.Get("Authorization"))
		require.Equal(t, 1, len(hdr.Values("X-App-Identity")))
		claims := e.verify(t, hdr.Get("X-App-Identity"))
		assert.Equal(t, float64(180), claims["exp"].(float64)-claims["iat"].(float64))
		assert.Equal(t, []any{}, claims["groups"])
	})

	t.Run("not enabled", func(t *testing.T) {
		for _, cfg := range []*corev1.Service_Spec_Config{
			{},
			newCfg(nil),
			newCfg(&corev1.Service_Spec_Config_HTTP_IdentityAssertion{IsDisabled: true}),
		} {
			for _, c := range []*identityassertion.Controller{ctl, nil} {
				for _, isAnonymous := range []bool{false, true} {
					upstream := newTstIdentityAssertionUpstream(t)
					code := e.do(t, c, upstream, cfg, func(reqCtx *middlewares.RequestContext) {
						reqCtx.Service.Spec.IsAnonymous = isAnonymous
						reqCtx.IsAuthenticated = false
						reqCtx.DownstreamInfo.User = nil
					}, nil)
					require.Equal(t, http.StatusOK, code)
					hits, hdr, _ := upstream.get()
					assert.Equal(t, 1, hits)
					assert.Empty(t, hdr.Values("X-Octelium-Jwt-Assertion"))
				}
			}
		}
	})

	t.Run("fail closed", func(t *testing.T) {
		valid := func() *corev1.Service_Spec_Config_HTTP_IdentityAssertion {
			return &corev1.Service_Spec_Config_HTTP_IdentityAssertion{}
		}

		for _, tc := range []struct {
			name      string
			ctl       *identityassertion.Controller
			ia        *corev1.Service_Spec_Config_HTTP_IdentityAssertion
			setReqCtx func(*middlewares.RequestContext)
		}{
			{name: "nil controller", ia: valid()},
			{name: "no keys", ctl: keylessCtl, ia: valid()},
			{name: "unauthenticated", ctl: ctl, ia: valid(), setReqCtx: func(r *middlewares.RequestContext) {
				r.IsAuthenticated = false
			}},
			{name: "unauthorized", ctl: ctl, ia: valid(), setReqCtx: func(r *middlewares.RequestContext) {
				r.IsAuthorized = false
			}},
			{name: "no user", ctl: ctl, ia: valid(), setReqCtx: func(r *middlewares.RequestContext) {
				r.DownstreamInfo.User = nil
			}},
			{name: "no session", ctl: ctl, ia: valid(), setReqCtx: func(r *middlewares.RequestContext) {
				r.DownstreamInfo.Session = nil
			}},
			{name: "session of another user", ctl: ctl, ia: valid(), setReqCtx: func(r *middlewares.RequestContext) {
				r.DownstreamInfo.Session.Status.UserRef.Uid = vutils.UUIDv4()
			}},
			{name: "expired session", ctl: ctl, ia: valid(), setReqCtx: func(r *middlewares.RequestContext) {
				r.DownstreamInfo.Session.Spec.ExpiresAt = pbutils.Timestamp(time.Now().Add(-time.Second))
			}},
			{name: "anonymous service", ctl: ctl, ia: valid(), setReqCtx: func(r *middlewares.RequestContext) {
				r.Service = pbutils.Clone(r.Service).(*corev1.Service)
				r.Service.Spec.IsAnonymous = true
			}},
			{name: "anonymous downstream service", ctl: ctl, ia: valid(), setReqCtx: func(r *middlewares.RequestContext) {
				r.DownstreamInfo.Service = pbutils.Clone(r.DownstreamInfo.Service).(*corev1.Service)
				r.DownstreamInfo.Service.Spec.IsAnonymous = true
			}},
			{name: "unsupported mode", ctl: ctl, ia: valid(), setReqCtx: func(r *middlewares.RequestContext) {
				r.DownstreamInfo.Service = pbutils.Clone(r.DownstreamInfo.Service).(*corev1.Service)
				r.DownstreamInfo.Service.Spec.Mode = corev1.Service_Spec_KUBERNETES
			}},
			{name: "eval error", ctl: ctl, ia: &corev1.Service_Spec_Config_HTTP_IdentityAssertion{
				Claims: []*corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim{
					{
						Name: "missing",
						Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Eval{Eval: `ctx.user.metadata.missing`},
					},
				},
			}},
			{name: "opa error", ctl: ctl, ia: &corev1.Service_Spec_Config_HTTP_IdentityAssertion{
				Claims: []*corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim{
					{
						Name: "invalid",
						Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Opa{Opa: "package octelium.eval\nresult := "},
					},
				},
			}},
			{name: "body omitted", ctl: ctl, ia: &corev1.Service_Spec_Config_HTTP_IdentityAssertion{
				Claims: []*corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim{
					{
						Name: "body",
						Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Eval{Eval: `ctx.request.http.body`},
					},
				},
			}, setReqCtx: func(r *middlewares.RequestContext) {
				r.DownstreamInfo.Request.GetHttp().IsBodyOmitted = true
			}},
			{name: "reserved claim", ctl: ctl, ia: &corev1.Service_Spec_Config_HTTP_IdentityAssertion{
				Claims: []*corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim{
					{
						Name: "sub",
						Type: &corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim_Value{Value: "admin"},
					},
				},
			}},
			{name: "no claim type", ctl: ctl, ia: &corev1.Service_Spec_Config_HTTP_IdentityAssertion{
				Claims: []*corev1.Service_Spec_Config_HTTP_IdentityAssertion_Claim{
					{Name: "empty"},
				},
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				upstream := newTstIdentityAssertionUpstream(t)
				code := e.do(t, tc.ctl, upstream, newCfg(tc.ia), tc.setReqCtx, nil)
				assert.Equal(t, http.StatusBadGateway, code)
				hits, _, _ := upstream.get()
				assert.Equal(t, 0, hits, "the request must never reach the upstream")
			})
		}
	})
}
