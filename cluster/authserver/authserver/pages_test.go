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
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/opkce"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandleIndex(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, clusterCfg)
	assert.Nil(t, err)

	/*
		adminSrv := admin.NewServer(&admin.Opts{
			OcteliumC:  fakeC.OcteliumC,
			IsEmbedded: true,
		})
	*/

	{
		reqHTTP := httptest.NewRequest("GET", "http://localhost/", nil)
		w := httptest.NewRecorder()
		srv.handleIndex(w, reqHTTP)
		resp := w.Result()
		assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
		assert.Equal(t, fmt.Sprintf("https://%s/login", srv.domain), resp.Header.Get("location"))

	}

	/*
		{
			usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil, corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
			assert.Nil(t, err)

			{
				req := httptest.NewRequest("GET", "http://localhost/", nil)
				w := httptest.NewRecorder()
				req.AddCookie(&http.Cookie{
					Name:  "octelium_rt",
					Value: string(usrT.GetAccessToken().RefreshToken),
					Path:  "/",
				})

				srv.handleIndex(w, req)
				resp := w.Result()
				assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
				assert.Equal(t, fmt.Sprintf("https://portal.%s", srv.domain), resp.Header.Get("location"))
			}


			usrT.Session.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(-24 * time.Hour))
			usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
			assert.Nil(t, err)

			{
				req := httptest.NewRequest("GET", "http://localhost/", nil)
				w := httptest.NewRecorder()
				req.AddCookie(&http.Cookie{
					Name:  "octelium_rt",
					Value: string(usrT.GetAccessToken().RefreshToken),
					Path:  "/",
				})

				srv.handleIndex(w, req)
				resp := w.Result()
				assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
				assert.Equal(t, fmt.Sprintf("https://%s/login", srv.domain), resp.Header.Get("location"))
			}
		}
	*/

	/*
		{
			usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil, corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
			assert.Nil(t, err)

			usrT.Session.Spec.ExpiresAt = pbutils.Timestamp(time.Now().Add(-24 * time.Hour))
			usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
			assert.Nil(t, err)

			{
				req := httptest.NewRequest("GET", "http://localhost/", nil)
				w := httptest.NewRecorder()
				req.AddCookie(&http.Cookie{
					Name:  "octelium_rt",
					Value: string(usrT.GetAccessToken().RefreshToken),
					Path:  "/",
				})

				srv.handleIndex(w, req)
				resp := w.Result()
				assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
				assert.Equal(t, fmt.Sprintf("https://portal.%s", srv.domain), resp.Header.Get("location"))

			}
		}
	*/

}

func TestHandleLogin(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, clusterCfg)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	{
		reqHTTP := httptest.NewRequest("GET", "http://localhost/login", nil)
		w := httptest.NewRecorder()
		srv.handleLogin(w, reqHTTP)
		resp := w.Result()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil, corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
		assert.Nil(t, err)

		usrT.Session.Status.IsBrowser = true
		usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
		assert.Nil(t, err)

		{
			req := httptest.NewRequest("GET", "http://localhost/login", nil)
			w := httptest.NewRecorder()
			req.AddCookie(&http.Cookie{
				Name:  "octelium_rt",
				Value: string(usrT.GetAccessToken().RefreshToken),
				Path:  "/",
			})

			srv.handleLogin(w, req)
			resp := w.Result()
			assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
			assert.Equal(t, srv.getPortalURL(), resp.Header.Get("location"))
		}

		usrT.Session.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(-24 * time.Hour))
		usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
		assert.Nil(t, err)

		{
			req := httptest.NewRequest("GET", "http://localhost/", nil)
			w := httptest.NewRecorder()
			req.AddCookie(&http.Cookie{
				Name:  "octelium_rt",
				Value: string(usrT.GetAccessToken().RefreshToken),
				Path:  "/",
			})

			srv.handleLogin(w, req)
			resp := w.Result()
			assert.Equal(t, http.StatusOK, resp.StatusCode)
		}
	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil, corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
		assert.Nil(t, err)

		usrT.Session.Status.IsBrowser = true
		usrT.Session.Spec.ExpiresAt = pbutils.Timestamp(time.Now().Add(-24 * time.Hour))
		usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
		assert.Nil(t, err)

		{
			req := httptest.NewRequest("GET", "http://localhost/login", nil)
			w := httptest.NewRecorder()
			req.AddCookie(&http.Cookie{
				Name:  "octelium_rt",
				Value: string(usrT.GetAccessToken().RefreshToken),
				Path:  "/",
			})

			srv.handleLogin(w, req)
			resp := w.Result()
			assert.Equal(t, http.StatusOK, resp.StatusCode)

		}
	}

}

func TestLoginDefaultService(t *testing.T) {
	ctx := t.Context()
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	require.Nil(t, srv.ccCtl.Run(ctx))
	usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
	require.Nil(t, err)

	setRules := func(rules ...*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule) {
		t.Helper()
		login := &corev1.ClusterConfig_Spec_Authentication_Login{DefaultServiceRules: rules}
		cc := srv.ccCtl.Get()
		cc.Status = nil
		cc.Spec.Authentication = &corev1.ClusterConfig_Spec_Authentication{
			Login: login,
		}
		_, err := adminSrv.UpdateClusterConfig(ctx, cc)
		require.Nil(t, err)
		require.Eventually(t, func() bool {
			return pbutils.IsEqual(srv.ccCtl.Get().Spec.GetAuthentication().GetLogin(), login)
		}, 5*time.Second, 10*time.Millisecond)
	}

	matchRule := func(match, name string) *corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule {
		return &corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
			Condition: &corev1.Condition{
				Type: &corev1.Condition_Match{
					Match: match,
				},
			},
			Name: name,
		}
	}

	setDefaultService := func(name string) {
		t.Helper()
		setRules(&corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
			Condition: &corev1.Condition{
				Type: &corev1.Condition_MatchAny{
					MatchAny: true,
				},
			},
			Name: name,
		})
	}

	redirect := func(handler http.HandlerFunc, path string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: "octelium_rt", Value: string(usrT.GetAccessToken().RefreshToken)})
		w := httptest.NewRecorder()
		handler(w, req)
		require.Equal(t, http.StatusSeeOther, w.Code)
		return w.Header().Get("Location")
	}

	svc := tests.GenService("default")
	svc.Spec.Mode = corev1.Service_Spec_WEB
	svc.Spec.IsPublic = true
	svc, err = adminSrv.CreateService(ctx, svc)
	require.Nil(t, err)
	name := strings.TrimSuffix(svc.Metadata.Name, ".default")
	setDefaultService(name)
	want := "https://" + name + "." + srv.domain
	assert.Equal(t, want, redirect(srv.handleLogin, "/login"))
	assert.Equal(t, want, redirect(srv.handleAuthSuccess, "/callback/success"))
	assert.Equal(t, want, redirect(srv.handleAuthSuccess, "/callback/success?redirect=https://outside.test"))

	target := "https://app." + srv.domain + "/items/a%2Fb?q=one%2Ftwo"
	query := "?redirect=" + url.QueryEscape(target)
	assert.Equal(t, target, redirect(srv.handleLogin, "/login"+query))
	assert.Equal(t, target, redirect(srv.handleAuthSuccess, "/callback/success"+query))

	for _, state := range []*loginState{nil, {}, {CallbackURL: target}} {
		req := httptest.NewRequest(http.MethodGet, "/callback", nil)
		w := httptest.NewRecorder()
		require.Nil(t, srv.setAuthCallbackResponse(req, w, state, usrT.Session))
		location, err := url.Parse(w.Header().Get("Location"))
		require.Nil(t, err)
		require.Equal(t, "/callback/success", location.Path)
		if state != nil && state.CallbackURL != "" {
			assert.Equal(t, target, location.Query().Get("redirect"))
		} else {
			assert.Equal(t, want, location.Query().Get("redirect"))
		}
	}

	usrT.Session.Status.Authentication.Info = &corev1.Session_Status_Authentication_Info{
		Type: corev1.Session_Status_Authentication_Info_AUTHENTICATOR,
		Details: &corev1.Session_Status_Authentication_Info_Authenticator_{
			Authenticator: &corev1.Session_Status_Authentication_Info_Authenticator{},
		},
	}
	usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
	require.Nil(t, err)
	require.Nil(t, srv.saveAuthenticatorCallbackState(ctx, usrT.Session, &loginState{}))
	callback := redirect(srv.handleAuthSuccess, "/callback/success")
	assert.Equal(t, want, redirect(srv.handleAuthSuccess, callback))

	setRules()
	assert.Equal(t, srv.getPortalURL(), redirect(srv.handleLogin, "/login"))

	ns, err := adminSrv.CreateNamespace(ctx, tests.GenNamespace())
	require.Nil(t, err)
	svc = tests.GenService(ns.Metadata.Name)
	svc.Spec.Mode = corev1.Service_Spec_HTTP
	svc.Spec.IsPublic = true
	svc, err = adminSrv.CreateService(ctx, svc)
	require.Nil(t, err)
	setDefaultService(svc.Metadata.Name)
	other := "https://" + svc.Metadata.Name + "." + srv.domain
	assert.Equal(t, other, redirect(srv.handleLogin, "/login"))

	matchUser := fmt.Sprintf(`ctx.user.metadata.name == "%s"`, usrT.Usr.Metadata.Name)
	matchSession := fmt.Sprintf(`ctx.session.metadata.uid == "%s" && ctx.session.status.isBrowser`,
		usrT.Session.Metadata.Uid)
	noMatch := `ctx.user.metadata.name == "unknown"`
	invalid := `ctx.user.metadata.name`

	for _, tc := range []struct {
		name  string
		rules []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule
		want  string
	}{
		{"user", []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
			matchRule(matchUser, name)}, want},
		{"session", []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
			matchRule(matchSession, name)}, want},
		{"first match", []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
			matchRule(matchUser, svc.Metadata.Name), matchRule(matchSession, name)}, other},
		{"later match", []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
			matchRule(noMatch, svc.Metadata.Name), matchRule(matchSession, name)}, want},
		{"missing field", []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
			matchRule(`ctx.user.spec.unknown == "a"`, svc.Metadata.Name), matchRule(matchUser, name)}, want},
		{"no match", []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
			matchRule(noMatch, name)}, srv.getPortalURL()},
		{"error", []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
			matchRule(invalid, svc.Metadata.Name), matchRule(matchUser, name)}, srv.getPortalURL()},
		{"match before error", []*corev1.ClusterConfig_Spec_Authentication_Login_DefaultServiceRule{
			matchRule(matchUser, name), matchRule(invalid, svc.Metadata.Name)}, want},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setRules(tc.rules...)
			assert.Equal(t, tc.want, redirect(srv.handleLogin, "/login"))
			assert.Equal(t, tc.want, redirect(srv.handleAuthSuccess, "/callback/success"))

			req := httptest.NewRequest(http.MethodGet, "/callback", nil)
			w := httptest.NewRecorder()
			require.Nil(t, srv.setAuthCallbackResponse(req, w, nil, usrT.Session))
			location, err := url.Parse(w.Header().Get("Location"))
			require.Nil(t, err)
			assert.Equal(t, tc.want, location.Query().Get("redirect"))
		})
	}

	setRules(matchRule(matchUser, svc.Metadata.Name), matchRule(matchSession, name))

	svc.Spec.IsPublic = false
	_, err = adminSrv.UpdateService(ctx, svc)
	require.Nil(t, err)
	assert.Equal(t, srv.getPortalURL(), redirect(srv.handleLogin, "/login"))
	_, err = adminSrv.DeleteService(ctx, &metav1.DeleteOptions{Name: svc.Metadata.Name})
	require.Nil(t, err)
	assert.Equal(t, srv.getPortalURL(), redirect(srv.handleAuthSuccess, "/callback/success"))
}

func TestHandleLoginPreservesEscapedRedirectTargets(t *testing.T) {
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { tst.Destroy() })
	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(t.Context())
	require.Nil(t, err)
	srv, err := initServer(t.Context(), tst.C.OcteliumC, clusterCfg)
	require.Nil(t, err)
	adminSrv, err := admin.NewServer(t.Context(), &admin.Opts{OcteliumC: tst.C.OcteliumC, IsEmbedded: true})
	assert.Nil(t, err)
	usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, nil, nil, corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
	require.Nil(t, err)
	usrT.Session.Status.IsBrowser = true
	usrT.Session, err = tst.C.OcteliumC.CoreC().UpdateSession(t.Context(), usrT.Session)
	require.Nil(t, err)
	for _, tc := range []struct {
		path    string
		outside bool
	}{
		{path: "/items/a%2Fb?q=one%2Ftwo"},
		{path: "/items/a%3Fb%23c?q=%26%3D%23"},
		{path: "/items/a%252Fb%253Fc%2523d?q=%2526%253D"},
		{path: "/items/a%2fb%3fc?q=%2f"},
		{path: "/items/%E4%B8%AD?q=a+b&literal=a%2Bb"},
		{path: "/items/item?"},
		{path: "/items/item?z=1&a=2&a=&empty=&flag&value=%26redirect%3Dhttps%3A%2F%2Foutside.test"},
		{path: "/%2F%2Foutside.test/%40name?q=value"},
		{path: "/items/a%2Fb?q=value", outside: true},
	} {
		t.Run(fmt.Sprintf("%s/Outside=%t", tc.path, tc.outside), func(t *testing.T) {
			target := "https://app." + srv.domain + tc.path
			want := target
			if tc.outside {
				target = "https://outside.test" + tc.path
				want = srv.getPortalURL()
			}
			query := url.Values{"redirect": {target}}
			req := httptest.NewRequest(http.MethodGet, "https://"+srv.domain+"/login?"+query.Encode(), nil)
			req.AddCookie(&http.Cookie{Name: "octelium_rt", Value: string(usrT.GetAccessToken().RefreshToken), Path: "/"})
			rw := httptest.NewRecorder()
			srv.handleLogin(rw, req)
			require.Equal(t, http.StatusSeeOther, rw.Code)
			assert.Equal(t, want, rw.Header().Get("Location"))
			location, err := url.Parse(rw.Header().Get("Location"))
			require.Nil(t, err)
			assert.Empty(t, location.Fragment)
			assert.Nil(t, location.User)
			assert.True(t, srv.isURLSameClusterOrigin(location.String()))
		})
	}
}

func TestHandleLoginClientRequest(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, clusterCfg)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	doLogin := func(usrT *tstuser.User, loginReq *authv1.ClientLoginRequest) *http.Response {
		murl := fmt.Sprintf("http://localhost/login?octelium_req=%s",
			encodeLoginReq(t, loginReq))

		req := httptest.NewRequest("GET", murl, nil)
		req.AddCookie(&http.Cookie{
			Name:  "octelium_rt",
			Value: string(usrT.GetAccessToken().RefreshToken),
			Path:  "/",
		})

		w := httptest.NewRecorder()
		srv.handleLogin(w, req)
		return w.Result()
	}

	countCredentials := func() int {
		credList, err := srv.octeliumC.CoreC().ListCredential(ctx, &rmetav1.ListOptions{})
		assert.Nil(t, err)
		return len(credList.Items)
	}

	t.Run("no-silent-token", func(t *testing.T) {
		usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		codeVerifier, err := opkce.NewVerifier()
		assert.Nil(t, err)

		totalCreds := countCredentials()

		resp := doLogin(usrT, &authv1.ClientLoginRequest{
			ApiVersion:     authv1.ClientLoginRequest_V1,
			CallbackPort:   12345,
			CallbackSuffix: "abcdefgh",
			CodeChallenge:  opkce.GetChallenge(codeVerifier),
		})

		assert.Equal(t, http.StatusSeeOther, resp.StatusCode)

		location := resp.Header.Get("Location")
		assert.Equal(t, fmt.Sprintf("%s/callback/success", srv.rootURL), location)
		assert.NotContains(t, location, "octelium_response")
		assert.NotContains(t, location, "localhost:12345")

		assert.Equal(t, totalCreds, countCredentials())

		state, err := srv.loadPendingClientAuth(ctx, usrT.Session)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, "http://localhost:12345/callback/success/abcdefgh", state.CallbackURL)
		assert.Equal(t, opkce.GetChallenge(codeVerifier), state.CodeChallenge)
	})

	t.Run("no-silent-token-legacy-client", func(t *testing.T) {
		usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		totalCreds := countCredentials()

		resp := doLogin(usrT, &authv1.ClientLoginRequest{
			ApiVersion:     authv1.ClientLoginRequest_V1,
			CallbackPort:   12345,
			CallbackSuffix: "abcd",
		})

		assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
		assert.NotContains(t, resp.Header.Get("Location"), "octelium_response")
		assert.Equal(t, totalCreds, countCredentials())

		state, err := srv.loadPendingClientAuth(ctx, usrT.Session)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, "http://localhost:12345/callback/success/abcd", state.CallbackURL)
		assert.Empty(t, state.CodeChallenge)
	})

	t.Run("invalid-request", func(t *testing.T) {
		usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		resp := doLogin(usrT, &authv1.ClientLoginRequest{
			ApiVersion:     authv1.ClientLoginRequest_V1,
			CallbackPort:   80,
			CallbackSuffix: "abcd",
		})

		assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
		assert.Equal(t, srv.getPortalURL(), resp.Header.Get("Location"))

		_, err = srv.loadPendingClientAuth(ctx, usrT.Session)
		assert.NotNil(t, err)
	})

	t.Run("authenticator-action-required", func(t *testing.T) {
		for _, tc := range []struct {
			action       corev1.Session_Status_AuthenticatorAction
			redirectPath string
		}{
			{corev1.Session_Status_AUTHENTICATION_REQUIRED, "/authenticators/authenticate"},
			{corev1.Session_Status_REGISTRATION_REQUIRED, "/authenticators/register"},
		} {
			usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
			assert.Nil(t, err)

			usrT.Session.Status.AuthenticatorAction = tc.action
			usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
			assert.Nil(t, err)

			totalCreds := countCredentials()

			resp := doLogin(usrT, &authv1.ClientLoginRequest{
				ApiVersion:     authv1.ClientLoginRequest_V1,
				CallbackPort:   12345,
				CallbackSuffix: "abcdefgh",
			})

			assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
			assert.Contains(t, resp.Header.Get("Location"), tc.redirectPath)

			_, err = srv.loadPendingClientAuth(ctx, usrT.Session)
			assert.NotNil(t, err)

			assert.Equal(t, totalCreds, countCredentials())

			doReq := func(murl string) *http.Response {
				req := httptest.NewRequest("GET", murl, nil)
				req.AddCookie(&http.Cookie{
					Name:  "octelium_rt",
					Value: string(usrT.GetAccessToken().RefreshToken),
					Path:  "/",
				})
				w := httptest.NewRecorder()
				srv.handleLogin(w, req)
				return w.Result()
			}

			resp = doReq("http://localhost/login")
			assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
			assert.Contains(t, resp.Header.Get("Location"), tc.redirectPath)

			resp = doReq(fmt.Sprintf("http://localhost/login?redirect=https://svc.%s", srv.domain))
			assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
			assert.Contains(t, resp.Header.Get("Location"), tc.redirectPath)
		}
	})

	t.Run("authenticator-action-recommended", func(t *testing.T) {
		for _, action := range []corev1.Session_Status_AuthenticatorAction{
			corev1.Session_Status_AUTHENTICATION_RECOMMENDED,
			corev1.Session_Status_REGISTRATION_RECOMMENDED,
		} {
			usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
			assert.Nil(t, err)

			usrT.Session.Status.AuthenticatorAction = action
			usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
			assert.Nil(t, err)

			resp := doLogin(usrT, &authv1.ClientLoginRequest{
				ApiVersion:     authv1.ClientLoginRequest_V1,
				CallbackPort:   12345,
				CallbackSuffix: "abcdefgh",
			})

			assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
			assert.Equal(t, fmt.Sprintf("%s/callback/success", srv.rootURL), resp.Header.Get("Location"))

			state, err := srv.loadPendingClientAuth(ctx, usrT.Session)
			assert.Nil(t, err, "%+v", err)
			assert.Equal(t, "http://localhost:12345/callback/success/abcdefgh", state.CallbackURL)
		}
	})
}

func TestHandleLoginClientRequestAuthenticatorReauth(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, clusterCfg)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
	assert.Nil(t, err)

	authnInfo := &corev1.Session_Status_Authentication_Info{
		Type: corev1.Session_Status_Authentication_Info_AUTHENTICATOR,
		Details: &corev1.Session_Status_Authentication_Info_Authenticator_{
			Authenticator: &corev1.Session_Status_Authentication_Info_Authenticator{
				Type: corev1.Authenticator_Status_FIDO,
			},
		},
	}

	usrT.Session.Status.InitialAuthentication.Info = authnInfo
	usrT.Session.Status.Authentication.Info = authnInfo
	usrT.Session.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(
		-umetav1.ToDuration(usrT.Session.Status.Authentication.AccessTokenDuration).ToGo()))
	usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
	assert.Nil(t, err)

	assert.True(t, ucorev1.ToSession(usrT.Session).ShouldRefresh())
	assert.True(t, ucorev1.ToSession(usrT.Session).HasValidRefreshToken())

	cookie := &http.Cookie{
		Name:  "octelium_rt",
		Value: string(usrT.GetAccessToken().RefreshToken),
		Path:  "/",
	}

	codeVerifier, err := opkce.NewVerifier()
	assert.Nil(t, err)
	codeChallenge := opkce.GetChallenge(codeVerifier)

	req := httptest.NewRequest("GET",
		fmt.Sprintf("http://localhost/login?octelium_req=%s", encodeLoginReq(t, &authv1.ClientLoginRequest{
			ApiVersion:     authv1.ClientLoginRequest_V1,
			CallbackPort:   12345,
			CallbackSuffix: "abcdefgh",
			CodeChallenge:  codeChallenge,
		})), nil)
	req.AddCookie(cookie)

	w := httptest.NewRecorder()
	srv.handleLogin(w, req)
	resp := w.Result()

	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("Location"), "/authenticators/authenticate")

	state, err := srv.loadPendingClientAuth(ctx, usrT.Session)
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, "http://localhost:12345/callback/success/abcdefgh", state.CallbackURL)
	assert.Equal(t, codeChallenge, state.CodeChallenge)

	usrT.Session.Status.Authentication.SetAt = pbutils.Timestamp(time.Now())
	usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
	assert.Nil(t, err)

	req = httptest.NewRequest("GET", "http://localhost/callback/success", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	srv.handleAuthSuccess(w, req)

	assert.Equal(t, http.StatusSeeOther, w.Result().StatusCode)
	assert.Equal(t, fmt.Sprintf("%s/callback/success/approval", srv.rootURL),
		w.Result().Header.Get("Location"))
}

func TestHandleStatic(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, clusterCfg)
	assert.Nil(t, err)

	hdlr := srv.handleStatic()

	checkSecurityHeaders := func(resp *http.Response) {
		assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
		assert.Equal(t, "no-referrer", resp.Header.Get("Referrer-Policy"))
		assert.True(t, strings.Contains(resp.Header.Get("Content-Security-Policy"),
			"default-src 'none'"))
		assert.True(t, strings.Contains(resp.Header.Get("Content-Security-Policy"),
			"frame-ancestors 'none'"))
	}

	{
		subFS, err := fs.Sub(fsWeb, "web")
		assert.Nil(t, err)

		var filePath string
		assert.Nil(t, fs.WalkDir(subFS, ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if filePath == "" && !d.IsDir() && d.Name() != "index.html" {
				filePath = path
			}
			return nil
		}))
		assert.True(t, filePath != "")

		w := httptest.NewRecorder()
		hdlr.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+filePath, nil))

		resp := w.Result()
		assert.Equal(t, http.StatusOK, resp.StatusCode, "%s", filePath)

		checkSecurityHeaders(resp)
		assert.Equal(t, "public, max-age=31536000, immutable", resp.Header.Get("Cache-Control"))
	}

	{
		w := httptest.NewRecorder()
		hdlr.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
			fmt.Sprintf("/assets/%s.js", utilrand.GetRandomStringCanonical(8)), nil))

		resp := w.Result()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)

		checkSecurityHeaders(resp)
		assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	}
}
