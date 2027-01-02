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
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/apivalidation"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

//go:embed web
var fsWeb embed.FS

func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	sess, err := s.getWebSessionFromHTTPRefreshCookie(r)
	if err != nil {
		s.setLogoutCookies(w)
		s.renderIndex(w)
		return
	}

	if !ucorev1.ToSession(sess).ShouldRefresh() {
		zap.L().Debug("No need to re-authenticate Session in handleLogin",
			zap.String("sess", sess.Metadata.Name))

		if referer := r.Header.Get("referer"); referer != "" && !s.isURLSameClusterOrigin(referer) {
			s.redirectToDefaultService(w, r, sess)
			return
		}

		if s.hasPendingAuthenticatorAction(sess) {
			zap.L().Debug("Session has a pending Authenticator action in handleLogin",
				zap.String("sess", sess.Metadata.Name))
			s.redirectToAuthenticatorAction(w, r, sess)
			return
		}

		if vReq := r.URL.Query().Get("octelium_req"); vReq != "" {
			if err := s.savePendingClientAuthFromQuery(ctx, sess, r.URL.Query()); err != nil {
				s.redirectToDefaultService(w, r, sess)
				return
			}

			s.redirectToCallbackSuccess(w, r, "")
			return
		} else if redirect := r.URL.Query().Get("redirect"); redirect != "" {
			if s.isURLSameClusterOrigin(redirect) {
				http.Redirect(w, r, redirect, http.StatusSeeOther)
				return
			}
		}

		s.redirectToDefaultService(w, r, sess)
		return
	}

	zap.L().Debug("Session needs an authentication in handleLogin",
		zap.String("sess", sess.Metadata.Name))

	if sess.Status.InitialAuthentication == nil || sess.Status.InitialAuthentication.Info == nil {
		s.setLogoutCookies(w)
		s.renderIndex(w)
		return
	}

	info := sess.Status.InitialAuthentication.Info

	switch {
	case info.GetAuthenticator() != nil:
		if err := s.savePendingClientAuthFromQuery(ctx, sess, r.URL.Query()); err != nil {
			s.redirectToDefaultService(w, r, sess)
			return
		}

		s.redirectToAuthenticatorAuthenticate(w, r)
		return
	case info.GetIdentityProvider() != nil:
		switch info.GetIdentityProvider().Type {
		case corev1.IdentityProvider_Status_GITHUB,
			corev1.IdentityProvider_Status_OIDC,
			corev1.IdentityProvider_Status_SAML:
		default:
			s.setLogoutCookies(w)
			s.renderIndex(w)
			return
		}

		provider, err := s.getWebProviderFromUID(
			info.GetIdentityProvider().IdentityProviderRef.Uid)
		if err != nil {
			zap.L().
				Debug("Could not get IdentityProvider. Probably removed by Cluster admins. Removing the Session too",
					zap.String("sess", sess.Metadata.Name),
					zap.String("idp", info.GetIdentityProvider().IdentityProviderRef.Name))
			s.octeliumC.CoreC().DeleteSession(ctx, apivalidation.ObjectToRDeleteOptions(sess))
			s.setLogoutCookies(w)
			s.renderIndex(w)
			return
		}

		loginState, err := s.generateLoginState(provider, r.URL.Query().Encode(), w, r)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		http.Redirect(w, r, loginState.Login.LoginURL, http.StatusSeeOther)
	default:
		s.setLogoutCookies(w)
		s.renderIndex(w)
		return
	}
}

func (s *server) isURLSameClusterOrigin(arg string) bool {
	if len(arg) == 0 || len(arg) > 1500 {
		return false
	}

	redirectURL, err := url.Parse(arg)
	if err != nil {
		return false
	}

	if redirectURL.Scheme != "https" {
		return false
	}

	hostname := redirectURL.Hostname()

	switch {
	case strings.HasSuffix(hostname, "."+s.domain):
		return true
	case hostname == s.domain:
		return true
	default:
		return false
	}
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	s.redirectToLogin(w, r)
}

func (s *server) redirectToLogin(w http.ResponseWriter, r *http.Request) {
	murl, _ := url.Parse(fmt.Sprintf("%s/login", s.rootURL))
	murl.RawQuery = r.URL.RawQuery
	http.Redirect(w, r, murl.String(), http.StatusSeeOther)
}

func (s *server) redirectToLoginWithoutStepUp(w http.ResponseWriter, r *http.Request) {
	murl, _ := url.Parse(fmt.Sprintf("%s/login", s.rootURL))
	q := r.URL.Query()
	q.Del("octelium_step_up")
	q.Del("octelium_step_up_user_verification")
	murl.RawQuery = q.Encode()
	http.Redirect(w, r, murl.String(), http.StatusSeeOther)
}

func (s *server) redirectToAuthenticatorAuthenticate(w http.ResponseWriter, r *http.Request) {
	murl, _ := url.Parse(fmt.Sprintf("%s/authenticators/authenticate", s.rootURL))
	murl.RawQuery = r.URL.RawQuery
	http.Redirect(w, r, murl.String(), http.StatusSeeOther)
}

func (s *server) redirectToAuthenticatorRegister(w http.ResponseWriter, r *http.Request) {
	murl, _ := url.Parse(fmt.Sprintf("%s/authenticators/register", s.rootURL))
	murl.RawQuery = r.URL.RawQuery
	http.Redirect(w, r, murl.String(), http.StatusSeeOther)
}

func (s *server) redirectToAuthenticateBeforeRegistration(w http.ResponseWriter, r *http.Request) {
	murl, _ := url.Parse(fmt.Sprintf("%s/authenticators/authenticate", s.rootURL))
	redirectURL, _ := url.Parse(fmt.Sprintf("%s/authenticators/register", s.rootURL))
	if r.URL.Query().Get("octelium_step_up") != "" {
		redirectURL.RawQuery = r.URL.RawQuery
	}
	q := murl.Query()
	q.Set("octelium_step_up", "FIDO,TOTP")
	q.Set("redirect", redirectURL.String())
	murl.RawQuery = q.Encode()
	http.Redirect(w, r, murl.String(), http.StatusSeeOther)
}

func (s *server) redirectToAuthenticatorAction(w http.ResponseWriter, r *http.Request, sess *corev1.Session) {
	switch sess.Status.AuthenticatorAction {
	case corev1.Session_Status_REGISTRATION_REQUIRED:
		s.redirectToAuthenticatorRegister(w, r)
	default:
		s.redirectToAuthenticatorAuthenticate(w, r)
	}
}

func (s *server) redirectToCallbackSuccess(w http.ResponseWriter, r *http.Request, redirectURL string) {
	murl, _ := url.Parse(fmt.Sprintf("%s/callback/success", s.rootURL))
	if redirectURL != "" {
		q := murl.Query()
		q.Set("redirect", redirectURL)
		murl.RawQuery = q.Encode()
	}

	http.Redirect(w, r, murl.String(), http.StatusSeeOther)
}

func (s *server) redirectToClientApproval(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r,
		fmt.Sprintf("%s/callback/success/approval", s.rootURL), http.StatusSeeOther)
}

func (s *server) redirectToDefaultService(w http.ResponseWriter, r *http.Request, sess *corev1.Session) {
	http.Redirect(w, r, s.getDefaultServiceURL(r.Context(), sess), http.StatusSeeOther)
}

func (s *server) getDefaultServiceURL(ctx context.Context, sess *corev1.Session) string {
	svc, err := s.getDefaultService(ctx, sess)
	if err != nil {
		zap.L().Warn("Could not get login default Service",
			zap.String("sess", sess.Metadata.Name), zap.Error(err))
		return s.getPortalURL()
	}

	if svc == nil {
		return s.getPortalURL()
	}

	return fmt.Sprintf("https://%s", vutils.GetServicePublicFQDN(svc, s.domain))
}

func (s *server) getDefaultService(ctx context.Context, sess *corev1.Session) (*corev1.Service, error) {
	rules := s.ccCtl.Get().GetSpec().GetAuthentication().GetLogin().GetDefaultServiceRules()
	if len(rules) == 0 {
		return nil, nil
	}

	usr, err := s.octeliumC.CoreC().GetUser(ctx, apivalidation.ObjectReferenceToRGetOptions(sess.Status.UserRef))
	if err != nil {
		return nil, err
	}

	now := time.Now()
	inputMap := map[string]any{
		"ctx": map[string]any{
			"user":    pbutils.MustConvertToMap(ucorev1.GetEffectiveUser(usr, now)),
			"session": pbutils.MustConvertToMap(ucorev1.GetEffectiveSession(sess, now)),
		},
	}

	for _, rule := range rules {
		isMatched, err := s.celEngine.EvalCondition(ctx, rule.Condition, inputMap)
		if err != nil {
			return nil, errors.Errorf("Could not evaluate login default Service rule: %+v", err)
		}

		if isMatched {
			return apivalidation.GetLoginDefaultService(ctx, s.octeliumC.CoreC(), rule.Name)
		}
	}

	return nil, nil
}

func (s *server) getPortalURL() string {
	return fmt.Sprintf("https://portal.%s", s.domain)
}

func (s *server) handleStatic() http.Handler {
	subFS, err := fs.Sub(fsWeb, "web")
	if err != nil {
		zap.L().Fatal("Could not initialize static file system", zap.Error(err))
	}

	httpFS := http.FS(subFS)

	fileSrv := http.FileServer(httpFS)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setStaticSecurityHeaders(w)
		fileSrv.ServeHTTP(&staticResponseWriter{ResponseWriter: w}, r)
	})
}

func setStaticSecurityHeaders(w http.ResponseWriter) {
	csp := strings.Join([]string{
		"default-src 'none'",
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data:",
		"font-src 'self'",
		"frame-ancestors 'none'",
		"base-uri 'none'",
		"form-action 'none'",
	}, "; ")

	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

type staticResponseWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *staticResponseWriter) WriteHeader(statusCode int) {
	if !w.wroteHeader {
		w.wroteHeader = true

		switch statusCode {
		case http.StatusOK, http.StatusNotModified, http.StatusPartialContent:
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		default:
			w.Header().Set("Cache-Control", "no-store")
		}
	}

	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *staticResponseWriter) Write(arg []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}

	return w.ResponseWriter.Write(arg)
}
