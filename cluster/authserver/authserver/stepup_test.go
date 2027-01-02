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
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/sessionc"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setTstAuthenticatorAction(t *testing.T, srv *server, uid string,
	action corev1.Session_Status_AuthenticatorAction) *corev1.Session {
	ctx := context.Background()
	sess, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
	require.Nil(t, err)
	sess.Status.AuthenticatorAction = action
	sess, err = srv.octeliumC.CoreC().UpdateSession(ctx, sess)
	require.Nil(t, err)
	return sess
}

func TestHandleAuthenticatorAuthenticate(t *testing.T) {
	ctx := context.Background()
	srv, _, adminSrv := newWebAuthnTestEnv(t)

	usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
	require.Nil(t, err)

	defaultURL := srv.getDefaultServiceURL(ctx, usrT.Session)
	registerURL := fmt.Sprintf("%s/authenticators/register", srv.rootURL)

	for _, tc := range []struct {
		name     string
		action   corev1.Session_Status_AuthenticatorAction
		age      time.Duration
		query    string
		location string
	}{
		{"required", corev1.Session_Status_AUTHENTICATION_REQUIRED, 0, "", ""},
		{"required with an old token", corev1.Session_Status_AUTHENTICATION_REQUIRED, 200 * time.Minute, "", ""},
		{"recommended", corev1.Session_Status_AUTHENTICATION_RECOMMENDED, 0, "", ""},
		{"registration required", corev1.Session_Status_REGISTRATION_REQUIRED, 0, "", registerURL},
		{"registration required with a step-up", corev1.Session_Status_REGISTRATION_REQUIRED, 0,
			"?octelium_step_up=FIDO", registerURL + "?octelium_step_up=FIDO"},
		{"unset", corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, 0, "", defaultURL},
		{"unset with an old token", corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, 200 * time.Minute, "", ""},
		{"step-up", corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, 0, "?octelium_step_up=FIDO,TOTP", ""},
		{"empty step-up", corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, 0, "?octelium_step_up=", defaultURL},
		{"step-up with an old token", corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, 200 * time.Minute,
			"?octelium_step_up=FIDO,TOTP", ""},
		{"step-up with an expired token", corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, 5 * time.Hour,
			"?octelium_step_up=FIDO&octelium_step_up_user_verification=true&redirect=https%3A%2F%2Fapp.example.com",
			fmt.Sprintf("%s/login?redirect=https%%3A%%2F%%2Fapp.example.com", srv.rootURL)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, tc.action)
			sess.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(-tc.age))
			_, err := srv.octeliumC.CoreC().UpdateSession(ctx, sess)
			require.Nil(t, err)

			req := httptest.NewRequest("GET", "http://localhost/authenticators/authenticate"+tc.query, nil)
			req.AddCookie(&http.Cookie{
				Name:  "octelium_rt",
				Value: usrT.GetAccessToken().RefreshToken,
				Path:  "/",
			})
			w := httptest.NewRecorder()
			srv.handleAuthenticatorAuthenticate(w, req)

			if tc.location == "" {
				assert.Equal(t, http.StatusOK, w.Code)
			} else {
				assert.Equal(t, http.StatusSeeOther, w.Code)
			}
			assert.Equal(t, tc.location, w.Header().Get("Location"))
		})
	}
}

func newTstTOTPResponse(t *testing.T, secret string) *authv1.ChallengeResponse {
	t.Helper()

	code, err := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	require.Nil(t, err)

	return &authv1.ChallengeResponse{
		Type: &authv1.ChallengeResponse_Totp{
			Totp: &authv1.ChallengeResponse_TOTP{Response: code},
		},
	}
}

func newTstTOTP(t *testing.T, c *tstDeviceSession) (*corev1.Authenticator, string) {
	t.Helper()

	authnT, err := c.srv.doCreateAuthenticator(c.ctx(), &authv1.CreateAuthenticatorRequest{
		Type: authv1.Authenticator_Status_TOTP,
	})
	require.Nil(t, err, "%+v", err)
	authn, err := c.srv.octeliumC.CoreC().GetAuthenticator(t.Context(), &rmetav1.GetOptions{Uid: authnT.Metadata.Uid})
	require.Nil(t, err)

	return authn, registerTstTOTP(t, c, authn)
}

func authenticateTstFIDO(t *testing.T, c *tstDeviceSession, authn *corev1.Authenticator, d *virtualFIDO) error {
	t.Helper()

	resp, err := c.srv.doAuthenticateAuthenticatorBegin(c.ctx(), &authv1.AuthenticateAuthenticatorBeginRequest{
		AuthenticatorRef: umetav1.GetObjectReference(authn),
	})
	if err != nil {
		return err
	}

	tkn, err := c.srv.doAuthenticateWithAuthenticator(c.ctx(), &authv1.AuthenticateWithAuthenticatorRequest{
		AuthenticatorRef:  umetav1.GetObjectReference(authn),
		ChallengeResponse: fidoChallengeResponse(d.assertion(t, resp.ChallengeRequest.GetFido().Request)),
	})
	if err != nil {
		return err
	}
	assert.True(t, pbutils.IsEqual(&authv1.SessionToken{}, tkn))
	c.setTokenFromSession(t)

	return nil
}

func (c *tstDeviceSession) setTokenFromSession(t *testing.T) {
	t.Helper()

	refreshToken, err := c.srv.generateRefreshToken(c.session(t))
	require.Nil(t, err)
	c.tkn = &authv1.SessionToken{RefreshToken: refreshToken}
}

func (c *tstDeviceSession) update(t *testing.T, fn func(sess *corev1.Session)) *corev1.Session {
	t.Helper()

	sess := c.session(t)
	fn(sess)
	ret, err := c.srv.octeliumC.CoreC().UpdateSession(t.Context(), sess)
	require.Nil(t, err)

	return ret
}

func checkTstRotated(t *testing.T, c *tstDeviceSession, before *corev1.Session) {
	t.Helper()

	refreshToken, err := c.srv.generateRefreshToken(before)
	require.Nil(t, err)
	_, err = c.srv.getSessionFromRefreshToken(t.Context(), refreshToken)
	assert.True(t, grpcerr.IsUnauthenticated(err), "%+v", err)

	after, err := c.srv.getSessionFromRefreshToken(t.Context(), c.tkn.RefreshToken)
	require.Nil(t, err, "%+v", err)
	assert.NotEqual(t, before.Status.Authentication.TokenID, after.Status.Authentication.TokenID)
	assert.True(t, hasRecentUserAuthenticator(after))
}

func checkTstNotRenewed(t *testing.T, c *tstDeviceSession, before *corev1.Session, authn *corev1.Authenticator) {
	t.Helper()

	checkTstRotated(t, c, before)

	after := c.session(t)
	last := after.Status.LastAuthentications[0]
	assert.Equal(t, corev1.Session_Status_Authentication_Info_AUTHENTICATOR, last.Info.Type)
	assert.Equal(t, authn.Metadata.Uid, last.Info.GetAuthenticator().AuthenticatorRef.Uid)
	assert.Equal(t, authn.Status.Type, last.Info.GetAuthenticator().Type)
	assert.True(t, last.SetAt.AsTime().After(time.Now().Add(-time.Minute)))
	assert.Empty(t, last.TokenID)
	assert.Equal(t, before.Status.TotalAuthentications+1, after.Status.TotalAuthentications)

	expected := pbutils.Clone(before.Status).(*corev1.Session_Status)
	expected.Authentication.TokenID = after.Status.Authentication.TokenID
	expected.LastAuthentications = after.Status.LastAuthentications
	expected.TotalAuthentications = after.Status.TotalAuthentications
	assert.True(t, pbutils.IsEqual(expected, after.Status))
}

func checkTstAvailable(t *testing.T, c *tstDeviceSession, mainAuthn *corev1.Authenticator, authns ...*corev1.Authenticator) {
	t.Helper()

	getUIDs := func(items []*authv1.Authenticator) []string {
		var ret []string
		for _, itm := range items {
			ret = append(ret, itm.Metadata.Uid)
		}
		return ret
	}

	resp, err := c.srv.doGetAvailableAuthenticator(c.ctx(), &authv1.GetAvailableAuthenticatorRequest{})
	require.Nil(t, err, "%+v", err)
	assert.Equal(t, mainAuthn.GetMetadata().GetUid(), resp.MainAuthenticator.GetMetadata().GetUid())

	var expected []string
	for _, authn := range authns {
		expected = append(expected, authn.Metadata.Uid)
	}
	assert.ElementsMatch(t, expected, getUIDs(resp.AvailableAuthenticators))
}

func TestStepUpFIDO(t *testing.T) {
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
	require.Nil(t, err)

	authn := createFIDOAuthenticator(t, srv, usrT)
	d := newPasskeyFIDO(srv.domain, usrT.Usr)
	require.Nil(t, registerFIDO(t, srv, usrT, authn, d))
	setTstLastAuthenticator(t, srv, usrT.Session.Metadata.Uid, corev1.Authenticator_Status_FIDO, 0)
	other := createFIDOAuthenticator(t, srv, usrT)
	otherD := newVirtualFIDO(srv.domain, usrT.Usr, virtualwebauthn.AuthenticatorOptions{UserNotVerified: true})
	require.Nil(t, registerFIDO(t, srv, usrT, other, otherD))

	c := newTstDeviceSession(t, srv, usrT, &sessionc.CreateSessionOpts{
		SessType:  corev1.Session_Status_CLIENTLESS,
		IsBrowser: true,
	})
	before := c.update(t, func(sess *corev1.Session) {
		sess.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(-time.Hour))
		sess.Status.Authentication.Info = &corev1.Session_Status_Authentication_Info{
			Type: corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER,
			Aal:  corev1.Session_Status_Authentication_Info_AAL3,
		}
	})
	checkTstAvailable(t, c, nil, authn, other)

	require.Nil(t, authenticateTstFIDO(t, c, authn, d))
	checkTstRotated(t, c, before)

	after := c.session(t)
	info := after.Status.Authentication.Info
	assert.True(t, after.Status.Authentication.SetAt.AsTime().After(time.Now().Add(-time.Minute)))
	assert.Equal(t, corev1.Session_Status_Authentication_Info_AUTHENTICATOR, info.Type)
	assert.Equal(t, corev1.Session_Status_Authentication_Info_AAL3, info.Aal)
	assert.Equal(t, corev1.Session_Status_Authentication_Info_Authenticator_DEFAULT, info.GetAuthenticator().Mode)
	assert.True(t, info.GetAuthenticator().Info.GetFido().UserVerified)
	assert.True(t, pbutils.IsEqual(before.Status.Authentication, after.Status.LastAuthentications[0]))
	assert.Equal(t, authn.Metadata.Uid, after.Status.RequiredAuthenticatorRef.Uid)
	checkTstAvailable(t, c, authn, authn, other)

	before = c.update(t, func(sess *corev1.Session) {
		sess.Status.AuthenticatorAction = corev1.Session_Status_AUTHENTICATION_REQUIRED
	})
	require.Nil(t, authenticateTstFIDO(t, c, other, otherD))
	checkTstNotRenewed(t, c, before, other)
	fido := c.session(t).Status.LastAuthentications[0].Info.GetAuthenticator().Info.GetFido()
	assert.True(t, fido.UserPresent)
	assert.False(t, fido.UserVerified)

	before = c.session(t)
	require.Nil(t, authenticateTstFIDO(t, c, authn, d))
	checkTstRotated(t, c, before)
	assert.Equal(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, c.session(t).Status.AuthenticatorAction)
	assert.Equal(t, corev1.Session_Status_Authentication_Info_AAL3, c.session(t).Status.Authentication.Info.Aal)
}

func TestStepUpTOTP(t *testing.T) {
	srv, _, adminSrv := newWebAuthnTestEnv(t)

	newClient := func(t *testing.T) (*tstDeviceSession, *corev1.Authenticator, string, *corev1.Authenticator) {
		usrT := newTstHumanClient(t, srv, adminSrv)
		c := newTstDeviceSession(t, srv, usrT, nil)
		authn, secret := newTstTOTP(t, c)
		c.registerDevice(t, newTstDeviceInfo())

		return c, authn, secret,
			createTstDeviceAuthenticator(t, srv, usrT, corev1.Authenticator_Status_TPM, c.session(t).Status.DeviceRef, nil)
	}

	for _, tc := range []struct {
		name             string
		age              time.Duration
		isRequired       bool
		expiresIn        time.Duration
		refreshExpiresIn time.Duration
	}{
		{"required TPM", time.Hour, true, 3 * time.Hour, 20 * time.Hour},
		{"Device TPM", time.Hour, false, 3 * time.Hour, 20 * time.Hour},
		{"last quarter", 230 * time.Minute, true, 10 * time.Minute, 1030 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, authn, secret, tpm := newClient(t)
			before := c.update(t, func(sess *corev1.Session) {
				sess.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(-tc.age))
				if tc.isRequired {
					sess.Status.RequiredAuthenticatorRef = umetav1.GetObjectReference(tpm)
				}
			})
			c.setTokenFromSession(t)
			checkTstAvailable(t, c, tpm, tpm, authn)

			err := authenticateTstTOTP(t, c, authn, "JBSWY3DPEHPK3PXP")
			assert.True(t, grpcerr.IsPermissionDenied(err), "%+v", err)
			assert.True(t, pbutils.IsEqual(before.Status, c.session(t).Status))

			require.Nil(t, authenticateTstTOTP(t, c, authn, secret))
			checkTstNotRenewed(t, c, before, authn)
			assert.NotEmpty(t, c.tkn.AccessToken)
			assert.InDelta(t, tc.expiresIn.Seconds(), c.tkn.ExpiresIn, 10)
			assert.InDelta(t, tc.refreshExpiresIn.Seconds(), c.tkn.RefreshTokenExpiresIn, 10)
			assert.Nil(t, srv.checkAuthenticatorRegistration(t.Context(), c.session(t), corev1.Authenticator_Status_TOTP))
		})
	}

	t.Run("expired access token", func(t *testing.T) {
		c, authn, secret, tpm := newClient(t)
		_, err := srv.doAuthenticateAuthenticatorBegin(c.ctx(), &authv1.AuthenticateAuthenticatorBeginRequest{
			AuthenticatorRef: umetav1.GetObjectReference(authn),
		})
		require.Nil(t, err, "%+v", err)

		before := c.update(t, func(sess *corev1.Session) {
			sess.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(-5 * time.Hour))
		})
		c.setTokenFromSession(t)
		checkTstAvailable(t, c, tpm, tpm)

		_, err = srv.doAuthenticateWithAuthenticator(c.ctx(), &authv1.AuthenticateWithAuthenticatorRequest{
			AuthenticatorRef:  umetav1.GetObjectReference(authn),
			ChallengeResponse: newTstTOTPResponse(t, secret),
		})
		assert.True(t, grpcerr.IsPermissionDenied(err), "%+v", err)
		_, err = srv.doAuthenticateAuthenticatorBegin(c.ctx(), &authv1.AuthenticateAuthenticatorBeginRequest{
			AuthenticatorRef: umetav1.GetObjectReference(authn),
		})
		assert.True(t, grpcerr.IsPermissionDenied(err), "%+v", err)
		assert.True(t, pbutils.IsEqual(before.Status, c.session(t).Status))
	})

	t.Run("no main Authenticator", func(t *testing.T) {
		usrT := newTstHumanClient(t, srv, adminSrv)
		c := newTstDeviceSession(t, srv, usrT, nil)
		authn, secret := newTstTOTP(t, c)
		before := c.update(t, func(sess *corev1.Session) {
			sess.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(-time.Hour))
		})
		checkTstAvailable(t, c, nil, authn)

		require.Nil(t, authenticateTstTOTP(t, c, authn, secret))
		checkTstRotated(t, c, before)
		assert.Equal(t, authn.Metadata.Uid,
			c.session(t).Status.Authentication.Info.GetAuthenticator().AuthenticatorRef.Uid)
		assert.EqualValues(t, 4*3600, c.tkn.ExpiresIn)
		assert.EqualValues(t, 21*3600, c.tkn.RefreshTokenExpiresIn)
		assert.Nil(t, c.session(t).Status.RequiredAuthenticatorRef)
	})

	t.Run("available Authenticators", func(t *testing.T) {
		c, authn, _, tpm := newClient(t)
		usrT := &tstuser.User{Usr: &corev1.User{Metadata: &metav1.Metadata{
			Uid: authn.Status.UserRef.Uid, Name: authn.Status.UserRef.Name,
		}}}
		createTstDeviceAuthenticator(t, srv, usrT, corev1.Authenticator_Status_FIDO, nil, nil)
		createTstDeviceAuthenticator(t, srv, usrT, corev1.Authenticator_Status_TPM, nil, nil)
		createTstDeviceAuthenticator(t, srv, usrT, corev1.Authenticator_Status_TOTP, nil, func(authn *corev1.Authenticator) {
			authn.Spec.State = corev1.Authenticator_Spec_REJECTED
		})
		createTstDeviceAuthenticator(t, srv, usrT, corev1.Authenticator_Status_TOTP, nil, func(authn *corev1.Authenticator) {
			authn.Status.IsRegistered = false
		})
		checkTstAvailable(t, c, tpm, tpm, authn)
	})
}

func TestStepUpSuccess(t *testing.T) {
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
	require.Nil(t, err)

	authn := createFIDOAuthenticator(t, srv, usrT)
	d := newPasskeyFIDO(srv.domain, usrT.Usr)
	require.Nil(t, registerFIDO(t, srv, usrT, authn, d))
	setTstLastAuthenticator(t, srv, usrT.Session.Metadata.Uid, corev1.Authenticator_Status_FIDO, 0)
	other := createFIDOAuthenticator(t, srv, usrT)
	otherD := newPasskeyFIDO(srv.domain, usrT.Usr)
	require.Nil(t, registerFIDO(t, srv, usrT, other, otherD))

	redirect := fmt.Sprintf("https://app.%s/items?a=b", srv.domain)
	callback := fmt.Sprintf("https://callback.%s", srv.domain)

	do := func(t *testing.T, c *tstDeviceSession, fn http.HandlerFunc, arg string) string {
		t.Helper()

		req := httptest.NewRequest("GET", arg, nil)
		req.AddCookie(&http.Cookie{Name: "octelium_rt", Value: c.tkn.RefreshToken})
		w := httptest.NewRecorder()
		fn(w, req)
		assert.Equal(t, http.StatusSeeOther, w.Code)
		return w.Header().Get("Location")
	}

	newPasskeySession := func(t *testing.T, age time.Duration) *tstDeviceSession {
		c := newTstDeviceSession(t, srv, usrT, &sessionc.CreateSessionOpts{
			SessType:  corev1.Session_Status_CLIENTLESS,
			IsBrowser: true,
			AuthenticationInfo: &corev1.Session_Status_Authentication_Info{
				Type: corev1.Session_Status_Authentication_Info_AUTHENTICATOR,
				Details: &corev1.Session_Status_Authentication_Info_Authenticator_{
					Authenticator: &corev1.Session_Status_Authentication_Info_Authenticator{
						AuthenticatorRef: umetav1.GetObjectReference(authn),
						Type:             corev1.Authenticator_Status_FIDO,
						Mode:             corev1.Session_Status_Authentication_Info_Authenticator_PASSKEY,
					},
				},
			},
			RequiredAuthenticatorRef: umetav1.GetObjectReference(authn),
		})
		c.update(t, func(sess *corev1.Session) {
			sess.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(-age))
		})
		c.setTokenFromSession(t)
		return c
	}

	successURL := fmt.Sprintf("%s/callback/success?%s", srv.rootURL, url.Values{
		"octelium_step_up":                   {"FIDO,TOTP"},
		"octelium_step_up_user_verification": {"true"},
		"redirect":                           {redirect},
	}.Encode())
	loginURL := fmt.Sprintf("%s/login?redirect=%s", srv.rootURL, url.QueryEscape(redirect))

	for _, tc := range []struct {
		name     string
		age      time.Duration
		authn    *corev1.Authenticator
		d        *virtualFIDO
		location string
	}{
		{"main", time.Hour, authn, d, redirect},
		{"main in the last quarter", 200 * time.Minute, authn, d, redirect},
		{"other", time.Hour, other, otherD, redirect},
		{"other in the last quarter", 200 * time.Minute, other, otherD, loginURL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newPasskeySession(t, tc.age)
			require.Nil(t, authenticateTstFIDO(t, c, tc.authn, tc.d))
			location := do(t, c, srv.handleAuthSuccess, successURL)
			assert.Equal(t, tc.location, location)
			if location != loginURL {
				return
			}

			assert.Equal(t, fmt.Sprintf("%s/authenticators/authenticate?redirect=%s", srv.rootURL, url.QueryEscape(redirect)),
				do(t, c, srv.handleLogin, location))
			require.Nil(t, authenticateTstFIDO(t, c, authn, d))
			assert.Equal(t, redirect, do(t, c, srv.handleAuthSuccess,
				fmt.Sprintf("%s/callback/success?redirect=%s", srv.rootURL, url.QueryEscape(redirect))))
			assert.True(t, slices.ContainsFunc(c.session(t).Status.LastAuthentications,
				func(itm *corev1.Session_Status_Authentication) bool {
					return itm.Info.GetAuthenticator().GetAuthenticatorRef().GetUid() == other.Metadata.Uid
				}))
		})
	}

	t.Run("login state", func(t *testing.T) {
		c := newPasskeySession(t, 0)
		require.Nil(t, srv.saveAuthenticatorCallbackState(t.Context(), c.session(t), &loginState{CallbackURL: callback}))
		assert.Equal(t, redirect, do(t, c, srv.handleAuthSuccess, successURL))
		assert.Equal(t, fmt.Sprintf("%s/callback/success?redirect=%s", srv.rootURL, url.QueryEscape(callback)),
			do(t, c, srv.handleAuthSuccess, fmt.Sprintf("%s/callback/success", srv.rootURL)))
	})
}

func setTstLastAuthenticator(t *testing.T, srv *server, uid string,
	typ corev1.Authenticator_Status_Type, age time.Duration) {
	t.Helper()

	ctx := context.Background()
	sess, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
	require.Nil(t, err)

	sess.Status.LastAuthentications = []*corev1.Session_Status_Authentication{
		{
			SetAt: pbutils.Timestamp(time.Now().Add(-age)),
			Info: &corev1.Session_Status_Authentication_Info{
				Type: corev1.Session_Status_Authentication_Info_AUTHENTICATOR,
				Details: &corev1.Session_Status_Authentication_Info_Authenticator_{
					Authenticator: &corev1.Session_Status_Authentication_Info_Authenticator{
						Type: typ,
					},
				},
			},
		},
	}

	_, err = srv.octeliumC.CoreC().UpdateSession(ctx, sess)
	require.Nil(t, err)
}

func TestAuthenticatorChange(t *testing.T) {
	ctx := context.Background()
	srv, _, adminSrv := newWebAuthnTestEnv(t)

	create := func(c *tstDeviceSession, typ authv1.Authenticator_Status_Type) error {
		_, err := srv.doCreateAuthenticator(c.ctx(), &authv1.CreateAuthenticatorRequest{Type: typ})
		return err
	}
	begin := func(c *tstDeviceSession, authn *corev1.Authenticator) error {
		_, err := srv.doRegisterAuthenticatorBegin(c.ctx(), &authv1.RegisterAuthenticatorBeginRequest{
			AuthenticatorRef: umetav1.GetObjectReference(authn),
		})
		return err
	}
	del := func(c *tstDeviceSession, authn *corev1.Authenticator) error {
		_, err := srv.doDeleteAuthenticator(c.ctx(), &metav1.DeleteOptions{Uid: authn.Metadata.Uid})
		return err
	}
	setUnregistered := func(authn *corev1.Authenticator) {
		authn.Status.IsRegistered = false
	}
	newBrowser := func(t *testing.T, usrT *tstuser.User) *tstDeviceSession {
		return newTstDeviceSession(t, srv, usrT, &sessionc.CreateSessionOpts{
			SessType:  corev1.Session_Status_CLIENTLESS,
			IsBrowser: true,
		})
	}
	checkDenied := func(t *testing.T, err error) {
		t.Helper()
		assert.True(t, grpcerr.IsPermissionDenied(err), "%+v", err)
		assert.Contains(t, fmt.Sprintf("%v", err), "Authenticate with one of your FIDO or TOTP Authenticators first")
	}

	fidoType := corev1.Authenticator_Status_FIDO
	totpType := corev1.Authenticator_Status_TOTP
	tpmType := corev1.Authenticator_Status_TPM

	for _, tc := range []struct {
		name    string
		newSess func(t *testing.T, usrT *tstuser.User) *tstDeviceSession
	}{
		{"browser", newBrowser},
		{"client", func(t *testing.T, usrT *tstuser.User) *tstDeviceSession {
			return newTstDeviceSession(t, srv, usrT, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			usrT := newTstHumanClient(t, srv, adminSrv)
			c := tc.newSess(t, usrT)
			key := createTstDeviceAuthenticator(t, srv, usrT, fidoType, nil, nil)
			pending := createTstDeviceAuthenticator(t, srv, usrT, totpType, nil, setUnregistered)

			checkUnproved := func(t *testing.T) {
				t.Helper()
				checkDenied(t, create(c, authv1.Authenticator_Status_TOTP))
				checkDenied(t, begin(c, pending))
				checkDenied(t, del(c, key))
			}

			checkUnproved(t)
			setTstLastAuthenticator(t, srv, c.uid, tpmType, 0)
			checkUnproved(t)
			setTstLastAuthenticator(t, srv, c.uid, totpType, maxAuthenticatorChangeAge+time.Minute)
			checkUnproved(t)

			setTstLastAuthenticator(t, srv, c.uid, fidoType, maxAuthenticatorChangeAge-time.Minute)
			assert.Nil(t, create(c, authv1.Authenticator_Status_TOTP))
			assert.Nil(t, begin(c, pending))
			assert.Nil(t, del(c, key))

			other := tc.newSess(t, usrT)
			assert.Nil(t, create(other, authv1.Authenticator_Status_TOTP))
			assert.Nil(t, begin(other, pending))
			assert.Nil(t, del(other, pending))
		})
	}

	t.Run("browser FIDO", func(t *testing.T) {
		usrT := newTstHumanClient(t, srv, adminSrv)
		createTstDeviceAuthenticator(t, srv, usrT, totpType, nil, nil)
		c := newBrowser(t, usrT)
		checkDenied(t, create(c, authv1.Authenticator_Status_FIDO))
		setTstLastAuthenticator(t, srv, c.uid, totpType, 0)
		assert.Nil(t, create(c, authv1.Authenticator_Status_FIDO))
	})

	t.Run("unusable Authenticators", func(t *testing.T) {
		usrT := newTstHumanClient(t, srv, adminSrv)
		createTstDeviceAuthenticator(t, srv, usrT, tpmType, nil, nil)
		createTstDeviceAuthenticator(t, srv, usrT, totpType, nil, setUnregistered)
		for _, state := range []corev1.Authenticator_Spec_State{
			corev1.Authenticator_Spec_PENDING, corev1.Authenticator_Spec_REJECTED,
		} {
			createTstDeviceAuthenticator(t, srv, usrT, fidoType, nil, func(authn *corev1.Authenticator) {
				authn.Spec.State = state
			})
		}

		assert.Nil(t, create(newBrowser(t, usrT), authv1.Authenticator_Status_FIDO))
	})

	t.Run("TPM", func(t *testing.T) {
		usrT := newTstHumanClient(t, srv, adminSrv)
		createTstDeviceAuthenticator(t, srv, usrT, fidoType, nil, nil)
		c := newTstDeviceSession(t, srv, usrT, nil)
		c.registerDevice(t, newTstDeviceInfo())

		authnT, err := srv.doCreateAuthenticator(c.ctx(), &authv1.CreateAuthenticatorRequest{
			Type: authv1.Authenticator_Status_TPM,
		})
		require.Nil(t, err, "%+v", err)
		authn, err := srv.octeliumC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{Uid: authnT.Metadata.Uid})
		require.Nil(t, err)
		tk := newTstVirtualTPM(t)
		tk.register(t, c, authn)
		assert.Nil(t, tk.authenticate(t, c, authn))

		checkDenied(t, create(c, authv1.Authenticator_Status_TOTP))
		assert.True(t, grpcerr.IsFailedPrecondition(del(c, authn)))
	})

	t.Run("client TOTP", func(t *testing.T) {
		usrT := newTstHumanClient(t, srv, adminSrv)
		c := newTstDeviceSession(t, srv, usrT, nil)
		authnT, err := srv.doCreateAuthenticator(c.ctx(), &authv1.CreateAuthenticatorRequest{
			Type: authv1.Authenticator_Status_TOTP,
		})
		require.Nil(t, err, "%+v", err)
		authn, err := srv.octeliumC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{Uid: authnT.Metadata.Uid})
		require.Nil(t, err)
		secret := registerTstTOTP(t, c, authn)

		checkDenied(t, create(c, authv1.Authenticator_Status_TOTP))
		checkDenied(t, del(c, authn))
		assert.Nil(t, authenticateTstTOTP(t, c, authn, secret))
		assert.Nil(t, create(c, authv1.Authenticator_Status_TOTP))
		assert.Nil(t, del(c, authn))
	})
}

func TestHandleAuthenticatorRegister(t *testing.T) {
	srv, _, adminSrv := newWebAuthnTestEnv(t)

	usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
	require.Nil(t, err)

	query := "?redirect=https%3A%2F%2Fapp.example.com"
	authenticateURL := fmt.Sprintf("%s/authenticators/authenticate", srv.rootURL)
	stepUpURL := fmt.Sprintf("%s?octelium_step_up=FIDO%%2CTOTP&redirect=%s",
		authenticateURL, url.QueryEscape(srv.rootURL+"/authenticators/register"))

	unset := corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET
	required := corev1.Session_Status_REGISTRATION_REQUIRED
	recommended := corev1.Session_Status_REGISTRATION_RECOMMENDED

	do := func(t *testing.T, fn http.HandlerFunc, location string) {
		t.Helper()

		req := httptest.NewRequest("GET", "http://localhost/authenticators"+query, nil)
		req.AddCookie(&http.Cookie{
			Name:  "octelium_rt",
			Value: usrT.GetAccessToken().RefreshToken,
			Path:  "/",
		})
		w := httptest.NewRecorder()
		fn(w, req)

		if location == "" {
			assert.Equal(t, http.StatusOK, w.Code)
		} else {
			assert.Equal(t, http.StatusSeeOther, w.Code)
		}
		assert.Equal(t, location, w.Header().Get("Location"))
	}

	for _, action := range []corev1.Session_Status_AuthenticatorAction{unset, recommended, required} {
		setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, action)
		do(t, srv.handleAuthenticatorRegister, "")
	}
	do(t, srv.handleAuthenticatorAuthenticate, srv.rootURL+"/authenticators/register"+query)

	createTstDeviceAuthenticator(t, srv, usrT, corev1.Authenticator_Status_TOTP, nil, nil)

	for _, tc := range []struct {
		action   corev1.Session_Status_AuthenticatorAction
		location string
	}{
		{unset, stepUpURL},
		{recommended, stepUpURL},
		{required, authenticateURL + query},
		{corev1.Session_Status_AUTHENTICATION_REQUIRED, authenticateURL + query},
	} {
		setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, tc.action)
		do(t, srv.handleAuthenticatorRegister, tc.location)
	}

	query = "?octelium_step_up=FIDO&redirect=https%3A%2F%2Fapp.example.com"
	setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, unset)
	do(t, srv.handleAuthenticatorRegister, fmt.Sprintf("%s?octelium_step_up=FIDO%%2CTOTP&redirect=%s",
		authenticateURL, url.QueryEscape(srv.rootURL+"/authenticators/register"+query)))

	setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, required)
	do(t, srv.handleAuthenticatorAuthenticate, "")

	setTstLastAuthenticator(t, srv, usrT.Session.Metadata.Uid, corev1.Authenticator_Status_TOTP, 0)
	for _, action := range []corev1.Session_Status_AuthenticatorAction{unset, recommended, required} {
		setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, action)
		do(t, srv.handleAuthenticatorRegister, "")
	}

	assert.True(t, srv.isURLSameClusterOrigin(srv.rootURL+"/authenticators/register"))
}
