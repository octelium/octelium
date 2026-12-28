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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/go-webauthn/webauthn/protocol"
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

	defaultURL := srv.getDefaultServiceURL(ctx)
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

func beginTstStepUp(c *tstDeviceSession, authn *corev1.Authenticator,
	requireUserVerification bool) (*authv1.AuthenticateAuthenticatorBeginResponse, error) {
	return c.srv.doAuthenticateAuthenticatorBegin(c.ctx(), &authv1.AuthenticateAuthenticatorBeginRequest{
		AuthenticatorRef:        umetav1.GetObjectReference(authn),
		IsStepUp:                true,
		RequireUserVerification: requireUserVerification,
	})
}

func finishTstStepUp(c *tstDeviceSession, authn *corev1.Authenticator,
	resp *authv1.ChallengeResponse) (*authv1.SessionToken, error) {
	return c.srv.doAuthenticateWithAuthenticator(c.ctx(), &authv1.AuthenticateWithAuthenticatorRequest{
		AuthenticatorRef:  umetav1.GetObjectReference(authn),
		ChallengeResponse: resp,
	})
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

func checkTstStepUp(t *testing.T, before, after *corev1.Session, authn *corev1.Authenticator) {
	t.Helper()

	require.NotEmpty(t, after.Status.LastAuthentications)
	last := after.Status.LastAuthentications[0]
	info := last.Info.GetAuthenticator()

	assert.Equal(t, corev1.Session_Status_Authentication_Info_AUTHENTICATOR, last.Info.Type)
	assert.Equal(t, corev1.Session_Status_Authentication_Info_Authenticator_STEP_UP, info.Mode)
	assert.Equal(t, authn.Metadata.Uid, info.AuthenticatorRef.Uid)
	assert.Equal(t, authn.Status.Type, info.Type)
	assert.True(t, last.SetAt.AsTime().After(time.Now().Add(-time.Minute)))
	assert.Empty(t, last.TokenID)
	assert.Equal(t, before.Status.TotalAuthentications+1, after.Status.TotalAuthentications)

	expected := pbutils.Clone(before.Status).(*corev1.Session_Status)
	expected.LastAuthentications = after.Status.LastAuthentications
	expected.TotalAuthentications = after.Status.TotalAuthentications
	assert.True(t, pbutils.IsEqual(expected, after.Status))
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

	stepUp := func(authn *corev1.Authenticator, d *virtualFIDO, requireUserVerification bool) (*authv1.SessionToken, error) {
		resp, err := beginTstStepUp(c, authn, requireUserVerification)
		if err != nil {
			return nil, err
		}
		return finishTstStepUp(c, authn, fidoChallengeResponse(d.assertion(t, resp.ChallengeRequest.GetFido().Request)))
	}

	before := c.session(t)
	before.Status.Authentication.Info = &corev1.Session_Status_Authentication_Info{
		Type: corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER,
		Aal:  corev1.Session_Status_Authentication_Info_AAL2,
	}
	before.Status.RequiredAuthenticatorRef = umetav1.GetObjectReference(authn)
	before.Status.AuthenticatorAction = corev1.Session_Status_AUTHENTICATION_REQUIRED
	before, err = srv.octeliumC.CoreC().UpdateSession(t.Context(), before)
	require.Nil(t, err)

	for _, tc := range []struct {
		name                    string
		authn                   *corev1.Authenticator
		d                       *virtualFIDO
		requireUserVerification bool
		isUserVerified          bool
	}{
		{"required", authn, d, false, true},
		{"required with user verification", authn, d, true, true},
		{"other", other, otherD, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tkn, err := stepUp(tc.authn, tc.d, tc.requireUserVerification)
			require.Nil(t, err, "%+v", err)
			assert.True(t, pbutils.IsEqual(&authv1.SessionToken{}, tkn))

			after := c.session(t)
			checkTstStepUp(t, before, after, tc.authn)
			fido := after.Status.LastAuthentications[0].Info.GetAuthenticator().Info.GetFido()
			assert.True(t, fido.UserPresent)
			assert.Equal(t, tc.isUserVerified, fido.UserVerified)
			before = after
		})
	}

	t.Run("no user verification", func(t *testing.T) {
		_, err := stepUp(other, otherD, true)
		assert.True(t, grpcerr.IsPermissionDenied(err), "%+v", err)
		assert.True(t, pbutils.IsEqual(before.Status, c.session(t).Status))
	})

	t.Run("user verification request", func(t *testing.T) {
		for _, tc := range []struct {
			requireUserVerification bool
			expected                protocol.UserVerificationRequirement
		}{
			{false, protocol.VerificationPreferred},
			{true, protocol.VerificationRequired},
		} {
			resp, err := beginTstStepUp(c, authn, tc.requireUserVerification)
			require.Nil(t, err)
			opts := &protocol.PublicKeyCredentialRequestOptions{}
			require.Nil(t, json.Unmarshal([]byte(resp.ChallengeRequest.GetFido().Request), opts))
			assert.Equal(t, tc.expected, opts.UserVerification)
		}
	})

	t.Run("not a step-up", func(t *testing.T) {
		_, err := srv.doAuthenticateAuthenticatorBegin(c.ctx(), &authv1.AuthenticateAuthenticatorBeginRequest{
			AuthenticatorRef: umetav1.GetObjectReference(other),
		})
		assert.True(t, grpcerr.IsPermissionDenied(err), "%+v", err)
	})
}

func TestStepUpTOTP(t *testing.T) {
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	usrT := newTstHumanClient(t, srv, adminSrv)
	c := newTstDeviceSession(t, srv, usrT, nil)

	authnT, err := srv.doCreateAuthenticator(c.ctx(), &authv1.CreateAuthenticatorRequest{
		Type: authv1.Authenticator_Status_TOTP,
	})
	require.Nil(t, err)
	authn, err := srv.octeliumC.CoreC().GetAuthenticator(t.Context(), &rmetav1.GetOptions{Uid: authnT.Metadata.Uid})
	require.Nil(t, err)
	secret := registerTstTOTP(t, c, authn)

	c.registerDevice(t, newTstDeviceInfo())
	device := createTstDeviceAuthenticator(t, srv, usrT, corev1.Authenticator_Status_TPM, c.session(t).Status.DeviceRef, nil)
	before := c.session(t)
	before.Status.RequiredAuthenticatorRef = umetav1.GetObjectReference(device)
	before, err = srv.octeliumC.CoreC().UpdateSession(t.Context(), before)
	require.Nil(t, err)

	_, err = beginTstStepUp(c, authn, true)
	assert.True(t, grpcerr.IsInvalidArg(err), "%+v", err)
	_, err = beginTstStepUp(c, device, false)
	assert.True(t, grpcerr.IsPermissionDenied(err), "%+v", err)

	resp, err := srv.doGetAvailableAuthenticator(c.ctx(), &authv1.GetAvailableAuthenticatorRequest{})
	require.Nil(t, err)
	assert.Equal(t, device.Metadata.Uid, resp.MainAuthenticator.Metadata.Uid)

	resp, err = srv.doGetAvailableAuthenticator(c.ctx(), &authv1.GetAvailableAuthenticatorRequest{IsStepUp: true})
	require.Nil(t, err)
	assert.Nil(t, resp.MainAuthenticator)
	require.Len(t, resp.AvailableAuthenticators, 1)
	assert.Equal(t, authn.Metadata.Uid, resp.AvailableAuthenticators[0].Metadata.Uid)

	_, err = beginTstStepUp(c, authn, false)
	require.Nil(t, err, "%+v", err)
	_, err = finishTstStepUp(c, authn, newTstTOTPResponse(t, "JBSWY3DPEHPK3PXP"))
	assert.NotNil(t, err)
	assert.True(t, pbutils.IsEqual(before.Status, c.session(t).Status))

	_, err = beginTstStepUp(c, authn, false)
	require.Nil(t, err, "%+v", err)
	tkn, err := finishTstStepUp(c, authn, newTstTOTPResponse(t, secret))
	require.Nil(t, err, "%+v", err)
	assert.True(t, pbutils.IsEqual(&authv1.SessionToken{}, tkn))
	checkTstStepUp(t, before, c.session(t), authn)

	assert.Nil(t, srv.checkAuthenticatorRegistration(t.Context(), c.session(t), corev1.Authenticator_Status_TOTP))
}

func TestCanStepUpWithAuthenticator(t *testing.T) {
	const fido = corev1.Authenticator_Status_FIDO
	const totp = corev1.Authenticator_Status_TOTP
	const tpm = corev1.Authenticator_Status_TPM

	browser := &corev1.Session_Status{Type: corev1.Session_Status_CLIENTLESS, IsBrowser: true}
	client := &corev1.Session_Status{Type: corev1.Session_Status_CLIENT}

	for _, tc := range []struct {
		name     string
		userType corev1.User_Spec_Type
		status   *corev1.Session_Status
		types    []corev1.Authenticator_Status_Type
	}{
		{"browser", corev1.User_Spec_HUMAN, browser, []corev1.Authenticator_Status_Type{fido, totp}},
		{"client", corev1.User_Spec_HUMAN, client, []corev1.Authenticator_Status_Type{totp}},
		{"clientless", corev1.User_Spec_HUMAN, &corev1.Session_Status{Type: corev1.Session_Status_CLIENTLESS}, nil},
		{"internal client", corev1.User_Spec_HUMAN, &corev1.Session_Status{
			Type: corev1.Session_Status_CLIENT,
			InitialAuthentication: &corev1.Session_Status_Authentication{
				Info: &corev1.Session_Status_Authentication_Info{
					Type: corev1.Session_Status_Authentication_Info_INTERNAL,
				},
			},
		}, nil},
		{"WORKLOAD browser", corev1.User_Spec_WORKLOAD, browser, nil},
		{"WORKLOAD client", corev1.User_Spec_WORKLOAD, client, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			canStepUp := func(authn *corev1.Authenticator) bool {
				return canStepUpWithAuthenticator(&corev1.Session{Status: tc.status},
					&corev1.User{Spec: &corev1.User_Spec{Type: tc.userType}}, authn)
			}

			var types []corev1.Authenticator_Status_Type
			for _, typ := range []corev1.Authenticator_Status_Type{fido, totp, tpm} {
				authn := &corev1.Authenticator{
					Spec:   &corev1.Authenticator_Spec{State: corev1.Authenticator_Spec_ACTIVE},
					Status: &corev1.Authenticator_Status{Type: typ, IsRegistered: true},
				}
				if canStepUp(authn) {
					types = append(types, typ)
				}

				authn.Status.IsRegistered = false
				assert.False(t, canStepUp(authn))
				authn.Status.IsRegistered = true
				authn.Spec.State = corev1.Authenticator_Spec_REJECTED
				assert.False(t, canStepUp(authn))
			}
			assert.Equal(t, tc.types, types)
		})
	}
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
