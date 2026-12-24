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
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/sessionc"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setTstAuthenticatorAction(t *testing.T, srv *server, uid string,
	action corev1.Session_Status_AuthenticatorAction, requirement *corev1.Session_Status_AuthenticatorRequirement) *corev1.Session {
	ctx := context.Background()
	sess, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
	require.Nil(t, err)
	sess.Status.AuthenticatorAction = action
	sess.Status.AuthenticatorRequirement = requirement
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
			sess := setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, tc.action, nil)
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

func TestAuthenticatorRequirementIdentityProvider(t *testing.T) {
	ctx := context.Background()
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	require.Nil(t, err)
	usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
	require.Nil(t, err)

	idp := &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{Name: "oidc", Uid: utilrand.GetRandomStringCanonical(32)},
	}
	newInfo := func() *corev1.Session_Status_Authentication_Info {
		return &corev1.Session_Status_Authentication_Info{
			Type: corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER,
			Details: &corev1.Session_Status_Authentication_Info_IdentityProvider_{
				IdentityProvider: &corev1.Session_Status_Authentication_Info_IdentityProvider{
					IdentityProviderRef: umetav1.GetObjectReference(idp),
				},
			},
		}
	}

	requirement := &corev1.Session_Status_AuthenticatorRequirement{
		CreatedAt: pbutils.Now(),
	}

	for _, tc := range []struct {
		name        string
		action      corev1.Session_Status_AuthenticatorAction
		requirement *corev1.Session_Status_AuthenticatorRequirement
		expected    corev1.Session_Status_AuthenticatorAction
	}{
		{"with a requirement", corev1.Session_Status_AUTHENTICATION_REQUIRED, requirement,
			corev1.Session_Status_AUTHENTICATION_REQUIRED},
		{"without a requirement", corev1.Session_Status_AUTHENTICATION_REQUIRED, nil,
			corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess, err := srv.createWebSession(ctx, usrT.Usr, newInfo(), cc, idp, "browser", "")
			require.Nil(t, err)
			sess = setTstAuthenticatorAction(t, srv, sess.Metadata.Uid, tc.action, tc.requirement)
			token, err := srv.generateRefreshToken(sess)
			require.Nil(t, err)

			req := httptest.NewRequest(http.MethodPost, "/callback", nil)
			req.AddCookie(&http.Cookie{Name: "octelium_rt", Value: token})
			updated, err := srv.createOrUpdateSessWeb(req, usrT.Usr, newInfo(), cc, idp)
			require.Nil(t, err)
			assert.Equal(t, sess.Metadata.Uid, updated.Metadata.Uid)
			assert.Equal(t, tc.expected, updated.Status.AuthenticatorAction)
			assert.True(t, pbutils.IsEqual(tc.requirement, updated.Status.AuthenticatorRequirement))
		})
	}
}

func TestAuthenticatorRequirementFIDO(t *testing.T) {
	ctx := context.Background()
	srv, tst, adminSrv := newWebAuthnTestEnv(t)
	usrT, err := tstuser.NewUserWeb(tst.C.OcteliumC, adminSrv, nil, nil)
	require.Nil(t, err)
	authn := createFIDOAuthenticator(t, srv, usrT)
	d := newPasskeyFIDO(srv.domain, usrT.Usr)
	require.Nil(t, registerFIDO(t, srv, usrT, authn, d))

	getSession := func() *corev1.Session {
		sess, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: usrT.Session.Metadata.Uid})
		require.Nil(t, err)
		return sess
	}

	t.Run("stale attempt", func(t *testing.T) {
		req, err := beginFIDOAuthentication(t, srv, usrT, authn)
		require.Nil(t, err)

		setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, corev1.Session_Status_AUTHENTICATION_REQUIRED,
			&corev1.Session_Status_AuthenticatorRequirement{CreatedAt: pbutils.Now()})
		resyncWebSession(t, srv, usrT)

		_, err = finishFIDOAuthentication(t, srv, usrT, authn, d.assertion(t, req))
		assert.NotNil(t, err)
		assert.Equal(t, corev1.Session_Status_AUTHENTICATION_REQUIRED, getSession().Status.AuthenticatorAction)
		assert.NotNil(t, getSession().Status.AuthenticatorRequirement)

		_, err = authenticateFIDO(t, srv, usrT, authn, d)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, getSession().Status.AuthenticatorAction)
		assert.Nil(t, getSession().Status.AuthenticatorRequirement)
	})

	t.Run("more than the hourly limit", func(t *testing.T) {
		for i := range maxAuthenticationsPerHour + 2 {
			setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, corev1.Session_Status_AUTHENTICATION_REQUIRED,
				&corev1.Session_Status_AuthenticatorRequirement{CreatedAt: pbutils.Now()})
			resyncWebSession(t, srv, usrT)

			_, err := authenticateFIDO(t, srv, usrT, authn, d)
			assert.Nil(t, err, "%d: %+v", i, err)
			assert.Equal(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, getSession().Status.AuthenticatorAction)
			assert.Nil(t, getSession().Status.AuthenticatorRequirement)
		}
	})

	t.Run("without a pending action", func(t *testing.T) {
		resyncWebSession(t, srv, usrT)
		_, err := authenticateFIDO(t, srv, usrT, authn, d)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, corev1.Authenticator_Status_FIDO,
			getSession().Status.Authentication.Info.GetAuthenticator().Type)
	})
}

func TestAuthenticatorRequirementTPM(t *testing.T) {
	ctx := context.Background()
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	usrT := newTstHumanClient(t, srv, adminSrv)
	c := newTstDeviceSession(t, srv, usrT, nil)
	c.registerDevice(t, newTstDeviceInfo())
	tk := newTstVirtualTPM(t)
	authnT, err := srv.doCreateAuthenticator(c.ctx(), &authv1.CreateAuthenticatorRequest{
		Type: authv1.Authenticator_Status_TPM,
	})
	require.Nil(t, err)
	authn, err := srv.octeliumC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{Uid: authnT.Metadata.Uid})
	require.Nil(t, err)
	tk.register(t, c, authn)

	for i := range maxAuthenticationsPerHour + 1 {
		setTstAuthenticatorAction(t, srv, c.uid, corev1.Session_Status_AUTHENTICATION_REQUIRED,
			&corev1.Session_Status_AuthenticatorRequirement{CreatedAt: pbutils.Now()})
		assert.Nil(t, tk.authenticate(t, c, authn), "%d", i)
		assert.Equal(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, c.session(t).Status.AuthenticatorAction)
		assert.Nil(t, c.session(t).Status.AuthenticatorRequirement)
	}

	assert.NotNil(t, tk.authenticate(t, c, authn))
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

	const query = "?redirect=https%3A%2F%2Fapp.example.com"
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
		setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, action, nil)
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
		setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, tc.action, nil)
		do(t, srv.handleAuthenticatorRegister, tc.location)
	}

	setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, required, nil)
	do(t, srv.handleAuthenticatorAuthenticate, "")

	setTstLastAuthenticator(t, srv, usrT.Session.Metadata.Uid, corev1.Authenticator_Status_TOTP, 0)
	for _, action := range []corev1.Session_Status_AuthenticatorAction{unset, recommended, required} {
		setTstAuthenticatorAction(t, srv, usrT.Session.Metadata.Uid, action, nil)
		do(t, srv.handleAuthenticatorRegister, "")
	}

	assert.True(t, srv.isURLSameClusterOrigin(srv.rootURL+"/authenticators/register"))
}
