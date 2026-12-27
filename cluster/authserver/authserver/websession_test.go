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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetOrCreateWebDevSess(t *testing.T) {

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

	generateRefreshToken := func(sess *corev1.Session) string {
		tkn, err := srv.jwkCtl.CreateRefreshToken(sess)
		assert.Nil(t, err)
		return tkn
	}

	sec, err := fakeC.OcteliumC.CoreC().CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Secret_Spec{},
		Data: &corev1.Secret_Data{
			Type: &corev1.Secret_Data_Value{
				Value: utilrand.GetRandomString(32),
			},
		},
	})
	assert.Nil(t, err)

	idp, err := fakeC.OcteliumC.CoreC().CreateIdentityProvider(ctx, &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{
			Name:        "github-1",
			DisplayName: "Github 1",
		},

		Spec: &corev1.IdentityProvider_Spec{

			Type: &corev1.IdentityProvider_Spec_Github_{
				Github: &corev1.IdentityProvider_Spec_Github{
					ClientID: "xxx",
					ClientSecret: &corev1.IdentityProvider_Spec_Github_ClientSecret{
						Type: &corev1.IdentityProvider_Spec_Github_ClientSecret_FromSecret{
							FromSecret: sec.Metadata.Name,
						},
					},
				},
			},
		},
	})
	assert.Nil(t, err)

	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		req := httptest.NewRequest("POST", "/", nil)
		req.Header.Add("user-agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 12_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.0 Mobile/15E148 Safari/604.1")
		assert.Nil(t, err)
		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		_, err = srv.createOrUpdateSessWeb(req, usrT.Usr, nil, cc, idp)
		assert.Nil(t, err)
	}

	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)
		req := httptest.NewRequest("POST", "/", nil)
		req.AddCookie(&http.Cookie{
			Name:  "octelium_auth",
			Value: utilrand.GetRandomString(430),
		})
		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)

		assert.Nil(t, err)
		_, err = srv.createOrUpdateSessWeb(req, usrT.Usr, nil, cc, idp)
		assert.Nil(t, err)

		req.Header.Add("user-agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 12_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.0 Mobile/15E148 Safari/604.1")
		_, err = srv.createOrUpdateSessWeb(req, usrT.Usr, nil, cc, idp)
		assert.Nil(t, err)
	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
		req := httptest.NewRequest("POST", "/", nil)
		req.AddCookie(&http.Cookie{
			Name:  "octelium_rt",
			Value: generateRefreshToken(usrT.Session),
		})
		assert.Nil(t, err)
		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		resp, err := srv.createOrUpdateSessWeb(req, usrT.Usr, nil, cc, idp)
		assert.Nil(t, err)
		assert.NotEqual(t, usrT.Session.Status.Authentication.TokenID, resp.Status.Authentication.TokenID)
		// assert.Equal(t, usrT.Session.Status.Authentication.TokenID, resp.sess.Status.LastAuthentications[0].TokenID)
		assert.True(t, resp.Status.Authentication.SetAt.AsTime().
			After(usrT.Session.Status.Authentication.SetAt.AsTime()))
	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
		req := httptest.NewRequest("POST", "/", nil)
		req.AddCookie(&http.Cookie{
			Name:  "octelium_rt",
			Value: generateRefreshToken(usrT.Session),
		})
		assert.Nil(t, err)
		_, err = fakeC.OcteliumC.CoreC().DeleteSession(ctx, &rmetav1.DeleteOptions{Uid: usrT.Session.Metadata.Uid})
		assert.Nil(t, err)

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		_, err = srv.createOrUpdateSessWeb(req, usrT.Usr, nil, cc, idp)
		assert.Nil(t, err)
	}

	{
		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			AuthenticationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_MatchAny{
							MatchAny: true,
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
				},
			},
		}

		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		sess, err := srv.createOrUpdateSessWeb(httptest.NewRequest("POST", "/", nil), usrT.Usr, nil, cc, idp)
		assert.Nil(t, err)
		assert.Equal(t, corev1.Session_Status_REGISTRATION_REQUIRED, sess.Status.AuthenticatorAction)

		sess, err = srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: sess.Metadata.Uid})
		assert.Nil(t, err)
		assert.Equal(t, corev1.Session_Status_REGISTRATION_REQUIRED, sess.Status.AuthenticatorAction)

		_, err = srv.octeliumC.CoreC().CreateAuthenticator(ctx, &corev1.Authenticator{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Authenticator_Spec{
				State: corev1.Authenticator_Spec_ACTIVE,
			},
			Status: &corev1.Authenticator_Status{
				UserRef:      umetav1.GetObjectReference(usrT.Usr),
				Type:         corev1.Authenticator_Status_TOTP,
				IsRegistered: true,
			},
		})
		assert.Nil(t, err)

		sess, err = srv.createOrUpdateSessWeb(httptest.NewRequest("POST", "/", nil), usrT.Usr, nil, cc, idp)
		assert.Nil(t, err)
		assert.Equal(t, corev1.Session_Status_AUTHENTICATION_REQUIRED, sess.Status.AuthenticatorAction)
	}
}

func TestCreateOrUpdateSessWebIdentityTransitions(t *testing.T) {
	ctx := context.Background()
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	require.Nil(t, err)
	srv, err := initServer(ctx, tst.C.OcteliumC, cc)
	require.Nil(t, err)
	adminSrv, err := admin.NewServer(ctx, &admin.Opts{OcteliumC: tst.C.OcteliumC, IsEmbedded: true})
	assert.Nil(t, err)

	tests := []struct {
		name                   string
		changeUser             bool
		changeProvider         bool
		missingInitialProvider bool
		missingCurrentProvider bool
		nonBrowser             bool
		enforceAuthenticator   bool
		initialAction          corev1.Session_Status_AuthenticatorAction
		expectedAction         corev1.Session_Status_AuthenticatorAction
		reuse                  bool
		deleteOld              bool
	}{
		{name: "SameUserAndProvider", reuse: true},
		{name: "DifferentUser", changeUser: true},
		{name: "RecreatedProviderWithSameName", changeProvider: true, deleteOld: true},
		{name: "MissingInitialProvider", missingInitialProvider: true, deleteOld: true},
		{name: "MissingCurrentProvider", missingCurrentProvider: true, deleteOld: true},
		{name: "NonBrowserCookie", nonBrowser: true},
		{
			name:                 "NewAuthenticatorPolicy",
			enforceAuthenticator: true,
			expectedAction:       corev1.Session_Status_REGISTRATION_REQUIRED,
			reuse:                true,
		},
		{
			name:          "RemovedAuthenticatorPolicy",
			initialAction: corev1.Session_Status_AUTHENTICATION_REQUIRED,
			reuse:         true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cc := pbutils.Clone(cc).(*corev1.ClusterConfig)
			cc.Spec.Authenticator = nil
			usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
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
							Type:                corev1.IdentityProvider_Status_OIDC,
							Identifier:          "user@example.com",
							PicURL:              "https://example.com/initial.png",
						},
					},
				}
			}
			initial, err := srv.createWebSession(ctx, usrT.Usr, newInfo(), cc, idp, "initial-browser", "")
			require.Nil(t, err)
			initial.Status.AuthenticatorAction = tt.initialAction
			if tt.missingInitialProvider {
				initial.Status.InitialAuthentication.Info = nil
			}
			if tt.nonBrowser {
				initial.Status.IsBrowser = false
			}
			initial, err = srv.octeliumC.CoreC().UpdateSession(ctx, initial)
			require.Nil(t, err)
			oldToken, err := srv.generateRefreshToken(initial)
			require.Nil(t, err)

			usr := usrT.Usr
			if tt.changeUser {
				other, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
				require.Nil(t, err)
				usr = other.Usr
			}
			if tt.changeProvider {
				idp.Metadata.Uid = utilrand.GetRandomStringCanonical(32)
			}
			info := newInfo()
			info.GetIdentityProvider().PicURL = "https://example.com/current.png"
			if tt.missingCurrentProvider {
				info = nil
			}
			if tt.enforceAuthenticator {
				cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
					AuthenticationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
						{
							Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}},
							Effect:    corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
						},
					},
				}
			}
			r := httptest.NewRequest(http.MethodPost, "/callback", nil)
			r.Header.Set("User-Agent", "current-browser")
			r.AddCookie(&http.Cookie{Name: "octelium_rt", Value: oldToken})
			sess, err := srv.createOrUpdateSessWeb(r, usr, info, cc, idp)
			require.Nil(t, err)
			assert.Equal(t, usr.Metadata.Uid, sess.Status.UserRef.Uid)
			assert.True(t, sess.Status.IsBrowser)
			assert.Equal(t, tt.expectedAction, sess.Status.AuthenticatorAction)
			if info != nil {
				assert.Equal(t, idp.Metadata.Uid, sess.Status.Authentication.Info.GetIdentityProvider().IdentityProviderRef.Uid)
				assert.Equal(t, "https://example.com/current.png", sess.Metadata.PicURL)
			}

			if tt.reuse {
				assert.Equal(t, initial.Metadata.Uid, sess.Metadata.Uid)
				assert.NotEqual(t, initial.Status.Authentication.TokenID, sess.Status.Authentication.TokenID)
				assert.Equal(t, initial.Status.TotalAuthentications+1, sess.Status.TotalAuthentications)
				assert.True(t, pbutils.IsEqual(initial.Status.InitialAuthentication, sess.Status.InitialAuthentication))
				require.NotEmpty(t, sess.Status.LastAuthentications)
				assert.Equal(t, initial.Status.Authentication.TokenID, sess.Status.LastAuthentications[0].TokenID)
				assert.Equal(t, "current-browser", sess.Status.Authentication.Info.Downstream.UserAgent)
				_, err := srv.getSessionFromRefreshToken(ctx, oldToken)
				assert.True(t, grpcerr.IsUnauthenticated(err))
			} else {
				assert.NotEqual(t, initial.Metadata.Uid, sess.Metadata.Uid)
				old, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: initial.Metadata.Uid})
				if tt.deleteOld {
					assert.True(t, grpcerr.IsNotFound(err))
					assert.Nil(t, old)
				} else {
					require.Nil(t, err)
					assert.True(t, pbutils.IsEqual(initial, old))
					_, err = srv.getSessionFromRefreshToken(ctx, oldToken)
					assert.Nil(t, err)
				}
			}

			stored, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: sess.Metadata.Uid})
			require.Nil(t, err)
			assert.True(t, pbutils.IsEqual(sess, stored))
			newToken, err := srv.generateRefreshToken(sess)
			require.Nil(t, err)
			resolved, err := srv.getSessionFromRefreshToken(ctx, newToken)
			require.Nil(t, err)
			assert.Equal(t, sess.Metadata.Uid, resolved.Metadata.Uid)
		})
	}
}
