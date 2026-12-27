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
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v4"
	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/authserver/authserver/authenticators"
	"github.com/octelium/octelium/cluster/common/apivalidation"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/opkce"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestAuthenticateWithAuthenticationToken(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, cc)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	{
		_, err = srv.doAuthenticateWithAuthenticationToken(ctx, &authv1.AuthenticateWithAuthenticationTokenRequest{})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	}

	{

		authTkn, err := srv.jwkCtl.CreateCredential(&corev1.Credential{
			Metadata: &metav1.Metadata{
				Uid:       vutils.UUIDv4(),
				CreatedAt: pbutils.Now(),
			},
			Spec: &corev1.Credential_Spec{
				ExpiresAt: pbutils.Timestamp(pbutils.Now().AsTime().Add(3 * time.Hour)),
			},
			Status: &corev1.Credential_Status{
				TokenID: vutils.UUIDv4(),
			},
		})
		assert.Nil(t, err)
		_, err = srv.doAuthenticateWithAuthenticationToken(ctx, &authv1.AuthenticateWithAuthenticationTokenRequest{
			AuthenticationToken: authTkn,
		})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	}

	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		cred, err := adminSrv.CreateCredential(ctx, &corev1.Credential{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Credential_Spec{
				User:        usrT.Usr.Metadata.Name,
				Type:        corev1.Credential_Spec_AUTH_TOKEN,
				SessionType: corev1.Session_Status_CLIENT,
				ExpiresAt:   pbutils.Timestamp(time.Now().Add(1 * time.Hour)),
			},
		})
		assert.Nil(t, err)

		tknResp, err := adminSrv.GenerateCredentialToken(ctx, &corev1.GenerateCredentialTokenRequest{
			CredentialRef: umetav1.GetObjectReference(cred),
		})
		assert.Nil(t, err)

		resp, err := srv.doAuthenticateWithAuthenticationToken(ctx, &authv1.AuthenticateWithAuthenticationTokenRequest{
			AuthenticationToken: tknResp.GetAuthenticationToken().AuthenticationToken,
		})
		assert.Nil(t, err)
		claims, err := srv.jwkCtl.VerifyAccessToken(resp.AccessToken)
		assert.Nil(t, err)
		sess, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{
			Uid: claims.SessionUID,
		})
		assert.Nil(t, err)

		assert.Equal(t, sess.Status.UserRef.Uid, usrT.Usr.Metadata.Uid)

		{
			_, err := srv.doAuthenticateWithAuthenticationToken(ctx, &authv1.AuthenticateWithAuthenticationTokenRequest{
				AuthenticationToken: tknResp.GetAuthenticationToken().AuthenticationToken,
			})
			assert.Nil(t, err)
		}
	}

	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		cred, err := adminSrv.CreateCredential(ctx, &corev1.Credential{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Credential_Spec{
				User:               usrT.Usr.Metadata.Name,
				Type:               corev1.Credential_Spec_AUTH_TOKEN,
				SessionType:        corev1.Session_Status_CLIENT,
				ExpiresAt:          pbutils.Timestamp(time.Now().Add(1 * time.Hour)),
				MaxAuthentications: 1,
				AutoDelete:         true,
			},
		})
		assert.Nil(t, err)

		tknResp, err := adminSrv.GenerateCredentialToken(ctx, &corev1.GenerateCredentialTokenRequest{
			CredentialRef: umetav1.GetObjectReference(cred),
		})
		assert.Nil(t, err)

		resp, err := srv.doAuthenticateWithAuthenticationToken(ctx, &authv1.AuthenticateWithAuthenticationTokenRequest{
			AuthenticationToken: tknResp.GetAuthenticationToken().AuthenticationToken,
		})
		assert.Nil(t, err)
		claims, err := srv.jwkCtl.VerifyAccessToken(resp.AccessToken)
		assert.Nil(t, err)
		sess, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{
			Uid: claims.SessionUID,
		})
		assert.Nil(t, err)

		assert.Equal(t, sess.Status.UserRef.Uid, usrT.Usr.Metadata.Uid)

		{
			_, err := srv.doAuthenticateWithAuthenticationToken(ctx, &authv1.AuthenticateWithAuthenticationTokenRequest{
				AuthenticationToken: tknResp.GetAuthenticationToken().AuthenticationToken,
			})
			assert.NotNil(t, err)
			assert.True(t, grpcerr.IsUnauthenticated(err))
		}
	}

	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		cred, err := adminSrv.CreateCredential(ctx, &corev1.Credential{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Credential_Spec{
				User:        usrT.Usr.Metadata.Name,
				Type:        corev1.Credential_Spec_AUTH_TOKEN,
				SessionType: corev1.Session_Status_CLIENT,
				ExpiresAt:   pbutils.Timestamp(time.Now().Add(1 * time.Hour)),
			},
		})
		assert.Nil(t, err)

		tknResp, err := adminSrv.GenerateCredentialToken(ctx, &corev1.GenerateCredentialTokenRequest{
			CredentialRef: umetav1.GetObjectReference(cred),
		})
		assert.Nil(t, err)

		_, err = srv.doAuthenticateWithAuthenticationToken(ctx, &authv1.AuthenticateWithAuthenticationTokenRequest{
			AuthenticationToken: tknResp.GetAuthenticationToken().AuthenticationToken,
		})
		assert.Nil(t, err)
	}
}

func TestAuthenticateWithAuthenticationTokenFailedRedemption(t *testing.T) {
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
	usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
	require.Nil(t, err)
	verifier, err := opkce.NewVerifier()
	require.Nil(t, err)
	callback, err := srv.generateClientCallbackURL(ctx, usrT.Session,
		"http://localhost:12345/callback/success/abcdefgh", opkce.GetChallenge(verifier))
	require.Nil(t, err)
	token := decodeLoginResp(t, callback).AuthenticationToken
	claims, err := srv.jwkCtl.VerifyCredential(token)
	require.Nil(t, err)
	cred, err := srv.octeliumC.CoreC().GetCredential(ctx, &rmetav1.GetOptions{Uid: claims.UID})
	require.Nil(t, err)
	before, err := srv.octeliumC.CoreC().ListSession(ctx, &rmetav1.ListOptions{})
	require.Nil(t, err)
	wrongVerifier, err := opkce.NewVerifier()
	require.Nil(t, err)
	tests := []struct {
		name     string
		verifier []byte
		scopes   []string
		disabled bool
		locked   bool
		code     codes.Code
	}{
		{name: "MissingVerifier", code: codes.Unauthenticated},
		{name: "WrongVerifier", verifier: wrongVerifier, code: codes.Unauthenticated},
		{name: "InvalidScope", verifier: verifier, scopes: []string{"invalid-scope"}, code: codes.InvalidArgument},
		{name: "DisabledUser", verifier: verifier, disabled: true, code: codes.PermissionDenied},
		{name: "LockedUser", verifier: verifier, locked: true, code: codes.PermissionDenied},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			usrT.Usr.Spec.IsDisabled = tt.disabled
			usrT.Usr.Status.IsLocked = tt.locked
			usrT.Usr, err = srv.octeliumC.CoreC().UpdateUser(ctx, usrT.Usr)
			require.Nil(t, err)
			resp, err := srv.doAuthenticateWithAuthenticationToken(ctx, &authv1.AuthenticateWithAuthenticationTokenRequest{
				AuthenticationToken: token,
				CodeVerifier:        tt.verifier,
				Scopes:              tt.scopes,
			})
			assert.Nil(t, resp)
			assert.Equal(t, tt.code, status.Code(err))
			stored, err := srv.octeliumC.CoreC().GetCredential(ctx, &rmetav1.GetOptions{Uid: cred.Metadata.Uid})
			require.Nil(t, err)
			assert.True(t, pbutils.IsEqual(cred, stored))
			sessions, err := srv.octeliumC.CoreC().ListSession(ctx, &rmetav1.ListOptions{})
			require.Nil(t, err)
			assert.Len(t, sessions.Items, len(before.Items))
		})
	}

	usrT.Usr.Spec.IsDisabled = false
	usrT.Usr.Status.IsLocked = false
	usrT.Usr, err = srv.octeliumC.CoreC().UpdateUser(ctx, usrT.Usr)
	require.Nil(t, err)
	req := &authv1.AuthenticateWithAuthenticationTokenRequest{AuthenticationToken: token, CodeVerifier: verifier}
	resp, err := srv.doAuthenticateWithAuthenticationToken(ctx, req)
	require.Nil(t, err)
	assert.NotEmpty(t, resp.AccessToken)
	assert.NotEmpty(t, resp.RefreshToken)
	_, err = srv.octeliumC.CoreC().GetCredential(ctx, &rmetav1.GetOptions{Uid: cred.Metadata.Uid})
	assert.True(t, grpcerr.IsNotFound(err))
	sessions, err := srv.octeliumC.CoreC().ListSession(ctx, &rmetav1.ListOptions{})
	require.Nil(t, err)
	assert.Len(t, sessions.Items, len(before.Items)+1)

	resp, err = srv.doAuthenticateWithAuthenticationToken(ctx, req)
	assert.Nil(t, resp)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	afterReplay, err := srv.octeliumC.CoreC().ListSession(ctx, &rmetav1.ListOptions{})
	require.Nil(t, err)
	assert.Len(t, afterReplay.Items, len(sessions.Items))
}

func TestAuthenticateWithAuthenticationTokenUsageAccounting(t *testing.T) {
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
	usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
	require.Nil(t, err)

	for _, autoDelete := range []bool{false, true} {
		t.Run(fmt.Sprintf("AutoDelete%t", autoDelete), func(t *testing.T) {
			cred, err := adminSrv.CreateCredential(ctx, &corev1.Credential{
				Metadata: &metav1.Metadata{Name: utilrand.GetRandomStringCanonical(8)},
				Spec: &corev1.Credential_Spec{
					User:               usrT.Usr.Metadata.Name,
					Type:               corev1.Credential_Spec_AUTH_TOKEN,
					SessionType:        corev1.Session_Status_CLIENT,
					MaxAuthentications: 3,
					AutoDelete:         autoDelete,
				},
			})
			require.Nil(t, err)
			token, err := adminSrv.GenerateCredentialToken(ctx, &corev1.GenerateCredentialTokenRequest{
				CredentialRef: umetav1.GetObjectReference(cred),
			})
			require.Nil(t, err)
			req := &authv1.AuthenticateWithAuthenticationTokenRequest{
				AuthenticationToken: token.GetAuthenticationToken().AuthenticationToken,
			}
			for i := uint32(1); i <= 3; i++ {
				resp, err := srv.doAuthenticateWithAuthenticationToken(ctx, req)
				require.Nil(t, err)
				assert.NotEmpty(t, resp.AccessToken)
				stored, err := srv.octeliumC.CoreC().GetCredential(ctx, &rmetav1.GetOptions{Uid: cred.Metadata.Uid})
				if autoDelete && i == 3 {
					assert.True(t, grpcerr.IsNotFound(err))
					assert.Nil(t, stored)
				} else {
					require.Nil(t, err)
					assert.Equal(t, i, stored.Status.TotalAuthentications)
				}
			}
			before, err := srv.octeliumC.CoreC().ListSession(ctx, &rmetav1.ListOptions{})
			require.Nil(t, err)
			resp, err := srv.doAuthenticateWithAuthenticationToken(ctx, req)
			assert.Nil(t, resp)
			assert.Equal(t, codes.Unauthenticated, status.Code(err))
			after, err := srv.octeliumC.CoreC().ListSession(ctx, &rmetav1.ListOptions{})
			require.Nil(t, err)
			assert.Len(t, after.Items, len(before.Items))
		})
	}
}

func TestAuthenticateWithAssertion(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, cc)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	{
		_, err = srv.doAuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	}
	{
		_, err = srv.doAuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
			IdentityProviderRef: &metav1.ObjectReference{},
		})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	}
	{
		_, err = srv.doAuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
			IdentityProviderRef: &metav1.ObjectReference{
				Uid: vutils.UUIDv4(),
			},
		})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	}
	{
		_, err = srv.doAuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
			IdentityProviderRef: &metav1.ObjectReference{
				Name: utilrand.GetRandomStringCanonical(8),
			},
		})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	}

	{

		type tknClaims struct {
			jwt.RegisteredClaims
			ClaimA string `json:"cla,omitempty"`
		}

		cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)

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

		err = srv.setIdentityProviders(ctx)
		assert.Nil(t, err)

		usr, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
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

			assertionStr, err := tkn.SignedString(priv)
			assert.Nil(t, err)

			resp, err := srv.doAuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
				IdentityProviderRef: &metav1.ObjectReference{
					Name: idp.Metadata.Name,
				},
				Assertion: assertionStr,
			})
			assert.Nil(t, err)

			claims, err := srv.jwkCtl.VerifyAccessToken(resp.AccessToken)
			assert.Nil(t, err)

			sess, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{
				Uid: claims.SessionUID,
			})
			assert.Nil(t, err)
			assert.Equal(t, usr.Usr.Metadata.Uid, sess.Status.UserRef.Uid)

		}

	}

	{
		// IdentityProviderRef-less test
		type tknClaims struct {
			jwt.RegisteredClaims
			ClaimA string `json:"cla,omitempty"`
		}

		cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)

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

		issuer := fmt.Sprintf("https://%s.example.com", utilrand.GetRandomStringCanonical(8))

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
			Status: &corev1.IdentityProvider_Status{
				Type: corev1.IdentityProvider_Status_OIDC_IDENTITY_TOKEN,
			},
		})
		assert.Nil(t, err)

		err = srv.setIdentityProviders(ctx)
		assert.Nil(t, err)

		usr, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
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

			assertionStr, err := tkn.SignedString(priv)
			assert.Nil(t, err)

			resp, err := srv.doAuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{
				Assertion: assertionStr,
			})
			assert.Nil(t, err)

			claims, err := srv.jwkCtl.VerifyAccessToken(resp.AccessToken)
			assert.Nil(t, err)

			sess, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{
				Uid: claims.SessionUID,
			})
			assert.Nil(t, err)
			assert.Equal(t, usr.Usr.Metadata.Uid, sess.Status.UserRef.Uid)

		}

	}
}

func TestAuthenticateWithRefreshToken(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, cc)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		cred, err := adminSrv.CreateCredential(ctx, &corev1.Credential{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Credential_Spec{
				User:        usrT.Usr.Metadata.Name,
				Type:        corev1.Credential_Spec_AUTH_TOKEN,
				SessionType: corev1.Session_Status_CLIENT,
				ExpiresAt:   pbutils.Timestamp(time.Now().Add(1 * time.Hour)),
			},
		})
		assert.Nil(t, err)

		tknResp, err := adminSrv.GenerateCredentialToken(ctx, &corev1.GenerateCredentialTokenRequest{
			CredentialRef: umetav1.GetObjectReference(cred),
		})
		assert.Nil(t, err)

		resp, err := srv.doAuthenticateWithAuthenticationToken(ctx, &authv1.AuthenticateWithAuthenticationTokenRequest{
			AuthenticationToken: tknResp.GetAuthenticationToken().AuthenticationToken,
		})

		resp2, err := srv.doAuthenticateWithRefreshToken(getCtxRTSessTkn(resp), &authv1.AuthenticateWithRefreshTokenRequest{})
		assert.Nil(t, err)

		{
			sess, err := srv.getSessionFromRefreshToken(ctx, resp2.RefreshToken)
			assert.Nil(t, err)
			testInvalidateAccessToken(t, srv.octeliumC, sess)
			_, err = srv.doAuthenticateWithRefreshToken(getCtxRTSessTkn(resp), &authv1.AuthenticateWithRefreshTokenRequest{})
			assert.NotNil(t, err)
			assert.True(t, grpcerr.IsUnauthenticated(err))
		}

		_, err = srv.doAuthenticateWithRefreshToken(getCtxRTSessTkn(resp2), &authv1.AuthenticateWithRefreshTokenRequest{})
		assert.Nil(t, err, "%+v", err)
	}
}

func TestGetSessionFromGRPCCtx(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, cc)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	{
		_, err := srv.getSessionFromGRPCCtx(ctx)
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	}
	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		resp, err := srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.Nil(t, err)
		assert.Equal(t, usrT.Session.Metadata.Uid, resp.Metadata.Uid)
	}
	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		sess, err := srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.Nil(t, err)

		sess.Status.Authentication.TokenID = vutils.UUIDv4()
		sess, err = srv.octeliumC.CoreC().UpdateSession(ctx, sess)
		assert.Nil(t, err)

		_, err = srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	}
	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		sess, err := srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.Nil(t, err)

		sess.Spec.State = corev1.Session_Spec_REJECTED
		sess, err = srv.octeliumC.CoreC().UpdateSession(ctx, sess)
		assert.Nil(t, err)

		_, err = srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))

		sess.Spec.State = corev1.Session_Spec_PENDING
		sess, err = srv.octeliumC.CoreC().UpdateSession(ctx, sess)
		assert.Nil(t, err)

		_, err = srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.Nil(t, err)

		sess.Spec.State = corev1.Session_Spec_ACTIVE
		sess, err = srv.octeliumC.CoreC().UpdateSession(ctx, sess)
		assert.Nil(t, err)

		_, err = srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.Nil(t, err)
	}

	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		sess, err := srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.Nil(t, err)

		sess.Spec.ExpiresAt = pbutils.Timestamp(time.Now().Add(-1 * time.Minute))
		sess, err = srv.octeliumC.CoreC().UpdateSession(ctx, sess)
		assert.Nil(t, err)

		_, err = srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))

		sess.Spec.ExpiresAt = pbutils.Timestamp(time.Now().Add(10 * time.Minute))
		sess, err = srv.octeliumC.CoreC().UpdateSession(ctx, sess)
		assert.Nil(t, err)

		_, err = srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.Nil(t, err)
	}

	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		sess, err := srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.Nil(t, err)

		sess.Status.Authentication.TokenID = vutils.UUIDv4()
		sess, err = srv.octeliumC.CoreC().UpdateSession(ctx, sess)
		assert.Nil(t, err)

		_, err = srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	}

	{
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		sess, err := srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.Nil(t, err)

		sess.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(-1 * time.Hour))
		sess.Status.Authentication.RefreshTokenDuration = &metav1.Duration{
			Type: &metav1.Duration_Minutes{
				Minutes: 30,
			},
		}
		sess, err = srv.octeliumC.CoreC().UpdateSession(ctx, sess)
		assert.Nil(t, err)

		_, err = srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))

		sess.Status.Authentication.SetAt = pbutils.Timestamp(time.Now().Add(-1 * time.Hour))
		sess.Status.Authentication.RefreshTokenDuration = &metav1.Duration{
			Type: &metav1.Duration_Minutes{
				Minutes: 120,
			},
		}
		sess, err = srv.octeliumC.CoreC().UpdateSession(ctx, sess)
		assert.Nil(t, err)

		_, err = srv.getSessionFromGRPCCtx(getCtxRT(usrT))
		assert.Nil(t, err)
	}
}

func nextTOTPStepTime(now time.Time) time.Time {
	const period = int64(30)

	nextStep := now.Unix()/period + 1
	return time.Unix(nextStep*period, 0).UTC()
}

func TestAuthenticateWithAuthenticator(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, cc)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		usrT.Device.Status.OsType = corev1.Device_Status_LINUX

		usrT.Device, err = srv.octeliumC.CoreC().UpdateDevice(ctx, usrT.Device)
		assert.Nil(t, err)

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)

		authn, err := srv.octeliumC.CoreC().CreateAuthenticator(ctx, &corev1.Authenticator{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Authenticator_Spec{
				State: corev1.Authenticator_Spec_ACTIVE,
			},
			Status: &corev1.Authenticator_Status{
				UserRef: umetav1.GetObjectReference(usrT.Usr),
				Type:    corev1.Authenticator_Status_TOTP,
			},
		})
		assert.Nil(t, err)

		cc, err = srv.octeliumC.CoreC().UpdateClusterConfig(ctx, cc)
		assert.Nil(t, err)

		usrT.Usr, err = srv.octeliumC.CoreC().UpdateUser(ctx, usrT.Usr)
		assert.Nil(t, err)

		usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
		assert.Nil(t, err)

		usrT.Resync()
		usrT.Resync()

		authn, err = srv.octeliumC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{
			Uid: authn.Metadata.Uid,
		})
		assert.Nil(t, err)

		getSecret := func(ctx context.Context) (string, error) {
			authn, err := tst.C.OcteliumC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{
				Uid: authn.Metadata.Uid,
			})
			assert.Nil(t, err)

			info := authn.Status.GetInfo().GetTotp().GetSharedSecret()

			plaintext, err := authenticators.DecryptData(ctx, fakeC.OcteliumC, info)
			if err != nil {
				return "", err
			}

			return string(plaintext), nil
		}

		authBeginResp, err := srv.doRegisterAuthenticatorBegin(getCtxRT(usrT), &authv1.RegisterAuthenticatorBeginRequest{
			AuthenticatorRef: umetav1.GetObjectReference(authn),
		})
		assert.Nil(t, err)

		k, err := otp.NewKeyFromURL(authBeginResp.ChallengeRequest.GetTotp().Url)
		assert.Nil(t, err)

		registrationTime := time.Now().UTC()

		{
			passcode, err := totp.GenerateCode(k.Secret(), registrationTime)
			assert.Nil(t, err)

			postResp, err := srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), &authv1.RegisterAuthenticatorFinishRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
				ChallengeResponse: &authv1.ChallengeResponse{
					Type: &authv1.ChallengeResponse_Totp{
						Totp: &authv1.ChallengeResponse_TOTP{
							Response: passcode,
						},
					},
				},
			})
			assert.Nil(t, err)
			assert.NotNil(t, postResp)
		}

		{
			secret, err := getSecret(ctx)
			assert.Nil(t, err)

			replayedPasscode, err := totp.GenerateCode(secret, registrationTime)
			assert.Nil(t, err)

			_, err = srv.doAuthenticateAuthenticatorBegin(getCtxRT(usrT), &authv1.AuthenticateAuthenticatorBeginRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
			})
			assert.Nil(t, err, "%+v", err)

			postResp, err := srv.doAuthenticateWithAuthenticator(getCtxRT(usrT), &authv1.AuthenticateWithAuthenticatorRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
				ChallengeResponse: &authv1.ChallengeResponse{
					Type: &authv1.ChallengeResponse_Totp{
						Totp: &authv1.ChallengeResponse_TOTP{
							Response: replayedPasscode,
						},
					},
				},
			})
			assert.NotNil(t, err)
			assert.Nil(t, postResp)
		}

		{
			secret, err := getSecret(ctx)
			assert.Nil(t, err)

			passcode, err := totp.GenerateCode(secret, nextTOTPStepTime(registrationTime))
			assert.Nil(t, err)

			_, err = srv.doAuthenticateAuthenticatorBegin(getCtxRT(usrT), &authv1.AuthenticateAuthenticatorBeginRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
			})
			assert.Nil(t, err, "%+v", err)

			postResp, err := srv.doAuthenticateWithAuthenticator(getCtxRT(usrT), &authv1.AuthenticateWithAuthenticatorRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
				ChallengeResponse: &authv1.ChallengeResponse{
					Type: &authv1.ChallengeResponse_Totp{
						Totp: &authv1.ChallengeResponse_TOTP{
							Response: passcode,
						},
					},
				},
			})
			assert.Nil(t, err, "%+v", err)
			assert.NotNil(t, postResp, "%+v", err)
		}
	}
}

func TestCheckCredentialPKCE(t *testing.T) {

	codeVerifier, err := opkce.NewVerifier()
	assert.Nil(t, err)
	codeChallenge := opkce.GetChallenge(codeVerifier)

	newCred := func(pkce *corev1.Credential_Status_PKCE) *corev1.Credential {
		return &corev1.Credential{
			Status: &corev1.Credential_Status{
				Pkce: pkce,
			},
		}
	}

	boundCred := newCred(&corev1.Credential_Status_PKCE{
		CodeChallenge: codeChallenge,
	})

	assert.Nil(t, checkCredentialPKCE(newCred(nil), nil))

	assert.NotNil(t, checkCredentialPKCE(newCred(nil), codeVerifier))

	assert.Nil(t, checkCredentialPKCE(boundCred, codeVerifier))

	assert.NotNil(t, checkCredentialPKCE(boundCred, nil))

	{
		other, err := opkce.NewVerifier()
		assert.Nil(t, err)
		assert.NotNil(t, checkCredentialPKCE(boundCred, other))
	}

	assert.NotNil(t, checkCredentialPKCE(boundCred, codeVerifier[:opkce.VerifierLen-1]))
	assert.NotNil(t, checkCredentialPKCE(boundCred, append(codeVerifier, 0x0)))

	assert.NotNil(t, checkCredentialPKCE(newCred(&corev1.Credential_Status_PKCE{}), codeVerifier))
}

func TestAuthenticateWithAuthenticationTokenPKCE(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	cc, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, cc)
	assert.Nil(t, err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	newAuthToken := func(codeChallenge []byte) string {
		usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
		assert.Nil(t, err)

		sess, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{
			Uid: usrT.Session.Metadata.Uid,
		})
		assert.Nil(t, err)

		u, err := srv.generateClientCallbackURL(ctx, sess,
			"http://localhost:12345/callback/success/abcdefgh", codeChallenge)
		assert.Nil(t, err, "%+v", err)

		return decodeLoginResp(t, u).AuthenticationToken
	}

	t.Run("matching-verifier", func(t *testing.T) {
		codeVerifier, err := opkce.NewVerifier()
		assert.Nil(t, err)

		resp, err := srv.doAuthenticateWithAuthenticationToken(ctx,
			&authv1.AuthenticateWithAuthenticationTokenRequest{
				AuthenticationToken: newAuthToken(opkce.GetChallenge(codeVerifier)),
				CodeVerifier:        codeVerifier,
			})
		assert.Nil(t, err, "%+v", err)
		assert.NotEmpty(t, resp.AccessToken)
	})

	t.Run("missing-verifier", func(t *testing.T) {
		codeVerifier, err := opkce.NewVerifier()
		assert.Nil(t, err)

		_, err = srv.doAuthenticateWithAuthenticationToken(ctx,
			&authv1.AuthenticateWithAuthenticationTokenRequest{
				AuthenticationToken: newAuthToken(opkce.GetChallenge(codeVerifier)),
			})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	})

	t.Run("wrong-verifier", func(t *testing.T) {
		codeVerifier, err := opkce.NewVerifier()
		assert.Nil(t, err)

		other, err := opkce.NewVerifier()
		assert.Nil(t, err)

		_, err = srv.doAuthenticateWithAuthenticationToken(ctx,
			&authv1.AuthenticateWithAuthenticationTokenRequest{
				AuthenticationToken: newAuthToken(opkce.GetChallenge(codeVerifier)),
				CodeVerifier:        other,
			})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	})

	t.Run("unbound-token-with-verifier", func(t *testing.T) {
		codeVerifier, err := opkce.NewVerifier()
		assert.Nil(t, err)

		_, err = srv.doAuthenticateWithAuthenticationToken(ctx,
			&authv1.AuthenticateWithAuthenticationTokenRequest{
				AuthenticationToken: newAuthToken(nil),
				CodeVerifier:        codeVerifier,
			})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	})

	t.Run("unbound-token-without-verifier", func(t *testing.T) {
		resp, err := srv.doAuthenticateWithAuthenticationToken(ctx,
			&authv1.AuthenticateWithAuthenticationTokenRequest{
				AuthenticationToken: newAuthToken(nil),
			})
		assert.Nil(t, err, "%+v", err)
		assert.NotEmpty(t, resp.AccessToken)
	})
}

func TestAuthenticateWithRefreshTokenRestrictions(t *testing.T) {
	ctx := context.Background()
	srv, _, adminSrv := newWebAuthnTestEnv(t)

	required := createTstDeviceAuthenticator(t, srv, newTstHumanClient(t, srv, adminSrv),
		corev1.Authenticator_Status_TPM, nil, nil)

	tests := []struct {
		name   string
		mutate func(*tstuser.User)
		code   codes.Code
	}{
		{
			name: "Browser",
			mutate: func(usrT *tstuser.User) {
				usrT.Session.Status.IsBrowser = true
			},
			code: codes.PermissionDenied,
		},
		{
			name: "RequiredAuthenticator",
			mutate: func(usrT *tstuser.User) {
				usrT.Session.Status.RequiredAuthenticatorRef = umetav1.GetObjectReference(required)
			},
			code: codes.PermissionDenied,
		},
		{
			name: "DisabledUser",
			mutate: func(usrT *tstuser.User) {
				usrT.Usr.Spec.IsDisabled = true
			},
			code: codes.PermissionDenied,
		},
		{
			name: "LockedUser",
			mutate: func(usrT *tstuser.User) {
				usrT.Usr.Status.IsLocked = true
			},
			code: codes.PermissionDenied,
		},
		{
			name: "RateLimited",
			mutate: func(usrT *tstuser.User) {
				for range maxAuthenticationsPerHour {
					usrT.Session.Status.LastAuthentications = append(usrT.Session.Status.LastAuthentications,
						&corev1.Session_Status_Authentication{SetAt: pbutils.Now()})
				}
			},
			code: codes.AlreadyExists,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
			assert.Nil(t, err)
			tt.mutate(usrT)
			_, err = srv.octeliumC.CoreC().UpdateUser(ctx, usrT.Usr)
			assert.Nil(t, err)
			usrT.Session, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
			assert.Nil(t, err)
			before := pbutils.Clone(usrT.Session)

			res, err := srv.doAuthenticateWithRefreshToken(getCtxRT(usrT), &authv1.AuthenticateWithRefreshTokenRequest{})
			assert.Nil(t, res)
			assert.Equal(t, tt.code, status.Code(err))
			after, err := srv.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: usrT.Session.Metadata.Uid})
			assert.Nil(t, err)
			assert.True(t, pbutils.IsEqual(before, after))
		})
	}

	usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
	assert.Nil(t, err)
	_, err = srv.octeliumC.CoreC().DeleteUser(ctx, apivalidation.ObjectToRDeleteOptions(usrT.Usr))
	assert.Nil(t, err)
	res, err := srv.doAuthenticateWithRefreshToken(getCtxRT(usrT), &authv1.AuthenticateWithRefreshTokenRequest{})
	assert.Nil(t, res)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestGetSessionFromGRPCCtxTokenPrecedence(t *testing.T) {
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	usrT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
	assert.Nil(t, err)
	otherT, err := tstuser.NewUser(srv.octeliumC, adminSrv, nil, nil)
	assert.Nil(t, err)

	tests := []struct {
		name string
		md   metadata.MD
		uid  string
	}{
		{
			name: "MultipleCookieHeaders",
			md:   metadata.Pairs("cookie", "unrelated=value", "cookie", "octelium_rt="+usrT.GetAccessToken().RefreshToken),
			uid:  usrT.Session.Metadata.Uid,
		},
		{
			name: "HeaderOverridesCookie",
			md: metadata.Pairs("cookie", "octelium_rt="+otherT.GetAccessToken().RefreshToken,
				"x-octelium-refresh-token", usrT.GetAccessToken().RefreshToken),
			uid: usrT.Session.Metadata.Uid,
		},
		{
			name: "InvalidHeaderDoesNotFallBack",
			md: metadata.Pairs("cookie", "octelium_rt="+usrT.GetAccessToken().RefreshToken,
				"x-octelium-refresh-token", "invalid"),
		},
		{
			name: "AccessCookieIsNotRefreshToken",
			md:   metadata.Pairs("cookie", "octelium_auth="+usrT.GetAccessToken().AccessToken),
		},
		{
			name: "AccessTokenIsNotRefreshToken",
			md:   metadata.Pairs("x-octelium-refresh-token", usrT.GetAccessToken().AccessToken),
		},
		{
			name: "EmptyRefreshCookie",
			md:   metadata.Pairs("cookie", "octelium_rt="),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := metadata.NewIncomingContext(context.Background(), tt.md)
			sess, err := srv.getSessionFromGRPCCtx(ctx)
			if tt.uid == "" {
				assert.Nil(t, sess)
				assert.Equal(t, codes.Unauthenticated, status.Code(err))
			} else {
				assert.Nil(t, err)
				assert.Equal(t, tt.uid, sess.Metadata.Uid)
			}
		})
	}
}

func TestGRPCMalformedAuthenticationInputs(t *testing.T) {
	srv, _, _ := newWebAuthnTestEnv(t)
	conn := newAuthGRPCTestClient(t, srv)
	c := authv1.NewMainServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, scopes := range [][]string{
		{""},
		{"api:*", "api:*"},
		{" api:*"},
		{"service:日"},
		{"service:" + strings.Repeat("a", 256)},
		make([]string, 129),
	} {
		res, err := c.AuthenticateWithAuthenticationToken(ctx, &authv1.AuthenticateWithAuthenticationTokenRequest{
			AuthenticationToken: "invalid", Scopes: scopes,
		})
		assert.Nil(t, res)
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "%v", scopes)
	}

	for _, assertion := range []string{"", "日", "a.b", "e30.e30.", strings.Repeat("a", 5000)} {
		res, err := c.AuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{Assertion: assertion})
		assert.Nil(t, res)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
	}
	res, err := c.AuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{Assertion: strings.Repeat("a", 5001)})
	assert.Nil(t, res)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	res, err = c.AuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{Assertion: strings.Repeat("a", 201*1024)})
	assert.Nil(t, res)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	res, err = c.AuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{})
	assert.Nil(t, res)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}
