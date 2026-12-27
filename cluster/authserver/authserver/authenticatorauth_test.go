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
	"strings"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/authserver/authserver/authenticators"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestHandleBeginAuthenticator(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, clusterCfg)
	assert.Nil(t, err, "%+v", err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	{
		_, err = srv.doRegisterAuthenticatorBegin(context.Background(), &authv1.RegisterAuthenticatorBeginRequest{})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsUnauthenticated(err))
	}
	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		_, err = srv.doRegisterAuthenticatorBegin(getCtxRT(usrT), &authv1.RegisterAuthenticatorBeginRequest{})
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsInvalidArg(err))
	}
	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		_, err = srv.doRegisterAuthenticatorBegin(getCtxRT(usrT), &authv1.RegisterAuthenticatorBeginRequest{
			AuthenticatorRef: &metav1.ObjectReference{
				Uid: vutils.UUIDv4(),
			},
		})
		assert.NotNil(t, err)
		// assert.True(t, grpcerr.IsInvalidArg(err))
	}
	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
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

		{
			resp, err := srv.doRegisterAuthenticatorBegin(getCtxRT(usrT), &authv1.RegisterAuthenticatorBeginRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
			})
			assert.Nil(t, err, "%+v", err)
			assert.NotNil(t, resp.ChallengeRequest.GetTotp())

			authn, err := srv.octeliumC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{
				Uid: authn.Metadata.Uid,
			})
			assert.Nil(t, err)

			assert.NotNil(t, authn.Status.AuthenticationAttempt.EncryptedChallengeRequest)
			reqBytes, err := authenticators.DecryptData(ctx, srv.octeliumC, authn.Status.AuthenticationAttempt.EncryptedChallengeRequest)
			assert.Nil(t, err)
			req := &authv1.RegisterAuthenticatorBeginResponse_ChallengeRequest{}
			err = pbutils.Unmarshal(reqBytes, req)
			assert.Nil(t, err)
			assert.True(t, pbutils.IsEqual(req, resp.ChallengeRequest))

			k, err := otp.NewKeyFromURL(req.GetTotp().Url)
			assert.Nil(t, err)

			passcode, err := totp.GenerateCode(k.Secret(), time.Now())
			assert.Nil(t, err)

			_, err = srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), &authv1.RegisterAuthenticatorFinishRequest{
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

			authn, err = srv.octeliumC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{
				Uid: authn.Metadata.Uid,
			})
			assert.Nil(t, err)

			assert.True(t, authn.Status.IsRegistered)
		}
	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		usrT2, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		authn, err := srv.octeliumC.CoreC().CreateAuthenticator(ctx, &corev1.Authenticator{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Authenticator_Spec{
				State: corev1.Authenticator_Spec_ACTIVE,
			},
			Status: &corev1.Authenticator_Status{
				UserRef: umetav1.GetObjectReference(usrT2.Usr),
				Type:    corev1.Authenticator_Status_TOTP,
			},
		})
		assert.Nil(t, err)
		{
			_, err := srv.doRegisterAuthenticatorBegin(getCtxRT(usrT), &authv1.RegisterAuthenticatorBeginRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
			})
			assert.NotNil(t, err)
			// assert.True(t, grpcerr.IsInvalidArg(err))
		}
	}

}

func TestCheckAuthenticatorRateLimit(t *testing.T) {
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
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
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

		for i := range 32 {
			err := srv.checkAuthenticatorRateLimit(ctx, authn)
			time.Sleep(100 * time.Millisecond)
			if i < 20 {
				assert.Nil(t, err)
			} else {
				assert.NotNil(t, err)
			}
		}

	}

}

func TestAuthenticatorRegistration(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, clusterCfg)
	assert.Nil(t, err, "%+v", err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		authnT, err := srv.doCreateAuthenticator(getCtxRT(usrT), &authv1.CreateAuthenticatorRequest{
			Type: authv1.Authenticator_Status_TOTP,
		})
		assert.Nil(t, err)

		authn, err := srv.octeliumC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{
			Uid: authnT.Metadata.Uid,
		})
		assert.Nil(t, err)

		assert.Equal(t, usrT.Usr.Metadata.Uid, authn.Status.UserRef.Uid)
		assert.Equal(t, corev1.Authenticator_Status_TOTP, authn.Status.Type)
		assert.False(t, authn.Status.IsRegistered)

		{
			_, err := srv.doRegisterAuthenticatorBegin(getCtxRT(usrT), &authv1.RegisterAuthenticatorBeginRequest{})
			assert.NotNil(t, err, "%+v", err)
		}

		{
			_, err := srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), &authv1.RegisterAuthenticatorFinishRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
			})
			assert.NotNil(t, err, "%+v", err)
		}

		{
			_, err := srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), &authv1.RegisterAuthenticatorFinishRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
				ChallengeResponse: &authv1.ChallengeResponse{
					Type: &authv1.ChallengeResponse_Totp{
						Totp: &authv1.ChallengeResponse_TOTP{
							Response: "123456",
						},
					},
				},
			})
			assert.NotNil(t, err, "%+v", err)
		}

		resp, err := srv.doRegisterAuthenticatorBegin(getCtxRT(usrT), &authv1.RegisterAuthenticatorBeginRequest{
			AuthenticatorRef: umetav1.GetObjectReference(authn),
		})
		assert.Nil(t, err, "%+v", err)
		assert.NotNil(t, resp.ChallengeRequest.GetTotp())

		authn, err = srv.octeliumC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{
			Uid: authn.Metadata.Uid,
		})
		assert.Nil(t, err)

		assert.NotNil(t, authn.Status.AuthenticationAttempt.EncryptedChallengeRequest)
		reqBytes, err := authenticators.DecryptData(ctx, srv.octeliumC, authn.Status.AuthenticationAttempt.EncryptedChallengeRequest)
		assert.Nil(t, err)
		req := &authv1.RegisterAuthenticatorBeginResponse_ChallengeRequest{}
		err = pbutils.Unmarshal(reqBytes, req)
		assert.Nil(t, err)
		assert.True(t, pbutils.IsEqual(req, resp.ChallengeRequest))

		k, err := otp.NewKeyFromURL(req.GetTotp().Url)
		assert.Nil(t, err)

		passcode, err := totp.GenerateCode(k.Secret(), time.Now())
		assert.Nil(t, err)

		_, err = srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), &authv1.RegisterAuthenticatorFinishRequest{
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

		authn, err = srv.octeliumC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{
			Uid: authn.Metadata.Uid,
		})
		assert.Nil(t, err)

		assert.True(t, authn.Status.IsRegistered)
		{
			passcode, err := totp.GenerateCode(k.Secret(), time.Now())
			assert.Nil(t, err)

			_, err = srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), &authv1.RegisterAuthenticatorFinishRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
				ChallengeResponse: &authv1.ChallengeResponse{
					Type: &authv1.ChallengeResponse_Totp{
						Totp: &authv1.ChallengeResponse_TOTP{
							Response: passcode,
						},
					},
				},
			})
			assert.NotNil(t, err)
		}

		{
			_, err := srv.doRegisterAuthenticatorBegin(getCtxRT(usrT), &authv1.RegisterAuthenticatorBeginRequest{
				AuthenticatorRef: umetav1.GetObjectReference(authn),
			})
			assert.NotNil(t, err, "%+v", err)
		}
	}
}

type registrationTestCoreClient struct {
	rcorev1.ResourceServiceClient
	listAuthenticatorErr   error
	updateAuthenticatorErr error
	updateSessionErr       error
	preUpdateAuthenticator func(req *corev1.Authenticator)
	updates                []string
}

func (c *registrationTestCoreClient) ListAuthenticator(ctx context.Context,
	req *rmetav1.ListOptions, opts ...grpc.CallOption) (*corev1.AuthenticatorList, error) {
	if c.listAuthenticatorErr != nil {
		return nil, c.listAuthenticatorErr
	}
	return c.ResourceServiceClient.ListAuthenticator(ctx, req, opts...)
}

func (c *registrationTestCoreClient) UpdateAuthenticator(ctx context.Context,
	req *corev1.Authenticator, opts ...grpc.CallOption) (*corev1.Authenticator, error) {
	c.updates = append(c.updates, "Authenticator")
	if c.updateAuthenticatorErr != nil {
		return nil, c.updateAuthenticatorErr
	}
	if c.preUpdateAuthenticator != nil {
		c.preUpdateAuthenticator(req)
	}
	return c.ResourceServiceClient.UpdateAuthenticator(ctx, req, opts...)
}

func (c *registrationTestCoreClient) UpdateSession(ctx context.Context,
	req *corev1.Session, opts ...grpc.CallOption) (*corev1.Session, error) {
	c.updates = append(c.updates, "Session")
	if c.updateSessionErr != nil {
		return nil, c.updateSessionErr
	}
	return c.ResourceServiceClient.UpdateSession(ctx, req, opts...)
}

func TestAuthenticatorRegistrationAction(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	baseC := tst.C.OcteliumC
	clusterCfg, err := baseC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	coreC := &registrationTestCoreClient{ResourceServiceClient: baseC.CoreC()}

	srv, err := initServer(ctx, &passkeyTestClient{ClientInterface: baseC, coreC: coreC}, clusterCfg)
	assert.Nil(t, err, "%+v", err)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  baseC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	beginRegistration := func(t *testing.T, usrT *tstuser.User) *authv1.RegisterAuthenticatorFinishRequest {
		t.Helper()

		coreC.updateAuthenticatorErr = nil
		coreC.updateSessionErr = nil
		coreC.preUpdateAuthenticator = nil

		authn, err := srv.doCreateAuthenticator(getCtxRT(usrT), &authv1.CreateAuthenticatorRequest{
			Type: authv1.Authenticator_Status_TOTP,
		})
		assert.Nil(t, err, "%+v", err)

		resp, err := srv.doRegisterAuthenticatorBegin(getCtxRT(usrT), &authv1.RegisterAuthenticatorBeginRequest{
			AuthenticatorRef: umetav1.GetObjectReference(authn),
		})
		assert.Nil(t, err, "%+v", err)

		k, err := otp.NewKeyFromURL(resp.ChallengeRequest.GetTotp().Url)
		assert.Nil(t, err)

		passcode, err := totp.GenerateCode(k.Secret(), time.Now())
		assert.Nil(t, err)

		coreC.updates = nil

		return &authv1.RegisterAuthenticatorFinishRequest{
			AuthenticatorRef: umetav1.GetObjectReference(authn),
			ChallengeResponse: &authv1.ChallengeResponse{
				Type: &authv1.ChallengeResponse_Totp{
					Totp: &authv1.ChallengeResponse_TOTP{
						Response: passcode,
					},
				},
			},
		}
	}

	newRegistration := func(t *testing.T,
		action corev1.Session_Status_AuthenticatorAction) (*tstuser.User, *authv1.RegisterAuthenticatorFinishRequest) {
		t.Helper()

		usrT, err := tstuser.NewUserWeb(baseC, adminSrv, nil, nil)
		assert.Nil(t, err, "%+v", err)

		usrT.Session.Status.AuthenticatorAction = action
		usrT.Session, err = baseC.CoreC().UpdateSession(ctx, usrT.Session)
		assert.Nil(t, err)

		return usrT, beginRegistration(t, usrT)
	}

	check := func(t *testing.T, usrT *tstuser.User, req *authv1.RegisterAuthenticatorFinishRequest,
		isRegistered bool, action corev1.Session_Status_AuthenticatorAction) {
		t.Helper()

		authn, err := baseC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{Uid: req.AuthenticatorRef.Uid})
		assert.Nil(t, err)
		assert.Equal(t, isRegistered, authn.Status.IsRegistered)

		sess, err := baseC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: usrT.Session.Metadata.Uid})
		assert.Nil(t, err)
		assert.Equal(t, action, sess.Status.AuthenticatorAction)
	}

	for _, action := range []corev1.Session_Status_AuthenticatorAction{
		corev1.Session_Status_REGISTRATION_REQUIRED,
		corev1.Session_Status_REGISTRATION_RECOMMENDED,
	} {
		t.Run(action.String(), func(t *testing.T) {
			t.Run("Success", func(t *testing.T) {
				usrT, req := newRegistration(t, action)

				_, err := srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), req)
				assert.Nil(t, err, "%+v", err)
				assert.Equal(t, []string{"Authenticator", "Session"}, coreC.updates)
				check(t, usrT, req, true, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET)
			})

			t.Run("UpdateAuthenticatorError", func(t *testing.T) {
				usrT, req := newRegistration(t, action)
				coreC.updateAuthenticatorErr = status.Error(codes.Internal, "internal")

				_, err := srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), req)
				assert.True(t, grpcerr.IsInternal(err), "%+v", err)
				check(t, usrT, req, false, action)

				coreC.updateAuthenticatorErr = nil

				_, err = srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), req)
				assert.Nil(t, err, "%+v", err)
				check(t, usrT, req, true, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET)
			})

			t.Run("UpdateAuthenticatorConflict", func(t *testing.T) {
				usrT, req := newRegistration(t, action)
				coreC.preUpdateAuthenticator = func(req *corev1.Authenticator) {
					authn, err := baseC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{Uid: req.Metadata.Uid})
					assert.Nil(t, err)
					authn.Spec.DisplayName = "changed"
					_, err = baseC.CoreC().UpdateAuthenticator(ctx, authn)
					assert.Nil(t, err)
				}

				_, err := srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), req)
				assert.NotNil(t, err)
				check(t, usrT, req, false, action)
			})

			t.Run("UpdateSessionError", func(t *testing.T) {
				usrT, req := newRegistration(t, action)
				coreC.updateSessionErr = status.Error(codes.Internal, "internal")

				_, err := srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), req)
				assert.True(t, grpcerr.IsInternal(err), "%+v", err)
				check(t, usrT, req, true, action)

				coreC.updateSessionErr = nil
				_, err = srv.doCreateAuthenticator(getCtxRT(usrT), &authv1.CreateAuthenticatorRequest{
					Type: authv1.Authenticator_Status_TOTP,
				})
				assert.True(t, grpcerr.IsPermissionDenied(err), "%+v", err)

				setTstLastAuthenticator(t, srv, usrT.Session.Metadata.Uid, corev1.Authenticator_Status_TOTP, 0)
				req = beginRegistration(t, usrT)

				_, err = srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), req)
				assert.Nil(t, err, "%+v", err)
				check(t, usrT, req, true, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET)
			})
		})
	}

	t.Run("ActionUnset", func(t *testing.T) {
		usrT, req := newRegistration(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET)

		_, err := srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), req)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, []string{"Authenticator"}, coreC.updates)
		check(t, usrT, req, true, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET)
	})
}

func TestIsAuthenticationAttemptTimeoutExceeded(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)

	srv, err := initServer(ctx, fakeC.OcteliumC, clusterCfg)
	assert.Nil(t, err, "%+v", err)

	assert.False(t, srv.isAuthenticationAttemptTimeoutExceeded(&corev1.Authenticator{
		Status: &corev1.Authenticator_Status{
			AuthenticationAttempt: &corev1.Authenticator_Status_AuthenticationAttempt{
				CreatedAt: pbutils.Now(),
			},
		},
	}))

	assert.False(t, srv.isAuthenticationAttemptTimeoutExceeded(&corev1.Authenticator{
		Status: &corev1.Authenticator_Status{
			AuthenticationAttempt: &corev1.Authenticator_Status_AuthenticationAttempt{
				CreatedAt: pbutils.Timestamp(time.Now().Add(-1 * time.Minute)),
			},
		},
	}))

	assert.True(t, srv.isAuthenticationAttemptTimeoutExceeded(&corev1.Authenticator{
		Status: &corev1.Authenticator_Status{
			AuthenticationAttempt: &corev1.Authenticator_Status_AuthenticationAttempt{
				CreatedAt: pbutils.Timestamp(time.Now().Add(-25 * time.Minute)),
			},
		},
	}))
}

func TestDoPostAuthenticatorAuthenticationRules(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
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

	srv, err := initServer(ctx, fakeC.OcteliumC, cc)
	assert.Nil(t, err, "%+v", err)

	{
		assert.Nil(t, srv.doPostAuthenticatorAuthenticationRules(ctx, cc, nil, nil, nil, nil))
	}

	{
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: "3 > 2",
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_Rule_DENY,
				},
			},
		}
		assert.NotNil(t, srv.doPostAuthenticatorAuthenticationRules(ctx, cc, nil, nil, nil, nil))
	}

	{
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: "3 > 2",
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_Rule_DENY,
				},

				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: "3 > 2",
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_Rule_ALLOW,
				},
			},
		}
		assert.NotNil(t, srv.doPostAuthenticatorAuthenticationRules(ctx, cc, nil, nil, nil, nil))
	}

	{
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: "3 > 2",
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_Rule_ALLOW,
				},

				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: "3 > 2",
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_Rule_DENY,
				},
			},
		}
		assert.Nil(t, srv.doPostAuthenticatorAuthenticationRules(ctx, cc, nil, nil, nil, nil))
	}

	{
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: "3 > 2",
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_Rule_ALLOW,
				},
			},
		}
		assert.Nil(t, srv.doPostAuthenticatorAuthenticationRules(ctx, cc, nil, nil, nil, nil))
	}

	{
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `ctx.info.aal == "AAL1"`,
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_Rule_DENY,
				},
			},
		}
		assert.NotNil(t, srv.doPostAuthenticatorAuthenticationRules(ctx, cc, nil, nil, nil,
			&corev1.Session_Status_Authentication_Info{
				Aal: corev1.Session_Status_Authentication_Info_AAL1,
			}))
	}

	{

		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: fmt.Sprintf(`ctx.user.metadata.uid == "%s"`, usrT.Usr.Metadata.Uid),
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_Rule_DENY,
				},
			},
		}
		assert.NotNil(t, srv.doPostAuthenticatorAuthenticationRules(ctx, cc, nil, usrT.Session, usrT.Usr,
			&corev1.Session_Status_Authentication_Info{
				Aal: corev1.Session_Status_Authentication_Info_AAL1,
			}))
	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			PostAuthenticationRules: []*corev1.ClusterConfig_Spec_Authenticator_Rule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `int(ctx.user.metadata.name) > 0`,
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_Rule_DENY,
				},
			},
		}
		assert.NotNil(t, srv.doPostAuthenticatorAuthenticationRules(ctx, cc, nil, usrT.Session, usrT.Usr,
			&corev1.Session_Status_Authentication_Info{}))
	}
}

func TestValidatePreChallenge(t *testing.T) {
	s := &server{}

	getPreChallenge := func(intermediates [][]byte) *authv1.RegisterAuthenticatorBeginRequest_PreChallenge {
		return &authv1.RegisterAuthenticatorBeginRequest_PreChallenge{
			Type: &authv1.RegisterAuthenticatorBeginRequest_PreChallenge_Tpm{
				Tpm: &authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM{
					AkBytes: []byte("akBytes"),
					EkType: &authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM_EkPublicKey{
						EkPublicKey: []byte("ekPublicKey"),
					},
					AttestationParameters: &authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM_AttestationParameters{
						Public:            []byte("public"),
						CreateData:        []byte("createData"),
						CreateAttestation: []byte("createAttestation"),
						CreateSignature:   []byte("createSignature"),
					},
					EkCertificateIntermediatesDER: intermediates,
				},
			},
		}
	}

	assert.Nil(t, s.validatePreChallenge(nil))
	assert.Nil(t, s.validatePreChallenge(getPreChallenge(nil)))
	assert.Nil(t, s.validatePreChallenge(getPreChallenge([][]byte{
		[]byte("intermediate"),
	})))

	assert.NotNil(t, s.validatePreChallenge(getPreChallenge([][]byte{
		[]byte("intermediate"), {}, []byte("intermediate"),
	})))

	assert.NotNil(t, s.validatePreChallenge(getPreChallenge([][]byte{
		make([]byte, 3001),
	})))

	{
		var intermediates [][]byte
		for i := 0; i < 5; i++ {
			intermediates = append(intermediates, []byte("intermediate"))
		}

		assert.NotNil(t, s.validatePreChallenge(getPreChallenge(intermediates)))
	}
}

func TestValidateChallengeResponse(t *testing.T) {
	srv := &server{}

	tests := []struct {
		name string
		req  *authv1.ChallengeResponse
		code codes.Code
	}{
		{name: "Nil", code: codes.InvalidArgument},
		{name: "Empty", req: &authv1.ChallengeResponse{}, code: codes.InvalidArgument},
		{
			name: "EmptyTOTP",
			req: &authv1.ChallengeResponse{Type: &authv1.ChallengeResponse_Totp{
				Totp: &authv1.ChallengeResponse_TOTP{},
			}},
			code: codes.InvalidArgument,
		},
		{
			name: "TOTP",
			req: &authv1.ChallengeResponse{Type: &authv1.ChallengeResponse_Totp{
				Totp: &authv1.ChallengeResponse_TOTP{Response: "123456"},
			}},
		},
		{
			name: "PaddedTOTP",
			req: &authv1.ChallengeResponse{Type: &authv1.ChallengeResponse_Totp{
				Totp: &authv1.ChallengeResponse_TOTP{Response: " \t123456\r\n"},
			}},
		},
		{
			name: "MaxTOTP",
			req: &authv1.ChallengeResponse{Type: &authv1.ChallengeResponse_Totp{
				Totp: &authv1.ChallengeResponse_TOTP{Response: strings.Repeat("1", 16)},
			}},
		},
		{
			name: "OversizedTOTP",
			req: &authv1.ChallengeResponse{Type: &authv1.ChallengeResponse_Totp{
				Totp: &authv1.ChallengeResponse_TOTP{Response: strings.Repeat("1", 17)},
			}},
			code: codes.InvalidArgument,
		},
		{
			name: "EmptyFIDO",
			req: &authv1.ChallengeResponse{Type: &authv1.ChallengeResponse_Fido{
				Fido: &authv1.ChallengeResponse_FIDO{},
			}},
			code: codes.InvalidArgument,
		},
		{
			name: "MaxFIDO",
			req: &authv1.ChallengeResponse{Type: &authv1.ChallengeResponse_Fido{
				Fido: &authv1.ChallengeResponse_FIDO{Response: strings.Repeat("a", 30000)},
			}},
		},
		{
			name: "OversizedFIDO",
			req: &authv1.ChallengeResponse{Type: &authv1.ChallengeResponse_Fido{
				Fido: &authv1.ChallengeResponse_FIDO{Response: strings.Repeat("a", 30001)},
			}},
			code: codes.InvalidArgument,
		},
	}

	for _, n := range []int{0, 7, 8, 256, 257} {
		code := codes.OK
		if n < 8 || n > 256 {
			code = codes.InvalidArgument
		}
		tests = append(tests, struct {
			name string
			req  *authv1.ChallengeResponse
			code codes.Code
		}{
			name: fmt.Sprintf("TPM%d", n),
			req: &authv1.ChallengeResponse{Type: &authv1.ChallengeResponse_Tpm{
				Tpm: &authv1.ChallengeResponse_TPM{Response: make([]byte, n)},
			}},
			code: code,
		})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.code, status.Code(srv.validateChallengeResponse(tt.req)))
		})
	}
}

func TestValidatePreChallengeFields(t *testing.T) {
	srv := &server{}

	newReq := func() *authv1.RegisterAuthenticatorBeginRequest_PreChallenge {
		return &authv1.RegisterAuthenticatorBeginRequest_PreChallenge{
			Type: &authv1.RegisterAuthenticatorBeginRequest_PreChallenge_Tpm{
				Tpm: &authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM{
					AkBytes: []byte("ak"),
					EkType: &authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM_EkCertificateDER{
						EkCertificateDER: []byte("certificate"),
					},
					AttestationParameters: &authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM_AttestationParameters{
						Public:            []byte("public"),
						CreateData:        []byte("data"),
						CreateAttestation: []byte("attestation"),
						CreateSignature:   []byte("signature"),
					},
				},
			},
		}
	}

	fields := []struct {
		name string
		set  func(*authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM, []byte)
	}{
		{"AK", func(req *authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM, val []byte) { req.AkBytes = val }},
		{"EKCertificate", func(req *authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM, val []byte) {
			req.EkType = &authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM_EkCertificateDER{EkCertificateDER: val}
		}},
		{"EKPublicKey", func(req *authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM, val []byte) {
			req.EkType = &authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM_EkPublicKey{EkPublicKey: val}
		}},
		{"Public", func(req *authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM, val []byte) {
			req.AttestationParameters.Public = val
		}},
		{"CreateData", func(req *authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM, val []byte) {
			req.AttestationParameters.CreateData = val
		}},
		{"CreateAttestation", func(req *authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM, val []byte) {
			req.AttestationParameters.CreateAttestation = val
		}},
		{"CreateSignature", func(req *authv1.RegisterAuthenticatorBeginRequest_PreChallenge_TPM, val []byte) {
			req.AttestationParameters.CreateSignature = val
		}},
	}

	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			for _, n := range []int{0, 1, 3000, 3001} {
				req := newReq()
				field.set(req.GetTpm(), make([]byte, n))
				err := srv.validatePreChallenge(req)
				if n == 0 || n > 3000 {
					assert.Equal(t, codes.InvalidArgument, status.Code(err), "len: %d", n)
				} else {
					assert.Nil(t, err, "len: %d", n)
				}
			}
		})
	}

	{
		req := newReq()
		req.GetTpm().EkType = nil
		assert.Equal(t, codes.InvalidArgument, status.Code(srv.validatePreChallenge(req)))
	}
	{
		req := newReq()
		req.GetTpm().AttestationParameters = nil
		assert.Equal(t, codes.InvalidArgument, status.Code(srv.validatePreChallenge(req)))
	}
}

func TestPrependToLastAttempts(t *testing.T) {
	srv := &server{}

	for _, n := range []int{0, 1, 9, 10, 20} {
		authn := &corev1.Authenticator{
			Status: &corev1.Authenticator_Status{
				AuthenticationAttempt: &corev1.Authenticator_Status_AuthenticationAttempt{
					CreatedAt:                 pbutils.Now(),
					DataMap:                   map[string][]byte{"secret": []byte("secret")},
					EncryptedChallengeRequest: &corev1.Authenticator_Status_EncryptedData{},
					EncryptedDataMap: map[string]*corev1.Authenticator_Status_EncryptedData{
						"secret": {},
					},
				},
			},
		}
		for range n {
			authn.Status.LastAuthenticationAttempts = append(authn.Status.LastAuthenticationAttempts,
				pbutils.Clone(authn.Status.AuthenticationAttempt).(*corev1.Authenticator_Status_AuthenticationAttempt))
		}

		attempt := authn.Status.AuthenticationAttempt
		srv.prependToLastAttempts(authn)
		assert.Nil(t, authn.Status.AuthenticationAttempt)
		assert.Equal(t, min(n+1, 10), len(authn.Status.LastAuthenticationAttempts))
		assert.Same(t, attempt, authn.Status.LastAuthenticationAttempts[0])
		assert.True(t, attempt.CompletedAt.IsValid())
		for _, itm := range authn.Status.LastAuthenticationAttempts {
			assert.Nil(t, itm.DataMap)
			assert.Nil(t, itm.EncryptedDataMap)
			assert.Nil(t, itm.EncryptedChallengeRequest)
		}

		srv.prependToLastAttempts(authn)
		assert.Equal(t, min(n+1, 10), len(authn.Status.LastAuthenticationAttempts))
	}
}

func TestRegisterAuthenticatorFinishRequiresMFA(t *testing.T) {
	ctx := context.Background()
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
	assert.Nil(t, err)
	authn, err := srv.doCreateAuthenticator(getCtxRT(usrT), &authv1.CreateAuthenticatorRequest{Type: authv1.Authenticator_Status_TOTP})
	assert.Nil(t, err)
	begin, err := srv.doRegisterAuthenticatorBegin(getCtxRT(usrT), &authv1.RegisterAuthenticatorBeginRequest{
		AuthenticatorRef: umetav1.GetObjectReference(authn),
	})
	assert.Nil(t, err)
	key, err := otp.NewKeyFromURL(begin.ChallengeRequest.GetTotp().Url)
	assert.Nil(t, err)
	code, err := totp.GenerateCode(key.Secret(), time.Now())
	assert.Nil(t, err)
	usrT.Session.Status.AuthenticatorAction = corev1.Session_Status_AUTHENTICATION_REQUIRED
	_, err = srv.octeliumC.CoreC().UpdateSession(ctx, usrT.Session)
	assert.Nil(t, err)

	res, err := srv.doRegisterAuthenticatorFinish(getCtxRT(usrT), &authv1.RegisterAuthenticatorFinishRequest{
		AuthenticatorRef: umetav1.GetObjectReference(authn),
		ChallengeResponse: &authv1.ChallengeResponse{Type: &authv1.ChallengeResponse_Totp{
			Totp: &authv1.ChallengeResponse_TOTP{Response: code},
		}},
	})
	assert.Nil(t, res)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	stored, err := srv.octeliumC.CoreC().GetAuthenticator(ctx, &rmetav1.GetOptions{Uid: authn.Metadata.Uid})
	assert.Nil(t, err)
	assert.False(t, stored.Status.IsRegistered)
	assert.NotNil(t, stored.Status.AuthenticationAttempt)
}
