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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/browserorigin"
	"github.com/octelium/octelium/cluster/common/cache"
	"github.com/octelium/octelium/cluster/common/grpcutils"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	grpcmetadata "google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

func TestUnaryServerInterceptor(t *testing.T) {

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

	info := &grpc.UnaryServerInfo{
		FullMethod: "/octelium.api.main.auth.v1.MainService/AuthenticateWithRefreshToken",
	}

	{
		resp, err := srv.unaryServerInterceptor(ctx, &authv1.AuthenticateWithRefreshTokenRequest{},
			info, func(ctx context.Context, req any) (any, error) {
				return &authv1.SessionToken{AccessToken: "at"}, nil
			})
		assert.Nil(t, err)
		assert.Equal(t, "at", resp.(*authv1.SessionToken).AccessToken)
	}

	{
		resp, err := srv.unaryServerInterceptor(ctx, &authv1.AuthenticateWithRefreshTokenRequest{},
			info, func(ctx context.Context, req any) (any, error) {
				return nil, grpcutils.Unauthenticated("")
			})
		assert.Nil(t, resp)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
	}

	{
		var sess *corev1.Session
		resp, err := srv.unaryServerInterceptor(ctx, &authv1.AuthenticateWithRefreshTokenRequest{},
			info, func(ctx context.Context, req any) (any, error) {
				return nil, errors.Errorf("%s", sess.Metadata.Name)
			})
		assert.Nil(t, resp)
		assert.Equal(t, codes.Internal, status.Code(err))
	}

	{
		resp, err := srv.unaryServerInterceptor(ctx, &authv1.AuthenticateWithRefreshTokenRequest{},
			info, func(ctx context.Context, req any) (any, error) {
				panic("boom")
			})
		assert.Nil(t, resp)
		assert.Equal(t, codes.Internal, status.Code(err))
	}

	{
		resp, err := srv.unaryServerInterceptor(ctx, &authv1.AuthenticateWithRefreshTokenRequest{},
			info, func(ctx context.Context, req any) (any, error) {
				return &authv1.SessionToken{AccessToken: "at"}, errors.Errorf("err")
			})
		assert.NotNil(t, resp)
		assert.NotNil(t, err)
	}

	{
		resp, err := srv.unaryServerInterceptor(ctx, &authv1.AuthenticateWithRefreshTokenRequest{},
			info, func(ctx context.Context, req any) (any, error) {
				return nil, status.Error(codes.Unavailable, "dial tcp 10.0.0.1:8080")
			})
		assert.Nil(t, resp)
		assert.Equal(t, codes.Internal, status.Code(err))
		assert.NotContains(t, err.Error(), "10.0.0.1")
	}
}

func TestUnaryServerInterceptorCookieOrigin(t *testing.T) {
	ctx := context.Background()
	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)
	srv, err := initServer(ctx, tst.C.OcteliumC, clusterCfg)
	assert.Nil(t, err)
	srv.genCache.Set(systemServiceHostsCacheKey, []browserorigin.Host{
		{Name: "example.com"},
		{Name: "portal.example.com"},
		{Name: "cordium.example.com", AllowSubdomains: true},
	})

	info := &grpc.UnaryServerInfo{
		FullMethod: "/octelium.api.main.auth.v1.MainService/DeleteAuthenticator",
	}

	tests := []struct {
		name    string
		md      grpcmetadata.MD
		allowed bool
	}{
		{
			name:    "NoCookie",
			md:      grpcmetadata.MD{},
			allowed: true,
		},
		{
			name: "AccessCookieOnly",
			md: grpcmetadata.Pairs(
				"cookie", "octelium_auth=access",
			),
			allowed: true,
		},
		{
			name: "ExplicitRefreshToken",
			md: grpcmetadata.Pairs(
				"cookie", "octelium_rt=refresh",
				"x-octelium-refresh-token", "refresh",
				"x-octelium-origin", "https://evil.example.com",
			),
			allowed: true,
		},
		{
			name: "Apex",
			md: grpcmetadata.Pairs(
				"cookie", "octelium_rt=refresh",
				"x-octelium-origin", "https://example.com",
			),
			allowed: true,
		},
		{
			name: "Portal",
			md: grpcmetadata.Pairs(
				"cookie", "octelium_rt=refresh",
				"x-octelium-origin", "https://portal.example.com",
			),
			allowed: true,
		},
		{
			name: "SystemWildcard",
			md: grpcmetadata.Pairs(
				"cookie", "octelium_rt=refresh",
				"x-octelium-origin", "https://workspace.cordium.example.com",
			),
			allowed: true,
		},
		{
			name: "MissingOrigin",
			md:   grpcmetadata.Pairs("cookie", "octelium_rt=refresh"),
		},
		{
			name: "SiblingOrigin",
			md: grpcmetadata.Pairs(
				"cookie", "octelium_rt=refresh",
				"x-octelium-origin", "https://evil.example.com",
			),
		},
		{
			name: "AllowedHostWithPort",
			md: grpcmetadata.Pairs(
				"cookie", "octelium_rt=refresh",
				"x-octelium-origin", "https://portal.example.com:8443",
			),
		},
		{
			name: "DuplicateOrigin",
			md: grpcmetadata.MD{
				"cookie":            {"octelium_rt=refresh"},
				"x-octelium-origin": {"https://example.com", "https://evil.example.com"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			resp, err := srv.unaryServerInterceptor(
				grpcmetadata.NewIncomingContext(ctx, tt.md),
				&metav1.DeleteOptions{}, info,
				func(ctx context.Context, req any) (any, error) {
					called = true
					return &metav1.OperationResult{}, nil
				})

			if tt.allowed {
				assert.True(t, called)
				assert.NotNil(t, resp)
				assert.NoError(t, err)
			} else {
				assert.False(t, called)
				assert.Nil(t, resp)
				assert.Equal(t, codes.PermissionDenied, status.Code(err))
			}
		})
	}
}

func TestGetSystemServiceBrowserHosts(t *testing.T) {
	ctx := context.Background()
	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	clusterCfg, err := tst.C.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	assert.Nil(t, err)
	srv, err := initServer(ctx, tst.C.OcteliumC, clusterCfg)
	assert.Nil(t, err)

	ns, err := tst.C.OcteliumC.CoreC().GetNamespace(ctx, &rmetav1.GetOptions{Name: "default"})
	assert.Nil(t, err)

	for _, svc := range []*corev1.Service{
		{
			Metadata: &metav1.Metadata{Name: "default.default", IsSystem: true},
			Spec:     &corev1.Service_Spec{IsPublic: true},
			Status: &corev1.Service_Status{
				NamespaceRef:   &metav1.ObjectReference{Name: ns.Metadata.Name, Uid: ns.Metadata.Uid},
				ManagedService: &corev1.Service_Status_ManagedService{},
			},
		},
		{
			Metadata: &metav1.Metadata{Name: "portal.default", IsSystem: true},
			Spec:     &corev1.Service_Spec{IsPublic: true},
			Status: &corev1.Service_Status{
				NamespaceRef:   &metav1.ObjectReference{Name: ns.Metadata.Name, Uid: ns.Metadata.Uid},
				ManagedService: &corev1.Service_Status_ManagedService{},
			},
		},
		{
			Metadata: &metav1.Metadata{Name: "untrusted.default"},
			Spec:     &corev1.Service_Spec{IsPublic: true},
			Status: &corev1.Service_Status{
				NamespaceRef:   &metav1.ObjectReference{Name: ns.Metadata.Name, Uid: ns.Metadata.Uid},
				ManagedService: &corev1.Service_Status_ManagedService{},
			},
		},
	} {
		_, err := tst.C.OcteliumC.CoreC().CreateService(ctx, svc)
		assert.Nil(t, err)
	}

	hosts, err := srv.getSystemServiceBrowserHosts(ctx)
	assert.Nil(t, err)
	assert.Equal(t, []browserorigin.Host{
		{Name: "default.default.example.com"},
		{Name: "default.example.com"},
		{Name: "example.com"},
		{Name: "portal.default.example.com"},
		{Name: "portal.example.com"},
	}, hosts)
}

func TestShutdown(t *testing.T) {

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

	{
		srv.shutdown()
	}

	{
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		assert.Nil(t, err)

		srv.grpcSrv = grpc.NewServer()
		authv1.RegisterMainServiceServer(srv.grpcSrv, &authMainSvc{s: srv})

		srv.httpSrv = &http.Server{
			Handler: http.NewServeMux(),
		}

		go func() {
			srv.grpcSrv.Serve(lis)
		}()

		srv.shutdown()

		_, err = grpc.NewClient(lis.Addr().String(),
			grpc.WithTransportCredentials(insecure.NewCredentials()))
		assert.Nil(t, err)

		assert.Nil(t, srv.httpSrv.Shutdown(ctx))
	}
}

func newTestIdentityProvider(t *testing.T, ctx context.Context,
	srv *server, idpType corev1.IdentityProvider_Status_Type) *corev1.IdentityProvider {

	sec, err := srv.octeliumC.CoreC().CreateSecret(ctx, &corev1.Secret{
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

	idp, err := srv.octeliumC.CoreC().CreateIdentityProvider(ctx, &corev1.IdentityProvider{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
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
		Status: &corev1.IdentityProvider_Status{
			Type: idpType,
		},
	})
	assert.Nil(t, err)

	return idp
}

func TestGetWebProviderFromUID(t *testing.T) {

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

	{
		_, err := srv.getWebProviderFromUID(vutils.UUIDv4())
		assert.NotNil(t, err)
	}

	{
		_, err := srv.getWebProviderFromUID("")
		assert.NotNil(t, err)
	}

	idp := newTestIdentityProvider(t, ctx, srv, corev1.IdentityProvider_Status_GITHUB)

	assert.Nil(t, srv.setIdentityProviders(ctx))

	{
		provider, err := srv.getWebProviderFromUID(idp.Metadata.Uid)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, idp.Metadata.Uid, provider.Provider().Metadata.Uid)
	}

	{
		idp, err := srv.octeliumC.CoreC().GetIdentityProvider(ctx, &rmetav1.GetOptions{
			Uid: idp.Metadata.Uid,
		})
		assert.Nil(t, err)

		idp.Spec.IsDisabled = true
		idp, err = srv.octeliumC.CoreC().UpdateIdentityProvider(ctx, idp)
		assert.Nil(t, err)

		assert.Nil(t, srv.setIdentityProviders(ctx))

		_, err = srv.getWebProviderFromUID(idp.Metadata.Uid)
		assert.NotNil(t, err)

		idp.Spec.IsDisabled = false
		_, err = srv.octeliumC.CoreC().UpdateIdentityProvider(ctx, idp)
		assert.Nil(t, err, "%+v", err)

		assert.Nil(t, srv.setIdentityProviders(ctx))
	}

	{
		idp, err := srv.octeliumC.CoreC().GetIdentityProvider(ctx, &rmetav1.GetOptions{
			Uid: idp.Metadata.Uid,
		})
		assert.Nil(t, err)

		idp.Status.IsLocked = true
		idp, err = srv.octeliumC.CoreC().UpdateIdentityProvider(ctx, idp)
		assert.Nil(t, err)

		assert.Nil(t, srv.setIdentityProviders(ctx))

		_, err = srv.getWebProviderFromUID(idp.Metadata.Uid)
		assert.NotNil(t, err)

		idp.Status.IsLocked = false
		_, err = srv.octeliumC.CoreC().UpdateIdentityProvider(ctx, idp)
		assert.Nil(t, err)

		assert.Nil(t, srv.setIdentityProviders(ctx))
	}

	{
		idp, err := srv.octeliumC.CoreC().GetIdentityProvider(ctx, &rmetav1.GetOptions{
			Uid: idp.Metadata.Uid,
		})
		assert.Nil(t, err)

		idp.Status.Type = corev1.IdentityProvider_Status_TYPE_UNKNOWN
		idp, err = srv.octeliumC.CoreC().UpdateIdentityProvider(ctx, idp)
		assert.Nil(t, err)

		assert.Nil(t, srv.setIdentityProviders(ctx))

		_, err = srv.getWebProviderFromUID(idp.Metadata.Uid)
		assert.NotNil(t, err)
	}

	{
		_, err := srv.getAssertionProviderFromName(utilrand.GetRandomStringCanonical(8))
		assert.NotNil(t, err)
	}
}

func TestCheckMaxSessionsPerUser(t *testing.T) {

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
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
		assert.Nil(t, err)

		assert.Nil(t, srv.checkMaxSessionsPerUser(ctx, usrT.Usr, clusterCfg))
	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
		assert.Nil(t, err)

		usr, err := srv.octeliumC.CoreC().GetUser(ctx, &rmetav1.GetOptions{
			Uid: usrT.Usr.Metadata.Uid,
		})
		assert.Nil(t, err)

		usr.Spec.Session = &corev1.User_Spec_Session{
			MaxPerUser: 1,
		}

		assert.NotNil(t, srv.checkMaxSessionsPerUser(ctx, usr, clusterCfg))

		usr.Spec.Session.MaxPerUser = 1000
		assert.Nil(t, srv.checkMaxSessionsPerUser(ctx, usr, clusterCfg))
	}

	{
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
		assert.Nil(t, err)

		usr, err := srv.octeliumC.CoreC().GetUser(ctx, &rmetav1.GetOptions{
			Uid: usrT.Usr.Metadata.Uid,
		})
		assert.Nil(t, err)

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)

		cc.Spec.Session = &corev1.ClusterConfig_Spec_Session{
			Human: &corev1.ClusterConfig_Spec_Session_Human{
				MaxPerUser: 1,
			},
		}

		assert.NotNil(t, srv.checkMaxSessionsPerUser(ctx, usr, cc))

		cc.Spec.Session.Human.MaxPerUser = 500
		assert.Nil(t, srv.checkMaxSessionsPerUser(ctx, usr, cc))
	}
}

func TestGetAuthenticatorAction(t *testing.T) {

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

	idp := newTestIdentityProvider(t, ctx, srv, corev1.IdentityProvider_Status_GITHUB)

	newUser := func() *tstuser.User {
		usrT, err := tstuser.NewUserWithType(srv.octeliumC, adminSrv, nil, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
		assert.Nil(t, err)
		return usrT
	}

	matchAnyRule := func(effect corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_Effect) *corev1.ClusterConfig_Spec_Authenticator_EnforcementRule {
		return &corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
			Condition: &corev1.Condition{
				Type: &corev1.Condition_MatchAny{
					MatchAny: true,
				},
			},
			Effect: effect,
		}
	}

	{
		usrT := newUser()

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		cc.Spec.Authenticator = nil

		ret, err := srv.getAuthenticatorAction(ctx, cc, idp, usrT.Usr, usrT.Session)
		assert.Nil(t, err)
		assert.Equal(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, ret)
	}

	{
		usrT := newUser()

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{}

		ret, err := srv.getAuthenticatorAction(ctx, cc, idp, usrT.Usr, usrT.Session)
		assert.Nil(t, err)
		assert.Equal(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, ret)
	}

	{
		usrT := newUser()

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			RegistrationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
				matchAnyRule(corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE),
			},
		}

		ret, err := srv.getAuthenticatorAction(ctx, cc, idp, usrT.Usr, usrT.Session)
		assert.Nil(t, err)
		assert.Equal(t, corev1.Session_Status_REGISTRATION_REQUIRED, ret)
	}

	{
		usrT := newUser()

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			RegistrationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
				matchAnyRule(corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_RECOMMEND),
			},
		}

		ret, err := srv.getAuthenticatorAction(ctx, cc, idp, usrT.Usr, usrT.Session)
		assert.Nil(t, err)
		assert.Equal(t, corev1.Session_Status_REGISTRATION_RECOMMENDED, ret)
	}

	{
		usrT := newUser()

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			RegistrationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
				matchAnyRule(corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_IGNORE),
			},
		}

		ret, err := srv.getAuthenticatorAction(ctx, cc, idp, usrT.Usr, usrT.Session)
		assert.Nil(t, err)
		assert.Equal(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, ret)
	}

	{
		usrT := newUser()

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			RegistrationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `ctx.user.metadata.name == "does-not-exist"`,
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
				},
			},
		}

		ret, err := srv.getAuthenticatorAction(ctx, cc, idp, usrT.Usr, usrT.Session)
		assert.Nil(t, err)
		assert.Equal(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, ret)
	}

	{
		usrT := newUser()

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			RegistrationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `int(ctx.user.metadata.name) > 0`,
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
				},
			},
		}

		ret, err := srv.getAuthenticatorAction(ctx, cc, idp, usrT.Usr, usrT.Session)
		assert.NotNil(t, err)
		assert.Equal(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, ret)
	}

	newAuthenticator := func(usrT *tstuser.User, typ corev1.Authenticator_Status_Type) {
		_, err := srv.octeliumC.CoreC().CreateAuthenticator(ctx, &corev1.Authenticator{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Authenticator_Spec{
				State: corev1.Authenticator_Spec_ACTIVE,
			},
			Status: &corev1.Authenticator_Status{
				UserRef:      umetav1.GetObjectReference(usrT.Usr),
				Type:         typ,
				IsRegistered: true,
			},
		})
		assert.Nil(t, err)
	}

	enforcementTests := []struct {
		name                 string
		authenticator        corev1.Authenticator_Status_Type
		authenticationEffect corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_Effect
		registrationEffect   corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_Effect
		expected             corev1.Session_Status_AuthenticatorAction
	}{
		{
			name:                 "EnforceWithAuthenticator",
			authenticator:        corev1.Authenticator_Status_TOTP,
			authenticationEffect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
			expected:             corev1.Session_Status_AUTHENTICATION_REQUIRED,
		},
		{
			name:                 "EnforceWithAuthenticatorAndRegistrationIgnore",
			authenticator:        corev1.Authenticator_Status_TOTP,
			authenticationEffect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
			registrationEffect:   corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_IGNORE,
			expected:             corev1.Session_Status_AUTHENTICATION_REQUIRED,
		},
		{
			name:                 "RecommendWithAuthenticator",
			authenticator:        corev1.Authenticator_Status_TOTP,
			authenticationEffect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_RECOMMEND,
			expected:             corev1.Session_Status_AUTHENTICATION_RECOMMENDED,
		},
		{
			name:                 "IgnoreWithAuthenticator",
			authenticator:        corev1.Authenticator_Status_TOTP,
			authenticationEffect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_IGNORE,
			registrationEffect:   corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
			expected:             corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET,
		},
		{
			name:                 "EnforceWithoutAuthenticator",
			authenticationEffect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
			expected:             corev1.Session_Status_REGISTRATION_REQUIRED,
		},
		{
			name:                 "EnforceWithoutAuthenticatorAndRegistrationIgnore",
			authenticationEffect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
			registrationEffect:   corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_IGNORE,
			expected:             corev1.Session_Status_REGISTRATION_REQUIRED,
		},
		{
			name:                 "EnforceWithoutAuthenticatorAndRegistrationRecommend",
			authenticationEffect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
			registrationEffect:   corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_RECOMMEND,
			expected:             corev1.Session_Status_REGISTRATION_REQUIRED,
		},
		{
			name:                 "EnforceWithUnavailableAuthenticator",
			authenticator:        corev1.Authenticator_Status_TPM,
			authenticationEffect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
			expected:             corev1.Session_Status_REGISTRATION_REQUIRED,
		},
		{
			name:                 "RecommendWithoutAuthenticator",
			authenticationEffect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_RECOMMEND,
			expected:             corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET,
		},
		{
			name:                 "RecommendWithoutAuthenticatorAndRegistrationRecommend",
			authenticationEffect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_RECOMMEND,
			registrationEffect:   corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_RECOMMEND,
			expected:             corev1.Session_Status_REGISTRATION_RECOMMENDED,
		},
		{
			name:                 "IgnoreWithoutAuthenticatorAndRegistrationEnforce",
			authenticationEffect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_IGNORE,
			registrationEffect:   corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
			expected:             corev1.Session_Status_REGISTRATION_REQUIRED,
		},
	}

	for _, tt := range enforcementTests {
		t.Run(tt.name, func(t *testing.T) {
			usrT := newUser()
			usrT.Session.Status.IsBrowser = true

			if tt.authenticator != corev1.Authenticator_Status_TYPE_UNKNOWN {
				newAuthenticator(usrT, tt.authenticator)
			}

			cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
			assert.Nil(t, err)
			cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
				AuthenticationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
					matchAnyRule(tt.authenticationEffect),
				},
			}
			if tt.registrationEffect != corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_EFFECT_UNKNOWN {
				cc.Spec.Authenticator.RegistrationEnforcementRules = []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
					matchAnyRule(tt.registrationEffect),
				}
			}

			ret, err := srv.getAuthenticatorAction(ctx, cc, idp, usrT.Usr, usrT.Session)
			assert.Nil(t, err)
			assert.Equal(t, tt.expected, ret)
		})
	}

	{
		usrT := newUser()
		usrT.Session.Status.IsBrowser = true

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			AuthenticationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `ctx.user.metadata.name == "does-not-exist"`,
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
				},
			},
		}

		ret, err := srv.getAuthenticatorAction(ctx, cc, idp, usrT.Usr, usrT.Session)
		assert.Nil(t, err)
		assert.Equal(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, ret)
	}

	{
		usrT := newUser()
		usrT.Session.Status.IsBrowser = true

		cc, err := srv.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)
		cc.Spec.Authenticator = &corev1.ClusterConfig_Spec_Authenticator{
			AuthenticationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `int(ctx.user.metadata.name) > 0`,
						},
					},
					Effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
				},
			},
			RegistrationEnforcementRules: []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
				matchAnyRule(corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_IGNORE),
			},
		}

		ret, err := srv.getAuthenticatorAction(ctx, cc, idp, usrT.Usr, usrT.Session)
		assert.NotNil(t, err)
		assert.Equal(t, corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET, ret)
	}
}

func TestHTTPConcurrentInvalidRequests(t *testing.T) {
	srv := &server{rootURL: "https://example.com"}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /begin", srv.handleAuth)
	mux.HandleFunc("POST /oauth2/token", srv.handleOAuth2Token)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", srv.handleOAuth2Metadata)
	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)
	c := httpSrv.Client()
	c.Timeout = 10 * time.Second
	t.Cleanup(c.CloseIdleConnections)

	const workers = 32
	const attempts = 16
	errs := make(chan error, workers*attempts)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := range attempts {
				path, body, contentType := "/begin", `{"uid":`, "application/json"
				if (worker+i)%2 == 0 {
					path, body, contentType = "/oauth2/token", "grant_type=%zz", "application/x-www-form-urlencoded"
				}
				req, err := http.NewRequest(http.MethodPost, httpSrv.URL+path, strings.NewReader(body))
				if err != nil {
					errs <- err
					continue
				}
				req.Header.Set("Content-Type", contentType)
				req.Header.Set("X-Octelium-Origin", srv.rootURL)
				res, err := c.Do(req)
				if err != nil {
					errs <- err
					continue
				}
				_, err = io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if err == nil && res.StatusCode != http.StatusBadRequest {
					err = errors.Errorf("Unexpected status: %d", res.StatusCode)
				}
				if err == nil && len(res.Cookies()) != 0 {
					err = errors.Errorf("Invalid request received authentication cookies")
				}
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		assert.Nil(t, err)
	}

	res, err := c.Get(httpSrv.URL + "/.well-known/oauth-authorization-server")
	assert.Nil(t, err)
	defer res.Body.Close()
	assert.Equal(t, http.StatusOK, res.StatusCode)
	var info oauth2Metadata
	assert.Nil(t, json.NewDecoder(res.Body).Decode(&info))
	assert.Equal(t, srv.rootURL, info.Issuer)
	assert.Equal(t, srv.rootURL+"/oauth2/token", info.TokenEndpoint)
}

func newAuthGRPCTestClient(t *testing.T, srv *server) *grpc.ClientConn {
	t.Helper()

	lis := bufconn.Listen(1024 * 1024)
	grpcSrv := grpc.NewServer(
		grpc.MaxRecvMsgSize(200*1024),
		grpc.UnaryInterceptor(srv.unaryServerInterceptor),
	)
	authv1.RegisterMainServiceServer(grpcSrv, &authMainSvc{s: srv})
	go func() {
		grpcSrv.Serve(lis)
	}()

	conn, err := grpc.NewClient("passthrough:///authserver",
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	assert.Nil(t, err)
	t.Cleanup(func() {
		conn.Close()
		grpcSrv.Stop()
		lis.Close()
	})

	return conn
}

func TestGRPCEndpointsUnauthenticated(t *testing.T) {
	srv, _, _ := newWebAuthnTestEnv(t)
	conn := newAuthGRPCTestClient(t, srv)

	tests := []struct {
		name string
		req  proto.Message
		code codes.Code
	}{
		{"AuthenticateWithAuthenticationToken", &authv1.AuthenticateWithAuthenticationTokenRequest{}, codes.Unauthenticated},
		{"AuthenticateWithAssertion", &authv1.AuthenticateWithAssertionRequest{}, codes.Unauthenticated},
		{"AuthenticateWithRefreshToken", &authv1.AuthenticateWithRefreshTokenRequest{}, codes.Unauthenticated},
		{"AuthenticateWithAuthenticator", &authv1.AuthenticateWithAuthenticatorRequest{}, codes.Unauthenticated},
		{"Logout", &authv1.LogoutRequest{}, codes.Unauthenticated},
		{"RegisterDevice", &authv1.RegisterDeviceRequest{Info: &authv1.RegisterDeviceRequest_Info{
			Id: strings.Repeat("a", 64), OsType: authv1.RegisterDeviceRequest_Info_LINUX,
		}}, codes.Unauthenticated},
		{"RegisterDeviceBegin", &authv1.RegisterDeviceBeginRequest{Info: &authv1.RegisterDeviceRequest_Info{
			Id: strings.Repeat("a", 64), OsType: authv1.RegisterDeviceRequest_Info_LINUX,
		}}, codes.Unauthenticated},
		{"RegisterDeviceFinish", &authv1.RegisterDeviceFinishRequest{Uid: "abcdefghij"}, codes.Unauthenticated},
		{"GetAuthenticator", &metav1.GetOptions{}, codes.Unauthenticated},
		{"CreateAuthenticator", &authv1.CreateAuthenticatorRequest{}, codes.Unauthenticated},
		{"UpdateAuthenticator", &authv1.Authenticator{}, codes.Unauthenticated},
		{"ListAuthenticator", &authv1.ListAuthenticatorOptions{}, codes.Unauthenticated},
		{"DeleteAuthenticator", &metav1.DeleteOptions{}, codes.Unauthenticated},
		{"RegisterAuthenticatorBegin", &authv1.RegisterAuthenticatorBeginRequest{}, codes.Unauthenticated},
		{"RegisterAuthenticatorFinish", &authv1.RegisterAuthenticatorFinishRequest{
			ChallengeResponse: fidoChallengeResponse("response"),
		}, codes.Unauthenticated},
		{"AuthenticateAuthenticatorBegin", &authv1.AuthenticateAuthenticatorBeginRequest{}, codes.Unauthenticated},
		{"GetAvailableAuthenticator", &authv1.GetAvailableAuthenticatorRequest{}, codes.Unauthenticated},
		{"AuthenticateWithPasskeyBegin", &authv1.AuthenticateWithPasskeyBeginRequest{}, codes.InvalidArgument},
		{"AuthenticateWithPasskey", &authv1.AuthenticateWithPasskeyRequest{}, codes.InvalidArgument},
		{"RunDeviceProbeBegin", &authv1.RunDeviceProbeBeginRequest{}, codes.Unauthenticated},
		{"RunDeviceProbeFinish", &authv1.RunDeviceProbeFinishRequest{
			AttemptUID: strings.Repeat("a", 32),
			Results: []*authv1.DeviceProbeResult{
				{ProbeID: "probe-1", Status: authv1.DeviceProbeResult_NOT_FOUND},
			},
		}, codes.Unauthenticated},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			resp := &authv1.SessionToken{}
			err := conn.Invoke(ctx, "/octelium.api.main.auth.v1.MainService/"+tt.name, tt.req, resp)
			assert.Equal(t, tt.code, status.Code(err), "%+v", err)
			assert.Empty(t, resp.AccessToken)
			assert.Empty(t, resp.RefreshToken)
		})
	}
}

func TestGRPCCookieOriginMaliciousInputs(t *testing.T) {
	srv := &server{
		domain:   "example.com",
		genCache: cache.New[string, any](nil),
	}
	srv.genCache.Set(systemServiceHostsCacheKey, []browserorigin.Host{
		{Name: "example.com"},
	})

	origins := []string{
		"",
		"null",
		"http://example.com",
		"https://example.com.evil.test",
		"https://evil-example.com",
		"https://evil.test@example.com",
		"https://example.com@evil.test",
		"https://example.com/path",
		"https://example.com?query=value",
		"https://example.com#fragment",
		"https://example.com:443",
		"https://example.com, https://evil.test",
		"https://example.com\r\nX-Header: value",
	}

	for _, origin := range origins {
		t.Run(origin, func(t *testing.T) {
			called := false
			ctx := grpcmetadata.NewIncomingContext(context.Background(), grpcmetadata.Pairs(
				"cookie", "octelium_rt=refresh",
				"x-octelium-origin", origin,
			))
			resp, err := srv.unaryServerInterceptor(ctx, &metav1.DeleteOptions{},
				&grpc.UnaryServerInfo{FullMethod: "/octelium.api.main.auth.v1.MainService/DeleteAuthenticator"},
				func(ctx context.Context, req any) (any, error) {
					called = true
					return &metav1.OperationResult{}, nil
				})
			assert.False(t, called)
			assert.Nil(t, resp)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}

func TestGRPCConcurrentAuthenticationFailures(t *testing.T) {
	srv, _, adminSrv := newWebAuthnTestEnv(t)
	conn := newAuthGRPCTestClient(t, srv)
	c := authv1.NewMainServiceClient(conn)
	usrT, err := tstuser.NewUserWeb(srv.octeliumC, adminSrv, nil, nil)
	assert.Nil(t, err)
	before := pbutils.Clone(usrT.Session)
	beforeSessions, err := srv.octeliumC.CoreC().ListSession(context.Background(), &rmetav1.ListOptions{})
	assert.Nil(t, err)

	const workers = 32
	const attempts = 16
	start := make(chan struct{})
	type result struct {
		err  error
		code codes.Code
	}
	results := make(chan result, workers*attempts)
	var wg sync.WaitGroup

	for worker := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := range attempts {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				var err error
				code := codes.Unauthenticated
				switch (worker + i) % 4 {
				case 0:
					_, err = c.AuthenticateWithAuthenticationToken(ctx,
						&authv1.AuthenticateWithAuthenticationTokenRequest{AuthenticationToken: "invalid.token"})
				case 1:
					ctx = grpcmetadata.AppendToOutgoingContext(ctx, "x-octelium-refresh-token", "invalid.token")
					_, err = c.AuthenticateWithRefreshToken(ctx, &authv1.AuthenticateWithRefreshTokenRequest{})
				case 2:
					_, err = c.AuthenticateWithAssertion(ctx, &authv1.AuthenticateWithAssertionRequest{Assertion: "invalid.token"})
				case 3:
					ctx = grpcmetadata.AppendToOutgoingContext(ctx, "x-octelium-refresh-token", usrT.GetAccessToken().RefreshToken)
					_, err = c.ListAuthenticator(ctx, &authv1.ListAuthenticatorOptions{})
					code = codes.OK
				}
				cancel()
				results <- result{err: err, code: code}
			}
		}()
	}

	close(start)
	wg.Wait()
	close(results)
	for res := range results {
		assert.Equal(t, res.code, status.Code(res.err), "%+v", res.err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx = grpcmetadata.AppendToOutgoingContext(ctx, "x-octelium-refresh-token", usrT.GetAccessToken().RefreshToken)
	res, err := c.ListAuthenticator(ctx, &authv1.ListAuthenticatorOptions{})
	assert.Nil(t, err)
	assert.Empty(t, res.Items)
	sess, err := srv.getSessionFromRefreshToken(context.Background(), usrT.GetAccessToken().RefreshToken)
	assert.Nil(t, err)
	assert.True(t, pbutils.IsEqual(before, sess))
	afterSessions, err := srv.octeliumC.CoreC().ListSession(context.Background(), &rmetav1.ListOptions{})
	assert.Nil(t, err)
	assert.Equal(t, len(beforeSessions.Items), len(afterSessions.Items))
}
