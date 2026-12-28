// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package authenticator

import (
	"context"
	"net"
	"testing"

	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type testAuthServer struct {
	authv1.UnimplementedMainServiceServer
	stepUpAuthenticators []*authv1.Authenticator
	authenticator        *authv1.Authenticator
	begins               []*authv1.AuthenticateAuthenticatorBeginRequest
	beginErr             codes.Code
}

func (s *testAuthServer) GetAvailableAuthenticator(ctx context.Context,
	req *authv1.GetAvailableAuthenticatorRequest) (*authv1.GetAvailableAuthenticatorResponse, error) {
	if !req.IsStepUp {
		return nil, status.Error(codes.InvalidArgument, "not a step-up")
	}
	return &authv1.GetAvailableAuthenticatorResponse{AvailableAuthenticators: s.stepUpAuthenticators}, nil
}

func (s *testAuthServer) GetAuthenticator(ctx context.Context, req *metav1.GetOptions) (*authv1.Authenticator, error) {
	return s.authenticator, nil
}

func (s *testAuthServer) AuthenticateAuthenticatorBegin(ctx context.Context,
	req *authv1.AuthenticateAuthenticatorBeginRequest) (*authv1.AuthenticateAuthenticatorBeginResponse, error) {
	s.begins = append(s.begins, req)
	return nil, status.Error(s.beginErr, "begin failed")
}

func newTestClient(t *testing.T, srv *testAuthServer) authv1.MainServiceClient {
	t.Helper()

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	grpcSrv := grpc.NewServer()
	authv1.RegisterMainServiceServer(grpcSrv, srv)
	go grpcSrv.Serve(lis)
	t.Cleanup(grpcSrv.Stop)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	return authv1.NewMainServiceClient(conn)
}

func newTestAuthenticator(name string, typ authv1.Authenticator_Status_Type) *authv1.Authenticator {
	return &authv1.Authenticator{
		Metadata: &metav1.Metadata{Name: name, Uid: name},
		Spec:     &authv1.Authenticator_Spec{},
		Status:   &authv1.Authenticator_Status{Type: typ, IsRegistered: true},
	}
}

func TestIsStepUp(t *testing.T) {
	totp := newTestAuthenticator("totp", authv1.Authenticator_Status_TOTP)
	fido := newTestAuthenticator("fido", authv1.Authenticator_Status_FIDO)
	tpm := newTestAuthenticator("tpm", authv1.Authenticator_Status_TPM)

	for _, tc := range []struct {
		name      string
		authn     *authv1.Authenticator
		mainAuthn *authv1.Authenticator
		isStepUp  bool
	}{
		{"no main Authenticator", totp, nil, false},
		{"main Authenticator", totp, totp, false},
		{"TOTP with a main TPM", totp, tpm, true},
		{"FIDO with a main TPM", fido, tpm, true},
		{"main TPM", tpm, tpm, false},
		{"TPM with another main Authenticator", tpm, totp, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.isStepUp, isStepUp(tc.authn, tc.mainAuthn))
		})
	}
}

func TestGetAuthenticator(t *testing.T) {
	totp := newTestAuthenticator("totp", authv1.Authenticator_Status_TOTP)
	other := newTestAuthenticator("other", authv1.Authenticator_Status_TOTP)
	tpm := newTestAuthenticator("tpm", authv1.Authenticator_Status_TPM)

	for _, tc := range []struct {
		name      string
		arg       string
		available []*authv1.Authenticator
		mainAuthn *authv1.Authenticator
		expected  string
		err       string
	}{
		{name: "by name", arg: "other", available: []*authv1.Authenticator{totp}, expected: "other"},
		{name: "only one", available: []*authv1.Authenticator{totp}, mainAuthn: tpm, expected: "totp"},
		{name: "main", mainAuthn: tpm, expected: "tpm"},
		{name: "none", err: "No available Authenticator"},
		{name: "many", available: []*authv1.Authenticator{totp, other}, err: "more than one available Authenticator"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DEBIAN_FRONTEND", "noninteractive")
			c := newTestClient(t, &testAuthServer{stepUpAuthenticators: tc.available, authenticator: other})
			authn, err := getAuthenticator(t.Context(), c, tc.arg, tc.mainAuthn)
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expected, authn.Metadata.Name)
		})
	}
}

func TestDoAuthenticateBegin(t *testing.T) {
	for _, isStepUp := range []bool{false, true} {
		for _, code := range []codes.Code{codes.AlreadyExists, codes.PermissionDenied} {
			srv := &testAuthServer{
				authenticator: newTestAuthenticator("totp", authv1.Authenticator_Status_TOTP),
				beginErr:      code,
			}
			tkn, err := doAuthenticate(t.Context(), newTestClient(t, srv), &metav1.ObjectReference{Name: "totp"}, isStepUp)
			assert.Nil(t, tkn)
			assert.Equal(t, code == codes.AlreadyExists, err == nil, "%+v", err)
			require.Len(t, srv.begins, 1)
			assert.Equal(t, isStepUp, srv.begins[0].IsStepUp)
			assert.Equal(t, "totp", srv.begins[0].AuthenticatorRef.Uid)
		}
	}
}

func TestGetAuthenticatorLabel(t *testing.T) {
	authn := newTestAuthenticator("totp-123", authv1.Authenticator_Status_TOTP)
	assert.Equal(t, "totp-123", getAuthenticatorLabel(authn))
	authn.Spec.DisplayName = "My phone"
	assert.Equal(t, "totp-123 (My phone)", getAuthenticatorLabel(authn))
}
