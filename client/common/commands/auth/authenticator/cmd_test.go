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
	available *authv1.GetAvailableAuthenticatorResponse
}

func (s *testAuthServer) GetAvailableAuthenticator(ctx context.Context,
	req *authv1.GetAvailableAuthenticatorRequest) (*authv1.GetAvailableAuthenticatorResponse, error) {
	if s.available == nil {
		return nil, status.Error(codes.Unimplemented, "")
	}
	return s.available, nil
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

func TestGetAuthenticatorRef(t *testing.T) {
	totp := newTestAuthenticator("totp", authv1.Authenticator_Status_TOTP)
	other := newTestAuthenticator("other", authv1.Authenticator_Status_TOTP)
	tpm := newTestAuthenticator("tpm", authv1.Authenticator_Status_TPM)

	newAvailable := func(mainAuthn *authv1.Authenticator, authns ...*authv1.Authenticator) *authv1.GetAvailableAuthenticatorResponse {
		return &authv1.GetAvailableAuthenticatorResponse{
			MainAuthenticator:       mainAuthn,
			AvailableAuthenticators: authns,
		}
	}

	for _, tc := range []struct {
		name      string
		arg       string
		available *authv1.GetAvailableAuthenticatorResponse
		expected  string
		err       string
	}{
		{name: "by name", arg: "other", expected: "other"},
		{name: "only one", available: newAvailable(nil, totp), expected: "totp"},
		{name: "TPM by name", arg: "tpm", expected: "tpm"},
		{name: "main TPM", available: newAvailable(tpm, tpm), err: "No available TOTP Authenticator"},
		{name: "TOTP with a main TPM", available: newAvailable(tpm, tpm, totp), expected: "totp"},
		{name: "TOTP with a TPM", available: newAvailable(nil, tpm, totp), expected: "totp"},
		{name: "none", available: newAvailable(nil), err: "No available TOTP Authenticator"},
		{name: "other TPM", available: newAvailable(nil, tpm), err: "No available TOTP Authenticator"},
		{name: "many", available: newAvailable(tpm, tpm, totp, other), err: "more than one available Authenticator"},
		{name: "unimplemented", err: "Unimplemented"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DEBIAN_FRONTEND", "noninteractive")
			ref, err := getAuthenticatorRef(t.Context(), newTestClient(t, &testAuthServer{available: tc.available}), tc.arg)
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expected, ref.Name)
		})
	}
}

func TestGetAuthenticatorLabel(t *testing.T) {
	authn := newTestAuthenticator("totp-123", authv1.Authenticator_Status_TOTP)
	assert.Equal(t, "totp-123", getAuthenticatorLabel(authn))
	authn.Spec.DisplayName = "My phone"
	assert.Equal(t, "totp-123 (My phone)", getAuthenticatorLabel(authn))
}
