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

package connect

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/client/common/authenticator"
	"github.com/octelium/octelium/client/common/cliutils"
	"github.com/octelium/octelium/client/common/db"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/resolver"
	"google.golang.org/grpc/resolver/manual"
	"google.golang.org/grpc/status"
)

type testAccessTokenAuthServer struct {
	authv1.UnimplementedMainServiceServer
	refreshes       atomic.Int32
	authentications atomic.Int32
	refreshFn       func(ctx context.Context, attempt int32) (*authv1.SessionToken, error)
	authenticateFn  func(ctx context.Context, attempt int32) (*authv1.SessionToken, error)
}

func (s *testAccessTokenAuthServer) AuthenticateWithRefreshToken(ctx context.Context,
	req *authv1.AuthenticateWithRefreshTokenRequest) (*authv1.SessionToken, error) {
	return s.refreshFn(ctx, s.refreshes.Add(1))
}

func (s *testAccessTokenAuthServer) AuthenticateWithAuthenticationToken(ctx context.Context,
	req *authv1.AuthenticateWithAuthenticationTokenRequest) (*authv1.SessionToken, error) {
	return s.authenticateFn(ctx, s.authentications.Add(1))
}

type testAccessTokenAPI struct {
	testConnectAPI
	mu       sync.Mutex
	accepted string
	tokens   []string
	streamFn func(stream userv1.MainService_ConnectServer) error
}

func (s *testAccessTokenAPI) authenticate(ctx context.Context) error {
	md, _ := metadata.FromIncomingContext(ctx)
	var token string
	if val := md.Get("x-octelium-auth"); len(val) > 0 {
		token = val[0]
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = append(s.tokens, token)
	if token != s.accepted {
		return status.Error(codes.Unauthenticated, "Octelium: Unauthenticated")
	}

	return nil
}

func (s *testAccessTokenAPI) setAccepted(arg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accepted = arg
}

func (s *testAccessTokenAPI) getTokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.tokens...)
}

func (s *testAccessTokenAPI) GetService(ctx context.Context, req *metav1.GetOptions) (*userv1.Service, error) {
	if err := s.authenticate(ctx); err != nil {
		return nil, err
	}

	return testPublishedAPIService(req.Name, userv1.Service_Spec_TCP, 80), nil
}

func (s *testAccessTokenAPI) Connect(stream userv1.MainService_ConnectServer) error {
	if _, err := stream.Recv(); err != nil {
		return err
	}
	if err := s.authenticate(stream.Context()); err != nil {
		return err
	}
	if err := stream.Send(testConnectInitialState()); err != nil {
		return err
	}
	if s.streamFn != nil {
		return s.streamFn(stream)
	}

	<-stream.Context().Done()
	return stream.Context().Err()
}

func newTestSessionToken(name string) *authv1.SessionToken {
	return &authv1.SessionToken{
		AccessToken:           name,
		RefreshToken:          name + "-refresh",
		ExpiresIn:             4 * 3600,
		RefreshTokenExpiresIn: 24 * 3600,
	}
}

func newTestAccessTokenConnector(t *testing.T, opts *Opts,
	authSrv *testAccessTokenAuthServer, apiSrv *testAccessTokenAPI) (*Connector, *db.DB) {
	t.Helper()
	c, dbC, _ := newTestReliabilityConnector(t, opts)

	for _, key := range []string{
		"OCTELIUM_ACCESS_TOKEN", "OCTELIUM_ACCESS_TOKEN_FILE", "OCTELIUM_AUTH_PROXY_SOCKET",
		"OCTELIUM_AUTH_TOKEN", "OCTELIUM_AUTH_TOKEN_FILE", "OCTELIUM_AUTH_ASSERTION",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("OCTELIUM_INSECURE_TLS", "true")

	certSrv := httptest.NewTLSServer(nil)
	cert := certSrv.TLS.Certificates[0]
	certSrv.Close()

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	for _, scheme := range []string{"dns", "passthrough"} {
		previous := resolver.Get(scheme)
		r := manual.NewBuilderWithScheme(scheme)
		r.InitialState(resolver.State{Addresses: []resolver.Address{{Addr: lis.Addr().String()}}})
		resolver.Register(r)
		t.Cleanup(func() { resolver.Register(previous) })
	}

	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}})))
	authv1.RegisterMainServiceServer(grpcSrv, authSrv)
	userv1.RegisterMainServiceServer(grpcSrv, apiSrv)
	go grpcSrv.Serve(lis)
	t.Cleanup(grpcSrv.Stop)

	return c, dbC
}

func TestShouldRenewAccessToken(t *testing.T) {
	now := time.Now()

	for _, code := range allCodes {
		for _, isEnabled := range []bool{false, true} {
			for _, isAuthErr := range []bool{false, true} {
				for _, tt := range []struct {
					renewedAt time.Time
					isRecent  bool
				}{
					{time.Time{}, false},
					{now.Add(-2 * accessTokenRenewInterval), false},
					{now, true},
				} {
					c := &Connector{opts: &Opts{RenewAccessToken: isEnabled}}
					want := code == codes.Unauthenticated && isEnabled && !isAuthErr && !tt.isRecent

					for _, err := range []error{
						status.Error(code, "err"),
						errors.Wrap(status.Error(code, "err"), "Could not connect to API Server"),
					} {
						assert.Equal(t, want, c.shouldRenewAccessToken(tryConnectRet{
							err:       err,
							isAuthErr: isAuthErr,
						}, tt.renewedAt), "%s %+v %+v %+v", code, isEnabled, isAuthErr, tt)
					}
				}
			}
		}
	}

	c := &Connector{opts: &Opts{RenewAccessToken: true}}
	assert.False(t, c.shouldRenewAccessToken(tryConnectRet{}, time.Time{}))
	assert.False(t, c.shouldRenewAccessToken(tryConnectRet{err: errors.New("err")}, time.Time{}))
}

func TestRunRenewsRejectedAccessToken(t *testing.T) {
	for _, tt := range []struct {
		name            string
		publishServices []*PublishedService
	}{
		{"connect", nil},
		{"published-service", []*PublishedService{{Name: "svc.default", Address: "127.0.0.1"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			authSrv := &testAccessTokenAuthServer{
				refreshFn: func(ctx context.Context, _ int32) (*authv1.SessionToken, error) {
					md, _ := metadata.FromIncomingContext(ctx)
					assert.Equal(t, []string{"rejected-refresh"}, md.Get("x-octelium-refresh-token"))
					return newTestSessionToken("renewed"), nil
				},
			}
			apiSrv := &testAccessTokenAPI{accepted: "renewed"}

			opts := &Opts{RenewAccessToken: true, PublishServices: tt.publishServices}
			for _, svc := range opts.PublishServices {
				svc.Port = getTestAccessTokenFreePort(t)
			}
			c, dbC := newTestAccessTokenConnector(t, opts, authSrv, apiSrv)
			require.NoError(t, dbC.SetSessionToken(c.domain, newTestSessionToken("rejected")))

			ctx, cancel := context.WithTimeout(cliutils.WithDB(t.Context(), dbC), 30*time.Second)
			defer cancel()
			events, done := runTestReliabilityConnector(t, ctx, c)

			waitTestReliabilityEvent(t, events, EventTypeConnected, reconnectBackoffMax+5*time.Second)
			assert.Equal(t, int32(1), authSrv.refreshes.Load())
			tokens := apiSrv.getTokens()
			assert.Equal(t, "rejected", tokens[0])
			for _, token := range tokens[1:] {
				assert.Equal(t, "renewed", token)
			}
			stored, err := dbC.GetSessionToken(c.domain)
			require.NoError(t, err)
			assert.Equal(t, "renewed-refresh", stored.RefreshToken)

			cancel()
			assert.NoError(t, <-done)
		})
	}
}

func getTestAccessTokenFreePort(t *testing.T) int {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer lis.Close()
	return lis.Addr().(*net.TCPAddr).Port
}

func TestRunRenewsRejectedAccessTokenAfterEveryConnection(t *testing.T) {
	names := []string{"first", "second", "third"}
	authSrv := &testAccessTokenAuthServer{
		refreshFn: func(_ context.Context, attempt int32) (*authv1.SessionToken, error) {
			return newTestSessionToken(names[attempt]), nil
		},
	}
	apiSrv := &testAccessTokenAPI{accepted: names[0]}
	stopCh := make(chan struct{})
	apiSrv.streamFn = func(stream userv1.MainService_ConnectServer) error {
		select {
		case <-stopCh:
			return status.Error(codes.Unavailable, "restarting")
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}

	c, dbC := newTestAccessTokenConnector(t, &Opts{RenewAccessToken: true}, authSrv, apiSrv)
	require.NoError(t, dbC.SetSessionToken(c.domain, newTestSessionToken(names[0])))

	ctx, cancel := context.WithTimeout(cliutils.WithDB(t.Context(), dbC), 60*time.Second)
	defer cancel()
	events, done := runTestReliabilityConnector(t, ctx, c)

	waitTestReliabilityEvent(t, events, EventTypeConnected, 10*time.Second)
	for i, name := range names[1:] {
		apiSrv.setAccepted(name)
		stopCh <- struct{}{}
		waitTestReliabilityEvent(t, events, EventTypeConnected, 3*reconnectBackoffMax)
		assert.Equal(t, int32(i+1), authSrv.refreshes.Load())
	}
	assert.Equal(t, []string{"first", "first", "second", "second", "third"}, apiSrv.getTokens())

	cancel()
	assert.NoError(t, <-done)
}

func TestRunDoesNotRepeatAccessTokenRenewals(t *testing.T) {
	authSrv := &testAccessTokenAuthServer{
		refreshFn: func(_ context.Context, _ int32) (*authv1.SessionToken, error) {
			return newTestSessionToken("renewed"), nil
		},
	}
	apiSrv := &testAccessTokenAPI{accepted: "other"}
	c, dbC := newTestAccessTokenConnector(t, &Opts{RenewAccessToken: true}, authSrv, apiSrv)
	require.NoError(t, dbC.SetSessionToken(c.domain, newTestSessionToken("rejected")))

	ctx, cancel := context.WithTimeout(cliutils.WithDB(t.Context(), dbC), 60*time.Second)
	defer cancel()
	events, done := runTestReliabilityConnector(t, ctx, c)

	waitTestReliabilityEvent(t, events, EventTypeConnecting, 10*time.Second)
	for range 3 {
		ev := waitTestReliabilityEvent(t, events, EventTypeConnecting, 2*reconnectBackoffMax)
		assert.Equal(t, codes.Unauthenticated, status.Code(ev.Err))
	}
	assert.Equal(t, []string{"rejected", "renewed", "renewed"}, apiSrv.getTokens())
	assert.Equal(t, int32(1), authSrv.refreshes.Load())

	cancel()
	assert.NoError(t, <-done)
}

func TestRunRetriesFailedAccessTokenRenewals(t *testing.T) {
	authSrv := &testAccessTokenAuthServer{
		refreshFn: func(_ context.Context, attempt int32) (*authv1.SessionToken, error) {
			if attempt < 2 {
				return nil, status.Error(codes.FailedPrecondition, "not now")
			}
			return newTestSessionToken("renewed"), nil
		},
	}
	apiSrv := &testAccessTokenAPI{accepted: "renewed"}
	c, dbC := newTestAccessTokenConnector(t, &Opts{RenewAccessToken: true}, authSrv, apiSrv)
	require.NoError(t, dbC.SetSessionToken(c.domain, newTestSessionToken("rejected")))

	ctx, cancel := context.WithTimeout(cliutils.WithDB(t.Context(), dbC), 60*time.Second)
	defer cancel()
	events, done := runTestReliabilityConnector(t, ctx, c)

	waitTestReliabilityEvent(t, events, EventTypeConnected, 5*reconnectBackoffMax)
	assert.Equal(t, int32(2), authSrv.refreshes.Load())
	assert.Equal(t, []string{"rejected", "rejected", "renewed"}, apiSrv.getTokens())

	cancel()
	assert.NoError(t, <-done)
}

func TestRunAccessTokenRenewalUsesAuthenticationTokenFromEnv(t *testing.T) {
	authSrv := &testAccessTokenAuthServer{
		refreshFn: func(_ context.Context, _ int32) (*authv1.SessionToken, error) {
			return nil, status.Error(codes.Unauthenticated, "")
		},
		authenticateFn: func(_ context.Context, _ int32) (*authv1.SessionToken, error) {
			return newTestSessionToken("authenticated"), nil
		},
	}
	apiSrv := &testAccessTokenAPI{accepted: "authenticated"}
	c, dbC := newTestAccessTokenConnector(t, &Opts{RenewAccessToken: true}, authSrv, apiSrv)
	t.Setenv("OCTELIUM_AUTH_TOKEN", "auth-token")
	require.NoError(t, dbC.SetSessionToken(c.domain, newTestSessionToken("rejected")))

	ctx, cancel := context.WithTimeout(cliutils.WithDB(t.Context(), dbC), 30*time.Second)
	defer cancel()
	events, done := runTestReliabilityConnector(t, ctx, c)

	waitTestReliabilityEvent(t, events, EventTypeConnected, reconnectBackoffMax+5*time.Second)
	assert.Equal(t, int32(1), authSrv.refreshes.Load())
	assert.Equal(t, int32(1), authSrv.authentications.Load())
	assert.Equal(t, []string{"rejected", "authenticated"}, apiSrv.getTokens())

	cancel()
	assert.NoError(t, <-done)
}

func TestRunDoesNotRepeatRejectedAuthentication(t *testing.T) {
	authSrv := &testAccessTokenAuthServer{
		authenticateFn: func(_ context.Context, _ int32) (*authv1.SessionToken, error) {
			return nil, status.Error(codes.Unauthenticated, "")
		},
	}
	apiSrv := &testAccessTokenAPI{}
	c, dbC := newTestAccessTokenConnector(t, &Opts{RenewAccessToken: true}, authSrv, apiSrv)
	t.Setenv("OCTELIUM_AUTH_TOKEN", "auth-token")

	ctx, cancel := context.WithTimeout(cliutils.WithDB(t.Context(), dbC), 30*time.Second)
	defer cancel()
	events, done := runTestReliabilityConnector(t, ctx, c)

	waitTestReliabilityEvent(t, events, EventTypeConnecting, 10*time.Second)
	for i := range 2 {
		ev := waitTestReliabilityEvent(t, events, EventTypeConnecting, 2*reconnectBackoffMax)
		assert.Equal(t, codes.Unauthenticated, status.Code(ev.Err))
		assert.Equal(t, int32(i+1), authSrv.authentications.Load())
	}
	assert.Empty(t, apiSrv.getTokens())

	cancel()
	assert.NoError(t, <-done)
}

func TestRunDoesNotRenewAccessTokenByDefault(t *testing.T) {
	authSrv := &testAccessTokenAuthServer{
		refreshFn: func(_ context.Context, _ int32) (*authv1.SessionToken, error) {
			return newTestSessionToken("renewed"), nil
		},
	}
	apiSrv := &testAccessTokenAPI{accepted: "renewed"}
	c, dbC := newTestAccessTokenConnector(t, &Opts{}, authSrv, apiSrv)
	require.NoError(t, dbC.SetSessionToken(c.domain, newTestSessionToken("rejected")))

	ctx, cancel := context.WithTimeout(cliutils.WithDB(t.Context(), dbC), 30*time.Second)
	defer cancel()
	events, done := runTestReliabilityConnector(t, ctx, c)

	waitTestReliabilityEvent(t, events, EventTypeConnecting, 10*time.Second)
	for range 2 {
		waitTestReliabilityEvent(t, events, EventTypeConnecting, 2*reconnectBackoffMax)
	}
	assert.Equal(t, []string{"rejected", "rejected"}, apiSrv.getTokens())
	assert.Zero(t, authSrv.refreshes.Load())

	cancel()
	assert.NoError(t, <-done)
}

func TestRunCancellationInterruptsAccessTokenRenewal(t *testing.T) {
	renewing := make(chan struct{}, 1)
	authSrv := &testAccessTokenAuthServer{
		refreshFn: func(ctx context.Context, _ int32) (*authv1.SessionToken, error) {
			renewing <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	apiSrv := &testAccessTokenAPI{accepted: "renewed"}
	c, dbC := newTestAccessTokenConnector(t, &Opts{RenewAccessToken: true}, authSrv, apiSrv)
	require.NoError(t, dbC.SetSessionToken(c.domain, newTestSessionToken("rejected")))

	ctx, cancel := context.WithTimeout(cliutils.WithDB(t.Context(), dbC), 30*time.Second)
	defer cancel()
	_, done := runTestReliabilityConnector(t, ctx, c)

	select {
	case <-renewing:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the access token was not renewed")
	}

	startedAt := time.Now()
	cancel()
	assert.NoError(t, <-done)
	assert.Less(t, time.Since(startedAt), 3*time.Second)
	stored, err := dbC.GetSessionToken(c.domain)
	require.NoError(t, err)
	assert.Equal(t, "rejected-refresh", stored.RefreshToken)
}

func TestRenewAccessTokenIsBounded(t *testing.T) {
	authSrv := &testAccessTokenAuthServer{
		refreshFn: func(ctx context.Context, _ int32) (*authv1.SessionToken, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	c, dbC := newTestAccessTokenConnector(t, &Opts{RenewAccessToken: true}, authSrv, &testAccessTokenAPI{})
	require.NoError(t, dbC.SetSessionToken(c.domain, newTestSessionToken("rejected")))

	startedAt := time.Now()
	assert.Error(t, c.renewAccessToken(cliutils.WithDB(t.Context(), dbC)))
	assert.Less(t, time.Since(startedAt), accessTokenRenewTimeout+5*time.Second)
}

func TestRenewAccessTokenIsNonInteractive(t *testing.T) {
	authSrv := &testAccessTokenAuthServer{
		refreshFn: func(_ context.Context, _ int32) (*authv1.SessionToken, error) {
			return nil, status.Error(codes.Unauthenticated, "")
		},
	}
	c, dbC := newTestAccessTokenConnector(t, &Opts{RenewAccessToken: true}, authSrv, &testAccessTokenAPI{})
	require.NoError(t, dbC.SetSessionToken(c.domain, newTestSessionToken("rejected")))

	assert.ErrorIs(t, c.renewAccessToken(cliutils.WithDB(t.Context(), dbC)),
		authenticator.ErrAuthenticationRequired)
	assert.Equal(t, int32(1), authSrv.refreshes.Load())
}
