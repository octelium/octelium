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

package ipc

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func getTestPipeName(t *testing.T) string {
	return fmt.Sprintf(`\\.\pipe\octelium-%d-%d`, os.Getpid(), time.Now().UnixNano())
}

func TestListen(t *testing.T) {
	lis, err := Listen(getTestPipeName(t))
	assert.Nil(t, err)
	assert.Nil(t, lis.Close())
}

func TestPeerPrincipal(t *testing.T) {
	addr := getTestPipeName(t)
	lis, err := Listen(addr)
	assert.Nil(t, err)
	t.Cleanup(func() {
		lis.Close()
	})

	type acceptResult struct {
		principal *Principal
		err       error
	}

	resCh := make(chan *acceptResult, 1)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			resCh <- &acceptResult{err: err}
			return
		}
		defer conn.Close()

		_, authInfo, err := NewTransportCredentials().ServerHandshake(conn)
		if err != nil {
			resCh <- &acceptResult{err: err}
			return
		}

		resCh <- &acceptResult{
			principal: authInfo.(*AuthInfo).Principal,
		}
	}()

	conn, err := Dial(context.Background(), addr)
	assert.Nil(t, err)
	t.Cleanup(func() {
		conn.Close()
	})

	current, err := user.Current()
	assert.Nil(t, err)

	res := <-resCh
	assert.Nil(t, res.err)
	assert.Equal(t, current.Uid, res.principal.ID)
	assert.Equal(t, int32(os.Getpid()), res.principal.PID)
	assert.Equal(t, AuthType, NewTransportCredentials().Info().SecurityProtocol)

	hasLoginSession, err := HasLoginSession(context.Background(), res.principal)
	assert.Nil(t, err)
	assert.Equal(t, isCurrentProcessInteractive(t), hasLoginSession)
}

func TestIsSystemPrincipal(t *testing.T) {
	assert.True(t, IsSystemPrincipal(&Principal{ID: "S-1-5-18"}))
	assert.False(t, IsSystemPrincipal(&Principal{ID: "S-1-5-19"}))
	assert.False(t, IsSystemPrincipal(&Principal{ID: "S-1-5-21-1-2-3-1001"}))
	assert.False(t, IsSystemPrincipal(&Principal{ID: "0"}))
	assert.False(t, IsSystemPrincipal(&Principal{}))
}

func TestGetPrincipal(t *testing.T) {
	_, err := GetPrincipal(context.Background())
	assert.NotNil(t, err)
}

func TestGetPeerPrincipalNonLocal(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	assert.Nil(t, err)
	t.Cleanup(func() {
		lis.Close()
	})

	errCh := make(chan error, 1)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()

		_, err = getPeerPrincipal(conn)
		errCh <- err
	}()

	conn, err := net.Dial("tcp", lis.Addr().String())
	assert.Nil(t, err)
	t.Cleanup(func() {
		conn.Close()
	})

	assert.NotNil(t, <-errCh)
}

func TestListenSingleton(t *testing.T) {
	addr := getTestPipeName(t)
	lis, err := Listen(addr)
	assert.Nil(t, err)
	t.Cleanup(func() {
		lis.Close()
	})

	_, err = Listen(addr)
	assert.NotNil(t, err)
}

func TestLookupPrincipal(t *testing.T) {
	current, err := user.Current()
	assert.Nil(t, err)

	pr, err := LookupPrincipal(current.Uid)
	assert.Nil(t, err)
	assert.Equal(t, current.Uid, pr.ID)
	assert.NotEmpty(t, pr.Name)
	assert.NotEmpty(t, pr.HomeDir)

	_, err = LookupPrincipal("not-a-sid")
	assert.NotNil(t, err)
}

func TestGetDefaultAddressOverride(t *testing.T) {
	t.Setenv("OCTELIUM_DAEMON_SOCKET", `\\.\pipe\custom-octelium`)
	assert.Equal(t, `\\.\pipe\custom-octelium`, GetDefaultAddress())
}

func TestWindowsPipeDialHonorsCompletedContext(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(fmt.Sprintf("deadline=%t", deadline), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			wantErr := context.Canceled
			if deadline {
				cancel()
				ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				wantErr = context.DeadlineExceeded
			} else {
				cancel()
			}
			defer cancel()
			conn, err := Dial(ctx, getTestPipeName(t))
			assert.ErrorIs(t, err, wantErr)
			assert.Nil(t, conn)
		})
	}
}

func TestWindowsPipeCloseUnblocksAcceptAndAllowsReopen(t *testing.T) {
	addr := getTestPipeName(t)
	for range 2 {
		lis, err := Listen(addr)
		require.NoError(t, err)
		t.Cleanup(func() { lis.Close() })
		done := make(chan error, 1)
		go func() {
			conn, err := lis.Accept()
			if conn != nil {
				conn.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			t.Fatalf("Accept returned before the listener was closed: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		require.NoError(t, lis.Close())
		select {
		case err := <-done:
			assert.Error(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("closing the named pipe did not release Accept")
		}
	}
}

func TestWindowsPipeDialCanBeCancelledWhileWaitingForAccept(t *testing.T) {
	addr := getTestPipeName(t)
	lis, err := Listen(addr)
	require.NoError(t, err)
	t.Cleanup(func() { lis.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		conn, err := Dial(ctx, addr)
		if conn != nil {
			conn.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("Dial returned before Accept or cancellation: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("cancelling the context did not release the named pipe dialer")
	}
}

func TestWindowsPipeReadDeadlineCanBeReset(t *testing.T) {
	addr := getTestPipeName(t)
	lis, err := Listen(addr)
	require.NoError(t, err)
	t.Cleanup(func() { lis.Close() })
	done := make(chan error, 1)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_, err = io.Copy(conn, conn)
		done <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := Dial(ctx, addr)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
	_, err = conn.Read(make([]byte, 1))
	var timeoutErr net.Error
	require.ErrorAs(t, err, &timeoutErr)
	assert.True(t, timeoutErr.Timeout())
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	for _, payload := range []string{"status\x00request", "connect example.com\r\n"} {
		_, err = io.WriteString(conn, payload)
		require.NoError(t, err)
		response := make([]byte, len(payload))
		_, err = io.ReadFull(conn, response)
		require.NoError(t, err)
		assert.Equal(t, payload, string(response))
	}
	require.NoError(t, conn.Close())
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("closing the client did not release the named pipe reader")
	}
}
