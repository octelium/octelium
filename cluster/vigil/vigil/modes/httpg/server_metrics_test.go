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

package httpg

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
)

func TestServerMetrics(t *testing.T) {
	const (
		smallSize = 1024
		largeSize = 1024 * 1024
	)

	for _, mode := range []corev1.Service_Spec_Mode{
		corev1.Service_Spec_LLM, corev1.Service_Spec_MCP, corev1.Service_Spec_HTTP,
	} {
		t.Run(mode.String(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			env := newLLMEnv(t, ctx)
			metricsReader := metricstest.New(t)
			env.startService(t, ctx, newTestPreAuthService(env, mode))
			addr := env.getURL(getTestPreAuthPath(mode))

			for _, size := range []int{smallSize, largeSize} {
				resp := doTestPreAuthRequest(t, addr,
					bytes.NewReader(newTestPreAuthBody(t, mode, "allowed", size)), nil)
				assert.Equal(t, http.StatusOK, resp.code, resp.body)

				resp = doTestPreAuthRequest(t, addr,
					bytes.NewReader(newTestPreAuthBody(t, mode, "denied", size)), nil)
				assert.Equal(t, http.StatusForbidden, resp.code, resp.body)
			}

			deleteTestSession(t, ctx, env)

			for _, size := range []int{smallSize, largeSize} {
				resp := doTestPreAuthRequest(t, addr,
					bytes.NewReader(newTestPreAuthBody(t, mode, "allowed", size)), nil)
				assert.Equal(t, http.StatusUnauthorized, resp.code, resp.body)
			}

			assert.Equal(t, 6.0, metricsReader.GetValue(metrics.AccessDecisions.Definition))
			for _, tc := range []struct {
				decision string
				reason   string
			}{
				{decision: metrics.DecisionAllowed, reason: corev1.AccessLog_Entry_Common_Reason_POLICY_MATCH.String()},
				{decision: metrics.DecisionDenied, reason: corev1.AccessLog_Entry_Common_Reason_POLICY_MATCH.String()},
				{decision: metrics.DecisionDenied, reason: metrics.DecisionReasonUnauthenticated},
			} {
				assert.Equal(t, 2.0, metricsReader.GetValue(metrics.AccessDecisions.Definition,
					metrics.AttrServiceAnonymous.Bool(false),
					metrics.AttrAccessStage.String(metrics.AccessStageRequest),
					metrics.AttrDecision.String(tc.decision),
					metrics.AttrReason.String(tc.reason)), "%s %s", tc.decision, tc.reason)
			}

			assert.Equal(t, 6, metricsReader.GetCount(metrics.HTTPServerRequestDuration.Definition))
			assert.Equal(t, 0.0, metricsReader.GetValue(metrics.AccessRequestActive.Definition))
			assert.Equal(t, 2.0, metricsReader.GetValue(metrics.UpstreamOperations.Definition))
			assert.Equal(t, 2.0, metricsReader.GetValue(metrics.UpstreamOperations.Definition,
				metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
		})
	}
}

func TestCloseRecordsStreams(t *testing.T) {
	closeServer := func(t *testing.T, srv *Server) {
		t.Helper()
		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			assert.Nil(t, srv.Close())
		}()
		select {
		case <-doneCh:
		case <-time.After(20 * time.Second):
			t.Fatal("The server did not close")
		}
	}

	t.Run("HTTP", func(t *testing.T) {
		reader := metricstest.New(t)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Upgrade") == "" {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Write([]byte("data: 1\n\n"))
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}

			conn, brw, err := w.(http.Hijacker).Hijack()
			if !assert.Nil(t, err) {
				return
			}
			defer conn.Close()
			conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n"))
			io.Copy(io.Discard, brw)
		}))
		defer upstream.Close()
		srv, addr := newTestAnonymousServer(t, corev1.Service_Spec_HTTP, upstream.Listener.Addr().String())

		for _, hdr := range []string{"", "Connection: Upgrade\r\nUpgrade: test\r\n"} {
			conn, err := net.Dial("tcp", addr)
			require.Nil(t, err)
			defer conn.Close()
			require.Nil(t, conn.SetDeadline(time.Now().Add(20*time.Second)))
			_, err = conn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\n" + hdr + "\r\n"))
			require.Nil(t, err)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			require.Nil(t, err)
			if hdr == "" {
				assert.Equal(t, http.StatusOK, resp.StatusCode)
			} else {
				assert.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
			}
		}
		require.Eventually(t, func() bool {
			return reader.GetValue(metrics.AccessSessionActive.Definition) == 2
		}, 5*time.Second, 10*time.Millisecond)
		assert.Zero(t, reader.GetCount(metrics.AccessSessionDuration.Definition))

		closeServer(t, srv)

		assert.Eventually(t, func() bool {
			return reader.GetValue(metrics.AccessSessionActive.Definition) == 0 &&
				reader.GetCount(metrics.AccessSessionDuration.Definition) == 2
		}, 400*time.Millisecond, 10*time.Millisecond, "the end of the streams must be known before the last export")
	})

	t.Run("GRPC", func(t *testing.T) {
		reader := metricstest.New(t)
		upstreamLis, err := net.Listen("tcp", "127.0.0.1:0")
		require.Nil(t, err)
		healthSrv := health.NewServer()
		grpcSrv := grpc.NewServer()
		grpc_health_v1.RegisterHealthServer(grpcSrv, healthSrv)
		go grpcSrv.Serve(upstreamLis)
		t.Cleanup(grpcSrv.Stop)
		srv, addr := newTestAnonymousServer(t, corev1.Service_Spec_GRPC, upstreamLis.Addr().String())

		w := newTestHealthWatch(t, addr)
		_, err = w.recvWithTimeout(t, 10*time.Second)
		require.Nil(t, err)
		assert.Equal(t, 1.0, reader.GetValue(metrics.AccessRequestActive.Definition))
		assert.Zero(t, reader.GetValue(metrics.GRPCCalls.Definition))

		closeServer(t, srv)

		assert.Eventually(t, func() bool {
			return reader.GetValue(metrics.AccessRequestActive.Definition) == 0 &&
				reader.GetValue(metrics.GRPCCalls.Definition,
					metrics.AttrRPCStatusCode.String("CANCELLED")) == 1
		}, 400*time.Millisecond, 10*time.Millisecond)
	})
}
