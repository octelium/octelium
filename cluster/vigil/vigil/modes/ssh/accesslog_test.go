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

package ssh

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"golang.org/x/crypto/ssh"
)

type tstSSHLogProcessor struct {
	records chan *corev1.AccessLog
}

func (p *tstSSHLogProcessor) Enabled(ctx context.Context, param sdklog.EnabledParameters) bool {
	return true
}

func (p *tstSSHLogProcessor) OnEmit(ctx context.Context, record *sdklog.Record) error {
	for _, field := range record.Body().AsMap() {
		if field.Key == "kind" && field.Value.AsString() == "AccessLog" {
			logE := &corev1.AccessLog{}
			if err := pbutils.UnmarshalJSONStrict([]byte(record.Body().String()), logE); err != nil {
				return err
			}
			p.records <- logE
			break
		}
	}
	return nil
}

func (p *tstSSHLogProcessor) Shutdown(ctx context.Context) error {
	return nil
}

func (p *tstSSHLogProcessor) ForceFlush(ctx context.Context) error {
	return nil
}

func newSSHLogRecorder(t *testing.T) <-chan *corev1.AccessLog {
	t.Helper()
	previous := otel.GetLoggerProvider()
	processor := &tstSSHLogProcessor{records: make(chan *corev1.AccessLog, 1024)}
	provider := sdklog.NewLoggerProvider(sdklog.WithProcessor(processor))
	otel.SetLoggerProvider(provider)
	t.Cleanup(func() {
		otel.SetLoggerProvider(previous)
		assert.Nil(t, provider.Shutdown(context.Background()))
	})
	return processor.records
}

func nextSSHAccessLog(t *testing.T, records <-chan *corev1.AccessLog,
	svcUID string, typ corev1.AccessLog_Entry_Info_SSH_Type) *corev1.AccessLog {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case logE := <-records:
			if logE.Entry.Common.ServiceRef.Uid == svcUID && logE.Entry.Info.GetSsh().GetType() == typ {
				return logE
			}
		case <-timeout:
			t.Fatalf("Timed out waiting for an SSH %s access log", typ)
			return nil
		}
	}
}

func assertNoSSHAccessLog(t *testing.T, records <-chan *corev1.AccessLog, svcUID string) {
	t.Helper()
	timeout := time.After(200 * time.Millisecond)
	for {
		select {
		case logE := <-records:
			assert.NotEqual(t, svcUID, logE.Entry.Common.ServiceRef.Uid, "Unexpected access log %+v", logE)
		case <-timeout:
			return
		}
	}
}

func tstReadUntilEOF(t *testing.T, r io.Reader) []byte {
	t.Helper()
	type readRes struct {
		data []byte
		err  error
	}
	resCh := make(chan readRes, 1)
	go func() {
		data, err := io.ReadAll(r)
		resCh <- readRes{data: data, err: err}
	}()

	select {
	case res := <-resCh:
		require.Nil(t, res.err, "%+v", res.err)
		return res.data
	case <-time.After(5 * time.Second):
		t.Fatal("Timed out waiting for EOF")
		return nil
	}
}

func TestSessionExecAccessLog(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command string
		program string
	}{
		{"Simple", "ls -la /tmp", "ls"},
		{"Path", "/usr/bin/curl -u admin:s3cr3t https://example.com", "curl"},
		{"Assignment", `TOKEN="my s3cr3t" OTHER=s3cr3t /usr/bin/curl -s https://example.com`, "curl"},
		{"Shell", `sh -c "curl -u admin:s3cr3t https://example.com"`, "sh"},
		{"List", "cd /tmp;mysql -ps3cr3t", "cd"},
		{"OnlyAssignment", "TOKEN=s3cr3t", ""},
		{"Option", "--password=s3cr3t ls", ""},
		{"Empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := newSSHLogRecorder(t)
			c := newTstDctx(t, true)

			ctx, cancelFn := context.WithCancel(context.Background())
			defer cancelFn()

			proxy := newTstSessionProxy(t, ctx, c)
			cmdCh := make(chan string, 1)
			proxy.handleExec(func(ch ssh.Channel, cmd string) {
				cmdCh <- cmd
				tstSendExitStatus(ch, 0)
				ch.Close()
			})

			errCh := make(chan error, 1)
			go func() {
				errCh <- proxy.sess.Run(tc.command)
			}()

			select {
			case err := <-errCh:
				assert.Nil(t, err, "%+v", err)
			case <-time.After(sshCommandTimeout):
				t.Fatal("Timed out while waiting for the ssh command to end")
			}

			assert.Equal(t, tc.command, <-cmdCh)

			logE := nextSSHAccessLog(t, records, c.svc.Metadata.Uid,
				corev1.AccessLog_Entry_Info_SSH_SESSION_REQUEST_EXEC)
			sshC := logE.Entry.Info.GetSsh()
			assert.Equal(t, tc.program, sshC.Program)
			assert.Equal(t, tc.command, sshC.GetSessionRequestExec().GetCommand())

			sshC.Details = nil
			jsn, err := pbutils.MarshalJSON(logE, false)
			require.Nil(t, err)
			assert.NotContains(t, string(jsn), "s3cr3t")
			if tc.program != "" {
				assert.Contains(t, string(jsn), tc.program)
			}
		})
	}

	t.Run("ShellRequest", func(t *testing.T) {
		records := newSSHLogRecorder(t)
		c := newTstDctx(t, true)

		require.Nil(t, c.setLogSessionDownstreamReq(&ssh.Request{Type: "shell"}, "session"))

		logE := nextSSHAccessLog(t, records, c.svc.Metadata.Uid,
			corev1.AccessLog_Entry_Info_SSH_SESSION_REQUEST_SHELL)
		assert.Empty(t, logE.Entry.Info.GetSsh().Program)
	})
}

func TestDirectTCPIPAccessLog(t *testing.T) {
	records := newSSHLogRecorder(t)
	metricsReader := metricstest.New(t)

	c := newTstDctx(t, true)
	c.svcConfig = &corev1.Service_Spec_Config{
		Type: &corev1.Service_Spec_Config_Ssh{
			Ssh: &corev1.Service_Spec_Config_SSH{
				EnableLocalPortForwarding: true,
			},
		},
	}

	downstreamChans, downstreamClient := newTstConnPair(t)
	upstreamChans, upstreamClient := newTstConnPair(t)
	c.remoteConn.sshClient = upstreamClient

	go func() {
		for nch := range upstreamChans {
			req, err := parseDirectTCPIPReq(nch.ExtraData())
			if err != nil || req.Port != 8080 {
				nch.Reject(ssh.ConnectionFailed, "connect failed")
				continue
			}

			ch, reqs, err := nch.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(reqs)
			go func() {
				defer ch.Close()
				io.Copy(ch, ch)
			}()
		}
	}()

	go func() {
		for nch := range downstreamChans {
			go c.handleDirectTCPIP(context.Background(), nch)
		}
	}()

	t.Run("Connected", func(t *testing.T) {
		conn, err := downstreamClient.Dial("tcp", "db.internal:8080")
		require.Nil(t, err, "%+v", err)

		_, err = conn.Write([]byte("ping"))
		require.Nil(t, err, "%+v", err)
		buf := make([]byte, 4)
		_, err = io.ReadFull(conn, buf)
		require.Nil(t, err, "%+v", err)
		assert.Equal(t, "ping", string(buf))

		logE := nextSSHAccessLog(t, records, c.svc.Metadata.Uid,
			corev1.AccessLog_Entry_Info_SSH_DIRECT_TCPIP_START)
		assert.Equal(t, c.id, logE.Entry.Common.ConnectionID)
		assert.Equal(t, corev1.AccessLog_Entry_Common_ALLOWED, logE.Entry.Common.Status)
		start := logE.Entry.Info.GetSsh().GetDirectTCPIPStart()
		require.NotNil(t, start)
		assert.Equal(t, "db.internal", start.Host)
		assert.Equal(t, int32(8080), start.Port)
		assert.False(t, start.IsFailed)

		conn.Close()

		logE = nextSSHAccessLog(t, records, c.svc.Metadata.Uid,
			corev1.AccessLog_Entry_Info_SSH_DIRECT_TCPIP_END)
		assert.Equal(t, c.id, logE.Entry.Common.ConnectionID)
		assertNoSSHAccessLog(t, records, c.svc.Metadata.Uid)
	})

	t.Run("Failed", func(t *testing.T) {
		for _, port := range []int{22, 5432, 6379} {
			conn, err := downstreamClient.Dial("tcp", net.JoinHostPort("10.0.0.7", strconv.Itoa(port)))
			require.Nil(t, err, "%+v", err)
			assert.Empty(t, tstReadUntilEOF(t, conn))
			conn.Close()

			logE := nextSSHAccessLog(t, records, c.svc.Metadata.Uid,
				corev1.AccessLog_Entry_Info_SSH_DIRECT_TCPIP_START)
			assert.Equal(t, c.id, logE.Entry.Common.ConnectionID)
			assert.Equal(t, corev1.AccessLog_Entry_Common_ALLOWED, logE.Entry.Common.Status)
			start := logE.Entry.Info.GetSsh().GetDirectTCPIPStart()
			require.NotNil(t, start)
			assert.Equal(t, "10.0.0.7", start.Host)
			assert.Equal(t, int32(port), start.Port)
			assert.True(t, start.IsFailed)
		}

		assertNoSSHAccessLog(t, records, c.svc.Metadata.Uid)
	})

	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.SSHChannels.Definition,
		metrics.AttrSSHChannelType.String("direct-tcpip"),
		metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
	assert.Equal(t, 3.0, metricsReader.GetValue(metrics.SSHChannels.Definition,
		metrics.AttrSSHChannelType.String("direct-tcpip"),
		metrics.AttrOutcome.String(metrics.OutcomeFailure)))
	assert.Equal(t, 4.0, metricsReader.GetValue(metrics.AccessIO.Definition,
		metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionReceive)))
}

func TestRejectedChannels(t *testing.T) {
	metricsReader := metricstest.New(t)

	c := newTstDctx(t, true)
	downstreamChans, downstreamClient := newTstConnPair(t)

	go func() {
		for nch := range downstreamChans {
			c.handleNewChannel(context.Background(), nch)
		}
	}()

	for _, typ := range []string{"x11", "tun@openssh.com", "direct-tcpip"} {
		_, _, err := downstreamClient.OpenChannel(typ, nil)
		assert.NotNil(t, err)
	}

	assert.Equal(t, 2.0, metricsReader.GetValue(metrics.SSHChannels.Definition,
		metrics.AttrSSHChannelType.String(metricutils.ValueOther),
		metrics.AttrOutcome.String(metrics.OutcomeRejected)))
	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.SSHChannels.Definition,
		metrics.AttrSSHChannelType.String("direct-tcpip"),
		metrics.AttrOutcome.String(metrics.OutcomeRejected)))
}
