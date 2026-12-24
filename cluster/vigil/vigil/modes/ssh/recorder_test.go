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
	"bytes"
	"context"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const (
	tstRecordingStdin  = corev1.AccessLog_Entry_Info_SSH_SessionRecording_STDIN
	tstRecordingStdout = corev1.AccessLog_Entry_Info_SSH_SessionRecording_STDOUT
)

func tstGetSessionLogs(t *testing.T, records <-chan *corev1.AccessLog, svcUID string) []*corev1.AccessLog {
	t.Helper()
	var ret []*corev1.AccessLog
	timeout := time.After(5 * time.Second)
	for {
		select {
		case logE := <-records:
			if logE.Entry.Common.ServiceRef.Uid != svcUID {
				continue
			}
			ret = append(ret, logE)
			if logE.Entry.Info.GetSsh().Type == corev1.AccessLog_Entry_Info_SSH_SESSION_END {
				return ret
			}
		case <-timeout:
			t.Fatal("Timed out waiting for the SSH session end access log")
			return nil
		}
	}
}

func tstGetRecording(t *testing.T, logs []*corev1.AccessLog,
	typ corev1.AccessLog_Entry_Info_SSH_SessionRecording_Type) []byte {
	t.Helper()
	var ret []byte
	var seq int64
	start := logs[0]
	require.Equal(t, corev1.AccessLog_Entry_Info_SSH_SESSION_START, start.Entry.Info.GetSsh().Type)

	for _, logE := range logs {
		if logE.Entry.Info.GetSsh().Type != corev1.AccessLog_Entry_Info_SSH_SESSION_RECORDING {
			continue
		}
		recording := logE.Entry.Info.GetSsh().GetSessionRecording()
		require.NotNil(t, recording)
		require.Equal(t, seq, logE.Entry.Common.Sequence)
		require.Equal(t, start.Entry.Common.SessionID, logE.Entry.Common.SessionID)
		require.Equal(t, start.Entry.Common.ConnectionID, logE.Entry.Common.ConnectionID)
		require.LessOrEqual(t, len(recording.Data), maxSSHRecordingChunk)
		seq++
		if recording.Type == typ {
			ret = append(ret, recording.Data...)
		}
	}

	return ret
}

func TestSessionRecording(t *testing.T) {
	run := func(t *testing.T, opts recordOpts, stdin []byte,
		fn func(ch ssh.Channel, cmd string)) []*corev1.AccessLog {
		records := newSSHLogRecorder(t)
		c := newTstDctx(t, opts.skipRecording)
		c.recordOpts = opts

		res := tstRunSession(t, c, stdin, fn)
		assert.Nil(t, res.err, "%+v", res.err)

		return tstGetSessionLogs(t, records, c.svc.Metadata.Uid)
	}

	t.Run("Stdout", func(t *testing.T) {
		stdout := tstPayload(4*1024*1024 + 123)

		logs := run(t, recordOpts{}, nil, func(ch ssh.Channel, cmd string) {
			ch.Write(stdout)
			tstSendExitStatus(ch, 0)
			ch.Close()
		})

		assert.True(t, bytes.Equal(stdout, tstGetRecording(t, logs, tstRecordingStdout)))
		assert.Empty(t, tstGetRecording(t, logs, tstRecordingStdin))
	})

	t.Run("Stderr", func(t *testing.T) {
		stderr := tstPayload(1024*1024 + 123)

		logs := run(t, recordOpts{}, nil, func(ch ssh.Channel, cmd string) {
			ch.Stderr().Write(stderr)
			tstSendExitStatus(ch, 0)
			ch.Close()
		})

		assert.True(t, bytes.Equal(stderr, tstGetRecording(t, logs, tstRecordingStdout)))
	})

	t.Run("StdoutAndStderr", func(t *testing.T) {
		stdout := tstPayload(1024 * 1024)
		stderr := bytes.ToUpper(tstPayload(1024 * 1024))

		logs := run(t, recordOpts{}, nil, func(ch ssh.Channel, cmd string) {
			var wg sync.WaitGroup
			wg.Go(func() {
				ch.Write(stdout)
			})
			wg.Go(func() {
				ch.Stderr().Write(stderr)
			})
			wg.Wait()
			tstSendExitStatus(ch, 0)
			ch.Close()
		})

		var recordedStdout, recordedStderr []byte
		for _, b := range tstGetRecording(t, logs, tstRecordingStdout) {
			if b >= 'a' {
				recordedStdout = append(recordedStdout, b)
			} else {
				recordedStderr = append(recordedStderr, b)
			}
		}
		assert.True(t, bytes.Equal(stdout, recordedStdout))
		assert.True(t, bytes.Equal(stderr, recordedStderr))
	})

	t.Run("Stdin", func(t *testing.T) {
		stdin := tstPayload(256 * 1024)
		stdout := []byte(utilrand.GetRandomStringCanonical(32))

		fn := func(ch ssh.Channel, cmd string) {
			io.Copy(io.Discard, ch)
			ch.Write(stdout)
			tstSendExitStatus(ch, 0)
			ch.Close()
		}

		logs := run(t, recordOpts{recordStdin: true}, stdin, fn)
		assert.True(t, bytes.Equal(stdin, tstGetRecording(t, logs, tstRecordingStdin)))
		assert.Equal(t, stdout, tstGetRecording(t, logs, tstRecordingStdout))

		logs = run(t, recordOpts{}, stdin, fn)
		assert.Empty(t, tstGetRecording(t, logs, tstRecordingStdin))
		assert.Equal(t, stdout, tstGetRecording(t, logs, tstRecordingStdout))
	})

	t.Run("Disabled", func(t *testing.T) {
		logs := run(t, recordOpts{
			skipRecording: true,
			recordStdin:   true,
		}, tstPayload(1024), func(ch ssh.Channel, cmd string) {
			io.Copy(io.Discard, ch)
			ch.Write(tstPayload(1024))
			ch.Stderr().Write(tstPayload(1024))
			tstSendExitStatus(ch, 0)
			ch.Close()
		})

		for _, logE := range logs {
			assert.NotEqual(t, corev1.AccessLog_Entry_Info_SSH_SESSION_RECORDING, logE.Entry.Info.GetSsh().Type)
		}
	})

	t.Run("ClientClose", func(t *testing.T) {
		records := newSSHLogRecorder(t)
		c := newTstDctx(t, false)

		ctx, cancelFn := context.WithCancel(context.Background())
		defer cancelFn()

		stdout := tstPayload(3 * 1024 * 1024)
		writtenCh := make(chan struct{})

		proxy := newTstSessionProxy(t, ctx, c)
		proxy.handleExec(func(ch ssh.Channel, cmd string) {
			defer close(writtenCh)
			for data := range slices.Chunk(stdout, 1000) {
				ch.Write(data)
			}
		})

		stdoutPipe, err := proxy.sess.StdoutPipe()
		require.Nil(t, err, "%+v", err)
		require.Nil(t, proxy.sess.Start(utilrand.GetRandomStringCanonical(6)))

		select {
		case <-writtenCh:
		case <-time.After(sshCommandTimeout):
			t.Fatal("Timed out while waiting for the upstream output")
		}
		time.Sleep(200 * time.Millisecond)

		require.Nil(t, proxy.sess.Close())
		received := tstReadUntilEOF(t, stdoutPipe)
		require.NotEmpty(t, received)
		cancelFn()

		logs := tstGetSessionLogs(t, records, c.svc.Metadata.Uid)
		recorded := tstGetRecording(t, logs, tstRecordingStdout)
		assert.True(t, bytes.HasPrefix(stdout, recorded))
		assert.True(t, bytes.HasPrefix(recorded, received),
			"the client received %d bytes and only %d bytes were recorded", len(received), len(recorded))
	})
}

func TestRecorder(t *testing.T) {
	collect := func(records <-chan *corev1.AccessLog) []byte {
		var ret []byte
		for len(records) > 0 {
			logE := <-records
			ret = append(ret, logE.Entry.Info.GetSsh().GetSessionRecording().Data...)
		}
		return ret
	}

	t.Run("LargeWrite", func(t *testing.T) {
		records := newSSHLogRecorder(t)
		r := newRecorder(newTstDctx(t, false), "session")
		r.run()

		data := tstPayload(10*maxSSHRecordingChunk + 1)
		n, err := r.getOutputWriter().Write(data)
		require.Nil(t, err)
		assert.Equal(t, len(data), n)
		r.close()

		assert.Len(t, records, 11)
		assert.True(t, bytes.Equal(data, collect(records)))
	})

	t.Run("ReusedBuffer", func(t *testing.T) {
		records := newSSHLogRecorder(t)
		r := newRecorder(newTstDctx(t, false), "session")
		r.run()

		var want []byte
		buf := make([]byte, 16)
		for i := range 500 {
			for j := range buf {
				buf[j] = byte('a' + i%26)
			}
			want = append(want, buf...)
			_, err := r.getOutputWriter().Write(buf)
			require.Nil(t, err)
		}
		r.close()

		assert.True(t, bytes.Equal(want, collect(records)))
	})

	t.Run("Close", func(t *testing.T) {
		records := newSSHLogRecorder(t)
		r := newRecorder(newTstDctx(t, false), "session")
		r.run()

		var mu sync.Mutex
		var written int
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 200 {
					n, err := r.getOutputWriter().Write([]byte("data"))
					if err != nil {
						assert.ErrorIs(t, err, io.ErrClosedPipe)
						assert.Zero(t, n)
						return
					}
					mu.Lock()
					written += n
					mu.Unlock()
				}
			})
		}
		time.Sleep(time.Millisecond)
		r.close()
		wg.Wait()
		r.close()

		assert.Len(t, collect(records), written)

		n, err := r.getOutputWriter().Write([]byte("data"))
		assert.ErrorIs(t, err, io.ErrClosedPipe)
		assert.Zero(t, n)
		assert.Empty(t, records)
	})

	t.Run("Disabled", func(t *testing.T) {
		r := newRecorder(newTstDctx(t, true), "session")
		r.run()
		assert.Nil(t, r.chunkCh)
		assert.Equal(t, io.Discard, r.getStdinWriter())
		assert.Equal(t, io.Discard, r.getOutputWriter())
		r.close()

		r = newRecorder(newTstDctx(t, false), "session")
		r.run()
		assert.Equal(t, io.Discard, r.getStdinWriter())
		r.close()
	})
}
