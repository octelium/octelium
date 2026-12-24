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
	"io"
	"slices"
	"sync"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/otelutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/logentry"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes"
	"go.uber.org/zap"
)

const (
	maxSSHRecordingChunk = 32 * 1024
	maxSSHRecordingQueue = 32
)

type recordingChunk struct {
	data []byte
	typ  corev1.AccessLog_Entry_Info_SSH_SessionRecording_Type
}

type recorder struct {
	createdAt time.Time

	dctx *dctx

	sessionID string
	sequence  int64

	mu       sync.RWMutex
	isClosed bool
	chunkCh  chan *recordingChunk
	doneCh   chan struct{}
}

type recordOpts struct {
	skipRecording bool
	recordStdin   bool
}

func newRecorder(dctx *dctx, sessionID string) *recorder {
	ret := &recorder{
		createdAt: time.Now(),
		dctx:      dctx,
		sessionID: sessionID,
	}

	if !dctx.recordOpts.skipRecording {
		ret.chunkCh = make(chan *recordingChunk, maxSSHRecordingQueue)
		ret.doneCh = make(chan struct{})
	}

	return ret
}

func (t *recorder) run() {
	if t.dctx.recordOpts.skipRecording {
		zap.L().Debug("SSH Recording is disabled", zap.String("id", t.dctx.id))
		return
	}
	go t.doRun()
}

func (t *recorder) doRun() {
	defer close(t.doneCh)

	for chunk := range t.chunkCh {
		t.setRecordLog(chunk)
	}

	zap.L().Debug("Exiting recorder loop", zap.String("id", t.dctx.id))
}

func (t *recorder) close() {
	if t.dctx.recordOpts.skipRecording {
		return
	}

	t.mu.Lock()
	if !t.isClosed {
		t.isClosed = true
		close(t.chunkCh)
	}
	t.mu.Unlock()

	<-t.doneCh
}

func (t *recorder) setRecordLog(chunk *recordingChunk) {
	defer modes.Recover()

	seq := t.sequence
	t.sequence++

	logE := logentry.InitializeLogEntry(&logentry.InitializeLogEntryOpts{
		StartTime:       t.createdAt,
		IsAuthenticated: true,
		IsAuthorized:    true,
		ReqCtx:          t.dctx.i,
		ConnectionID:    t.dctx.id,
		SessionID:       t.sessionID,
		Sequence:        seq,
		Network:         t.dctx.network,
	})

	logE.Entry.Info.Type = &corev1.AccessLog_Entry_Info_Ssh{
		Ssh: &corev1.AccessLog_Entry_Info_SSH{
			Type: corev1.AccessLog_Entry_Info_SSH_SESSION_RECORDING,
			Details: &corev1.AccessLog_Entry_Info_SSH_SessionRecording_{
				SessionRecording: &corev1.AccessLog_Entry_Info_SSH_SessionRecording{
					Data: chunk.data,
					Type: chunk.typ,
				},
			},
		},
	}

	otelutils.EmitAccessLog(logE)
}

func (t *recorder) getStdinWriter() io.Writer {
	if t.dctx.recordOpts.skipRecording || !t.dctx.recordOpts.recordStdin {
		return io.Discard
	}

	return &recordWriter{
		recorder: t,
		typ:      corev1.AccessLog_Entry_Info_SSH_SessionRecording_STDIN,
	}
}

func (t *recorder) getOutputWriter() io.Writer {
	if t.dctx.recordOpts.skipRecording {
		return io.Discard
	}

	return &recordWriter{
		recorder: t,
		typ:      corev1.AccessLog_Entry_Info_SSH_SessionRecording_STDOUT,
	}
}

type recordWriter struct {
	recorder *recorder
	typ      corev1.AccessLog_Entry_Info_SSH_SessionRecording_Type
}

func (r *recordWriter) Write(b []byte) (int, error) {
	r.recorder.mu.RLock()
	defer r.recorder.mu.RUnlock()

	if r.recorder.isClosed {
		return 0, io.ErrClosedPipe
	}

	for data := range slices.Chunk(b, maxSSHRecordingChunk) {
		r.recorder.chunkCh <- &recordingChunk{
			data: slices.Clone(data),
			typ:  r.typ,
		}
	}

	return len(b), nil
}
