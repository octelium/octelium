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
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/otelutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/logentry"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes"
	"github.com/octelium/octelium/cluster/vigil/vigil/vigilutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"
)

func (c *dctx) runSessionLoop(ctx context.Context,
	downstreamReqs, upstreamReqs <-chan *ssh.Request, downstreamCh, upstreamCh ssh.Channel) {
	zap.L().Debug("Starting runSessionLoop", zap.String("id", c.id))
	startTime := time.Now()
	sessionID := fmt.Sprintf("%s-%s", c.id, utilrand.GetRandomStringLowercase(6))

	recorder := newRecorder(c, sessionID)
	recorder.run()

	stdinWriter := recorder.getStdinWriter()
	outputWriter := recorder.getOutputWriter()

	upCopyDone := make(chan struct{}, 1)
	downCopyDone := make(chan struct{}, 1)

	var upstreamOutput sync.WaitGroup
	var stdoutDrained, stderrDrained bool

	upstreamOutput.Add(2)

	go func() {
		defer modes.Recover()
		defer upstreamOutput.Done()

		mult := io.MultiWriter(outputWriter, downstreamCh,
			metricutils.BytesWriter(c.metrics.AddSentBytes))
		n, err := io.Copy(mult, upstreamCh)
		stdoutDrained = err == nil || errors.Is(err, io.EOF)

		zap.L().Debug("Upstream stdout goroutine ended",
			zap.Int64("n", n), zap.String("id", c.id), zap.Error(err))
	}()

	go func() {
		defer modes.Recover()
		defer upstreamOutput.Done()

		mult := io.MultiWriter(outputWriter, downstreamCh.Stderr(),
			metricutils.BytesWriter(c.metrics.AddSentBytes))
		n, err := io.Copy(mult, upstreamCh.Stderr())
		stderrDrained = err == nil || errors.Is(err, io.EOF)

		zap.L().Debug("Upstream stderr goroutine ended",
			zap.Int64("n", n), zap.String("id", c.id), zap.Error(err))
	}()

	go func() {
		defer modes.Recover()
		defer func() {
			upCopyDone <- struct{}{}
		}()

		upstreamOutput.Wait()

		if !stdoutDrained || !stderrDrained {
			return
		}

		if err := downstreamCh.CloseWrite(); err != nil {
			zap.L().Debug("Could not downstream closeWrite", zap.String("id", c.id), zap.Error(err))
		} else {
			zap.L().Debug("Sent downstream EOF msg", zap.String("id", c.id))
		}
	}()

	go func() {
		defer modes.Recover()

		n, err := io.Copy(io.Discard, downstreamCh.Stderr())
		zap.L().Debug("Downstream stderr goroutine ended",
			zap.Int64("n", n), zap.String("id", c.id), zap.Error(err))
	}()

	go func() {
		defer modes.Recover()
		defer func() {
			downCopyDone <- struct{}{}
		}()

		mult := io.MultiWriter(stdinWriter, upstreamCh,
			metricutils.BytesWriter(c.metrics.AddReceivedBytes))
		n, err := io.Copy(mult, downstreamCh)
		if err == nil || errors.Is(err, io.EOF) {
			if err := upstreamCh.CloseWrite(); err != nil {
				zap.L().Debug("Could not upstream closeWrite", zap.String("id", c.id), zap.Error(err))
			} else {
				zap.L().Debug("Sent upstream EOF msg", zap.String("id", c.id))
			}
		}
		zap.L().Debug("Downstream stdin goroutine ended",
			zap.Int64("n", n), zap.String("id", c.id), zap.Error(err))
	}()

	logE := logentry.InitializeLogEntry(&logentry.InitializeLogEntryOpts{
		StartTime:       startTime,
		IsAuthenticated: true,
		IsAuthorized:    true,
		ReqCtx:          c.i,
		ConnectionID:    c.id,
		SessionID:       sessionID,
		Reason:          c.reasonInit,
		Network:         c.network,
	})
	logE.Entry.Info.Type = &corev1.AccessLog_Entry_Info_Ssh{
		Ssh: &corev1.AccessLog_Entry_Info_SSH{
			Type: corev1.AccessLog_Entry_Info_SSH_SESSION_START,
		},
	}
	otelutils.EmitAccessLog(logE)

	defer func() {
		recorder.close()

		logE := logentry.InitializeLogEntry(&logentry.InitializeLogEntryOpts{
			StartTime:       startTime,
			IsAuthenticated: true,
			IsAuthorized:    true,
			ReqCtx:          c.i,
			ConnectionID:    c.id,
			SessionID:       sessionID,
			Reason:          c.reasonInit,
			Network:         c.network,
		})

		logE.Entry.Info.Type = &corev1.AccessLog_Entry_Info_Ssh{
			Ssh: &corev1.AccessLog_Entry_Info_SSH{
				Type: corev1.AccessLog_Entry_Info_SSH_SESSION_END,
			},
		}
		otelutils.EmitAccessLog(logE)
	}()

	var upIODone, downIODone, exitSent bool

	drainUpstreamReqs := func() {
		for upstreamReqs != nil {
			select {
			case req, ok := <-upstreamReqs:
				if !ok || req == nil {
					zap.L().Debug("No more upstream reqs.", zap.String("id", c.id))
					upstreamReqs = nil
					return
				}

				zap.L().Debug("Pending upstream Req",
					zap.String("id", c.id), zap.String("type", req.Type))

				if err := c.handleSessionUpstreamReq(req, downstreamCh); err != nil {
					zap.L().Debug("Upstream req error", zap.String("id", c.id), zap.Error(err))
				}
				if isSessionExitReq(req) {
					exitSent = true
					zap.L().Debug("Session exit req successfully sent",
						zap.String("id", c.id), zap.String("type", req.Type))
				}
			default:
				return
			}
		}
	}

	for {
		select {
		case req, ok := <-downstreamReqs:
			if !ok || req == nil {
				zap.L().Debug("No more downstream reqs.", zap.String("id", c.id))
				downstreamReqs = nil
				break
			}

			zap.L().Debug("Downstream Req", zap.String("id", c.id), zap.String("type", req.Type))
			if err := c.handleSessionDownstreamReq(req, upstreamCh, sessionID); err != nil {
				zap.L().Debug("Downstream req error", zap.String("id", c.id), zap.Error(err))
			}

		case req, ok := <-upstreamReqs:
			if !ok || req == nil {
				zap.L().Debug("No more upstream reqs.", zap.String("id", c.id))
				upstreamReqs = nil
				break
			}
			zap.L().Debug("Upstream Req", zap.String("id", c.id), zap.String("type", req.Type))

			if err := c.handleSessionUpstreamReq(req, downstreamCh); err != nil {
				zap.L().Debug("Downstream req error", zap.String("id", c.id), zap.Error(err))
			}
			if isSessionExitReq(req) {
				exitSent = true
				zap.L().Debug("Session exit req successfully sent",
					zap.String("id", c.id), zap.String("type", req.Type))
			}

		case <-upCopyDone:
			upIODone = true
		case <-downCopyDone:
			downIODone = true
		case <-ctx.Done():
			zap.L().Debug("runSessionLoop ctx done", zap.String("id", c.id))
			return
		}

		drainUpstreamReqs()

		if exitSent && upIODone {
			zap.L().Debug("Exiting runSessionLoop after session exit req and upstream EOF", zap.String("id", c.id))
			return
		}

		if upIODone && downIODone {
			zap.L().Debug("Both upstreamCopy and downstreamCopy done. Exiting runSessionLoop", zap.String("id", c.id))
			return
		}

		if upstreamReqs == nil && upIODone {
			zap.L().Debug("Upstream channel is closed. Exiting runSessionLoop", zap.String("id", c.id))
			return
		}
	}
}

func isSessionExitReq(req *ssh.Request) bool {
	switch req.Type {
	case "exit-status", "exit-signal":
		return true
	default:
		return false
	}
}

func (c *dctx) handleSessionDownstreamReq(req *ssh.Request, ch ssh.Channel, sessionID string) error {
	zap.L().Debug("New session req", zap.String("type", req.Type), zap.String("dctxID", c.id))

	switch req.Type {
	case "keepalive@openssh.com":
		if req.WantReply {
			return req.Reply(true, nil)
		}
		return nil
	case "pty-req", "shell", "exec", "window-change", "signal", "env":
		ok, err := ch.SendRequest(req.Type, req.WantReply, req.Payload)
		c.addChannelRequest(req.Type, getRequestOutcome(req, ok, err))
		if err != nil {
			return err
		}

		if req.WantReply {
			req.Reply(ok, nil)
		}
	case "subsystem":
		svcCfg := c.svcConfig
		if svcCfg == nil || svcCfg.GetSsh() == nil || !svcCfg.GetSsh().EnableSubsystem {
			c.addChannelRequest(req.Type, metrics.OutcomeRejected)
			return req.Reply(false, []byte("Subsystem requests are not supported"))
		}

		ok, err := ch.SendRequest(req.Type, req.WantReply, req.Payload)
		c.addChannelRequest(req.Type, getRequestOutcome(req, ok, err))
		if err != nil {
			return err
		}

		if req.WantReply {
			req.Reply(ok, nil)
		}
	default:
		zap.L().Debug("Unsupported session req", zap.String("type", req.Type))
		c.addChannelRequest(metricutils.ValueOther, metrics.OutcomeRejected)
		return req.Reply(false, nil)
	}

	return c.setLogSessionDownstreamReq(req, sessionID)
}

func getRequestOutcome(req *ssh.Request, ok bool, err error) string {
	switch {
	case err != nil:
		return metrics.OutcomeFailure
	case req.WantReply && !ok:
		return metrics.OutcomeRejected
	default:
		return metrics.OutcomeSuccess
	}
}

func (c *dctx) handleSessionUpstreamReq(req *ssh.Request, ch ssh.Channel) error {
	zap.L().Debug("New session req", zap.String("id", c.id), zap.String("type", req.Type))
	switch req.Type {
	case "pty-req", "shell", "exec", "window-change", "exit-status", "exit-signal", "signal", "env", "subsystem":
		ok, err := ch.SendRequest(req.Type, req.WantReply, req.Payload)
		if err != nil {
			return err
		}

		if req.WantReply {
			req.Reply(ok, nil)
		}
	case "keepalive@openssh.com":
		if req.WantReply {
			return req.Reply(true, nil)
		}
	default:
		zap.L().Debug("Unsupported session req", zap.String("type", req.Type))
		return req.Reply(false, nil)
	}

	return nil
}

func (c *dctx) handleSessionRequests(ctx context.Context, newChannel ssh.NewChannel) {
	defer modes.Recover()

	zap.L().Debug("Starting handleSessionRequests", zap.String("id", c.id))

	sesschan, reqs, err := newChannel.Accept()
	if err != nil {
		zap.L().Debug("Could not accept a new channel", zap.Error(err))
		c.addChannel("session", metrics.OutcomeFailure)
		return
	}

	defer sesschan.Close()

	stderr := sesschan.Stderr()

	zap.L().Debug("Opening a new remote session channel", zap.String("id", c.id))

	upstreamCh, upstreamReqs, err := c.remoteConn.sshClient.OpenChannel("session", []byte{})
	if err != nil {
		zap.L().Debug("Could not open channel on upstream", zap.String("id", c.id), zap.Error(err))
		c.addChannel("session", metrics.OutcomeFailure)
		fmt.Fprintf(stderr, "Could not open channel on upstream\r\n")
		return
	}

	defer upstreamCh.Close()

	c.addChannel("session", metrics.OutcomeSuccess)

	c.runSessionLoop(ctx, reqs, upstreamReqs, sesschan, upstreamCh)
	zap.L().Debug("proxy loop ended for session", zap.String("id", c.id))
}

func (c *dctx) setLogSessionDownstreamReq(req *ssh.Request, sessionID string) error {
	logE := logentry.InitializeLogEntry(&logentry.InitializeLogEntryOpts{
		StartTime:       time.Now(),
		IsAuthenticated: true,
		IsAuthorized:    true,
		ReqCtx:          c.i,
		SessionID:       sessionID,
		Reason:          c.reasonInit,
		Network:         c.network,
	})
	logE.Entry.Info.Type = &corev1.AccessLog_Entry_Info_Ssh{
		Ssh: &corev1.AccessLog_Entry_Info_SSH{},
	}

	switch req.Type {
	case "exec":
		msg := &reqExec{}
		if err := ssh.Unmarshal(req.Payload, msg); err != nil {
			return err
		}
		logE.Entry.Info.GetSsh().Type = corev1.AccessLog_Entry_Info_SSH_SESSION_REQUEST_EXEC
		logE.Entry.Info.GetSsh().Program = vigilutils.GetCommandProgram(msg.Command)
		logE.Entry.Info.GetSsh().Details = &corev1.AccessLog_Entry_Info_SSH_SessionRequestExec_{
			SessionRequestExec: &corev1.AccessLog_Entry_Info_SSH_SessionRequestExec{
				Command: msg.Command,
			},
		}
	case "shell":
		logE.Entry.Info.GetSsh().Type = corev1.AccessLog_Entry_Info_SSH_SESSION_REQUEST_SHELL
	case "subsystem":
		msg := &reqSubsystem{}
		if err := ssh.Unmarshal(req.Payload, msg); err != nil {
			return err
		}
		logE.Entry.Info.GetSsh().Type = corev1.AccessLog_Entry_Info_SSH_SESSION_REQUEST_SUBSYSTEM
		logE.Entry.Info.GetSsh().Details = &corev1.AccessLog_Entry_Info_SSH_SessionRequestSubsystem_{
			SessionRequestSubsystem: &corev1.AccessLog_Entry_Info_SSH_SessionRequestSubsystem{
				Name: msg.Name,
			},
		}
	}

	otelutils.EmitAccessLog(logE)

	return nil
}

type reqExec struct {
	Command string
}

type reqEnv struct {
	Name  string
	Value string
}

type reqSubsystem struct {
	Name string
}

type reqWindowChange struct {
	W   uint32
	H   uint32
	Wpx uint32
	Hpx uint32
}

type reqPTYReq struct {
	Env   string
	W     uint32
	H     uint32
	Wpx   uint32
	Hpx   uint32
	Modes string
}
