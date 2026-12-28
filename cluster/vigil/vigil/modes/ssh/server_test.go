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
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/moby/term"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/sshutils"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes"
	"github.com/octelium/octelium/cluster/vigil/vigil/octovigilc"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/utils"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"github.com/octelium/octelium/pkg/utils/sshcert"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"
)

const sshCommandTimeout = 20 * time.Second

type tstSrv struct {
	sshConfig *ssh.ServerConfig
	cancelFn  context.CancelFunc
	lis       net.Listener
}

func newTestServer(ctx context.Context, octeliumC octeliumc.ClientInterface,
	nocClientAuth bool,
	passwordCallback func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error),
	publicKeyCallback func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error)) (*tstSrv, error) {
	ret := &tstSrv{}

	ret.sshConfig = &ssh.ServerConfig{
		NoClientAuth:      nocClientAuth,
		PasswordCallback:  passwordCallback,
		PublicKeyCallback: publicKeyCallback,
	}

	signer, err := sshutils.GenerateSigner()
	if err != nil {
		return nil, err
	}

	hostSigner, err := sshutils.GenerateHostSigner(ctx, octeliumC, signer)
	if err != nil {
		return nil, err
	}

	ret.sshConfig.AddHostKey(hostSigner)

	return ret, nil
}

func (s *tstSrv) run(addr string) error {

	if err := func() error {
		var err error
		for i := 0; i < 1000; i++ {
			s.lis, err = net.Listen("tcp", addr)
			if err == nil {
				return nil
			}
			time.Sleep(200 * time.Millisecond)
		}
		return errors.Errorf("Could not listen to addr: %s", addr)
	}(); err != nil {
		return err
	}

	ctx, cancelFn := context.WithCancel(context.Background())
	s.cancelFn = cancelFn

	go s.serve(ctx)

	return nil
}

func (s *tstSrv) serve(ctx context.Context) {

	for {
		conn, err := s.lis.Accept()
		if err != nil {
			if opErr, ok := err.(*net.OpError); ok && opErr.Timeout() {
				time.Sleep(100 * time.Millisecond)
				continue
			}

			select {
			case <-ctx.Done():
				return
			default:
				time.Sleep(100 * time.Millisecond)
				continue
			}
		}

		zap.L().Debug("New tstSrv conn")
		go s.handleConn(conn)
	}
}

func (s *tstSrv) close() error {
	s.cancelFn()

	if s.lis != nil {
		s.lis.Close()
		s.lis = nil
	}

	return nil
}

func (s *tstSrv) handleConn(c net.Conn) {

	sshConn, chans, reqs, err := ssh.NewServerConn(c, s.sshConfig)
	if err != nil {
		zap.L().Debug("Could not do NewServerConn", zap.Error(err))
		c.Close()
		return
	}

	defer sshConn.Close()

	zap.L().Debug("Starting tstSrv handleConn loop")

	for {
		select {
		case req := <-reqs:
			if req == nil {
				return
			}
			go s.handleGlobalReq(req)
		case nch := <-chans:
			if nch == nil {
				return
			}
			go s.handleNewChannel(nch)
		}
	}
}

func (s *tstSrv) handleGlobalReq(req *ssh.Request) {
	if req == nil {
		return
	}

	switch req.Type {
	case "keepalive@openssh.com":
		if req.WantReply {
			req.Reply(true, nil)
		}
	default:
		req.Reply(false, nil)
	}
}

func (s *tstSrv) handleNewChannel(nch ssh.NewChannel) {
	switch nch.ChannelType() {
	case "session":
		go s.handleSessionRequests(nch)
	default:
		nch.Reject(ssh.UnknownChannelType, fmt.Sprintf("Unsupported channel type: %s", nch.ChannelType()))
	}
}

func (s *tstSrv) handleSessionRequests(newChannel ssh.NewChannel) {
	zap.L().Debug("Starting tstSrv handleSessionRequests")

	sesschan, reqs, err := newChannel.Accept()
	if err != nil {
		return
	}

	s.doHandleSessionReqs(reqs, sesschan)
}

func (s *tstSrv) doHandleSessionReqs(reqs <-chan *ssh.Request, ch ssh.Channel) {
	var closer sync.Once
	closeFunc := func() {
		ch.Close()
	}

	defer closer.Do(closeFunc)

	for {
		select {
		case req := <-reqs:
			if req == nil {
				return
			}
			if err := s.handleSessionReq(req, ch); err != nil {
				zap.L().Debug("could not handle sess req", zap.Error(err))
			}
		}
	}
}

type ptyReqParams struct {
	Env   string
	W     uint32
	H     uint32
	Wpx   uint32
	Hpx   uint32
	Modes string
}

func parsePTYReq(req *ssh.Request) (*ptyReqParams, error) {
	var r ptyReqParams
	if err := ssh.Unmarshal(req.Payload, &r); err != nil {
		return nil, err
	}

	return &r, nil
}

func (s *tstSrv) handleSessionReq(req *ssh.Request, ch ssh.Channel) error {
	switch req.Type {
	case "pty-req":
	case "shell":
		var err error
		term, err := newTerminal(ch)
		if err != nil {
			return err
		}

		if err := term.run(); err != nil {
			return err
		}
	case "keepalive@openssh.com":
		if req.WantReply {
			return req.Reply(true, nil)
		}
	case "window-change":

		return nil
	default:
		return req.Reply(false, nil)
	}

	if req.WantReply {
		req.Reply(true, nil)
	}

	return nil
}

type tstTerminal struct {
	cmd *exec.Cmd

	pty *os.File
	tty *os.File

	closeCh chan struct{}

	ch ssh.Channel

	mu sync.Mutex
}

func newTerminal(ch ssh.Channel) (*tstTerminal, error) {
	ret := &tstTerminal{
		ch:      ch,
		closeCh: make(chan struct{}),
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}

	shellPath := "/bin/bash"

	ret.pty, ret.tty, err = pty.Open()
	if err != nil {
		return nil, err
	}

	if err := ret.resetWinSize(); err != nil {
		return nil, err
	}

	cmd := &exec.Cmd{
		Path: shellPath,
		Dir:  homeDir,
		Env: []string{
			"TERM=xterm-256color",
			"LANG=en_US.utf8",
			fmt.Sprintf("SHELL=%s", shellPath),
			"EDITOR=vim",
			"VISUAL=vim",
			fmt.Sprintf("HOME=%s", homeDir),
		},
	}

	cmd.Stdin = ret.tty
	cmd.Stdout = ret.tty
	cmd.Stderr = ret.tty

	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
	}

	ret.cmd = cmd

	return ret, nil
}

func (t *tstTerminal) resetWinSize() error {
	return term.SetWinsize(t.pty.Fd(), &term.Winsize{
		Width:  uint16(24),
		Height: uint16(80),
	})
}

func (t *tstTerminal) setWinSize(w, h uint16) error {
	return term.SetWinsize(t.pty.Fd(), &term.Winsize{
		Width:  w,
		Height: h,
	})
}

func (t *tstTerminal) run() error {
	var once sync.Once
	closeFn := func() {
		close(t.closeCh)
	}
	err := t.cmd.Start()
	if err != nil {
		return err
	}

	go func() {
		io.Copy(t.ch, t.pty)
		once.Do(closeFn)
	}()

	go func() {
		io.Copy(t.pty, t.ch)
		once.Do(closeFn)
	}()

	t.tty.Close()
	t.tty = nil

	go func() {
		t.waitAndClose()

	}()

	return nil
}

func (t *tstTerminal) waitAndClose() error {

	waitCh := make(chan error)
	go func() {
		err := t.cmd.Wait()

		waitCh <- err
	}()

	select {
	case <-waitCh:
	case <-t.closeCh:
		t.cmd.Process.Kill()
	}

	return t.close()
}

func (t *tstTerminal) close() error {

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.tty != nil {
		t.tty.Close()
		t.tty = nil
	}

	if t.pty != nil {
		t.tty.Close()
		t.pty = nil
	}

	return nil
}

func getClientConfig(t *testing.T, octeliumC octeliumc.ClientInterface, user string) *ssh.ClientConfig {
	ctx := context.Background()
	ca, err := sshutils.GetCAPublicKey(ctx, octeliumC)
	assert.Nil(t, err)
	sgnr, err := sshutils.GenerateSigner()
	assert.Nil(t, err)
	signer, err := sshutils.GenerateUserSigner(ctx, octeliumC, sgnr)
	assert.Nil(t, err)
	assert.Nil(t, err)
	ret := &ssh.ClientConfig{
		User:            user,
		HostKeyCallback: sshutils.GetHostKeyCACallback(ca),
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(signer),
		},
	}

	return ret
}

func TestServer(t *testing.T) {

	ctx := context.Background()
	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	{
		cc, err := fakeC.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)

		cc.Status.Network.ClusterNetwork = &metav1.DualStackNetwork{
			V4: "127.0.0.0/8",
			V6: "::1/128",
		}
		_, err = fakeC.OcteliumC.CoreC().UpdateClusterConfig(ctx, cc)
		assert.Nil(t, err)
	}

	upstreamPort := tests.GetPort()

	upstreamSrv, err := newTestServer(ctx, fakeC.OcteliumC, true, nil, nil)
	assert.Nil(t, err)
	upstreamAddr := net.JoinHostPort("localhost", fmt.Sprintf("%d", upstreamPort))
	upstreamSrv.run(upstreamAddr)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(fakeC.OcteliumC)

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			Port: uint32(tests.GetPort()),
			Mode: corev1.Service_Spec_SSH,

			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: fmt.Sprintf("ssh://localhost:%d", upstreamPort),
					},
				},
			},
			Authorization: &corev1.Service_Spec_Authorization{
				InlinePolicies: []*corev1.InlinePolicy{
					{
						Spec: &corev1.Policy_Spec{
							Rules: []*corev1.Policy_Spec_Rule{
								{
									Effect: corev1.Policy_Spec_Rule_ALLOW,
									Condition: &corev1.Condition{
										Type: &corev1.Condition_MatchAny{
											MatchAny: true,
										},
									},
								},
							},
						},
					},
				},
			},
		},
	})

	assert.Nil(t, err)

	vCache, err := vcache.NewCache(ctx)
	assert.Nil(t, err)
	vCache.SetService(svc)

	octovigilC, err := octovigilc.NewClient(ctx, &octovigilc.Opts{
		VCache:    vCache,
		OcteliumC: fakeC.OcteliumC,
	})
	assert.Nil(t, err)

	secretMan, err := secretman.New(ctx, fakeC.OcteliumC, vCache)
	assert.Nil(t, err)

	/*
		logMan, err := logmanager.NewLogManager(ctx, &logmanager.LogManagerOpts{})
		assert.Nil(t, err)

		metricsStore, err := metricsstore.NewMetricsStore(ctx, nil)
		assert.Nil(t, err)
	*/

	secretMan.ApplyService(ctx)

	metricsReader := metricstest.New(t)

	srv, err := New(ctx, &modes.Opts{
		OcteliumC:  fakeC.OcteliumC,
		OctovigilC: octovigilC,
		VCache:     vCache,
		SecretMan:  secretMan,
		// LogManager:   logMan,
		LBManager: loadbalancer.NewLbManager(fakeC.OcteliumC, vCache, nil),
		// MetricsStore: metricsStore,
	})
	assert.Nil(t, err)

	srvAddr := fmt.Sprintf("localhost:%d", ucorev1.ToService(svc).RealPort())

	err = srv.Run(ctx)
	assert.Nil(t, err)

	{
		time.Sleep(1 * time.Second)

		c, err := net.Dial("tcp", srvAddr)
		assert.Nil(t, err, "%+v", err)

		clientConn, clientChans, clientReqs, err := ssh.NewClientConn(c, srvAddr, getClientConfig(t, fakeC.OcteliumC, "root"))
		assert.Nil(t, err, "Could not create ssh client %+v", err)
		sshC := ssh.NewClient(clientConn, clientChans, clientReqs)
		assert.Equal(t, ssh.KeyExchangeMLKEM768X25519,
			sshC.Conn.(ssh.AlgorithmsConnMetadata).Algorithms().KeyExchange)

		_, err = sshC.NewSession()
		assert.NotNil(t, err, "%+v", err)
		sshC.Close()
		c.Close()
	}

	for _, kex := range ssh.InsecureAlgorithms().KeyExchanges {
		c, err := net.Dial("tcp", srvAddr)
		require.Nil(t, err, "%+v", err)

		clientConfig := getClientConfig(t, fakeC.OcteliumC, "root")
		clientConfig.KeyExchanges = []string{kex}
		_, _, _, err = ssh.NewClientConn(c, srvAddr, clientConfig)
		assert.ErrorContains(t, err, "no common algorithm for key exchange", kex)
		c.Close()
	}

	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.AccessDecisions.Definition, metrics.AttrDecision.String(metrics.DecisionUnauthenticated)))
	assert.Equal(t, float64(len(ssh.InsecureAlgorithms().KeyExchanges)), metricsReader.GetValue(metrics.AccessConnectionRejections.Definition, metrics.AttrReason.String(metrics.ConnectionRejectionReasonHandshake)))

	usr, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, usrSrv, nil)
	assert.Nil(t, err)
	err = usr.Connect()
	assert.Nil(t, err, "%+v", err)

	usr.Session.Status.Connection = &corev1.Session_Status_Connection{
		Addresses: []*metav1.DualStackNetwork{
			{
				V4: "127.0.0.1/32",
				V6: "::1/128",
			},
		},
		Type:   corev1.Session_Status_Connection_WIREGUARD,
		L3Mode: corev1.Session_Status_Connection_V4,
	}

	usr.Session, err = fakeC.OcteliumC.CoreC().UpdateSession(ctx, usr.Session)
	assert.Nil(t, err)
	usr.Resync()

	srv.octovigilC.GetCache().SetSession(usr.Session)
	usr.Resync()

	time.Sleep(1 * time.Second)

	doConnect := func(srvAddr, sshUser string) {
		c, err := net.Dial("tcp", srvAddr)
		require.Nil(t, err, "%+v", err)

		clientConn, clientChans, clientReqs, err := ssh.NewClientConn(c, srvAddr, getClientConfig(t, fakeC.OcteliumC, sshUser))
		require.Nil(t, err, "Could not create ssh client %+v", err)
		sshC := ssh.NewClient(clientConn, clientChans, clientReqs)

		sess, err := sshC.NewSession()
		require.Nil(t, err, "%+v", err)
		err = sess.RequestPty("xterm", 80, 24, ssh.TerminalModes{
			ssh.ECHO:          0,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		})
		require.Nil(t, err)

		stdoutPipe, err := sess.StdoutPipe()
		require.Nil(t, err)

		stdinPipe, err := sess.StdinPipe()
		require.Nil(t, err)

		err = sess.Shell()
		require.Nil(t, err)
		time.Sleep(1 * time.Second)

		marker := utilrand.GetRandomStringCanonical(12)

		_, err = stdinPipe.Write([]byte(fmt.Sprintf("echo %s\r\n", marker)))
		require.Nil(t, err)

		outCh := make(chan []byte, 1)
		go func() {
			var out []byte
			buf := make([]byte, 4096)
			for {
				n, err := stdoutPipe.Read(buf)
				if n > 0 {
					out = append(out, buf[:n]...)
					if bytes.Contains(out, []byte(marker)) {
						outCh <- out
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()

		select {
		case out := <-outCh:
			assert.True(t, len(out) > 0)
		case <-time.After(sshCommandTimeout):
			t.Errorf("Timed out while waiting for the ssh command output")
		}

		sshC.Close()
		c.Close()
	}

	doConnect(srvAddr, "")

	time.Sleep(1 * time.Second)

	assert.Eventually(t, func() bool {
		return metricsReader.GetCount(metrics.AccessSessionDuration.Definition) == 1
	}, 5*time.Second, 50*time.Millisecond)
	assert.Equal(t, 0.0, metricsReader.GetValue(metrics.AccessSessionActive.Definition))
	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.AccessDecisions.Definition, metrics.AttrDecision.String(metrics.DecisionAllowed)))
	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.UpstreamRequests.Definition, metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.SSHChannels.Definition,
		metrics.AttrSSHChannelType.String("session"),
		metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
	for _, typ := range []string{"pty-req", "shell"} {
		assert.Equal(t, 1.0, metricsReader.GetValue(metrics.SSHChannelRequests.Definition,
			metrics.AttrSSHRequestType.String(typ),
			metrics.AttrOutcome.String(metrics.OutcomeSuccess)), typ)
	}
	assert.True(t, metricsReader.GetValue(metrics.AccessIO.Definition, metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionTransmit)) > 0)
	assert.True(t, metricsReader.GetValue(metrics.AccessIO.Definition, metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionReceive)) > 0)

	{
		// change upstream host key to invalid
		k, err := utils_cert.GenerateECDSA()
		assert.Nil(t, err)
		key, err := ssh.NewSignerFromKey(k.PrivateKey)

		assert.Nil(t, err)

		svc.Spec.Config = &corev1.Service_Spec_Config{
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{
					Url: fmt.Sprintf("ssh://localhost:%d", upstreamPort),
				},
			},
			Type: &corev1.Service_Spec_Config_Ssh{
				Ssh: &corev1.Service_Spec_Config_SSH{
					UpstreamHostKey: &corev1.Service_Spec_Config_SSH_UpstreamHostKey{
						Type: &corev1.Service_Spec_Config_SSH_UpstreamHostKey_Key{
							Key: string(ssh.MarshalAuthorizedKey(key.PublicKey())),
						},
					},
				},
			},
		}
		_, err = adminSrv.UpdateService(ctx, svc)
		assert.Nil(t, err)

		svc, err = fakeC.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
		assert.Nil(t, err)

		vCache.SetService(svc)

		c, err := net.Dial("tcp", srvAddr)
		assert.Nil(t, err, "%+v", err)

		clientConn, clientChans, clientReqs, err := ssh.NewClientConn(c, srvAddr, getClientConfig(t, fakeC.OcteliumC, ""))
		assert.Nil(t, err, "Could not create ssh client %+v", err)
		sshC := ssh.NewClient(clientConn, clientChans, clientReqs)

		_, err = sshC.NewSession()
		assert.NotNil(t, err)

	}
	{
		secretName := utilrand.GetRandomStringCanonical(6)
		secret, err := adminSrv.CreateSecret(ctx, &corev1.Secret{
			Metadata: &metav1.Metadata{
				Name: secretName,
			},
			Spec: &corev1.Secret_Spec{},
			Data: &corev1.Secret_Data{
				Type: &corev1.Secret_Data_Value{
					Value: utilrand.GetRandomString(12),
				},
			},
		})
		assert.Nil(t, err)
		upstreamSrv.close()

		secret, err = fakeC.OcteliumC.CoreC().GetSecret(ctx, &rmetav1.GetOptions{
			Uid: secret.Metadata.Uid,
		})
		assert.Nil(t, err)
		upstreamSrv, err = newTestServer(ctx, srv.octeliumC, false,
			func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
				if utils.SecureBytesEqual([]byte(secret.Data.GetValue()), password) {
					return &ssh.Permissions{}, nil
				}
				return nil, errors.Errorf("Invalid password")
			}, nil)
		assert.Nil(t, err)
		err = upstreamSrv.run(upstreamAddr)
		assert.Nil(t, err)
		svc.Spec.Config = &corev1.Service_Spec_Config{
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{
					Url: fmt.Sprintf("ssh://localhost:%d", upstreamPort),
				},
			},
			Type: &corev1.Service_Spec_Config_Ssh{
				Ssh: &corev1.Service_Spec_Config_SSH{
					Auth: &corev1.Service_Spec_Config_SSH_Auth{
						Type: &corev1.Service_Spec_Config_SSH_Auth_Password_{
							Password: &corev1.Service_Spec_Config_SSH_Auth_Password{
								Type: &corev1.Service_Spec_Config_SSH_Auth_Password_FromSecret{
									FromSecret: secretName,
								},
							},
						},
					},
				},
			},
		}
		_, err = adminSrv.UpdateService(ctx, svc)
		assert.Nil(t, err)

		svc, err = fakeC.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
		assert.Nil(t, err)

		vCache.SetService(svc)

		doConnect(srvAddr, "")
	}

	{
		secretName := utilrand.GetRandomStringCanonical(6)
		key, err := utils_cert.GenerateECDSA()
		assert.Nil(t, err)
		privPEM, err := key.GetPrivateKeyPEM()
		assert.Nil(t, err)
		_, err = adminSrv.CreateSecret(ctx, &corev1.Secret{
			Metadata: &metav1.Metadata{
				Name: secretName,
			},
			Spec: &corev1.Secret_Spec{},
			Data: &corev1.Secret_Data{
				Type: &corev1.Secret_Data_ValueBytes{
					ValueBytes: []byte(privPEM),
				},
			},
		})
		assert.Nil(t, err)
		upstreamSrv.close()
		sshKey, err := ssh.ParsePrivateKey([]byte(privPEM))
		assert.Nil(t, err)

		upstreamSrv, err = newTestServer(ctx, srv.octeliumC, false, nil,
			func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				if utils.SecureBytesEqual(key.Marshal(), sshKey.PublicKey().Marshal()) {
					return &ssh.Permissions{}, nil
				}
				return nil, errors.Errorf("Invalid key")
			})
		assert.Nil(t, err)
		err = upstreamSrv.run(upstreamAddr)
		assert.Nil(t, err)
		svc.Spec.Config = &corev1.Service_Spec_Config{
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{
					Url: fmt.Sprintf("ssh://localhost:%d", upstreamPort),
				},
			},
			Type: &corev1.Service_Spec_Config_Ssh{
				Ssh: &corev1.Service_Spec_Config_SSH{
					Auth: &corev1.Service_Spec_Config_SSH_Auth{
						Type: &corev1.Service_Spec_Config_SSH_Auth_PrivateKey_{
							PrivateKey: &corev1.Service_Spec_Config_SSH_Auth_PrivateKey{
								Type: &corev1.Service_Spec_Config_SSH_Auth_PrivateKey_FromSecret{
									FromSecret: secretName,
								},
							},
						},
					},
				},
			},
		}
		_, err = adminSrv.UpdateService(ctx, svc)
		assert.Nil(t, err)

		svc, err = fakeC.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
		assert.Nil(t, err)

		vCache.SetService(svc)

		doConnect(srvAddr, "")
	}

	time.Sleep(2 * time.Second)
	err = srv.Close()
	assert.Nil(t, err)

	{

		usr, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, usrSrv, nil)
		assert.Nil(t, err)

		svc, err := adminSrv.CreateService(ctx, &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(6),
			},
			Spec: &corev1.Service_Spec{
				Port: uint32(tests.GetPort()),
				Mode: corev1.Service_Spec_SSH,
				Config: &corev1.Service_Spec_Config{
					Type: &corev1.Service_Spec_Config_Ssh{
						Ssh: &corev1.Service_Spec_Config_SSH{
							ESSHMode: true,
						},
					},
				},
				Authorization: &corev1.Service_Spec_Authorization{
					InlinePolicies: []*corev1.InlinePolicy{
						{
							Spec: &corev1.Policy_Spec{
								Rules: []*corev1.Policy_Spec_Rule{
									{
										Effect: corev1.Policy_Spec_Rule_ALLOW,
										Condition: &corev1.Condition{
											Type: &corev1.Condition_MatchAny{
												MatchAny: true,
											},
										},
									},
								},
							},
						},
					},
				},
			},
		})
		assert.Nil(t, err)

		vCache, err := vcache.NewCache(ctx)
		assert.Nil(t, err)
		vCache.SetService(svc)

		octovigilC, err := octovigilc.NewClient(ctx, &octovigilc.Opts{
			VCache:    vCache,
			OcteliumC: fakeC.OcteliumC,
		})
		assert.Nil(t, err)

		secretMan, err := secretman.New(ctx, fakeC.OcteliumC, vCache)
		assert.Nil(t, err)

		/*
			logMan, err := logmanager.NewLogManager(ctx, &logmanager.LogManagerOpts{})
			assert.Nil(t, err)

			metricsStore, err := metricsstore.NewMetricsStore(ctx, nil)
			assert.Nil(t, err)
		*/

		secretMan.ApplyService(ctx)

		srv, err := New(ctx, &modes.Opts{
			OcteliumC:  fakeC.OcteliumC,
			OctovigilC: octovigilC,
			VCache:     vCache,
			SecretMan:  secretMan,
			// LogManager:   logMan,
			LBManager: loadbalancer.NewLbManager(fakeC.OcteliumC, vCache, nil),
			// MetricsStore: metricsStore,
		})
		assert.Nil(t, err)
		vCache.SetService(svc)

		err = srv.lbManager.Run(ctx)
		assert.Nil(t, err)

		err = srv.Run(ctx)
		assert.Nil(t, err)

		defer srv.Close()

		err = usr.ConnectWithServeAll()
		assert.Nil(t, err)

		pubK, privK, err := ed25519.GenerateKey(nil)
		assert.Nil(t, err)
		signer, err := ssh.NewSignerFromKey(privK)
		assert.Nil(t, err)

		usr.Session.Status.Connection.Ed25519PublicKey = pubK[:]

		usr.Session.Status.Connection.ESSHEnable = true
		usr.Session.Status.Connection.ESSHPort = 23000
		usr.Session.Status.Connection.Addresses = []*metav1.DualStackNetwork{
			{
				V4: "127.0.0.1/32",
			},
		}
		usr.Session.Status.Connection.L3Mode = corev1.Session_Status_Connection_V4

		usr.Session, err = fakeC.OcteliumC.CoreC().UpdateSession(ctx, usr.Session)
		assert.Nil(t, err)

		srv.octovigilC.GetCache().SetSession(usr.Session)
		usr.Resync()

		srv.lbManager.SetSession(usr.Session)

		ca, err := sshutils.GetCAPublicKey(ctx, fakeC.OcteliumC)
		assert.Nil(t, err)

		tstSrv := &tstSrv{}

		tstSrv.sshConfig = &ssh.ServerConfig{

			PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				checker := &sshcert.CertChecker{
					CertChecker: ssh.CertChecker{
						IsUserAuthority: func(auth ssh.PublicKey) bool {
							authBytes := auth.Marshal()
							if len(authBytes) == 0 {
								return false
							}

							return utils.SecureBytesEqual(authBytes, ca.Marshal())
						},
					},
				}

				ret, err := checker.Authenticate(conn, key)
				if err != nil {
					return nil, err
				}

				return ret, nil
			},
		}

		tstSrv.sshConfig.AddHostKey(signer)

		addr := net.JoinHostPort("127.0.0.1", "23000")

		err = tstSrv.run(addr)
		assert.Nil(t, err)
		t.Cleanup(func() {
			tstSrv.close()
		})

		{
			usrDownstream, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, usrSrv, nil)
			assert.Nil(t, err)
			err = usrDownstream.Connect()
			assert.Nil(t, err, "%+v", err)

			usrDownstream.Session.Status.Connection = &corev1.Session_Status_Connection{
				Addresses: []*metav1.DualStackNetwork{
					{
						V4: "127.0.0.1/32",
						V6: "::1/128",
					},
				},
				Type:   corev1.Session_Status_Connection_WIREGUARD,
				L3Mode: corev1.Session_Status_Connection_V4,
			}

			usrDownstream.Session, err = fakeC.OcteliumC.CoreC().UpdateSession(ctx, usrDownstream.Session)
			assert.Nil(t, err)
			usrDownstream.Resync()

			srv.octovigilC.GetCache().SetSession(usrDownstream.Session)
			usrDownstream.Resync()

			time.Sleep(1 * time.Second)
		}

		doConnect(fmt.Sprintf("localhost:%d", ucorev1.ToService(svc).RealPort()), usr.Session.Metadata.Name)
	}

	time.Sleep(2 * time.Second)
}

func TestSupportsWildcardHostPrincipals(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"SSH-2.0-Go", false},
		{"SSH-2.0-libssh_0.11.0", false},
		{"SSH-2.0-OpenSSH_8.9p1", false},
		{"SSH-2.0-OpenSSH_9.9p2", false},
		{"SSH-2.0-OpenSSH_10.0p1", false},
		{"SSH-2.0-OpenSSH_10.2p1", false},
		{"SSH-2.0-OpenSSH_10.3", true},
		{"SSH-2.0-OpenSSH_10.3p1 Ubuntu", true},
		{"SSH-2.0-OpenSSH_10.5p1\r\n", true},
		{"SSH-2.0-OpenSSH_11.0", true},
		{"SSH-2.0-OpenSSH_for_Windows_9.5", false},
		{"SSH-2.0-OpenSSH_for_Windows_10.2", false},
		{"SSH-2.0-OpenSSH_for_Windows_10.4 Win32-OpenSSH-GitHub", true},
		{"SSH-2.0-OpenSSH_", false},
		{"SSH-2.0-OpenSSH_invalid", false},
	} {
		t.Run(tc.version, func(t *testing.T) {
			assert.Equal(t, tc.want, supportsWildcardHostPrincipals(tc.version))
		})
	}
}

func newTestHostCertificateServer(t *testing.T, legacy bool) (string, string) {
	t.Helper()

	ca, err := sshutils.GenerateSigner()
	require.Nil(t, err)
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	require.Nil(t, err)
	host, err := ssh.NewSignerFromKey(hostKey)
	require.Nil(t, err)

	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	require.Nil(t, os.WriteFile(knownHosts,
		append([]byte("@cert-authority * "), ssh.MarshalAuthorizedKey(ca.PublicKey())...), 0600))

	configs := make([]*ssh.ServerConfig, 0, 2)
	for _, principals := range [][]string{nil, {"*"}} {
		cert := &ssh.Certificate{
			Key:             host.PublicKey(),
			CertType:        ssh.HostCert,
			ValidPrincipals: principals,
			ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
			ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
		}
		require.Nil(t, sshcert.Sign(rand.Reader, cert, ca))
		signer, err := ssh.NewCertSigner(cert, host)
		require.Nil(t, err)
		config := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-2.0-Octelium"}
		config.AddHostKey(signer)
		configs = append(configs, config)
	}
	srv := &Server{sshConfig: configs[0], sshConfigWildcard: configs[1]}
	newConn := srv.newServerConn
	if legacy {
		newConn = func(c net.Conn) (*ssh.ServerConn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
			return ssh.NewServerConn(c, srv.sshConfig)
		}
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.Nil(t, err)

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
					return
				}
				peer, channels, requests, err := newConn(conn)
				if err != nil {
					return
				}
				defer peer.Close()
				go ssh.DiscardRequests(requests)
				for channel := range channels {
					if channel.ChannelType() != "session" {
						channel.Reject(ssh.UnknownChannelType, "unknown channel")
						continue
					}
					ch, requests, err := channel.Accept()
					if err != nil {
						return
					}
					for req := range requests {
						if req.Type == "exec" {
							req.Reply(true, nil)
							ch.SendRequest("exit-status", false, ssh.Marshal(&struct{ Status uint32 }{}))
							ch.Close()
						} else if req.WantReply {
							req.Reply(false, nil)
						}
					}
				}
			})
		}
	})
	t.Cleanup(func() {
		lis.Close()
		wg.Wait()
	})
	return lis.Addr().String(), knownHosts
}

func TestSSHHostCertificateCompatibility(t *testing.T) {
	addr, knownHosts := newTestHostCertificateServer(t, false)
	callback, err := sshcert.NewKnownHostsCallback(knownHosts)
	require.Nil(t, err)

	for _, tc := range []struct {
		version  string
		wildcard bool
	}{
		{"SSH-2.0-Go", false},
		{"SSH-2.0-OpenSSH_9.9p2", false},
		{"SSH-2.0-OpenSSH_10.2p1", false},
		{"SSH-2.0-OpenSSH_10.3p1", true},
		{"SSH-2.0-OpenSSH_10.5p1", true},
		{"SSH-2.0-OpenSSH_for_Windows_10.4", true},
		{"SSH-2.0-other-client", false},
	} {
		t.Run(tc.version, func(t *testing.T) {
			t.Parallel()
			for _, host := range []string{
				"ssh-k8s-2",
				"ssh-k8s-2.default.local.example.com",
				"100.64.0.25",
				"fdee:e61::2e6",
				"localhost",
				"127.0.0.1",
				"::1",
				"10.0.0.5",
				"custom-client-alias",
			} {
				t.Run(host, func(t *testing.T) {
					t.Parallel()
					conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
					require.Nil(t, err)
					defer conn.Close()
					require.Nil(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
					_, err = conn.Write([]byte("client preamble\r\n"))
					require.Nil(t, err)
					cfg := &ssh.ClientConfig{
						User:          "test",
						ClientVersion: tc.version,
						HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
							cert, ok := key.(*ssh.Certificate)
							if !ok {
								return errors.Errorf("Expected a host certificate")
							}
							if tc.wildcard {
								assert.Equal(t, []string{"*"}, cert.ValidPrincipals)
								return callback("*:22", remote, key)
							}
							assert.Empty(t, cert.ValidPrincipals)
							return callback(hostname, remote, key)
						},
					}
					peer, _, _, err := ssh.NewClientConn(conn, net.JoinHostPort(host, "22"), cfg)
					require.Nil(t, err)
					peer.Close()
				})
			}
		})
	}
}

func TestSSHHostCertificateOpenSSH(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not available")
	}
	addr, knownHosts := newTestHostCertificateServer(t, false)
	host, port, err := net.SplitHostPort(addr)
	require.Nil(t, err)
	for _, alias := range []string{
		"ssh-k8s-2",
		"ssh-k8s-2.default.local.example.com",
		"100.64.0.25",
		"fdee:e61::2e6",
		"localhost",
		"127.0.0.1",
		"::1",
		"10.0.0.5",
		"custom-client-alias",
	} {
		t.Run(alias, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, sshPath,
				"-F", os.DevNull,
				"-o", "BatchMode=yes",
				"-o", "StrictHostKeyChecking=yes",
				"-o", "UserKnownHostsFile="+knownHosts,
				"-o", "GlobalKnownHostsFile="+os.DevNull,
				"-o", "HostKeyAlias="+alias,
				"-o", "PreferredAuthentications=none",
				"-o", "ConnectTimeout=5",
				"-p", port, "test@"+host, "true").CombinedOutput()
			assert.Nil(t, err, "%s", out)
			assert.NotContains(t, string(out), "Certificate lacks principal list")
			assert.NotContains(t, string(out), "authenticity of host")
		})
	}
}

func TestSSHHostCertificateLegacyCluster(t *testing.T) {
	addr, knownHosts := newTestHostCertificateServer(t, true)
	callback, err := sshcert.NewKnownHostsCallback(knownHosts)
	require.Nil(t, err)
	for _, host := range []string{"ssh-k8s-2", "100.64.0.25", "fdee:e61::2e6", "localhost", "10.0.0.5", "custom-client-alias"} {
		t.Run(host, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			require.Nil(t, err)
			defer conn.Close()
			require.Nil(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			peer, _, _, err := ssh.NewClientConn(conn, net.JoinHostPort(host, "22"), &ssh.ClientConfig{
				User:            "test",
				HostKeyCallback: callback,
			})
			require.Nil(t, err)
			peer.Close()
		})
	}
}

func TestSSHClientVersionLimits(t *testing.T) {
	for _, payload := range []string{
		strings.Repeat("x", 255) + "\n",
		strings.Repeat("preamble\r\n", 1024),
	} {
		server, client := net.Pipe()
		require.Nil(t, server.SetDeadline(time.Now().Add(5*time.Second)))
		require.Nil(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		srv := &Server{sshConfig: &ssh.ServerConfig{ServerVersion: "SSH-2.0-Octelium"}}
		done := make(chan error, 1)
		go func() {
			defer server.Close()
			_, _, _, err := srv.newServerConn(server)
			done <- err
		}()
		banner := make([]byte, len("SSH-2.0-Octelium\r\n"))
		_, err := io.ReadFull(client, banner)
		require.Nil(t, err)
		assert.Equal(t, "SSH-2.0-Octelium\r\n", string(banner))
		client.Write([]byte(payload))
		assert.NotNil(t, <-done)
		client.Close()
	}
}

func TestSSHVersionConn(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	require.Nil(t, server.SetDeadline(time.Now().Add(5*time.Second)))
	require.Nil(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	conn := &sshVersionConn{
		Conn:    server,
		reader:  strings.NewReader("SSH-2.0-Go\r\npacket"),
		version: []byte("SSH-2.0-Octelium\r\n"),
	}
	done := make(chan error, 1)
	go func() {
		for _, part := range []string{"SSH-", "2.0-Octelium\r", "\npacket"} {
			if _, err := conn.Write([]byte(part)); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	data := make([]byte, len("packet"))
	_, err := io.ReadFull(client, data)
	require.Nil(t, err)
	assert.Equal(t, "packet", string(data))
	require.Nil(t, <-done)
	data, err = io.ReadAll(conn)
	require.Nil(t, err)
	assert.Equal(t, "SSH-2.0-Go\r\npacket", string(data))

	conn.version = []byte("SSH-2.0-Octelium\r\n")
	_, err = conn.Write([]byte("SSH-2.0-other\r\n"))
	assert.NotNil(t, err)
}

func TestSendDeniedMessage(t *testing.T) {
	signer, err := ssh.NewSignerFromKey(func() ed25519.PrivateKey {
		_, privateKey, err := ed25519.GenerateKey(rand.Reader)
		assert.Nil(t, err)
		return privateKey
	}())
	assert.Nil(t, err)

	for _, tc := range []struct {
		typ     corev1.AccessLog_Entry_Common_Reason_Type
		message string
	}{
		{corev1.AccessLog_Entry_Common_Reason_STEP_UP_REQUIRED,
			"Octelium: Authenticator authentication is required. Run `octelium auth authenticator`"},
		{corev1.AccessLog_Entry_Common_Reason_POLICY_MATCH, ""},
	} {
		t.Run(tc.typ.String(), func(t *testing.T) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			assert.Nil(t, err)
			defer lis.Close()

			go func() {
				c, err := lis.Accept()
				if err != nil {
					return
				}
				defer c.Close()

				cfg := &ssh.ServerConfig{NoClientAuth: true}
				cfg.AddHostKey(signer)
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				sendDeniedMessage(chans, reqs, &corev1.AccessLog_Entry_Common_Reason{Type: tc.typ})
			}()

			c, err := ssh.Dial("tcp", lis.Addr().String(), &ssh.ClientConfig{
				User:            "root",
				HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			})
			assert.Nil(t, err, "%+v", err)
			defer c.Close()

			_, err = c.NewSession()
			assert.NotNil(t, err)
			var openErr *ssh.OpenChannelError
			if tc.message == "" {
				assert.False(t, errors.As(err, &openErr), "%+v", err)
				return
			}
			assert.True(t, errors.As(err, &openErr), "%+v", err)
			assert.Equal(t, ssh.Prohibited, openErr.Reason)
			assert.Equal(t, tc.message, openErr.Message)
		})
	}
}
