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

package socks5

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	gosocks5 "github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
	xproxy "golang.org/x/net/proxy"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/logentry"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vigilutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

type proxy struct {
	lbManager *loadbalancer.LBManager
	dctx      *dctx

	bytesFromDownstream int64
	bytesToDownstream   int64

	wg sync.WaitGroup
}

func newProxy(dctx *dctx, lbManager *loadbalancer.LBManager) *proxy {
	return &proxy{
		dctx:      dctx,
		lbManager: lbManager,
	}
}

func (p *proxy) serve(ctx context.Context, svc *corev1.Service, secretMan *secretman.SecretManager) error {
	dialStartedAt := time.Now()
	upstreamConn, err := p.getUpstreamConn(ctx, svc, secretMan)
	p.dctx.metrics.AddUpstreamResult(dialStartedAt, err)
	if err != nil {
		zap.L().Warn("Could not get SOCKS5 upstream conn",
			zap.String("id", p.dctx.id),
			zap.String("target", p.dctx.target.addr),
			zap.Error(err))

		gosocks5.SendReply(p.dctx.downstreamConn, statute.RepServerFailure, nil)
		return err
	}

	defer upstreamConn.Close()
	p.dctx.network = logentry.WithUpstream(p.dctx.network, upstreamConn)

	if err := gosocks5.SendReply(p.dctx.downstreamConn, statute.RepSuccess, upstreamConn.LocalAddr()); err != nil {
		return err
	}

	p.doServe(p.dctx.downstreamConn, p.dctx.downstreamReader, upstreamConn)

	zap.L().Debug("Done serving SOCKS5 connection",
		zap.String("id", p.dctx.id),
		zap.String("target", p.dctx.target.addr),
		zap.Int64("bytesFromDownstream", p.bytesFromDownstream),
		zap.Int64("bytesToDownstream", p.bytesToDownstream))

	return nil
}

func (p *proxy) getUpstreamConn(
	ctx context.Context,
	svc *corev1.Service,
	secretMan *secretman.SecretManager,
) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, upstreamConnectTimeout)
	defer cancel()

	if isEmbeddedMode(p.dctx.svcConfig) {
		return p.getEmbeddedUpstreamConn(ctx)
	}

	upstream, err := p.lbManager.GetUpstream(ctx, p.dctx.authResp)
	if err != nil {
		return nil, err
	}

	p.dctx.upstreamHost = upstream.Host
	p.dctx.upstreamPort = int(upstream.Port)

	if p.dctx.svcConfig == nil || p.dctx.svcConfig.GetSocks5() == nil {
		return nil, errors.Errorf("no SOCKS5 config")
	}

	cfg := p.dctx.svcConfig.GetSocks5()

	var auth *xproxy.Auth
	if cfg.GetAuth().GetUsernamePassword() != nil {
		up := cfg.GetAuth().GetUsernamePassword()
		if up.Username == "" {
			return nil, errors.Errorf("SOCKS5 upstream username is empty")
		}
		if up.Password.GetFromSecret() == "" {
			return nil, errors.Errorf("SOCKS5 upstream password secret is empty")
		}

		passwordSecret, err := secretMan.GetByName(ctx, up.Password.GetFromSecret())
		if err != nil {
			return nil, metricutils.NewUpstreamError(err, metrics.UpstreamReasonCredential)
		}

		auth = &xproxy.Auth{
			User:     up.Username,
			Password: ucorev1.ToSecret(passwordSecret).GetValueStr(),
		}
	}

	return p.dialViaSOCKS5(ctx, upstream.HostPort, auth)
}

func (p *proxy) getEmbeddedUpstreamConn(ctx context.Context) (net.Conn, error) {
	if p.dctx.upstreamSession == nil {
		return nil, errors.Wrap(loadbalancer.ErrSessionNotConnected, "Nil embedded SOCKS5 upstream Session")
	}

	if !ucorev1.ToSession(p.dctx.upstreamSession).IsClientConnectedSOCKS5() {
		return nil, errors.Wrap(loadbalancer.ErrSessionNotConnected, "Upstream Session is not connected or not SOCKS5 embedded")
	}

	addr := getEmbeddedSessionAddr(p.dctx.upstreamSession)
	if addr == "" {
		return nil, errors.Wrap(loadbalancer.ErrSessionNotConnected, "Could not find upstream Session IP addr")
	}

	port := p.dctx.upstreamSession.Status.Connection.ESOCKS5Port
	if port == 0 {
		return nil, errors.Wrap(loadbalancer.ErrSessionNotConnected, "Upstream Session SOCKS5 port is not set")
	}

	p.dctx.upstreamHost = addr
	p.dctx.upstreamPort = int(port)

	return p.dialViaSOCKS5(ctx, net.JoinHostPort(addr, strconv.Itoa(int(port))), nil)
}

func (p *proxy) dialViaSOCKS5(ctx context.Context, socksAddr string, auth *xproxy.Auth) (net.Conn, error) {
	forward := &upstreamDialer{
		ctx:     ctx,
		timeout: 20 * time.Second,
	}

	dialer, err := xproxy.SOCKS5("tcp", socksAddr, auth, forward)
	if err != nil {
		return nil, err
	}

	conn, err := dialer.Dial("tcp", p.dctx.target.addr)
	if forward.stop != nil && !forward.stop() {
		if err == nil {
			conn.Close()
		}
		return nil, ctx.Err()
	}
	if err != nil {
		if strings.Contains(err.Error(), "authentication failed") {
			return nil, metricutils.NewUpstreamError(err, metrics.UpstreamReasonCredential)
		}
		return nil, err
	}

	return conn, nil
}

func getEmbeddedSessionAddr(sess *corev1.Session) string {
	if sess == nil || sess.Status == nil || sess.Status.Connection == nil {
		return ""
	}

	conn := sess.Status.Connection
	for _, addr := range conn.Addresses {
		if addr.V6 != "" && ucorev1.ToSession(sess).HasV6() {
			return umetav1.ToDualStackNetwork(addr).ToIP().Ipv6
		} else if addr.V4 != "" && ucorev1.ToSession(sess).HasV4() {
			return umetav1.ToDualStackNetwork(addr).ToIP().Ipv4
		}
	}

	return ""
}

func (p *proxy) doServe(clientConn net.Conn, clientReader io.Reader, upstreamConn net.Conn) {
	closeConns := func() {
		clientConn.Close()
		upstreamConn.Close()
	}

	src := clientReader
	bufferedReader, ok := clientReader.(*bufio.Reader)
	if ok {
		src = clientConn
	}

	p.wg.Add(2)

	go p.connCopy(upstreamConn, src, bufferedReader, true, closeConns)
	go p.connCopy(clientConn, upstreamConn, nil, false, closeConns)

	p.wg.Wait()
}

func (p *proxy) connCopy(dst io.Writer, src io.Reader, bufferedReader *bufio.Reader,
	isFromDownstream bool, closeConns func()) {
	defer p.wg.Done()
	defer modes.Recover(func(any) {
		closeConns()
	})

	onCopied := p.dctx.metrics.AddSentBytes
	if isFromDownstream {
		onCopied = p.dctx.metrics.AddReceivedBytes
	}

	n, err := copyBuffered(dst, bufferedReader)
	onCopied(n)
	if err != nil {
		closeConns()
	} else {
		var copied int64
		copied, err = vigilutils.CopyAndCloseWrite(dst, src, closeConns, onCopied)
		n += copied
	}

	if err != nil && !isExpectedNetErr(err) {
		zap.L().Debug("SOCKS5 copy error",
			zap.String("id", p.dctx.id),
			zap.Bool("isFromDownstream", isFromDownstream),
			zap.Error(err))
	}

	if isFromDownstream {
		p.bytesFromDownstream = n
	} else {
		p.bytesToDownstream = n
	}
}

func copyBuffered(dst io.Writer, reader *bufio.Reader) (int64, error) {
	if reader == nil || reader.Buffered() == 0 {
		return 0, nil
	}

	return io.CopyN(dst, reader, int64(reader.Buffered()))
}

type upstreamDialer struct {
	ctx     context.Context
	timeout time.Duration
	stop    func() bool
}

func (d *upstreamDialer) Dial(network, addr string) (net.Conn, error) {
	var nd net.Dialer
	nd.Timeout = d.timeout
	conn, err := nd.DialContext(d.ctx, network, addr)
	if err != nil {
		return nil, err
	}

	d.stop = context.AfterFunc(d.ctx, func() {
		conn.Close()
	})

	return conn, nil
}

func isExpectedNetErr(err error) bool {
	if err == nil {
		return true
	}
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}

var _ xproxy.Dialer = (*upstreamDialer)(nil)
