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

package rdp

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/logentry"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

type proxy struct {
	lbManager *loadbalancer.LBManager
	dctx      *dctx

	bytesToDownstream   int64
	bytesFromDownstream int64
}

func (p *proxy) failDownstream(err error) {
	zap.L().Debug("RDP downstream handshake failed", zap.String("id", p.dctx.id), zap.Error(err))
	p.dctx.metrics.AddConnectionRejection(metrics.ConnectionRejectionReasonHandshake)
}

func (p *proxy) addBytes(fromDownstream, toDownstream int) {
	p.bytesFromDownstream += int64(fromDownstream)
	p.bytesToDownstream += int64(toDownstream)
	p.dctx.metrics.AddReceivedBytes(int64(fromDownstream))
	p.dctx.metrics.AddSentBytes(int64(toDownstream))
}

func newProxy(dctx *dctx, lbManager *loadbalancer.LBManager) *proxy {
	return &proxy{
		dctx:      dctx,
		lbManager: lbManager,
	}
}

func (p *proxy) serve(ctx context.Context, secretMan *secretman.SecretManager, tlsCfg *tls.Config) {
	startedAt := time.Now()

	cred, err := GetInjectedCredential(ctx, secretMan, p.dctx.svcConfig)
	if err != nil {
		zap.L().Warn("Could not get RDP injected credential", zap.Error(err))
		p.dctx.metrics.AddUpstreamResult(startedAt,
			metricutils.NewUpstreamError(err, metrics.UpstreamReasonCredential))
		return
	}

	upstream, err := p.lbManager.GetUpstream(ctx, p.dctx.authResp)
	if err != nil {
		zap.L().Warn("Could not get RDP upstream", zap.Error(err))
		p.dctx.metrics.AddUpstreamResult(startedAt, err)
		return
	}

	if cred == nil {
		p.servePassthrough(ctx, upstream, startedAt)
		return
	}

	if !SupportsSSL(p.dctx.clientX224) {
		p.failDownstream(errors.Errorf("RDP client does not support TLS"))
		return
	}

	trust, err := GetUpstreamTLSTrust(p.dctx.svcConfig)
	if err != nil {
		zap.L().Warn("Could not get RDP upstream TLS trust", zap.Error(err))
		p.dctx.metrics.AddUpstreamResult(startedAt,
			metricutils.NewUpstreamError(err, metrics.UpstreamReasonTLS))
		return
	}

	handshake, err := PerformHandshake(ctx, &HandshakeParams{
		Upstream:   upstream,
		ClientX224: p.dctx.clientX224,
		Credential: cred,
		Trust:      trust,
	})
	p.dctx.metrics.AddUpstreamResult(startedAt, err)
	if err != nil {
		zap.L().Warn("Could not perform RDP handshake", zap.Error(err))
		return
	}

	p.addBytes(len(p.dctx.clientX224), len(handshake.X224PDU))
	if _, err := p.dctx.conn.Write(handshake.X224PDU); err != nil {
		p.failDownstream(err)
		return
	}

	if !handshake.Negotiation {
		return
	}
	defer handshake.TLSConn.Close()
	p.dctx.network = logentry.WithUpstream(p.dctx.network, handshake.TLSConn)

	if tlsCfg == nil {
		p.failDownstream(errors.Errorf("missing downstream RDP TLS config"))
		return
	}

	downstreamTLS := tls.Server(p.dctx.conn, tlsCfg)
	if err := downstreamTLS.SetDeadline(time.Now().Add(tlsHandshakeTimeout)); err != nil {
		p.failDownstream(err)
		return
	}

	if err := downstreamTLS.HandshakeContext(ctx); err != nil {
		p.failDownstream(err)
		return
	}

	if err := downstreamTLS.SetDeadline(time.Time{}); err != nil {
		p.failDownstream(err)
		return
	}

	receivedBytes, sentBytes := Relay(ctx, downstreamTLS, handshake.TLSConn, handshake.RelayOptions, p.dctx.metrics)
	p.bytesFromDownstream += int64(receivedBytes)
	p.bytesToDownstream += int64(sentBytes)
}

func (p *proxy) servePassthrough(ctx context.Context, upstream *loadbalancer.Upstream, startedAt time.Time) {
	upstreamConn, x224Response, err := DialPassthrough(ctx, upstream, p.dctx.clientX224)
	p.dctx.metrics.AddUpstreamResult(startedAt, err)
	if err != nil {
		zap.L().Warn("Could not connect to RDP upstream", zap.Error(err))
		return
	}
	defer upstreamConn.Close()
	p.dctx.network = logentry.WithUpstream(p.dctx.network, upstreamConn)

	p.addBytes(len(p.dctx.clientX224), len(x224Response))

	if _, err := p.dctx.conn.Write(x224Response); err != nil {
		p.failDownstream(err)
		return
	}

	if IsNegotiationFailure(x224Response) {
		return
	}

	receivedBytes, sentBytes := Relay(ctx, p.dctx.conn, upstreamConn, nil, p.dctx.metrics)
	p.bytesFromDownstream += int64(receivedBytes)
	p.bytesToDownstream += int64(sentBytes)
}
