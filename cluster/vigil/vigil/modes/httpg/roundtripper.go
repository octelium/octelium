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
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"strings"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/identityassertion"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/mtls"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/pkg/errors"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
)

const statusClientClosedRequest = 499

var errUpstreamCredentials = metricutils.NewUpstreamError(
	errors.New("Could not set the upstream credentials"), metrics.UpstreamReasonCredential)
var errUpstreamTimeout = metricutils.NewUpstreamError(
	errors.New("Upstream response header timeout"), metrics.UpstreamReasonTimeout)
var errUpstreamFailover = errors.New("Upstream response fails over")

type upstreamLocalError struct {
	err error
}

func (e *upstreamLocalError) Error() string {
	return e.err.Error()
}

func (e *upstreamLocalError) Unwrap() error {
	return e.err
}

func isUpstreamLocalError(err error) bool {
	var localErr *upstreamLocalError
	return errors.As(err, &localErr) || errors.Is(err, errUpstreamCredentials)
}

type transportMode int

const (
	transportModeHTTP1 transportMode = iota
	transportModeHTTP2TLS
	transportModeH2
)

func (m transportMode) String() string {
	switch m {
	case transportModeHTTP2TLS:
		return "h2-tls"
	case transportModeH2:
		return "h2"
	default:
		return "http1"
	}
}

type roundTripper struct {
	upstream   *loadbalancer.Upstream
	secretMan  *secretman.SecretManager
	transports *transportCache

	identityAssertionCtl *identityassertion.Controller
	celEngine            *celengine.CELEngine
}

func (s *Server) getRoundTripper(upstream *loadbalancer.Upstream) (*roundTripper, error) {
	return &roundTripper{
		upstream:             upstream,
		secretMan:            s.secretMan,
		transports:           s.transports,
		identityAssertionCtl: s.identityAssertionCtl,
		celEngine:            s.celEngine,
	}, nil
}

func (r *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {

	rt, err := r.getRoundTripper(req)
	if err != nil {
		return nil, &upstreamLocalError{err: err}
	}

	reqCtx := middlewares.GetCtxRequestContext(req.Context())

	req, err = r.setIdentityAssertion(req, reqCtx)
	if err != nil {
		return nil, &upstreamLocalError{
			err: metricutils.NewUpstreamError(err, metrics.UpstreamReasonCredential),
		}
	}

	if sigv4Cfg := ucorev1.ToServiceConfig(reqCtx.ServiceConfig).GetHTTPAuth().GetSigv4(); sigv4Cfg != nil {
		req, err = r.signSigV4(req, sigv4Cfg, reqCtx.GetUpstreamBody())
		if err != nil {
			return nil, err
		}
	}

	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			reqCtx.SetUpstreamConnection(info.Conn)
			reqCtx.SetUpstreamSent()
		},
	}

	return rt.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
}

func (r *roundTripper) signSigV4(req *http.Request,
	cfg *corev1.Service_Spec_Config_HTTP_Auth_Sigv4, body []byte) (*http.Request, error) {
	ret, err := httputils.SignSigV4(req, r.secretMan, cfg, body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUpstreamCredentials, err)
	}

	return ret, nil
}

func (r *roundTripper) getRoundTripper(req *http.Request) (http.RoundTripper, error) {
	ctx := req.Context()

	reqCtx := middlewares.GetCtxRequestContext(ctx)
	if reqCtx == nil || reqCtx.Service == nil {
		return nil, errors.Errorf("Could not get the RequestContext")
	}

	svc := reqCtx.Service
	svcCfg := reqCtx.ServiceConfig

	mode := getTransportMode(req, svc, svcCfg)

	isTLS := strings.EqualFold(req.URL.Scheme, "https")

	key, err := r.getTransportKey(svc, svcCfg, mode, isTLS)
	if err != nil {
		return nil, err
	}

	return r.transports.getOrCreate(key, func() (http.RoundTripper, func(), error) {
		tlsCfg, err := mtls.GetClientTLSCfg(ctx, svc, svcCfg, r.secretMan, r.upstream)
		if err != nil {
			return nil, nil, metricutils.NewUpstreamError(err, metrics.UpstreamReasonCredential)
		}

		switch mode {
		case transportModeH2:
			rt := newUpstreamTransportH2(tlsCfg, isTLS)
			return rt, rt.CloseIdleConnections, nil

		case transportModeHTTP2TLS:
			rt := httputils.NewUpstreamTransportHTTP2TLS(tlsCfg)
			return rt, rt.CloseIdleConnections, nil

		default:
			rt := newUpstreamTransportHTTP1(tlsCfg)
			return rt, rt.CloseIdleConnections, nil
		}
	})
}

func getTransportMode(req *http.Request,
	svc *corev1.Service, svcCfg *corev1.Service_Spec_Config) transportMode {

	if !isHTTP2RequestUpstream(req, svc, svcCfg) {
		return transportModeHTTP1
	}

	if isUpstreamH2(svc, svcCfg) {
		return transportModeH2
	}

	return transportModeHTTP2TLS
}

func isHTTP2RequestUpstream(req *http.Request,
	svc *corev1.Service, svcCfg *corev1.Service_Spec_Config) bool {

	if httpguts.HeaderValuesContainsToken(req.Header["Connection"], "Upgrade") {
		return false
	}

	return ucorev1.ToService(svc).IsUpstreamHTTP2ByConfig(svcCfg)
}

func isUpstreamH2(svc *corev1.Service, svcCfg *corev1.Service_Spec_Config) bool {
	return httputils.IsUpstreamH2(svc, svcCfg)
}

func (r *roundTripper) getTransportKey(
	svc *corev1.Service,
	svcCfg *corev1.Service_Spec_Config,
	mode transportMode,
	isTLS bool) (string, error) {
	cfgHash, err := r.transports.cfgHasher.get(svcCfg)
	if err != nil {
		return "", errors.Errorf("Could not fingerprint the Service config: %+v", err)
	}

	h := sha256.New()

	fmt.Fprintf(h, "svc=%s;", svc.Metadata.Uid)
	fmt.Fprintf(h, "mode=%s;tls=%t;secretManGen=%d;", mode.String(), isTLS, r.secretMan.Generation())

	if r.upstream != nil {
		fmt.Fprintf(h, "isUser=%t;host=%s;", r.upstream.IsUser, r.upstream.HostPort)
		if r.upstream.URL != nil {
			fmt.Fprintf(h, "upScheme=%s;upHost=%s;", strings.ToLower(r.upstream.URL.Scheme), r.upstream.URL.Host)
		}

		if r.upstream.SessionRef != nil {
			fmt.Fprintf(h, "session=%s;", r.upstream.SessionRef.Uid)
		}
	}

	fmt.Fprintf(h, "cfg=%s;", cfgHash)

	return hex.EncodeToString(h.Sum(nil)), nil
}

func newUpstreamTransportHTTP1(tlsCfg *tls.Config) *http.Transport {
	return httputils.NewUpstreamTransportHTTP1(tlsCfg)
}

func newUpstreamTransportH2(tlsCfg *tls.Config, isTLS bool) *http2.Transport {
	return httputils.NewUpstreamTransportH2(tlsCfg, isTLS)
}
