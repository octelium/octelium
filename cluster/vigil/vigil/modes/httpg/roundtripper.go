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
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	sigv4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/identityassertion"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/mtls"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/pkg/errors"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
)

const (
	upstreamIdleConnTimeout     = 90 * time.Second
	upstreamMaxIdleConns        = 256
	upstreamMaxIdleConnsPerHost = 32
	upstreamDialTimeout         = 30 * time.Second
	upstreamDialKeepAlive       = 30 * time.Second
	upstreamTLSHandshakeTimeout = 10 * time.Second
	upstreamReadBufferSize      = 32 * 1024
	upstreamWriteBufferSize     = 32 * 1024
)

var errUpstreamCredentials = errors.New("Could not set the upstream credentials")
var errUpstreamTimeout = errors.New("Upstream response header timeout")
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
		return nil, &upstreamLocalError{err: err}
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
	ctx := req.Context()

	secret, err := r.secretMan.GetByName(ctx, cfg.GetSecretAccessKey().GetFromSecret())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUpstreamCredentials, err)
	}

	payloadHash := fmt.Sprintf("%x", sha256.Sum256(body))

	ret := req.Clone(ctx)
	ret.Header.Set("X-Amz-Content-Sha256", payloadHash)

	signer := sigv4.NewSigner(func(o *sigv4.SignerOptions) {
		o.DisableURIPathEscaping = cfg.Service == "s3"
	})

	if err := signer.SignHTTP(ctx,
		aws.Credentials{
			AccessKeyID:     cfg.AccessKeyID,
			SecretAccessKey: ucorev1.ToSecret(secret).GetValueStr(),
		},
		ret,
		payloadHash,
		cfg.Service,
		cfg.Region,
		time.Now()); err != nil {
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
			return nil, nil, err
		}

		switch mode {
		case transportModeH2:
			rt := newUpstreamTransportH2(tlsCfg, isTLS)
			return rt, rt.CloseIdleConnections, nil

		case transportModeHTTP2TLS:
			rt := newUpstreamTransportHTTP1(tlsCfg)
			t2, err := http2.ConfigureTransports(rt)
			if err != nil {
				return nil, nil, err
			}
			t2.IdleConnTimeout = upstreamIdleConnTimeout
			t2.ReadIdleTimeout = 0
			t2.PingTimeout = 0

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
	s := ucorev1.ToService(svc)

	if s.IsGRPC() {
		return true
	}

	switch s.BackendSchemeByConfig(svcCfg) {
	case "grpc", "h2c":
		return true
	default:
		return false
	}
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

func newUpstreamDialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   upstreamDialTimeout,
		KeepAlive: upstreamDialKeepAlive,
	}
}

func newUpstreamTransportHTTP1(tlsCfg *tls.Config) *http.Transport {

	dialer := newUpstreamDialer()

	if tlsCfg != nil {
		tlsCfg = tlsCfg.Clone()
	}

	return &http.Transport{
		TLSClientConfig: tlsCfg,

		Proxy: http.ProxyFromEnvironment,

		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},

		IdleConnTimeout:       upstreamIdleConnTimeout,
		TLSHandshakeTimeout:   upstreamTLSHandshakeTimeout,
		ExpectContinueTimeout: 1 * time.Second,

		MaxIdleConns:        upstreamMaxIdleConns,
		MaxIdleConnsPerHost: upstreamMaxIdleConnsPerHost,

		MaxConnsPerHost: 0,

		ResponseHeaderTimeout: 0,

		ReadBufferSize:  upstreamReadBufferSize,
		WriteBufferSize: upstreamWriteBufferSize,
	}
}

func newUpstreamTransportH2(tlsCfg *tls.Config, isTLS bool) *http2.Transport {

	dialer := newUpstreamDialer()

	if tlsCfg != nil {
		tlsCfg = tlsCfg.Clone()
	}

	return &http2.Transport{
		TLSClientConfig: tlsCfg,
		AllowHTTP:       !isTLS,

		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			if !isTLS {
				return dialer.DialContext(ctx, network, addr)
			}

			return (&tls.Dialer{
				NetDialer: dialer,
				Config:    cfg,
			}).DialContext(ctx, network, addr)
		},

		IdleConnTimeout: upstreamIdleConnTimeout,
		ReadIdleTimeout: 0,
		PingTimeout:     0,

		StrictMaxConcurrentStreams: false,
	}
}
