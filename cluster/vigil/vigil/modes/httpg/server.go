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
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pkg/errors"

	"sync"

	"context"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/identityassertion"
	"github.com/octelium/octelium/cluster/common/ocrypto"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/accesslog"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/auth"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/cache"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/compress"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/direct"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/extproc"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/failover"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/headers"
	jsonschema "github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/jsonchema"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/llm"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/lua"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/mcp"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/metrics"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/path"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/paths"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/preauth"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/ratelimit"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/retry"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/validation"
	"github.com/octelium/octelium/cluster/vigil/vigil/octovigilc"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"go.uber.org/zap"
	"golang.org/x/net/http/httpguts"
)

const maxHeaderBytes = 32 * 1024

const (
	http2StreamWindowSize     = 1024 * 1024
	http2ConnectionWindowSize = 4*1024*1024 - 1
)

type Server struct {
	octovigilC *octovigilc.Client
	vCache     *vcache.Cache

	lis net.Listener

	octeliumC octeliumc.ClientInterface

	cancelFn         context.CancelFunc
	cancelRequestsFn context.CancelFunc
	doneComplete     chan struct{}

	srv *http.Server

	mu       sync.Mutex
	isClosed bool

	lbManager *loadbalancer.LBManager
	secretMan *secretman.SecretManager

	crtMan       ocrypto.TLSCertificateManager
	metricsStore *metricutils.ServiceMetrics

	celEngine *celengine.CELEngine

	identityAssertionCtl *identityassertion.Controller

	reverseProxyErrLogger *log.Logger
	domain                string
	forwardedObfuscatedID string

	svcUID string

	transports *transportCache
}

func (s *Server) svc() *corev1.Service {
	return s.vCache.GetService()
}

func (s *Server) SetClusterCertificate(crt *corev1.Secret) error {
	zap.L().Debug("Setting TLS Certificate")
	s.crtMan.Set(crt)
	return nil
}

func New(ctx context.Context, opts *modes.Opts) (*Server, error) {
	server := &Server{
		doneComplete: make(chan struct{}),
		vCache:       opts.VCache,
		octovigilC:   opts.OctovigilC,
		octeliumC:    opts.OcteliumC,
		lbManager:    opts.LBManager,
		secretMan:    opts.SecretMan,
		metricsStore: metricutils.NewServiceMetrics(opts.VCache.GetServiceReadOnly),

		identityAssertionCtl: opts.IdentityAssertionCtl,
		reverseProxyErrLogger: log.New(&zapWriter{
			log: zap.L(),
		}, "", 0),
		forwardedObfuscatedID: fmt.Sprintf("_octelium-%s", utilrand.GetRandomStringLowercase(6)),
		svcUID:                opts.VCache.GetService().Metadata.Uid,
		transports:            newTransportCache(),
	}

	var err error
	server.celEngine, err = celengine.New(ctx, &celengine.Opts{})
	if err != nil {
		return nil, err
	}

	cc, err := server.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		return nil, err
	}

	server.domain = cc.Status.Domain

	return server, nil
}

func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isClosed {
		return nil
	}

	zap.L().Debug("Starting closing HTTP server")

	s.isClosed = true
	if s.cancelFn != nil {
		s.cancelFn()
	}

	if s.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := s.srv.Shutdown(ctx); err != nil {
			zap.L().Debug("Could not gracefully shut down the HTTP server. Closing its connections", zap.Error(err))
			s.srv.Close()
		}
		s.cancelRequestsFn()
	} else if s.lis != nil {
		s.lis.Close()
	}

	close(s.doneComplete)

	zap.L().Debug("HTTP server is now closed")

	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	reqCtx := middlewares.GetCtxRequestContext(ctx)
	reqCtx.SetUpstreamStarted()

	proxy, err := s.getProxy(ctx)
	if err != nil {
		zap.L().Warn("Could not getProxy", zap.Error(err))
		switch {
		case errors.Is(err, loadbalancer.ErrNoHealthyUpstream):
			reqCtx.SetUpstreamError(middlewares.UpstreamOutcomeNoUpstream, err)
			failover.WriteUnavailable(w, reqCtx)
			return
		case errors.Is(err, loadbalancer.ErrNoUpstream):
			reqCtx.SetUpstreamError(middlewares.UpstreamOutcomeNoUpstream, err)
		default:
			reqCtx.SetUpstreamError(middlewares.UpstreamOutcomeError, err)
		}
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	if timeout := reqCtx.UpstreamAttempt.GetResponseHeaderTimeout(); timeout > 0 {
		ctx, cancel := context.WithCancelCause(ctx)
		defer cancel(nil)

		timer := time.AfterFunc(timeout, func() {
			cancel(errUpstreamTimeout)
		})
		defer timer.Stop()

		r = r.WithContext(context.WithValue(ctx, ctxKeyUpstreamTimer{}, timer))
	}

	proxy.ServeHTTP(w, r)
}

type ctxKeyUpstreamTimer struct{}

func stopUpstreamTimer(ctx context.Context) bool {
	timer, ok := ctx.Value(ctxKeyUpstreamTimer{}).(*time.Timer)
	if !ok {
		return true
	}

	return timer.Stop()
}

func (s *Server) getTLSConfig(ctx context.Context, svc *corev1.Service) (*tls.Config, error) {
	zap.L().Debug("Getting TLS config")

	crt, err := s.octeliumC.CoreC().GetSecret(ctx, &rmetav1.GetOptions{Name: vutils.ClusterCertSecretName})
	if err != nil && !grpcerr.IsNotFound(err) {
		return nil, err
	}

	s.crtMan.Set(crt)

	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		NextProtos: func() []string {
			if ucorev1.ToService(svc).IsListenerHTTP2() {
				return []string{"h2", "http/1.1"}
			} else {
				return []string{"http/1.1"}
			}
		}(),

		CipherSuites: nil,

		GetCertificate: s.crtMan.GetCertificate,
	}, nil
}

func (s *Server) Run(ctx context.Context) error {
	var err error

	zap.L().Debug("Starting running HTTP server")

	svc := s.svc()

	addr := fmt.Sprintf(":%d", ucorev1.ToService(s.svc()).RealPort())
	if svc.Spec.IsTLS {
		tlsCfg, err := s.getTLSConfig(ctx, svc)
		if err != nil {
			return err
		}
		s.lis, err = tls.Listen("tcp", addr, tlsCfg)
		if err != nil {
			return err
		}
	} else {
		s.lis, err = net.Listen("tcp", addr)
		if err != nil {
			return err
		}
	}

	ctx, cancelFn := context.WithCancel(ctx)
	s.cancelFn = cancelFn

	s.transports.startSweepLoop(ctx)

	if err := s.serve(ctx); err != nil {
		return err
	}

	zap.L().Debug("HTTP server is now running")

	return nil
}

func (s *Server) getLLMSemanticOpts() *llm.SemanticOpts {
	return &llm.SemanticOpts{
		CELEngine: s.celEngine,
		SecretMan: s.secretMan,
		SvcUID:    s.svcUID,
		Upstream: func(ctx context.Context) (*url.URL, error) {
			reqCtx := middlewares.GetCtxRequestContext(ctx)
			upstream, err := s.lbManager.GetUpstreamByConfig(ctx, &loadbalancer.GetUpstreamRequest{
				Service:    reqCtx.Service,
				Config:     reqCtx.ServiceConfig,
				ConfigName: reqCtx.GetServiceConfigName(),
			})
			if err != nil {
				return nil, err
			}

			ret := *upstream.URL
			if upstream.IsUser {
				ret.Host = upstream.HostPort
			}
			ret.Path = ret.Path + upstream.GetPath()

			return &ret, nil
		},
	}
}

func (s *Server) getHTTPHandler(ctx context.Context, svc *corev1.Service) (http.Handler, error) {
	chain := middlewares.New()

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			svc := s.vCache.GetServiceReadOnly()
			reqCtx := &middlewares.RequestContext{
				CreatedAt:     time.Now(),
				Service:       svc,
				ServiceConfig: svc.Spec.Config,
			}

			ctx := context.WithValue(celengine.WithOPAInputCache(r.Context()), middlewares.CtxRequestContext, reqCtx)
			defer reqCtx.RunOnResponse()
			next.ServeHTTP(w, r.WithContext(ctx))
		}), nil
	})

	appendPlugins := func(phase corev1.Service_Spec_Config_HTTP_Plugin_Phase) {

		chain = chain.Append(func(next http.Handler) (http.Handler, error) {
			return path.New(ctx, next, s.celEngine, phase)
		})

		chain = chain.Append(func(next http.Handler) (http.Handler, error) {
			return ratelimit.New(ctx, next, s.celEngine, s.octeliumC, phase)
		})

		chain = chain.Append(func(next http.Handler) (http.Handler, error) {
			return jsonschema.New(ctx, next, s.celEngine, phase)
		})

		chain = chain.Append(func(next http.Handler) (http.Handler, error) {
			return direct.New(ctx, next, s.celEngine, phase)
		})

		chain = chain.Append(func(next http.Handler) (http.Handler, error) {
			return cache.New(ctx, next, s.celEngine, s.octeliumC, s.svcUID, phase)
		})

		chain = chain.Append(func(next http.Handler) (http.Handler, error) {
			return lua.New(ctx, next, s.celEngine, phase)
		})

		chain = chain.Append(func(next http.Handler) (http.Handler, error) {
			return extproc.New(ctx, next, s.celEngine, phase)
		})
	}

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return metrics.New(ctx, next, s.metricsStore)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return preauth.New(ctx, next, s.octeliumC, s.octovigilC, s.domain)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return compress.New(ctx, next)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return accesslog.New(ctx, next)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return mcp.NewGuard(ctx, next, s.domain)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewGuard(ctx, next)
	})

	appendPlugins(corev1.Service_Spec_Config_HTTP_Plugin_PRE_AUTH)

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return mcp.NewRebuild(ctx, next)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewRebuild(ctx, next)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return auth.New(ctx, next, s.octeliumC, s.octovigilC, s.vCache, s.domain)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return failover.New(ctx, next, s.vCache, s.lbManager)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return validation.New(ctx, next)
	})

	appendPlugins(corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH)

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return mcp.NewRebuild(ctx, next)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return mcp.NewGuardrail(ctx, next, s.celEngine, svc)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewRebuild(ctx, next)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewGuardrail(ctx, next, s.celEngine, svc)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewTools(ctx, next, s.celEngine)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewSemanticRouter(ctx, next, s.getLLMSemanticOpts())
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewPrompt(ctx, next, s.celEngine)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewRebuild(ctx, next)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewModel(ctx, next, s.celEngine)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewReasoning(ctx, next, s.celEngine)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewSemanticCache(ctx, next, s.octeliumC, s.getLLMSemanticOpts())
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewTokenRateLimit(ctx, next, s.celEngine, s.octeliumC, s.svcUID)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return llm.NewTranslation(ctx, next, s.octeliumC, s.svcUID)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return headers.New(ctx, next, s.celEngine, s.secretMan)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return paths.New(ctx, next)
	})

	chain = chain.Append(func(next http.Handler) (http.Handler, error) {
		return retry.New(ctx, next)
	})

	handler, err := chain.Then(s)
	if err != nil {
		return nil, err
	}

	handler = http.AllowQuerySemicolons(handler)
	handler = removeH2CUpgrade(handler)

	return handler, nil
}

func removeH2CUpgrade(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if httpguts.HeaderValuesContainsToken(r.Header["Upgrade"], "h2c") {
			r.Header.Del("Upgrade")
			r.Header.Del("Http2-Settings")

			var tokens []string
			for _, val := range r.Header["Connection"] {
				for token := range strings.SplitSeq(val, ",") {
					token = strings.TrimSpace(token)
					if token == "" ||
						strings.EqualFold(token, "Upgrade") ||
						strings.EqualFold(token, "HTTP2-Settings") {
						continue
					}
					tokens = append(tokens, token)
				}
			}

			if len(tokens) > 0 {
				r.Header.Set("Connection", strings.Join(tokens, ", "))
			} else {
				r.Header.Del("Connection")
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) serve(ctx context.Context) error {
	zap.L().Debug("Starting serving connections")

	svc := s.svc()

	handler, err := s.getHTTPHandler(ctx, svc)
	if err != nil {
		return err
	}

	reqCtx, cancelRequestsFn := context.WithCancel(context.Background())
	s.cancelRequestsFn = cancelRequestsFn

	s.srv = &http.Server{
		Addr:              fmt.Sprintf(":%d", ucorev1.ToService(svc).RealPort()),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
		BaseContext: func(net.Listener) context.Context {
			return reqCtx
		},
	}

	if ucorev1.ToService(svc).IsListenerHTTP2() {
		zap.L().Debug("Using HTTP2 on listener")
		s.srv.Protocols = new(http.Protocols)
		s.srv.Protocols.SetHTTP1(true)
		s.srv.Protocols.SetHTTP2(true)
		s.srv.Protocols.SetUnencryptedHTTP2(true)
		s.srv.HTTP2 = &http.HTTP2Config{
			MaxReceiveBufferPerStream:     http2StreamWindowSize,
			MaxReceiveBufferPerConnection: http2ConnectionWindowSize,
		}
	}

	if svc.Spec.IsTLS {
		tlsCfg, err := s.getTLSConfig(ctx, svc)
		if err != nil {
			return err
		}
		s.srv.TLSConfig = tlsCfg
	}

	go func() {
		if err := s.srv.Serve(s.lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
			zap.L().Error("HTTP server exited...", zap.Error(err))
		}
	}()

	return nil
}
