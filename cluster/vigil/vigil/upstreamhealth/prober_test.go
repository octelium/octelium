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

package upstreamhealth

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/rscutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tstUpstream struct {
	*httptest.Server
	mu         sync.Mutex
	statusCode int
	delay      time.Duration
	reqs       []*http.Request
	conns      atomic.Int32
}

func newTstUpstream(t *testing.T, fn func(srv *httptest.Server)) *tstUpstream {
	ret := &tstUpstream{
		statusCode: http.StatusOK,
	}

	ret.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ret.mu.Lock()
		ret.reqs = append(ret.reqs, r.Clone(r.Context()))
		statusCode := ret.statusCode
		delay := ret.delay
		ret.mu.Unlock()

		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}

		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/large":
			w.WriteHeader(statusCode)
			w.Write([]byte(strings.Repeat("a", 1024*1024)))
		case "/truncated":
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(statusCode)
			w.Write([]byte("a"))
		case "/stalled":
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(statusCode)
			w.Write([]byte("a"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			w.WriteHeader(statusCode)
		}
	}))
	ret.Server.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateNew {
			ret.conns.Add(1)
		}
	}

	if fn != nil {
		fn(ret.Server)
	} else {
		ret.Server.Start()
	}
	t.Cleanup(ret.Server.Close)

	return ret
}

func (u *tstUpstream) set(statusCode int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.statusCode = statusCode
}

func (u *tstUpstream) setDelay(delay time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.delay = delay
}

func (u *tstUpstream) getReqs() []*http.Request {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]*http.Request(nil), u.reqs...)
}

func (u *tstUpstream) getLastReq(t *testing.T) *http.Request {
	reqs := u.getReqs()
	require.NotEmpty(t, reqs)
	return reqs[len(reqs)-1]
}

func getTstSpec(t *testing.T, svc *corev1.Service) *targetSpec {
	targets := rscutils.GetHealthCheckTargets(svc)
	require.NotEmpty(t, targets)

	return &targetSpec{
		svc:         svc,
		cfg:         targets[0].Config,
		endpoint:    targets[0].Endpoint,
		healthCheck: targets[0].HealthCheck,
		configNames: []string{targets[0].ConfigName},
	}
}

func getTstCertPEM(srv *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	}))
}

func TestProbe(t *testing.T) {
	ctx := t.Context()

	t.Run("healthy", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		c := newTstChecker(t)

		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/health?full=1&x=%2F"), upstream.URL)))
		assert.Nil(t, c.probe(ctx, spec))

		req := upstream.getLastReq(t)
		assert.Equal(t, http.MethodGet, req.Method)
		assert.Equal(t, "/health", req.URL.Path)
		assert.Equal(t, "full=1&x=%2F", req.URL.RawQuery)
		assert.Equal(t, strings.TrimPrefix(upstream.URL, "http://"), req.Host)
		assert.Equal(t, "octelium-health-check", req.Header.Get("User-Agent"))
		assert.Empty(t, req.Header.Get("Authorization"))
		assert.Empty(t, req.Header.Get("Anthropic-Version"))
		assert.Equal(t, 1, req.ProtoMajor)
	})

	t.Run("statusCodes", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		c := newTstChecker(t)

		svc := tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/health"), upstream.URL))
		spec := getTstSpec(t, svc)

		for _, tc := range []struct {
			statusCode int
			isHealthy  bool
		}{
			{statusCode: http.StatusOK, isHealthy: true},
			{statusCode: http.StatusNoContent, isHealthy: true},
			{statusCode: http.StatusNotModified, isHealthy: true},
			{statusCode: http.StatusNotFound},
			{statusCode: http.StatusTooManyRequests},
			{statusCode: http.StatusServiceUnavailable},
		} {
			upstream.set(tc.statusCode)
			err := c.probe(ctx, spec)
			assert.Equal(t, tc.isHealthy, err == nil, "%d: %v", tc.statusCode, err)
		}

		spec.healthCheck.GetHttp().ExpectedStatusCodes = []int32{http.StatusServiceUnavailable}

		upstream.set(http.StatusServiceUnavailable)
		assert.Nil(t, c.probe(ctx, spec))
		upstream.set(http.StatusOK)
		assert.NotNil(t, c.probe(ctx, spec))
	})

	t.Run("redirect", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		c := newTstChecker(t)

		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/redirect"), upstream.URL)))
		assert.Nil(t, c.probe(ctx, spec))

		spec.healthCheck.GetHttp().ExpectedStatusCodes = []int32{http.StatusOK}
		assert.NotNil(t, c.probe(ctx, spec))

		reqs := upstream.getReqs()
		require.Len(t, reqs, 2)
		for _, req := range reqs {
			assert.Equal(t, "/redirect", req.URL.Path)
		}
	})

	t.Run("largeBody", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		c := newTstChecker(t)

		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/large"), upstream.URL)))
		assert.Nil(t, c.probe(ctx, spec))

		upstream.set(http.StatusInternalServerError)
		assert.NotNil(t, c.probe(ctx, spec))
	})

	t.Run("bodyError", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		c := newTstChecker(t)

		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/truncated"), upstream.URL)))
		assert.NotNil(t, c.probe(ctx, spec))

		healthCheck := tstHealthCheck("/stalled")
		healthCheck.Timeout = &metav1.Duration{
			Type: &metav1.Duration_Milliseconds{Milliseconds: 200},
		}
		spec = getTstSpec(t, tstService(corev1.Service_Spec_HTTP,
			tstConfig("", healthCheck, upstream.URL)))

		start := time.Now()
		assert.NotNil(t, c.probe(ctx, spec))
		assert.Less(t, time.Since(start), 3*time.Second)
	})

	t.Run("timeout", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		upstream.setDelay(5 * time.Second)
		c := newTstChecker(t)

		healthCheck := tstHealthCheck("/health")
		healthCheck.Timeout = &metav1.Duration{
			Type: &metav1.Duration_Milliseconds{Milliseconds: 200},
		}
		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP,
			tstConfig("", healthCheck, upstream.URL)))

		start := time.Now()
		assert.NotNil(t, c.probe(ctx, spec))
		assert.Less(t, time.Since(start), 3*time.Second)
	})

	t.Run("connectionRefused", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		u := upstream.URL
		upstream.Close()
		c := newTstChecker(t)

		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/health"), u)))
		assert.NotNil(t, c.probe(ctx, spec))
	})

	t.Run("newConnection", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		c := newTstChecker(t)

		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/health"), upstream.URL)))
		for range 3 {
			assert.Nil(t, c.probe(ctx, spec))
		}

		assert.Equal(t, int32(3), upstream.conns.Load())
	})

	t.Run("includeAuth", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		c := newTstChecker(t, tstSecret("token", "secret-token"), tstSecret("api-key", "secret-key"))

		healthCheck := tstHealthCheck("/health")
		cfg := tstConfig("", healthCheck, upstream.URL)
		cfg.GetHttp().Auth = &corev1.Service_Spec_Config_HTTP_Auth{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_{
				Bearer: &corev1.Service_Spec_Config_HTTP_Auth_Bearer{
					Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_FromSecret{
						FromSecret: "token",
					},
				},
			},
		}
		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP, cfg))

		assert.Nil(t, c.probe(ctx, spec))
		assert.Empty(t, upstream.getLastReq(t).Header.Get("Authorization"))

		healthCheck.GetHttp().IncludeAuth = true
		assert.Nil(t, c.probe(ctx, spec))
		assert.Equal(t, "Bearer secret-token", upstream.getLastReq(t).Header.Get("Authorization"))

		cfg.GetHttp().Auth = &corev1.Service_Spec_Config_HTTP_Auth{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Custom_{
				Custom: &corev1.Service_Spec_Config_HTTP_Auth_Custom{
					Header: "X-Api-Key",
					Value: &corev1.Service_Spec_Config_HTTP_Auth_Custom_Value{
						Type: &corev1.Service_Spec_Config_HTTP_Auth_Custom_Value_FromSecret{
							FromSecret: "api-key",
						},
					},
				},
			},
		}
		assert.Nil(t, c.probe(ctx, spec))
		assert.Equal(t, "secret-key", upstream.getLastReq(t).Header.Get("X-Api-Key"))
		assert.Empty(t, upstream.getLastReq(t).Header.Get("Authorization"))

		count := len(upstream.getReqs())
		cfg.GetHttp().Auth.GetCustom().GetValue().Type = &corev1.Service_Spec_Config_HTTP_Auth_Custom_Value_FromSecret{
			FromSecret: "missing",
		}
		assert.NotNil(t, c.probe(ctx, spec))
		assert.Len(t, upstream.getReqs(), count)
	})

	t.Run("sigv4", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		c := newTstChecker(t, tstSecret("aws-key", "example-secret"))

		healthCheck := tstHealthCheck("/health")
		healthCheck.GetHttp().IncludeAuth = true
		cfg := tstConfig("", healthCheck, upstream.URL)
		cfg.GetHttp().Auth = &corev1.Service_Spec_Config_HTTP_Auth{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Sigv4_{
				Sigv4: &corev1.Service_Spec_Config_HTTP_Auth_Sigv4{
					AccessKeyID: "AKIAEXAMPLE",
					Region:      "us-east-1",
					Service:     "lambda",
					SecretAccessKey: &corev1.Service_Spec_Config_HTTP_Auth_Sigv4_SecretAccessKey{
						Type: &corev1.Service_Spec_Config_HTTP_Auth_Sigv4_SecretAccessKey_FromSecret{
							FromSecret: "aws-key",
						},
					},
				},
			},
		}
		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP, cfg))

		assert.Nil(t, c.probe(ctx, spec))

		req := upstream.getLastReq(t)
		assert.True(t, strings.HasPrefix(req.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/"))
		assert.Equal(t, fmt.Sprintf("%x", sha256.Sum256(nil)), req.Header.Get("X-Amz-Content-Sha256"))
		assert.NotEmpty(t, req.Header.Get("X-Amz-Date"))
	})

	t.Run("host", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		c := newTstChecker(t)

		cfg := tstConfig("", tstHealthCheck("/health"), upstream.URL)
		cfg.GetHttp().Header = &corev1.Service_Spec_Config_HTTP_Header{
			Host: &corev1.Service_Spec_Config_HTTP_Header_Host{
				Type: &corev1.Service_Spec_Config_HTTP_Header_Host_Value{Value: "backend.example.org"},
			},
		}
		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP, cfg))

		assert.Nil(t, c.probe(ctx, spec))
		assert.Equal(t, "backend.example.org", upstream.getLastReq(t).Host)

		cfg.GetHttp().Header.Host.Type = &corev1.Service_Spec_Config_HTTP_Header_Host_Preserve{Preserve: true}
		assert.Nil(t, c.probe(ctx, spec))
		assert.Equal(t, "svc.example.com", upstream.getLastReq(t).Host)

		cfg.GetHttp().Header.Host.Type = &corev1.Service_Spec_Config_HTTP_Header_Host_Eval{Eval: `"eval.example.org"`}
		assert.Nil(t, c.probe(ctx, spec))
		assert.Equal(t, strings.TrimPrefix(upstream.URL, "http://"), upstream.getLastReq(t).Host)
	})

	t.Run("anthropic", func(t *testing.T) {
		upstream := newTstUpstream(t, nil)
		c := newTstChecker(t)

		cfg := &corev1.Service_Spec_Config{
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{Url: upstream.URL},
			},
			Type: &corev1.Service_Spec_Config_Llm{Llm: &corev1.Service_Spec_Config_LLM{
				Protocol:    corev1.Service_Spec_Config_LLM_ANTHROPIC,
				HealthCheck: tstHealthCheck("/v1/models"),
			}},
		}
		spec := getTstSpec(t, tstService(corev1.Service_Spec_LLM, cfg))

		assert.Nil(t, c.probe(ctx, spec))
		assert.Equal(t, "2023-06-01", upstream.getLastReq(t).Header.Get("Anthropic-Version"))

		cfg.GetLlm().Protocol = corev1.Service_Spec_Config_LLM_OPENAI
		assert.Nil(t, c.probe(ctx, spec))
		assert.Empty(t, upstream.getLastReq(t).Header.Get("Anthropic-Version"))

		cfg.GetLlm().Translation = &corev1.Service_Spec_Config_LLM_Translation{
			UpstreamProtocol: corev1.Service_Spec_Config_LLM_ANTHROPIC,
		}
		assert.Nil(t, c.probe(ctx, spec))
		assert.Equal(t, "2023-06-01", upstream.getLastReq(t).Header.Get("Anthropic-Version"))
	})

	t.Run("tls", func(t *testing.T) {
		upstream := newTstUpstream(t, func(srv *httptest.Server) {
			srv.StartTLS()
		})
		c := newTstChecker(t)

		cfg := tstConfig("", tstHealthCheck("/health"), upstream.URL)
		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP, cfg))

		assert.NotNil(t, c.probe(ctx, spec))
		assert.Empty(t, upstream.getReqs())

		cfg.Tls = &corev1.Service_Spec_Config_TLS{
			TrustedCAs: []string{getTstCertPEM(upstream.Server)},
		}
		assert.Nil(t, c.probe(ctx, spec))
		assert.Equal(t, 1, upstream.getLastReq(t).ProtoMajor)

		cfg.Tls = &corev1.Service_Spec_Config_TLS{InsecureSkipVerify: true}
		assert.Nil(t, c.probe(ctx, spec))
	})

	t.Run("mtls", func(t *testing.T) {
		ca, err := utils_cert.GenerateCARoot()
		require.Nil(t, err)
		clientCrt, err := utils_cert.GenerateCertificateTmp("client.example.com", ca, false)
		require.Nil(t, err)

		secret := &corev1.Secret{Metadata: &metav1.Metadata{Name: "client-crt", ResourceVersion: "1"}}
		ucorev1.ToSecret(secret).SetCertificate(
			string(clientCrt.MustGetCertPEM()), string(clientCrt.MustGetPrivateKeyPEM()))

		clientCAs := x509.NewCertPool()
		clientCAs.AddCert(ca.Certificate)

		upstream := newTstUpstream(t, func(srv *httptest.Server) {
			srv.TLS = &tls.Config{
				ClientAuth: tls.RequireAndVerifyClientCert,
				ClientCAs:  clientCAs,
			}
			srv.StartTLS()
		})
		c := newTstChecker(t, secret)

		cfg := tstConfig("", tstHealthCheck("/health"), upstream.URL)
		cfg.Tls = &corev1.Service_Spec_Config_TLS{
			TrustedCAs: []string{getTstCertPEM(upstream.Server)},
		}
		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP, cfg))

		assert.NotNil(t, c.probe(ctx, spec))
		assert.Empty(t, upstream.getReqs())

		cfg.Tls.ClientCertificate = &corev1.Service_Spec_Config_TLS_ClientCertificate{
			Type: &corev1.Service_Spec_Config_TLS_ClientCertificate_FromSecret{FromSecret: "client-crt"},
		}
		assert.Nil(t, c.probe(ctx, spec))

		req := upstream.getLastReq(t)
		require.NotNil(t, req.TLS)
		require.Len(t, req.TLS.PeerCertificates, 1)
		assert.Equal(t, "client.example.com", req.TLS.PeerCertificates[0].Subject.CommonName)

		cfg.Tls.ClientCertificate = &corev1.Service_Spec_Config_TLS_ClientCertificate{
			Type: &corev1.Service_Spec_Config_TLS_ClientCertificate_FromSecret{FromSecret: "missing"},
		}
		assert.NotNil(t, c.probe(ctx, spec))
	})

	t.Run("http2TLS", func(t *testing.T) {
		upstream := newTstUpstream(t, func(srv *httptest.Server) {
			srv.EnableHTTP2 = true
			srv.StartTLS()
		})
		c := newTstChecker(t)

		cfg := tstConfig("", tstHealthCheck("/health"), upstream.URL)
		cfg.Tls = &corev1.Service_Spec_Config_TLS{
			TrustedCAs: []string{getTstCertPEM(upstream.Server)},
		}
		cfg.GetHttp().IsUpstreamHTTP2 = true
		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP, cfg))

		assert.Nil(t, c.probe(ctx, spec))
		assert.Equal(t, 2, upstream.getLastReq(t).ProtoMajor)
	})

	t.Run("h2c", func(t *testing.T) {
		upstream := newTstUpstream(t, func(srv *httptest.Server) {
			srv.Config.Protocols = new(http.Protocols)
			srv.Config.Protocols.SetUnencryptedHTTP2(true)
			srv.Start()
		})
		c := newTstChecker(t)

		spec := getTstSpec(t, tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/health"),
				fmt.Sprintf("h2c://%s", upstream.Listener.Addr().String()))))

		assert.Nil(t, c.probe(ctx, spec))
		assert.Equal(t, 2, upstream.getLastReq(t).ProtoMajor)

		spec = getTstSpec(t, tstService(corev1.Service_Spec_GRPC,
			tstConfig("", tstHealthCheck("/health"), upstream.URL)))

		assert.Nil(t, c.probe(ctx, spec))
		assert.Equal(t, 2, upstream.getLastReq(t).ProtoMajor)
	})
}

func TestCheckerProbes(t *testing.T) {
	metricsReader := metricstest.New(t)
	upstream := newTstUpstream(t, nil)

	synctest.Test(t, func(t *testing.T) {
		c := newTstChecker(t)

		healthCheck := tstHealthCheck("/health")
		healthCheck.SuccessThreshold = 2
		healthCheck.FailureThreshold = 2
		healthCheck.Interval = &metav1.Duration{
			Type: &metav1.Duration_Seconds{Seconds: 10},
		}

		c.Reconcile(tstService(corev1.Service_Spec_HTTP,
			tstConfig("", healthCheck, upstream.URL),
			&corev1.Service_Spec_Config{
				Name:   "inheriting",
				Parent: "default",
			}))

		endpoint := tstEndpoint(upstream.URL)

		waitProbes := func(count int) {
			start := time.Now()
			for len(upstream.getReqs()) < count {
				time.Sleep(100 * time.Millisecond)
			}
			assert.Len(t, upstream.getReqs(), count)
			assert.Less(t, time.Since(start), 12*time.Second)
		}

		time.Sleep(900 * time.Millisecond)
		waitProbes(1)
		assert.Equal(t, StateHealthy, c.GetState("default", endpoint))
		assert.Equal(t, StateHealthy, c.GetState("inheriting", endpoint))

		upstream.set(http.StatusServiceUnavailable)

		waitProbes(2)
		assert.Equal(t, StateHealthy, c.GetState("default", endpoint))

		waitProbes(3)
		assert.Equal(t, StateUnhealthy, c.GetState("default", endpoint))
		assert.False(t, c.IsHealthy("inheriting", endpoint))
		assert.Equal(t, 1.0, metricsReader.GetValue(metrics.UpstreamEndpointUnhealthyCount.Definition))

		upstream.set(http.StatusOK)

		waitProbes(4)
		assert.Equal(t, StateUnhealthy, c.GetState("default", endpoint))

		waitProbes(5)
		assert.Equal(t, StateHealthy, c.GetState("default", endpoint))
		assert.Equal(t, 0.0, metricsReader.GetValue(metrics.UpstreamEndpointUnhealthyCount.Definition))

		c.Close()
		count := len(upstream.getReqs())
		time.Sleep(time.Minute)
		assert.Len(t, upstream.getReqs(), count)
	})
}

func TestCheckerUnhealthyFirstProbe(t *testing.T) {
	upstream := newTstUpstream(t, nil)
	upstream.set(http.StatusServiceUnavailable)

	synctest.Test(t, func(t *testing.T) {
		c := newTstChecker(t)

		c.Reconcile(tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/health"), upstream.URL)))

		assert.True(t, c.IsHealthy("default", tstEndpoint(upstream.URL)))

		time.Sleep(time.Second)
		assert.Len(t, upstream.getReqs(), 1)
		assert.Equal(t, StateUnhealthy, c.GetState("default", tstEndpoint(upstream.URL)))
	})
}

func TestGetEndpointLogURL(t *testing.T) {
	for _, tc := range []struct {
		url      string
		expected string
	}{
		{url: "http://10.0.0.1:8080", expected: "http://10.0.0.1:8080"},
		{url: "https://api.example.com/v1/", expected: "https://api.example.com"},
		{url: "https://user:password@api.example.com:8443/secret-path?api_key=secret-key#secret-fragment",
			expected: "https://api.example.com:8443"},
		{url: "https://token@api.example.com", expected: "https://api.example.com"},
		{url: "http://[::1]:8080/path", expected: "http://[::1]:8080"},
		{url: "://invalid", expected: ""},
	} {
		assert.Equal(t, tc.expected, getEndpointLogURL(tstEndpoint(tc.url)), tc.url)
	}
}
