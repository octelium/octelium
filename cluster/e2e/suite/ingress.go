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

package suite

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/k8sutils"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/e2e/harness"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	k8scorev1 "k8s.io/api/core/v1"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func testIngress(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)

	t.Run("UnknownHost", func(t *testing.T) {
		url := fmt.Sprintf("https://%s.%s", utilrand.GetRandomStringCanonical(10), h.Domain)
		h.GetStatus(t, h.HTTP(), url, http.StatusNotFound)
	})

	t.Run("PublicToggle", func(t *testing.T) {
		svc := h.CreateService(t, &corev1.Service{
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Container_{
							Container: &corev1.Service_Spec_Config_Upstream_Container{
								Image: "nginx",
								Port:  80,
							},
						},
					},
				},
			},
		})

		h.MustWaitService(t, svc.Metadata.Name)

		c := h.HTTPNoKeepAlive().SetBaseURL(h.ServiceURL(svc))

		h.WaitStatus(t, c, "/", http.StatusNotFound)

		svc.Spec.IsPublic = true
		svc = h.UpdateService(t, svc)

		published := h.WaitStatus(t, c, "/", http.StatusUnauthorized)

		svc.Spec.IsPublic = false
		svc = h.UpdateService(t, svc)

		withdrawn := h.WaitStatus(t, c, "/", http.StatusNotFound)

		zap.L().Info("Ingress route propagation",
			zap.Duration("published", published), zap.Duration("withdrawn", withdrawn))

		assert.Less(t, published, propagationBudget,
			"publishing a Service took %s, budget is %s", published, propagationBudget)
		assert.Less(t, withdrawn, propagationBudget,
			"withdrawing a Service took %s, budget is %s", withdrawn, propagationBudget)
	})

	t.Run("NamespacedHostname", func(t *testing.T) {
		ns := h.EnsureTestNamespace(t)
		svc := h.NewPublicService(t, ns.Metadata.Name)

		assert.Equal(t, fmt.Sprintf("https://%s.%s", svc.Metadata.Name, h.Domain),
			h.ServiceURL(svc))

		h.WaitStatus(t, h.ServiceClient(svc, ""), "/", http.StatusUnauthorized)
	})

	t.Run("GlobalResponseHeaders", func(t *testing.T) {
		res, err := h.HTTP().R().Get(h.PublicURL("demo-nginx"))
		require.Nil(t, err)

		assert.Equal(t, "octelium", res.Header().Get("Server"))
		assert.Equal(t, "max-age=2592000", res.Header().Get("Strict-Transport-Security"))
	})

	t.Run("Certificate", func(t *testing.T) {
		conn, err := tls.Dial("tcp", fmt.Sprintf("%s:443", h.Domain), &tls.Config{
			ServerName: fmt.Sprintf("demo-nginx.%s", h.Domain),
		})
		require.Nil(t, err, "the Ingress certificate is not trusted by the host")
		defer conn.Close()

		certs := conn.ConnectionState().PeerCertificates
		require.True(t, len(certs) > 0)

		assert.Nil(t, certs[0].VerifyHostname(fmt.Sprintf("demo-nginx.%s", h.Domain)))
	})

	t.Run("AnonymousLargeBody", func(t *testing.T) {
		upstream := h.StartHTTPUpstream(t, nil)

		var got atomic.Int64
		upstream.SetServeFn(func(w http.ResponseWriter, r *http.Request) {
			var n int64
			buf := make([]byte, 32*1024)
			for {
				read, err := r.Body.Read(buf)
				n += int64(read)
				if err != nil {
					break
				}
			}
			got.Store(n)
			w.WriteHeader(http.StatusOK)
		})

		svc := h.CreateService(t, &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: fmt.Sprintf("%s.default", utilrand.GetRandomStringCanonical(8)),
			},
			Spec: &corev1.Service_Spec{
				Mode:        corev1.Service_Spec_HTTP,
				IsPublic:    true,
				IsAnonymous: true,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{
							Url: fmt.Sprintf("http://localhost:%d", upstream.Port),
						},
						User: "root",
					},
				},
			},
		})

		h.MustWaitService(t, svc.Metadata.Name)

		h.Connect(t, harness.ConnectOpts{Serve: []string{svc.Metadata.Name}})

		body := utilrand.GetRandomBytesMust(4 * 1024 * 1024)

		h.Eventually(t, "the Ingress to carry a large body to the upstream",
			harness.DecisionBudget, func(ctx context.Context) error {
				got.Store(0)

				res, err := h.HTTP().R().SetContext(ctx).
					SetHeader("Content-Type", "application/octet-stream").
					SetBody(body).
					Post(h.ServiceURL(svc) + "/")
				if err != nil {
					return err
				}
				if res.StatusCode() != http.StatusOK {
					return errUnexpectedStatus(res.StatusCode(), http.StatusOK)
				}
				if got.Load() != int64(len(body)) {
					return errors.Errorf("the upstream received %d bytes, want %d",
						got.Load(), len(body))
				}
				return nil
			})
	})
}

func testIngressCompression(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	v := newVigilCtx(t, h)
	v.svc.Spec.IsAnonymous = true
	v.svc = h.UpdateService(t, v.svc)
	v.upstream.SetServeFn(func(w http.ResponseWriter, r *http.Request) {
		size, _ := strconv.Atoi(r.URL.Query().Get("size"))
		w.Header().Set("Content-Type", r.URL.Query().Get("type"))
		w.Header().Set("Content-Length", strconv.Itoa(size))
		if etag := r.URL.Query().Get("etag"); etag != "" {
			w.Header().Set("ETag", etag)
		}
		io.WriteString(w, strings.Repeat("a", size))
	})
	url := h.ServiceURL(v.svc)
	h.WaitStatus(t, h.HTTPNoRetry(), url+"/?size=1&type=text/plain", http.StatusOK)
	c := h.HTTPNoRetry().GetClient()
	t.Cleanup(c.CloseIdleConnections)
	for _, tc := range []struct {
		name     string
		mime     string
		size     int
		etag     string
		encoding string
		want     bool
	}{
		{"XML", "application/xml", 4096, "", "gzip", true},
		{"XHTML", "application/xhtml+xml", 4096, "", "gzip", true},
		{"JavaScript", "application/javascript", 4096, "", "gzip", true},
		{"LegacyJavaScript", "application/x-javascript", 4096, "", "gzip", true},
		{"HTML", "text/html", 4096, "", "gzip", true},
		{"CSS", "text/css", 4096, "", "gzip", true},
		{"PlainText", "text/plain; charset=utf-8", 4096, "", "gzip", true},
		{"TextXML", "text/xml", 4096, "", "gzip", true},
		{"CaseInsensitive", "TEXT/PLAIN", 4096, "", "gzip", true},
		{"MinimumLength", "text/plain", 1024, "", "gzip", true},
		{"BelowMinimumLength", "text/plain", 1023, "", "gzip", false},
		{"JSON", "application/json", 4096, "", "gzip", false},
		{"Binary", "application/octet-stream", 4096, "", "gzip", false},
		{"SVG", "image/svg+xml", 4096, "", "gzip", false},
		{"StrongETag", "text/plain", 4096, `"version"`, "gzip", false},
		{"WeakETag", "text/plain", 4096, `W/"version"`, "gzip", false},
		{"Identity", "text/plain", 4096, "", "identity", false},
		{"GzipDisabled", "text/plain", 4096, "", "gzip;q=0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
			require.Nil(t, err)
			query := req.URL.Query()
			query.Set("size", strconv.Itoa(tc.size))
			query.Set("type", tc.mime)
			query.Set("etag", tc.etag)
			req.URL.RawQuery = query.Encode()
			req.Header.Set("Accept-Encoding", tc.encoding)
			res, err := c.Do(req)
			require.Nil(t, err)
			defer res.Body.Close()
			require.Equal(t, http.StatusOK, res.StatusCode)
			body, err := io.ReadAll(res.Body)
			require.Nil(t, err)
			if tc.want {
				require.Equal(t, "gzip", res.Header.Get("Content-Encoding"))
				assert.Less(t, len(body), tc.size)
				reader, err := gzip.NewReader(bytes.NewReader(body))
				require.Nil(t, err)
				defer reader.Close()
				body, err = io.ReadAll(reader)
				require.Nil(t, err)
			} else {
				assert.Empty(t, res.Header.Get("Content-Encoding"))
			}
			assert.Equal(t, strings.Repeat("a", tc.size), string(body))
			assert.Equal(t, tc.etag, res.Header.Get("ETag"))
		})
	}
}

func testIngressTLSBoundaries(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	roots, err := h.TLSRoots()
	require.Nil(t, err)
	for _, tc := range []struct {
		name    string
		version uint16
		sni     string
		alpn    string
		want    bool
	}{
		{"TLS12HTTP1", tls.VersionTLS12, "demo-nginx." + h.Domain, "http/1.1", true},
		{"TLS13HTTP1", tls.VersionTLS13, "demo-nginx." + h.Domain, "http/1.1", true},
		{"TLS12HTTP2", tls.VersionTLS12, "demo-nginx." + h.Domain, "h2", true},
		{"TLS13HTTP2", tls.VersionTLS13, "demo-nginx." + h.Domain, "h2", true},
		{"TLS10", tls.VersionTLS10, "demo-nginx." + h.Domain, "http/1.1", false},
		{"TLS11", tls.VersionTLS11, "demo-nginx." + h.Domain, "http/1.1", false},
		{"MissingSNI", tls.VersionTLS13, "", "http/1.1", false},
		{"ForeignSNI", tls.VersionTLS13, "attacker.invalid", "http/1.1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			dialer := net.Dialer{Timeout: 5 * time.Second}
			raw, err := dialer.DialContext(ctx, "tcp", h.IngressAddr())
			require.Nil(t, err)
			defer raw.Close()
			conn := tls.Client(raw, &tls.Config{
				RootCAs: roots, ServerName: tc.sni, MinVersion: tc.version, MaxVersion: tc.version,
				NextProtos: []string{tc.alpn}, InsecureSkipVerify: !tc.want,
			})
			err = conn.HandshakeContext(ctx)
			if !tc.want {
				assert.NotNil(t, err)
				return
			}
			require.Nil(t, err)
			assert.Equal(t, tc.version, conn.ConnectionState().Version)
			assert.Equal(t, tc.alpn, conn.ConnectionState().NegotiatedProtocol)
			assert.NotEmpty(t, conn.ConnectionState().VerifiedChains)
		})
	}
}

func testIngressUpstreamTLS(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	v := newVigilCtx(t, h)
	v.svc.Spec.IsAnonymous = true
	v.svc.Spec.IsTLS = true
	v.svc = h.UpdateService(t, v.svc)
	url := h.ServiceURL(v.svc)
	h.Eventually(t, "the TLS Service to be served through the Ingress", redeployBudget,
		func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			got, err := h.StatusOf(ctx, h.HTTPNoRetry(), url)
			if err != nil {
				return err
			}
			if got != http.StatusOK {
				return errUnexpectedStatus(got, http.StatusOK)
			}
			return nil
		})
	stats := getIngressEnvoySSLStats(t, h, fmt.Sprintf("svc-%s", k8sutils.GetSvcHostname(v.svc)))
	assert.Positive(t, stats["versions.TLSv1.3"], "Envoy did not use TLS 1.3 to reach Vigil")
	assert.Positive(t, stats["curves.X25519MLKEM768"], "Envoy did not use X25519MLKEM768 to reach Vigil")
	assert.Zero(t, stats["versions.TLSv1.2"], "Envoy used TLS 1.2 to reach Vigil")
}

func testIngressXDSTLS(t *testing.T, h *harness.H) {
	h.Require(t, capSPIFFE)
	stats := getIngressEnvoySSLStats(t, h, "xds_cluster")
	assert.Positive(t, stats["versions.TLSv1.3"], "Envoy did not use TLS 1.3 to reach the xDS server")
	assert.Positive(t, stats["curves.X25519MLKEM768"], "Envoy did not use X25519MLKEM768 to reach the xDS server")
	assert.Zero(t, stats["versions.TLSv1.2"], "Envoy used TLS 1.2 to reach the xDS server")
}

func getIngressEnvoySSLStats(t *testing.T, h *harness.H, cluster string) map[string]int {
	t.Helper()
	return getIngressEnvoyStats(t, h, fmt.Sprintf("cluster.%s.ssl.", cluster))
}

func getIngressEnvoyStats(t *testing.T, h *harness.H, prefix string) map[string]int {
	t.Helper()
	pods, err := h.ComponentPods(t.Context(), "ingress-dataplane")
	require.Nil(t, err)
	ret := make(map[string]int)
	for _, pod := range pods {
		port := h.Port()
		h.StartBackground(t, fmt.Sprintf("exec kubectl -n %s port-forward --address 127.0.0.1 pod/%s %d:11011",
			vutils.K8sNS, pod.Name, port))
		h.Eventually(t, fmt.Sprintf("the Envoy stats of %s", pod.Name), harness.DecisionBudget,
			func(ctx context.Context) error {
				podStats, err := getEnvoyStats(ctx, h, port, prefix)
				if err != nil {
					return err
				}
				for name, val := range podStats {
					ret[name] += val
				}
				return nil
			})
	}
	zap.L().Info("Envoy stats", zap.String("prefix", prefix), zap.Any("stats", ret))
	return ret
}

func getEnvoyStats(ctx context.Context, h *harness.H, port int, prefix string) (map[string]int, error) {
	res, err := h.HTTPNoRetry().R().SetContext(ctx).
		SetQueryParam("filter", "^"+regexp.QuoteMeta(prefix)).
		Get(fmt.Sprintf("http://127.0.0.1:%d/stats", port))
	if err != nil {
		return nil, err
	}
	if res.StatusCode() != http.StatusOK {
		return nil, errUnexpectedStatus(res.StatusCode(), http.StatusOK)
	}
	ret := make(map[string]int)
	for _, line := range strings.Split(res.String(), "\n") {
		name, val, ok := strings.Cut(line, ": ")
		if !ok || !strings.HasPrefix(name, prefix) {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			continue
		}
		ret[strings.TrimPrefix(name, prefix)] = n
	}
	return ret, nil
}

func testIngressHTTPProtocolsLoad(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	v := newVigilCtx(t, h)
	v.svc.Spec.IsAnonymous = true
	v.svc = h.UpdateService(t, v.svc)
	var requests atomic.Int64
	v.upstream.SetServeFn(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if !strings.HasPrefix(r.URL.Path, "/known/") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		io.WriteString(w, "ingress-load")
	})
	url := h.ServiceURL(v.svc)
	h.WaitStatus(t, h.HTTPNoRetry(), url+"/known/ready", http.StatusOK)
	unknown := h.PublicURL("unknown-" + h.Name())
	for _, tc := range []struct {
		name  string
		http2 bool
		fresh bool
	}{
		{"HTTP1", false, false},
		{"HTTP2", true, false},
		{"FreshTLS", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := requests.Load()
			result, err := h.HTTPLoad(t.Context(), harness.HTTPLoadOpts{
				URL: url, Workers: 16, Requests: 160, Timeout: 10 * time.Second,
				HTTP2: tc.http2, NewConnPerRequest: tc.fresh,
				Request: func(worker, iteration int) harness.HTTPRequestSpec {
					if iteration%3 == 0 {
						return harness.HTTPRequestSpec{Class: "unknown", Path: unknown + "/unknown"}
					}
					return harness.HTTPRequestSpec{Class: "known", Path: fmt.Sprintf("/known/%d/%d", worker, iteration)}
				},
			})
			require.Nil(t, err)
			t.Log(result.String())
			require.Zero(t, result.Failed())
			assert.Positive(t, result.Count("known", http.StatusOK))
			assert.Positive(t, result.Count("unknown", http.StatusNotFound))
			assert.Zero(t, result.CountOther("known", http.StatusOK))
			assert.Zero(t, result.CountOther("unknown", http.StatusNotFound))
			assert.Equal(t, int64(result.Count("known", http.StatusOK)), requests.Load()-before)
		})
	}
	v.svc.Spec.IsPublic = false
	v.svc.Spec.IsAnonymous = false
	v.svc = h.UpdateService(t, v.svc)
	h.WaitStatus(t, h.HTTPNoRetry(), url+"/known/withdrawn", http.StatusNotFound)
	before := requests.Load()
	result, err := h.HTTPLoad(t.Context(), harness.HTTPLoadOpts{
		URL: url + "/known/withdrawn", Workers: 16, Requests: 160, Timeout: 10 * time.Second, HTTP2: true,
	})
	require.Nil(t, err)
	require.Zero(t, result.Failed())
	assert.Equal(t, result.Total, result.Count("default", http.StatusNotFound))
	assert.Equal(t, before, requests.Load())
	v.svc.Spec.IsPublic = true
	v.svc.Spec.IsAnonymous = true
	v.svc = h.UpdateService(t, v.svc)
	h.WaitStatus(t, h.HTTPNoRetry(), url+"/known/republished", http.StatusOK)
}

func testIngressHTTPValidation(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	v := newVigilCtx(t, h)
	v.svc.Spec.IsAnonymous = true
	v.svc = h.UpdateService(t, v.svc)
	var requests atomic.Int64
	v.upstream.SetServeFn(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		io.WriteString(w, "ok")
	})
	address := h.ServiceURL(v.svc)
	h.WaitStatus(t, h.HTTPNoRetry(), address, http.StatusOK)
	parsed, err := url.Parse(address)
	require.Nil(t, err)
	roots, err := h.TLSRoots()
	require.Nil(t, err)
	for _, tc := range []struct {
		name    string
		headers string
		status  []int
	}{
		{"HeaderName", "Bad Header: value\r\n", []int{http.StatusBadRequest}},
		{"HeaderNUL", "X-Test: value\x00malicious\r\n", []int{http.StatusBadRequest}},
		{"DuplicateHost", "Host: attacker.invalid\r\n", []int{http.StatusBadRequest, http.StatusNotFound}},
		{"ConflictingLength", "Content-Length: 1\r\nContent-Length: 2\r\n", []int{http.StatusBadRequest}},
		{"ChunkedLength", "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n", []int{http.StatusBadRequest}},
		{"HeaderLimit", "X-Large: " + strings.Repeat("a", 40*1024) + "\r\n", []int{http.StatusRequestHeaderFieldsTooLarge}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			dialer := net.Dialer{Timeout: 5 * time.Second}
			raw, err := dialer.DialContext(ctx, "tcp", h.IngressAddr())
			require.Nil(t, err)
			defer raw.Close()
			conn := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: parsed.Hostname(), MinVersion: tls.VersionTLS12})
			require.Nil(t, conn.HandshakeContext(ctx))
			deadline, _ := ctx.Deadline()
			require.Nil(t, conn.SetDeadline(deadline))
			before := requests.Load()
			_, err = io.WriteString(conn, fmt.Sprintf("GET /invalid-input/%s HTTP/1.1\r\nHost: %s\r\n%s\r\n", tc.name, parsed.Host, tc.headers))
			require.Nil(t, err)
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			require.Nil(t, err)
			defer response.Body.Close()
			_, err = io.ReadAll(response.Body)
			require.Nil(t, err)
			assert.Contains(t, tc.status, response.StatusCode)
			assert.Equal(t, before, requests.Load())
		})
	}
	h.GetStatus(t, h.HTTPNoRetry(), address, http.StatusOK)
}

func testIngressCertificateRotation(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)

	h.Eventually(t, "the Ingress to keep serving during a certificate reinstall",
		harness.DecisionBudget, func(ctx context.Context) error {
			res, err := h.HTTP().R().SetContext(ctx).Get(h.ClusterURL())
			if err != nil {
				return err
			}
			if res.StatusCode() != http.StatusOK {
				return errUnexpectedStatus(res.StatusCode(), http.StatusOK)
			}
			return nil
		})

	h.MustRun(t, fmt.Sprintf("octops cert %s --key %s --cert %s --kubeconfig %s",
		h.Domain, h.State.KeyPath, h.State.CertPath, h.State.KubeconfigPath))

	h.Consistently(t, "the Ingress to keep answering after the certificate reinstall",
		3*decisionSettle, func(ctx context.Context) error {
			res, err := h.HTTP().R().SetContext(ctx).Get(h.ClusterURL())
			if err != nil {
				return err
			}
			if res.StatusCode() != http.StatusOK {
				return errUnexpectedStatus(res.StatusCode(), http.StatusOK)
			}
			return nil
		})
}

func testIngressOpenConnections(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	v := newVigilCtx(t, h)
	v.svc.Spec.IsAnonymous = true
	v.svc = h.UpdateService(t, v.svc)
	v.upstream.SetServeFn(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stream" {
			io.WriteString(w, "ok")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			if _, err := io.WriteString(w, "data: event\n\n"); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
			}
		}
	})
	address := h.ServiceURL(v.svc)
	h.WaitStatus(t, h.HTTPNoRetry(), address, http.StatusOK)
	svc := h.CreateService(t, &corev1.Service{
		Spec: &corev1.Service_Spec{
			Mode: corev1.Service_Spec_HTTP,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "http://example.invalid"},
				},
			},
		},
	})
	h.MustWaitService(t, svc.Metadata.Name)
	roots, err := h.TLSRoots()
	require.Nil(t, err)

	type openConnection struct {
		client *http.Client
		dials  atomic.Int64
		events atomic.Int64
		err    atomic.Pointer[error]
	}
	connections := make(map[string]*openConnection)
	for name, protos := range map[string][]string{"HTTP1": {"http/1.1"}, "HTTP2": {"h2"}} {
		c := &openConnection{}
		protocols := &http.Protocols{}
		protocols.SetHTTP1(name == "HTTP1")
		protocols.SetHTTP2(name == "HTTP2")
		transport := &http.Transport{
			Protocols:       protocols,
			TLSClientConfig: &tls.Config{RootCAs: roots, NextProtos: protos},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				c.dials.Add(1)
				dialer := net.Dialer{Timeout: 5 * time.Second}
				return dialer.DialContext(ctx, network, h.IngressAddr())
			},
		}
		t.Cleanup(transport.CloseIdleConnections)
		c.client = &http.Client{Transport: transport}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address+"/stream", nil)
		require.Nil(t, err)
		res, err := c.client.Do(req)
		require.Nil(t, err)
		t.Cleanup(func() { res.Body.Close() })
		require.Equal(t, http.StatusOK, res.StatusCode)
		go func() {
			scanner := bufio.NewScanner(res.Body)
			for scanner.Scan() {
				if scanner.Text() != "" {
					c.events.Add(1)
				}
			}
			err := scanner.Err()
			if err == nil {
				err = io.EOF
			}
			c.err.Store(&err)
		}()
		connections[name] = c
	}

	listenerUpdates := func() map[string]int {
		stats := getIngressEnvoyStats(t, h, "listener_manager.")
		ret := make(map[string]int)
		for _, name := range []string{"listener_modified", "listener_in_place_updated", "lds.update_rejected", "lds.update_success"} {
			require.Contains(t, stats, name)
			ret[name] = stats[name]
		}
		return ret
	}
	updates := listenerUpdates()
	check := func(t *testing.T) {
		t.Helper()
		before := make(map[string]int64)
		for name, c := range connections {
			before[name] = c.events.Load()
		}
		h.Eventually(t, "every open stream to keep receiving events", harness.DecisionBudget,
			func(ctx context.Context) error {
				for name, c := range connections {
					if err := c.err.Load(); err != nil {
						return errors.Errorf("the %s stream was closed: %+v", name, *err)
					}
					if c.events.Load() < before[name]+2 {
						return errors.Errorf("the %s stream has not received new events", name)
					}
				}
				return nil
			})
		assert.Equal(t, updates, listenerUpdates(),
			"Envoy updated its listener, so it drains and then cuts every open connection")
	}
	waitRoute := func(t *testing.T, want int) {
		t.Helper()
		c := connections["HTTP2"]
		h.Eventually(t, fmt.Sprintf("the open HTTP/2 connection to get %d for the Service", want), propagationBudget,
			func(ctx context.Context) error {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
				if err != nil {
					return err
				}
				req.Host = vutils.GetServicePublicFQDN(svc, h.Domain)
				res, err := c.client.Do(req)
				if err != nil {
					return err
				}
				defer res.Body.Close()
				io.Copy(io.Discard, res.Body)
				if res.StatusCode != want {
					return errUnexpectedStatus(res.StatusCode, want)
				}
				return nil
			})
		assert.Equal(t, int64(1), c.dials.Load(), "the requests did not reuse the open HTTP/2 connection")
	}

	waitRoute(t, http.StatusNotFound)
	for _, public := range []bool{true, false} {
		t.Run(fmt.Sprintf("Public/%t", public), func(t *testing.T) {
			svc.Spec.IsPublic = public
			svc = h.UpdateService(t, svc)
			if public {
				waitRoute(t, http.StatusUnauthorized)
			} else {
				waitRoute(t, http.StatusNotFound)
			}
			check(t)
		})
	}

	t.Run("CertificateRenewed", func(t *testing.T) {
		if h.State.CertPath == "" || h.State.KeyPath == "" {
			t.Skip("The Cluster certificate is not available on this host")
		}
		original, err := os.ReadFile(h.State.CertPath)
		require.Nil(t, err)
		extra, err := utils_cert.GenerateSelfSignedCert("renewed.invalid", []string{"renewed.invalid"}, time.Hour)
		require.Nil(t, err)
		extraPEM, err := extra.GetCertPEM()
		require.Nil(t, err)
		certPath := filepath.Join(t.TempDir(), "cert.pem")
		require.Nil(t, os.WriteFile(certPath, []byte(strings.TrimSpace(string(original))+"\n"+extraPEM), 0600))
		installCmd := func(path string) string {
			return fmt.Sprintf("octops cert %s --key %s --cert %s --kubeconfig %s",
				h.Domain, h.State.KeyPath, path, h.State.KubeconfigPath)
		}
		waitChain := func(want bool) {
			h.Eventually(t, "new connections to get the installed certificate chain", propagationBudget,
				func(ctx context.Context) error {
					dialer := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: vutils.GetServicePublicFQDN(v.svc, h.Domain)}}
					conn, err := dialer.DialContext(ctx, "tcp", h.IngressAddr())
					if err != nil {
						return err
					}
					defer conn.Close()
					got := slices.ContainsFunc(conn.(*tls.Conn).ConnectionState().PeerCertificates,
						func(crt *x509.Certificate) bool { return crt.Equal(extra.Certificate) })
					if got != want {
						return errors.Errorf("the renewed certificate chain is served: %t, want %t", got, want)
					}
					return nil
				})
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := h.Run(ctx, installCmd(h.State.CertPath)); err != nil {
				t.Errorf("Could not restore the Cluster certificate: %+v", err)
			}
		})
		h.MustRun(t, installCmd(certPath))
		waitChain(true)
		check(t)
		h.MustRun(t, installCmd(h.State.CertPath))
		waitChain(false)
		check(t)
	})

	t.Run("CertificateInvalid", func(t *testing.T) {
		if h.State.CertPath == "" || h.State.KeyPath == "" {
			t.Skip("The Cluster certificate is not available on this host")
		}
		other, err := utils_cert.GenerateSelfSignedCert("invalid.invalid", []string{"invalid.invalid"}, time.Hour)
		require.Nil(t, err)
		certPath := filepath.Join(t.TempDir(), "cert.pem")
		require.Nil(t, os.WriteFile(certPath, other.MustGetCertPEM(), 0600))
		assert.NotNil(t, h.Run(t.Context(), fmt.Sprintf("octops cert %s --key %s --cert %s --kubeconfig %s",
			h.Domain, h.State.KeyPath, certPath, h.State.KubeconfigPath)))
		check(t)
	})

	for name, c := range connections {
		assert.Equal(t, int64(1), c.dials.Load(), "the %s client opened another connection", name)
	}
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

func testIngressStalledTransfers(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	v := newVigilCtx(t, h)
	v.svc.Spec.IsAnonymous = true
	v.svc = h.UpdateService(t, v.svc)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	v.upstream.SetServeFn(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/upload":
			select {
			case <-r.Context().Done():
			case <-ctx.Done():
			}
		case "/download":
			io.Copy(w, io.LimitReader(zeroReader{}, 64*1024*1024))
		default:
			io.Copy(io.Discard, r.Body)
			io.WriteString(w, "ok")
		}
	})
	address := h.ServiceURL(v.svc)
	h.WaitStatus(t, h.HTTPNoRetry(), address, http.StatusOK)
	roots, err := h.TLSRoots()
	require.Nil(t, err)
	getResets := func() int {
		stats := getIngressEnvoyStats(t, h, "envoy.overload_actions.")
		require.Contains(t, stats, "reset_high_memory_stream.count")
		return stats["reset_high_memory_stream.count"]
	}
	resets := getResets()
	before, err := h.Health(t.Context())
	require.Nil(t, err)

	newClient := func(dials *atomic.Int64) *http.Client {
		protocols := &http.Protocols{}
		protocols.SetHTTP2(true)
		transport := &http.Transport{
			Protocols:       protocols,
			TLSClientConfig: &tls.Config{RootCAs: roots, NextProtos: []string{"h2"}},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials.Add(1)
				dialer := net.Dialer{Timeout: 5 * time.Second}
				return dialer.DialContext(ctx, network, h.IngressAddr())
			},
		}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport}
	}
	do := func(ctx context.Context, c *http.Client, path string, size int64) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, address+path, io.LimitReader(zeroReader{}, size))
		if err != nil {
			return nil, err
		}
		req.ContentLength = size
		return c.Do(req)
	}
	check := func(t *testing.T, c *http.Client) {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		res, err := do(ctx, c, "/", 512*1024)
		require.Nil(t, err)
		defer res.Body.Close()
		assert.Equal(t, http.StatusOK, res.StatusCode)
		body, err := io.ReadAll(res.Body)
		require.Nil(t, err)
		assert.Equal(t, "ok", string(body))
	}

	t.Run("Upload", func(t *testing.T) {
		var dials atomic.Int64
		c := newClient(&dials)
		check(t, c)
		for range 4 {
			go func() {
				res, err := do(ctx, c, "/upload", 16*1024*1024)
				if err == nil {
					res.Body.Close()
				}
			}()
		}
		time.Sleep(3 * time.Second)
		check(t, c)
		assert.Equal(t, int64(1), dials.Load(), "the requests did not reuse the open HTTP/2 connection")
	})

	t.Run("Download", func(t *testing.T) {
		var dials atomic.Int64
		for range 60 {
			res, err := do(ctx, newClient(&dials), "/download", 0)
			require.Nil(t, err)
			t.Cleanup(func() { res.Body.Close() })
			require.Equal(t, http.StatusOK, res.StatusCode)
		}
		time.Sleep(5 * time.Second)
		check(t, newClient(&dials))
	})

	assert.Equal(t, resets, getResets(), "Envoy reset a stream under a load that it must carry")
	after, err := h.Health(t.Context())
	require.Nil(t, err)
	for _, delta := range harness.RestartsSince(before, after) {
		assert.False(t, strings.HasPrefix(delta.Key, "component/ingress"), delta.String())
	}
}

func newIngressRoute(t *testing.T, h *harness.H, public bool) *corev1.Service {
	t.Helper()

	return h.CreateService(t, &corev1.Service{
		Spec: &corev1.Service_Spec{
			Mode:     corev1.Service_Spec_HTTP,
			IsPublic: public,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "http://example.invalid"},
				},
			},
		},
	})
}

func testIngressSnapshotRetry(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	v := newVigilCtx(t, h)
	v.record(t, http.StatusOK, "snapshot-retry")
	v.svc.Spec.IsAnonymous = true
	v.svc = h.UpdateService(t, v.svc)
	c := h.HTTPNoKeepAlive()
	t.Cleanup(c.GetClient().CloseIdleConnections)
	h.WaitStatus(t, c, h.ServiceURL(v.svc), http.StatusOK)
	svc := newIngressRoute(t, h, false)
	serviceCtx, stop := context.WithTimeout(t.Context(), harness.DecisionBudget)
	defer stop()
	require.Nil(t, h.WaitService(serviceCtx, svc.Metadata.Name))
	h.WaitStatus(t, c, h.ServiceURL(svc), http.StatusNotFound)
	secret := h.CreateSecret(t, "", "snapshot-retry")
	ctx, cancel := context.WithTimeout(t.Context(), propagationBudget)
	defer cancel()
	db, err := h.ClusterDB(ctx)
	require.Nil(t, err)
	var original []byte
	require.Nil(t, db.QueryRowContext(ctx,
		`SELECT resource FROM octelium_resources WHERE api = $1 AND kind = $2 AND uid = $3`,
		ucorev1.API, ucorev1.KindSecret, secret.Metadata.Uid).Scan(&original))
	writeSecret := func(ctx context.Context, data []byte) error {
		ctx, cancel := context.WithTimeout(ctx, propagationBudget)
		defer cancel()
		result, err := db.ExecContext(ctx,
			`UPDATE octelium_resources SET resource = $1::jsonb WHERE api = $2 AND kind = $3 AND uid = $4`,
			string(data), ucorev1.API, ucorev1.KindSecret, secret.Metadata.Uid)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.Errorf("updated %d Secrets, want 1", n)
		}
		return nil
	}
	restored := false
	t.Cleanup(func() {
		if !restored {
			assert.Nil(t, writeSecret(context.Background(), original))
		}
	})

	crt, err := utils_cert.GenerateSelfSignedCert("retry.invalid", []string{"retry.invalid"}, time.Hour)
	require.Nil(t, err)
	other, err := utils_cert.GenerateSelfSignedCert("other.invalid", []string{"other.invalid"}, time.Hour)
	require.Nil(t, err)
	mismatched := &corev1.Secret{}
	require.Nil(t, pbutils.UnmarshalJSON(original, mismatched))
	mismatched.Metadata.SystemLabels = map[string]string{"octelium-cert": "true"}
	ucorev1.ToSecret(mismatched).SetCertificate(string(crt.MustGetCertPEM()), string(other.MustGetPrivateKeyPEM()))
	require.True(t, vutils.IsCertReady(mismatched))
	data, err := pbutils.MarshalJSON(mismatched, false)
	require.Nil(t, err)

	pods, err := h.ComponentPods(ctx, "ingress")
	require.Nil(t, err)
	since := k8smetav1.NewTime(time.Now())
	result, err := db.ExecContext(ctx,
		`UPDATE octelium_resources SET resource = jsonb_set(jsonb_set(resource, '{metadata,systemLabels}', '{"octelium-cert":"true"}'::jsonb), '{data}', '{"value":123}'::jsonb) WHERE api = $1 AND kind = $2 AND uid = $3`,
		ucorev1.API, ucorev1.KindSecret, secret.Metadata.Uid)
	require.Nil(t, err)
	changed, err := result.RowsAffected()
	require.Nil(t, err)
	require.Equal(t, int64(1), changed)
	svc.Spec.IsPublic = true
	svc = h.UpdateService(t, svc)
	waitForLog := func(message string) {
		t.Helper()
		h.Eventually(t, "every ingress controller to report "+message, harness.DecisionBudget,
			func(ctx context.Context) error {
				for _, pod := range pods {
					limit := int64(256 * 1024)
					logs, err := h.K8sC().CoreV1().Pods(vutils.K8sNS).GetLogs(pod.Name, &k8scorev1.PodLogOptions{
						Container: pod.Spec.Containers[0].Name, SinceTime: &since, LimitBytes: &limit,
					}).DoRaw(ctx)
					if err != nil {
						return err
					}
					if !strings.Contains(string(logs), message) {
						return errors.Errorf("the ingress controller %s has not reported %s", pod.Name, message)
					}
				}
				return nil
			})
	}
	waitForLog("Failed to perform Envoy snapshot")
	h.GetStatus(t, c, h.ServiceURL(svc), http.StatusNotFound)
	h.GetStatus(t, c, h.ServiceURL(v.svc), http.StatusOK)

	require.Nil(t, writeSecret(t.Context(), data))
	if !h.Scenario.Install.IngressFrontProxy {
		waitForLog("The TLS certificate cannot be used")
	}
	h.WaitStatus(t, c, h.ServiceURL(svc), http.StatusUnauthorized)
	h.GetStatus(t, c, h.ServiceURL(v.svc), http.StatusOK)
	svc.Spec.IsPublic = false
	svc = h.UpdateService(t, svc)
	h.WaitStatus(t, c, h.ServiceURL(svc), http.StatusNotFound)
	h.GetStatus(t, c, h.ServiceURL(v.svc), http.StatusOK)
	require.Nil(t, writeSecret(t.Context(), original))
	restored = true
	after, err := h.ComponentPods(t.Context(), "ingress")
	require.Nil(t, err)
	require.Len(t, after, len(pods))
	for _, before := range pods {
		current, err := h.K8sC().CoreV1().Pods(vutils.K8sNS).Get(t.Context(), before.Name, k8smetav1.GetOptions{})
		require.Nil(t, err)
		assert.Equal(t, before.UID, current.UID)
		for i, container := range before.Status.ContainerStatuses {
			require.Greater(t, len(current.Status.ContainerStatuses), i)
			assert.Equal(t, container.RestartCount, current.Status.ContainerStatuses[i].RestartCount)
		}
	}
}

func testIngressSnapshotContinuousEvents(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	v := newVigilCtx(t, h)
	v.record(t, http.StatusOK, "snapshot-continuous-events")
	v.svc.Spec.IsAnonymous = true
	v.svc = h.UpdateService(t, v.svc)
	c := h.HTTPNoKeepAlive()
	t.Cleanup(c.GetClient().CloseIdleConnections)
	h.WaitStatus(t, c, h.ServiceURL(v.svc), http.StatusOK)
	svc := newIngressRoute(t, h, false)
	h.MustWaitService(t, svc.Metadata.Name)
	h.WaitStatus(t, c, h.ServiceURL(svc), http.StatusNotFound)
	var services []*corev1.Service
	var updates [4]atomic.Int64
	for range len(updates) {
		current := newIngressRoute(t, h, true)
		h.MustWaitService(t, current.Metadata.Name)
		services = append(services, current)
	}
	ctx, cancel := context.WithCancel(t.Context())
	errs := make(chan error, len(services))
	var wg sync.WaitGroup
	for i, svc := range services {
		wg.Go(func() {
			svc := pbutils.Clone(svc).(*corev1.Service)
			ticker := time.NewTicker(50 * time.Millisecond)
			defer ticker.Stop()
			for iteration := 0; ; iteration++ {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				if svc.Metadata.SystemLabels == nil {
					svc.Metadata.SystemLabels = make(map[string]string)
				}
				svc.Metadata.SystemLabels["snapshot-load"] = fmt.Sprintf("%d", iteration)
				var err error
				svc, err = h.CoreC().UpdateService(ctx, svc)
				if err != nil {
					if ctx.Err() == nil {
						errs <- err
					}
					return
				}
				updates[i].Add(1)
			}
		})
	}
	t.Cleanup(func() {
		cancel()
		wg.Wait()
		close(errs)
		for err := range errs {
			assert.Nil(t, err)
		}
	})
	h.Eventually(t, "every public Service to receive continuous updates", harness.DecisionBudget,
		func(ctx context.Context) error {
			for i := range updates {
				if updates[i].Load() < 2 {
					return errors.Errorf("the public Service %s has not received enough updates", services[i].Metadata.Name)
				}
			}
			return nil
		})
	count := func() int64 {
		var ret int64
		for i := range updates {
			ret += updates[i].Load()
		}
		return ret
	}
	for _, public := range []bool{true, false, true} {
		before := count()
		svc.Spec.IsPublic = public
		svc = h.UpdateService(t, svc)
		want := http.StatusNotFound
		if public {
			want = http.StatusUnauthorized
		}
		h.Eventually(t, fmt.Sprintf("the ingress route to return %d during continuous updates", want), propagationBudget,
			func(ctx context.Context) error {
				for address, expected := range map[string]int{h.ServiceURL(v.svc): http.StatusOK, h.ServiceURL(svc): want} {
					got, err := h.StatusOf(ctx, c, address)
					if err != nil {
						return err
					}
					if got != expected {
						return errors.Errorf("GET %s returned %d, want %d", address, got, expected)
					}
				}
				return nil
			})
		assert.Greater(t, count(), before)
	}
	cancel()
	wg.Wait()
	svc.Spec.IsPublic = false
	svc = h.UpdateService(t, svc)
	h.WaitStatus(t, c, h.ServiceURL(svc), http.StatusNotFound)
	h.GetStatus(t, c, h.ServiceURL(v.svc), http.StatusOK)
}

const xdsReconnectBudget = 2 * time.Minute

func testIngressXDSBlackhole(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	requireBlackhole(t, h)
	cmd := "sudo -n nsenter --net=/proc/$(pgrep -xo envoy)/ns/net iptables -t mangle -S INPUT"
	if out, err := h.Output(t.Context(), cmd); err != nil {
		t.Skipf("this host cannot blackhole the connections of Envoy: %s: %+v: %s", cmd, err, out)
	}
	c := h.HTTPNoRetry()
	t.Cleanup(c.GetClient().CloseIdleConnections)
	svc := newIngressRoute(t, h, false)
	h.MustWaitService(t, svc.Metadata.Name)
	h.WaitStatus(t, c, h.ServiceURL(svc), http.StatusNotFound)
	k8sSvc, err := h.K8sC().CoreV1().Services(vutils.K8sNS).Get(t.Context(), "octelium-ingress", k8smetav1.GetOptions{})
	require.Nil(t, err)
	addr, err := netip.ParseAddr(k8sSvc.Spec.ClusterIP)
	require.Nil(t, err)

	h.BlackholeProcessConnections(t, "envoy", netip.AddrPortFrom(addr, 8080))
	svc.Spec.IsPublic = true
	svc = h.UpdateService(t, svc)
	recovered := h.Within(t, "Envoy to replace the silently dropped connection to its control plane", xdsReconnectBudget,
		func(ctx context.Context) error {
			got, err := h.StatusOf(ctx, c, h.ServiceURL(svc))
			if err != nil {
				return err
			}
			if got != http.StatusUnauthorized {
				return errUnexpectedStatus(got, http.StatusUnauthorized)
			}
			return nil
		})
	assert.Greater(t, recovered, 2*propagationBudget, "the connection to the control plane was not blackholed")
	zap.L().Info("Envoy recovery after its control plane connection was silently dropped",
		zap.Duration("recovered", recovered))
}

func testIngressDataPlaneRollout(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	svc := h.CreateService(t, &corev1.Service{
		Spec: &corev1.Service_Spec{
			Mode:     corev1.Service_Spec_HTTP,
			IsPublic: true,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "http://example.invalid"},
				},
			},
		},
	})
	h.MustWaitService(t, svc.Metadata.Name)
	address := h.ServiceURL(svc)
	h.WaitStatus(t, h.HTTPNoRetry(), address, http.StatusUnauthorized)

	pods, err := h.ComponentPods(t.Context(), "ingress-dataplane")
	require.Nil(t, err)
	old := make(map[string]bool)
	for _, pod := range pods {
		old[pod.Name] = true
	}

	type load struct {
		name   string
		http2  bool
		result *harness.HTTPLoadResult
		err    error
	}
	loads := []*load{{name: "HTTP1"}, {name: "HTTP2", http2: true}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var wg sync.WaitGroup
	for _, l := range loads {
		wg.Go(func() {
			l.result, l.err = h.HTTPLoad(ctx, harness.HTTPLoadOpts{
				URL: address, Workers: 4, Duration: 2 * harness.DeploymentBudget, Timeout: 10 * time.Second, HTTP2: l.http2,
				Request: func(worker, iteration int) harness.HTTPRequestSpec {
					harness.Sleep(ctx, 20*time.Millisecond)
					return harness.HTTPRequestSpec{Class: "default"}
				},
			})
		})
	}

	rollout := rolloutDeployments(t, h, "octelium-ingress-dataplane")
	h.Eventually(t, "the replaced Envoy pods to be gone", harness.DeploymentBudget, func(ctx context.Context) error {
		pods, err := h.ComponentPods(ctx, "ingress-dataplane")
		if err != nil {
			return err
		}
		for _, pod := range pods {
			if old[pod.Name] {
				return errors.Errorf("the pod %s is still present", pod.Name)
			}
		}
		return nil
	})
	harness.Sleep(t.Context(), 2*time.Second)
	cancel()
	wg.Wait()

	for _, l := range loads {
		t.Run(l.name, func(t *testing.T) {
			require.Nil(t, l.err)
			t.Log(l.result.String())
			assert.Zero(t, l.result.Failed(), "requests failed while Envoy was being replaced")
			assert.Positive(t, l.result.Count("default", http.StatusUnauthorized))
			assert.Zero(t, l.result.CountOther("default", http.StatusUnauthorized))
		})
	}
	zap.L().Info("Envoy was replaced under load", zap.Duration("rollout", rollout))
}

func testIngressServiceRestart(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	svc := h.CreateService(t, &corev1.Service{
		Spec: &corev1.Service_Spec{
			Mode:     corev1.Service_Spec_HTTP,
			IsPublic: true,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "http://example.invalid"},
				},
			},
		},
	})
	h.MustWaitService(t, svc.Metadata.Name)
	address := h.ServiceURL(svc)
	h.WaitStatus(t, h.HTTPNoRetry(), address, http.StatusUnauthorized)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var result *harness.HTTPLoadResult
	var loadErr error
	var wg sync.WaitGroup
	wg.Go(func() {
		result, loadErr = h.HTTPLoad(ctx, harness.HTTPLoadOpts{
			URL: address, Workers: 8, Duration: 2 * harness.DeploymentBudget, Timeout: 12 * time.Second, HTTP2: true,
			Request: func(worker, iteration int) harness.HTTPRequestSpec {
				harness.Sleep(ctx, 20*time.Millisecond)
				return harness.HTTPRequestSpec{Class: "default"}
			},
		})
	})

	harness.Sleep(t.Context(), 2*time.Second)
	replaced := h.RestartService(t, svc.Metadata.Name)
	h.WaitStatus(t, h.HTTPNoRetry(), address, http.StatusUnauthorized)
	harness.Sleep(t.Context(), 15*time.Second)
	cancel()
	wg.Wait()

	require.Nil(t, loadErr)
	t.Log(result.String())
	assert.Zero(t, result.Failed(), "requests were left hanging while the Service was being restarted")
	assert.Positive(t, result.Count("default", http.StatusUnauthorized))
	assert.Zero(t, result.CountOther("default", http.StatusUnauthorized, http.StatusServiceUnavailable))
	zap.L().Info("A public Service was restarted under load", zap.Duration("replaced", replaced),
		zap.Int("unavailable", result.Count("default", http.StatusServiceUnavailable)))
}
