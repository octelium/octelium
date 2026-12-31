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

package dnsserver

import (
	"net"
	"net/http/httptest"
	"testing"

	"github.com/miekg/dns"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTstDNSRcodeUpstream(t *testing.T, rcode int) string {
	t.Helper()

	return newTstDNSUpstream(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := tstDNSAnswer(r)
		msg.Rcode = rcode
		if rcode != dns.RcodeSuccess {
			msg.Answer = nil
		}
		assert.Nil(t, w.WriteMsg(msg))
	}))
}

func newTstUnavailableDNSUpstream(t *testing.T) string {
	t.Helper()

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.Nil(t, err)
	defer conn.Close()

	return conn.LocalAddr().String()
}

func setTstDNSUpstreams(s *DNSServer, servers ...string) {
	s.setDNSConfig(&corev1.ClusterConfig{Spec: &corev1.ClusterConfig_Spec{
		Dns: &corev1.ClusterConfig_Spec_DNS{
			FallbackZone: &corev1.ClusterConfig_Spec_DNS_Zone{Servers: servers},
		},
	}})
}

func serveTstDNS(s *DNSServer, name string, qtype uint16) *dns.Msg {
	r := &dns.Msg{}
	if name != "" {
		r.SetQuestion(name, qtype)
	}

	w := &tstDNSResponseWriter{}
	s.ServeDNS(w, r)

	return w.msg
}

func TestQueryMetrics(t *testing.T) {
	svc := newTstDNSService()
	svc.Status.Addresses[0].DualStackIP.Ipv6 = ""

	for _, tc := range []struct {
		name   string
		domain string
		qtype  uint16
		rcode  int
		source string
		code   string
	}{
		{
			name:   "Cluster",
			domain: "svc.local.example.com.",
			qtype:  dns.TypeA,
			source: metrics.ResolverSourceCluster,
			code:   "NOERROR",
		},
		{
			name:   "ClusterWithoutAddress",
			domain: "svc.local.example.com.",
			qtype:  dns.TypeAAAA,
			source: metrics.ResolverSourceCluster,
			code:   "NOERROR",
		},
		{
			name:   "ClusterNotFound",
			domain: "unknown.local.example.com.",
			qtype:  dns.TypeA,
			source: metrics.ResolverSourceCluster,
			code:   "NXDOMAIN",
		},
		{
			name:   "ClusterNonAddress",
			domain: "svc.local.example.com.",
			qtype:  dns.TypeHTTPS,
			source: metrics.ResolverSourceCluster,
			code:   "NOERROR",
		},
		{
			name:   "ClusterNonAddressNotFound",
			domain: "unknown.local.example.com.",
			qtype:  dns.TypeHTTPS,
			source: metrics.ResolverSourceCluster,
			code:   "NXDOMAIN",
		},
		{
			name:   "Upstream",
			domain: "external.example.",
			qtype:  dns.TypeA,
			source: metrics.ResolverSourceUpstream,
			code:   "NOERROR",
		},
		{
			name:   "UpstreamNotFound",
			domain: "external.example.",
			qtype:  dns.TypeTXT,
			rcode:  dns.RcodeNameError,
			source: metrics.ResolverSourceUpstream,
			code:   "NXDOMAIN",
		},
		{
			name:   "InvalidDomain",
			domain: "in valid.",
			qtype:  dns.TypeA,
			code:   "REFUSED",
		},
		{
			name: "NoQuestion",
			code: "REFUSED",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)

			s := newTstDNSServer()
			s.Set(svc)
			setTstDNSUpstreams(s, newTstDNSRcodeUpstream(t, tc.rcode))

			msg := serveTstDNS(s, tc.domain, tc.qtype)
			assert.Equal(t, tc.code, dns.RcodeToString[msg.Rcode])

			points := r.ListPoints(metrics.ResolverQueries.Definition)
			require.Len(t, points, 1)
			assert.Equal(t, 1.0, r.GetValue(metrics.ResolverQueries.Definition,
				metrics.AttrDNSResponseCode.String(tc.code)))

			if tc.source == "" {
				assert.Zero(t, r.GetValue(metrics.ResolverQueries.Definition,
					metrics.AttrResolverSource.String(metrics.ResolverSourceCluster)))
				assert.Zero(t, r.GetValue(metrics.ResolverQueries.Definition,
					metrics.AttrResolverSource.String(metrics.ResolverSourceUpstream)))
			} else {
				assert.Equal(t, 1.0, r.GetValue(metrics.ResolverQueries.Definition,
					metrics.AttrResolverSource.String(tc.source)))
			}

			upstreamCount := 0
			if tc.source == metrics.ResolverSourceUpstream {
				upstreamCount = 1
			}
			assert.Equal(t, upstreamCount, r.GetCount(metrics.ResolverUpstreamDuration.Definition,
				metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
			assert.Empty(t, r.ListPoints(metrics.ResolverUpstreamFailures.Definition))
		})
	}
}

func TestQueryMetricsCached(t *testing.T) {
	r := metricstest.New(t)

	s := newTstDNSServer()
	setTstDNSUpstreams(s, newTstDNSRcodeUpstream(t, dns.RcodeSuccess))

	for range 3 {
		serveTstDNS(s, "external.example.", dns.TypeA)
	}

	assert.Equal(t, 1.0, r.GetValue(metrics.ResolverQueries.Definition,
		metrics.AttrResolverSource.String(metrics.ResolverSourceUpstream)))
	assert.Equal(t, 2.0, r.GetValue(metrics.ResolverQueries.Definition,
		metrics.AttrResolverSource.String(metrics.ResolverSourceCache),
		metrics.AttrDNSResponseCode.String("NOERROR")))
	assert.Equal(t, 1, r.GetCount(metrics.ResolverUpstreamDuration.Definition))
}

func TestUpstreamMetrics(t *testing.T) {
	truncated := func(t *testing.T) string {
		handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			msg := tstDNSAnswer(r)
			msg.Truncated = true
			assert.Nil(t, w.WriteMsg(msg))
		})
		return newTstDNSTCPUpstream(t, handler, handler)
	}

	for _, tc := range []struct {
		name     string
		upstream func(t *testing.T) string
		reason   string
	}{
		{
			name:     "Connection",
			upstream: newTstUnavailableDNSUpstream,
			reason:   metrics.ResolverUpstreamFailureReasonConnection,
		},
		{
			name: "ServFail",
			upstream: func(t *testing.T) string {
				return newTstDNSRcodeUpstream(t, dns.RcodeServerFailure)
			},
			reason: metrics.ResolverUpstreamFailureReasonServFail,
		},
		{
			name: "Timeout",
			upstream: func(t *testing.T) string {
				return newTstDNSUpstream(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {}))
			},
			reason: metrics.ResolverUpstreamFailureReasonTimeout,
		},
		{
			name: "TLS",
			upstream: func(t *testing.T) string {
				upstream := httptest.NewTLSServer(nil)
				t.Cleanup(upstream.Close)
				return "tls://" + upstream.Listener.Addr().String()
			},
			reason: metrics.ResolverUpstreamFailureReasonTLS,
		},
		{
			name:     "Truncated",
			upstream: truncated,
			reason:   metrics.ResolverUpstreamFailureReasonTruncated,
		},
		{
			name: "Malformed",
			upstream: func(t *testing.T) string {
				return newTstDNSUpstream(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
					_, err := w.Write([]byte{0})
					assert.Nil(t, err)
				}))
			},
			reason: metrics.ResolverUpstreamFailureReasonOther,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)

			s := newTstDNSServer()
			setTstDNSUpstreams(s, tc.upstream(t))

			msg := serveTstDNS(s, "external.example.", dns.TypeA)
			assert.Equal(t, dns.RcodeServerFailure, msg.Rcode)

			assert.Equal(t, 1.0, r.GetValue(metrics.ResolverUpstreamFailures.Definition))
			assert.Equal(t, 1.0, r.GetValue(metrics.ResolverUpstreamFailures.Definition,
				metrics.AttrReason.String(tc.reason)))
			assert.Equal(t, 1, r.GetCount(metrics.ResolverUpstreamDuration.Definition,
				metrics.AttrOutcome.String(metrics.OutcomeFailure)))
			assert.Equal(t, 1.0, r.GetValue(metrics.ResolverQueries.Definition,
				metrics.AttrResolverSource.String(metrics.ResolverSourceUpstream),
				metrics.AttrDNSResponseCode.String("SERVFAIL")))
		})
	}
}

func TestUpstreamMetricsFailover(t *testing.T) {
	r := metricstest.New(t)

	s := newTstDNSServer()
	setTstDNSUpstreams(s, newTstUnavailableDNSUpstream(t), newTstDNSRcodeUpstream(t, dns.RcodeSuccess))

	const queries = 50
	for range queries {
		msg := serveTstDNS(s, "external.example.", dns.TypeA)
		assert.Equal(t, dns.RcodeSuccess, msg.Rcode)
		s.fallbackZone.cache = newZoneCache(0)
	}

	failures := r.GetValue(metrics.ResolverUpstreamFailures.Definition,
		metrics.AttrReason.String(metrics.ResolverUpstreamFailureReasonConnection))
	assert.Greater(t, failures, 0.0)
	assert.Less(t, failures, float64(queries))
	assert.Equal(t, queries, r.GetCount(metrics.ResolverUpstreamDuration.Definition,
		metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
	assert.Equal(t, float64(queries), r.GetValue(metrics.ResolverQueries.Definition,
		metrics.AttrDNSResponseCode.String("NOERROR")))
}
