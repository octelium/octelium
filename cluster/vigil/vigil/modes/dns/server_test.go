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

package dns

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"context"

	"github.com/miekg/dns"
	"github.com/octelium/octelium/apis/main/corev1"
	v1 "github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes"
	"github.com/octelium/octelium/cluster/vigil/vigil/octovigilc"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testResponseWriter struct {
	msg *dns.Msg
	err error
}

func (w *testResponseWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{}
}

func (w *testResponseWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{}
}

func (w *testResponseWriter) WriteMsg(msg *dns.Msg) error {
	w.msg = msg
	return w.err
}

func (w *testResponseWriter) Write(b []byte) (int, error) {
	return len(b), nil
}

func (w *testResponseWriter) Close() error {
	return nil
}

func (w *testResponseWriter) TsigStatus() error {
	return nil
}

func (w *testResponseWriter) TsigTimersOnly(bool) {
}

func (w *testResponseWriter) Hijack() {
}

func newTestDNSServer(t *testing.T, handler dns.Handler) string {
	t.Helper()

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.Nil(t, err)
	started := make(chan struct{})
	done := make(chan error, 1)
	srv := &dns.Server{
		PacketConn:        conn,
		Handler:           handler,
		NotifyStartedFunc: func() { close(started) },
	}
	go func() { done <- srv.ActivateAndServe() }()
	t.Cleanup(func() {
		assert.Nil(t, srv.Shutdown())
		assert.Nil(t, <-done)
	})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("The DNS server did not start")
	}
	return conn.LocalAddr().String()
}

func TestWriteUpstreamReply(t *testing.T) {
	for _, upstream := range []string{"UDP", "TCP"} {
		t.Run(upstream, func(t *testing.T) {
			addr := newTestDNSServer(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				resp := &dns.Msg{}
				resp.SetReply(r)
				resp.Id++
				resp.Question[0].Name = strings.ToLower(resp.Question[0].Name)
				resp.Authoritative = true
				resp.RecursionAvailable = true
				size := dns.MinMsgSize
				if opt := r.IsEdns0(); opt != nil {
					size = max(dns.MinMsgSize, int(opt.UDPSize()))
					resp.SetEdns0(4096, false)
				}
				for i := range 64 {
					hdr := dns.RR_Header{
						Name: "large.upstream.e2e-dns.test.", Rrtype: r.Question[0].Qtype,
						Class: dns.ClassINET, Ttl: 300,
					}
					if hdr.Rrtype == dns.TypeA {
						resp.Answer = append(resp.Answer, &dns.A{
							Hdr: hdr, A: net.ParseIP(fmt.Sprintf("198.51.100.%d", i+1)),
						})
					} else {
						resp.Answer = append(resp.Answer, &dns.AAAA{
							Hdr: hdr, AAAA: net.ParseIP(fmt.Sprintf("2001:db8::%x", i+1)),
						})
					}
				}
				resp.Compress = true
				if upstream == "UDP" {
					resp.Truncate(size)
				}
				data, err := resp.Pack()
				if !assert.Nil(t, err) {
					return
				}
				decoded := &dns.Msg{}
				if !assert.Nil(t, decoded.Unpack(data)) {
					return
				}
				cw := &countingResponseWriter{ResponseWriter: w}
				writeUpstreamReply(cw, r, decoded)
				assert.Equal(t, decoded.Rcode, cw.rcode)
			}))
			for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
				for _, tc := range []struct {
					name string
					edns bool
					size uint16
				}{
					{name: "NoEDNS"},
					{name: "EDNS0", edns: true},
					{name: "EDNS128", edns: true, size: 128},
					{name: "EDNS512", edns: true, size: 512},
					{name: "EDNS1232", edns: true, size: 1232},
					{name: "EDNS4096", edns: true, size: 4096},
				} {
					t.Run(fmt.Sprintf("%s/%s", dns.TypeToString[qtype], tc.name), func(t *testing.T) {
						r := &dns.Msg{}
						r.SetQuestion("LARGE.UPSTREAM.E2E-DNS.TEST.", qtype)
						if tc.edns {
							r.SetEdns0(tc.size, false)
						}
						client := &dns.Client{Net: "udp", Timeout: time.Second}
						msg, _, err := client.ExchangeContext(t.Context(), r, addr)
						require.Nil(t, err)
						require.NotNil(t, msg)
						assert.Equal(t, r.Id, msg.Id)
						assert.Equal(t, r.Question, msg.Question)
						assert.True(t, msg.Response)
						assert.True(t, msg.Authoritative)
						assert.True(t, msg.RecursionAvailable)
						assert.Equal(t, dns.RcodeSuccess, msg.Rcode)
						if tc.size == 4096 || tc.size == 1232 && qtype == dns.TypeA {
							assert.False(t, msg.Truncated)
							assert.Len(t, msg.Answer, 64)
						} else {
							assert.True(t, msg.Truncated)
							assert.NotEmpty(t, msg.Answer)
							assert.Less(t, len(msg.Answer), 64)
						}
						for i, rr := range msg.Answer {
							assert.Equal(t, qtype, rr.Header().Rrtype)
							switch rr := rr.(type) {
							case *dns.A:
								assert.Equal(t, fmt.Sprintf("198.51.100.%d", i+1), rr.A.String())
							case *dns.AAAA:
								assert.Equal(t, fmt.Sprintf("2001:db8::%x", i+1), rr.AAAA.String())
							}
						}
					})
				}
			}
		})
	}
}

func TestWriteUpstreamReplyPreservesTruncation(t *testing.T) {
	r := &dns.Msg{}
	r.SetQuestion("example.com.", dns.TypeA)
	r.SetEdns0(4096, false)
	resp := &dns.Msg{}
	resp.SetReply(r)
	resp.Truncated = true
	w := &testResponseWriter{}
	writeUpstreamReply(w, r, resp)
	require.NotNil(t, w.msg)
	assert.True(t, w.msg.Truncated)
}

func TestInvalidRequest(t *testing.T) {
	tests := []*dns.Msg{
		{},
		{
			Question: []dns.Question{
				{Name: "allowed.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
				{Name: "denied.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
			},
		},
		{
			MsgHdr: dns.MsgHdr{Opcode: dns.OpcodeUpdate},
			Question: []dns.Question{
				{Name: "example.", Qtype: dns.TypeSOA, Qclass: dns.ClassINET},
			},
		},
		{
			MsgHdr: dns.MsgHdr{Response: true},
			Question: []dns.Question{
				{Name: "example.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
			},
		},
	}

	metricsReader := metricstest.New(t)
	srv := &Server{metricsStore: metricutils.NewServiceMetrics(func() *corev1.Service {
		return &corev1.Service{
			Metadata: &metav1.Metadata{Name: "dns.default"},
			Spec:     &corev1.Service_Spec{Mode: corev1.Service_Spec_DNS},
			Status: &corev1.Service_Status{
				NamespaceRef: &metav1.ObjectReference{Name: "default"},
			},
		}
	})}

	for _, req := range tests {
		w := &testResponseWriter{}
		assert.NotPanics(t, func() {
			srv.ServeDNS(w, req)
		})
		require.NotNil(t, w.msg)
		assert.Equal(t, dns.RcodeFormatError, w.msg.Rcode)
	}

	assert.Equal(t, float64(len(tests)), metricsReader.GetValue(metrics.DNSQueries.Definition,
		metrics.AttrOutcome.String(metrics.OutcomeRejected),
		metrics.AttrDNSResponseCode.String("FORMERR")))
	assert.Zero(t, metricsReader.GetValue(metrics.DNSQueries.Definition,
		metrics.AttrDNSResponseCode.String(metricutils.ValueUnset)))

	srv.ServeDNS(&testResponseWriter{err: net.ErrClosed}, tests[1])
	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.DNSQueries.Definition,
		metrics.AttrOutcome.String(metrics.OutcomeRejected),
		metrics.AttrDNSResponseCode.String(metricutils.ValueUnset)))
	assert.Zero(t, metricsReader.GetValue(metrics.AccessDecisions.Definition))
}

func TestRequestPanic(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("example.", dns.TypeA)

	assert.NotPanics(t, func() {
		new(Server).ServeDNS(&testResponseWriter{}, req)
	})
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

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(fakeC.OcteliumC)

	svc, err := adminSrv.CreateService(ctx, &v1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &v1.Service_Spec{
			Port: uint32(tests.GetPort()),
			Mode: corev1.Service_Spec_DNS,
			Config: &corev1.Service_Spec_Config{
				Upstream: &v1.Service_Spec_Config_Upstream{
					Type: &v1.Service_Spec_Config_Upstream_Url{
						Url: "dns://8.8.8.8",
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
	svcV, err := fakeC.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
	assert.Nil(t, err)

	vCache, err := vcache.NewCache(ctx)
	assert.Nil(t, err)
	vCache.SetService(svcV)

	octovigilC, err := octovigilc.NewClient(ctx, &octovigilc.Opts{
		VCache:    vCache,
		OcteliumC: fakeC.OcteliumC,
	})
	assert.Nil(t, err)

	secretMan, err := secretman.New(ctx, fakeC.OcteliumC, vCache)
	assert.Nil(t, err)

	/*
			logManager, err := logmanager.NewLogManager(ctx, &logmanager.LogManagerOpts{})
			assert.Nil(t, err)


		metricsStore, err := metricsstore.NewMetricsStore(ctx, nil)
		assert.Nil(t, err)
	*/

	metricsReader := metricstest.New(t)

	srv, err := New(ctx, &modes.Opts{
		OcteliumC:  fakeC.OcteliumC,
		VCache:     vCache,
		OctovigilC: octovigilC,
		SecretMan:  secretMan,
		// LogManager:   logManager,
		LBManager: loadbalancer.NewLbManager(fakeC.OcteliumC, vCache, nil),
		// MetricsStore: metricsStore,
	})
	assert.Nil(t, err)
	err = srv.Run(ctx)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

	{
		c := dns.Client{
			Timeout: 5 * time.Second,
		}

		m := dns.Msg{}

		m.SetQuestion("dns.google.", dns.TypeA)

		r, _, err := c.Exchange(&m, net.JoinHostPort("localhost", fmt.Sprintf("%d", svc.Spec.Port)))
		require.Nil(t, err)

		assert.Equal(t, r.Rcode, dns.RcodeRefused)
	}

	assert.Eventually(t, func() bool {
		return metricsReader.GetValue(metrics.DNSQueries.Definition,
			metrics.AttrDNSQuestionType.String("A"),
			metrics.AttrDNSResponseCode.String("REFUSED"),
			metrics.AttrOutcome.String(metrics.OutcomeRejected)) == 1
	}, 5*time.Second, 50*time.Millisecond)
	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.AccessDecisions.Definition, metrics.AttrReason.String(metrics.DecisionReasonUnauthenticated)))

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

	octovigilC.GetCache().SetSession(usr.Session)
	usr.Resync()

	time.Sleep(1 * time.Second)

	{
		c := dns.Client{
			Timeout: 5 * time.Second,
		}

		m := dns.Msg{}

		m.SetQuestion("dns.google.", dns.TypeA)

		r, _, err := c.Exchange(&m, net.JoinHostPort("localhost", fmt.Sprintf("%d", svc.Spec.Port)))
		require.Nil(t, err)
		require.NotEmpty(t, r.Answer)

		assert.True(t, r.Answer[0].(*dns.A).A.String() == "8.8.8.8" || r.Answer[0].(*dns.A).A.String() == "8.8.4.4")
	}

	assert.Eventually(t, func() bool {
		return metricsReader.GetValue(metrics.DNSQueries.Definition,
			metrics.AttrDNSQuestionType.String("A"),
			metrics.AttrDNSResponseCode.String("NOERROR"),
			metrics.AttrOutcome.String(metrics.OutcomeSuccess)) == 1
	}, 5*time.Second, 50*time.Millisecond)
	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.AccessDecisions.Definition, metrics.AttrDecision.String(metrics.DecisionAllowed)))
	assert.Equal(t, 1.0, metricsReader.GetValue(metrics.UpstreamOperations.Definition, metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
	assert.Equal(t, 0.0, metricsReader.GetValue(metrics.AccessRequestActive.Definition))

	{
		c := dns.Client{
			Timeout: 5 * time.Second,
		}

		m := dns.Msg{}

		m.SetQuestion(fmt.Sprintf("%s.com.", utilrand.GetRandomStringCanonical(18)), dns.TypeA)

		r, _, err := c.Exchange(&m, net.JoinHostPort("localhost", fmt.Sprintf("%d", svc.Spec.Port)))
		require.Nil(t, err)

		assert.Equal(t, r.Rcode, dns.RcodeNameError)
	}

	assert.Eventually(t, func() bool {
		return metricsReader.GetValue(metrics.DNSQueries.Definition,
			metrics.AttrDNSQuestionType.String("A"),
			metrics.AttrDNSResponseCode.String("NXDOMAIN"),
			metrics.AttrOutcome.String(metrics.OutcomeSuccess)) == 1
	}, 5*time.Second, 50*time.Millisecond)
	assert.Equal(t, 2.0, metricsReader.GetValue(metrics.AccessDecisions.Definition, metrics.AttrDecision.String(metrics.DecisionAllowed)))

	assert.True(t, pbutils.IsEqual(svcV, vCache.GetServiceReadOnly()))

	err = srv.Close()
	assert.Nil(t, err)

}

func TestServerTLS(t *testing.T) {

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

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(fakeC.OcteliumC)

	svc, err := adminSrv.CreateService(ctx, &v1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &v1.Service_Spec{
			Port: uint32(tests.GetPort()),
			Mode: corev1.Service_Spec_DNS,
			Config: &v1.Service_Spec_Config{
				Upstream: &v1.Service_Spec_Config_Upstream{
					Type: &v1.Service_Spec_Config_Upstream_Url{
						Url: "tls://8.8.8.8:853",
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
	svcV, err := fakeC.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
	assert.Nil(t, err)

	vCache, err := vcache.NewCache(ctx)
	assert.Nil(t, err)
	vCache.SetService(svcV)

	octovigilC, err := octovigilc.NewClient(ctx, &octovigilc.Opts{
		VCache:    vCache,
		OcteliumC: fakeC.OcteliumC,
	})
	assert.Nil(t, err)

	secretMan, err := secretman.New(ctx, fakeC.OcteliumC, vCache)
	assert.Nil(t, err)

	/*
		logManager, err := logmanager.NewLogManager(ctx, &logmanager.LogManagerOpts{})
		assert.Nil(t, err)
		metricsStore, err := metricsstore.NewMetricsStore(ctx, nil)
		assert.Nil(t, err)
	*/

	srv, err := New(ctx, &modes.Opts{
		OcteliumC:  fakeC.OcteliumC,
		VCache:     vCache,
		OctovigilC: octovigilC,
		SecretMan:  secretMan,
		// LogManager:   logManager,
		LBManager: loadbalancer.NewLbManager(fakeC.OcteliumC, vCache, nil),
		// MetricsStore: metricsStore,
	})
	assert.Nil(t, err)
	err = srv.Run(ctx)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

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

	octovigilC.GetCache().SetSession(usr.Session)
	usr.Resync()

	time.Sleep(1 * time.Second)

	{
		c := dns.Client{
			Timeout: 5 * time.Second,
		}

		m := dns.Msg{}

		m.SetQuestion("dns.google.", dns.TypeA)

		r, _, err := c.Exchange(&m, net.JoinHostPort("localhost", fmt.Sprintf("%d", svc.Spec.Port)))
		require.Nil(t, err)
		require.NotEmpty(t, r.Answer)

		assert.True(t, r.Answer[0].(*dns.A).A.String() == "8.8.8.8" || r.Answer[0].(*dns.A).A.String() == "8.8.4.4")
	}

	{
		c := dns.Client{
			Timeout: 5 * time.Second,
		}

		m := dns.Msg{}

		m.SetQuestion(fmt.Sprintf("%s.com.", utilrand.GetRandomStringCanonical(18)), dns.TypeA)

		r, _, err := c.Exchange(&m, net.JoinHostPort("localhost", fmt.Sprintf("%d", svc.Spec.Port)))
		require.Nil(t, err)

		assert.Equal(t, r.Rcode, dns.RcodeNameError)
	}

	err = srv.Close()
	assert.Nil(t, err)

}
