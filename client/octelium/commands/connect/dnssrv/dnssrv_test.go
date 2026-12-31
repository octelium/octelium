// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package dnssrv

import (
	"context"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func newTestCachedMsg(domain string, ttl uint32) *dns.Msg {
	m := &dns.Msg{}
	m.SetQuestion(domain, dns.TypeA)
	m.Response = true
	m.Rcode = dns.RcodeSuccess
	m.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{
				Name: domain, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl,
			},
			A: net.ParseIP("1.2.3.4"),
		},
	}

	return m
}

func TestCache(t *testing.T) {
	c := newCache()

	domain := "svc1.local.example.com."

	c.set(domain, dns.TypeA, newTestCachedMsg(domain, 60))

	res := c.get(domain, dns.TypeA)
	assert.NotNil(t, res)
	assert.Equal(t, uint32(60), res.Answer[0].Header().Ttl)

	res.Answer[0].Header().Ttl = 1
	assert.Equal(t, uint32(60), c.get(domain, dns.TypeA).Answer[0].Header().Ttl)

	assert.Nil(t, c.get(domain, dns.TypeAAAA))
	assert.Nil(t, c.get("other.local.example.com.", dns.TypeA))
}

func TestCacheKeyIsCaseInsensitive(t *testing.T) {
	c := newCache()

	c.set("SVC1.Local.Example.COM.", dns.TypeA,
		newTestCachedMsg("SVC1.Local.Example.COM.", 60))

	assert.NotNil(t, c.get("svc1.local.example.com.", dns.TypeA))
	assert.NotNil(t, c.get("SVC1.LOCAL.EXAMPLE.COM.", dns.TypeA))
}

func TestCacheRespectsRecordTTL(t *testing.T) {
	c := newCache()

	domain := "svc1.local.example.com."

	c.set(domain, dns.TypeA, newTestCachedMsg(domain, 10))

	time.Sleep(1100 * time.Millisecond)

	res := c.get(domain, dns.TypeA)
	assert.NotNil(t, res)
	assert.True(t, res.Answer[0].Header().Ttl < 10)
	assert.True(t, res.Answer[0].Header().Ttl >= 8)
}

func TestCacheTTLIsClamped(t *testing.T) {
	assert.Equal(t, time.Duration(0), getMsgTTL(newTestCachedMsg("a.", 0)))
	assert.Equal(t, cacheMinTTL, getMsgTTL(newTestCachedMsg("a.", 1)))
	assert.Equal(t, 60*time.Second, getMsgTTL(newTestCachedMsg("a.", 60)))
	assert.Equal(t, cacheMaxTTL, getMsgTTL(newTestCachedMsg("a.", 86400)))
}

func TestCacheSkipsUncacheableResponses(t *testing.T) {
	c := newCache()

	domain := "svc1.local.example.com."

	failure := newTestCachedMsg(domain, 60)
	failure.Rcode = dns.RcodeNameError
	c.set(domain, dns.TypeA, failure)
	assert.Nil(t, c.get(domain, dns.TypeA))

	truncated := newTestCachedMsg(domain, 60)
	truncated.Truncated = true
	c.set(domain, dns.TypeA, truncated)
	assert.Nil(t, c.get(domain, dns.TypeA))

	c.set(domain, dns.TypeMX, newTestCachedMsg(domain, 60))
	assert.Nil(t, c.get(domain, dns.TypeMX))

	c.set(domain, dns.TypeA, nil)
	assert.Nil(t, c.get(domain, dns.TypeA))

	c.set(domain, dns.TypeA, newTestCachedMsg(domain, 0))
	assert.Nil(t, c.get(domain, dns.TypeA))
}

type tstDNSGetter struct {
}

func (s *tstDNSGetter) GetClusterDNSServers() []string {
	return []string{"8.8.8.8"}
}

type tstEmptyDNSGetter struct {
}

func (s *tstEmptyDNSGetter) GetClusterDNSServers() []string {
	return nil
}

func TestNewDNSServerInvalidOpts(t *testing.T) {
	{
		srv, err := NewDNSServer(nil)
		assert.NotNil(t, err)
		assert.Nil(t, srv)
	}

	{
		srv, err := NewDNSServer(&Opts{
			ClusterDomain: "example.com",
			HasV4:         true,
		})
		assert.NotNil(t, err)
		assert.Nil(t, srv)
	}
}

func TestServerNoClusterDNSServers(t *testing.T) {
	srv, err := NewDNSServer(&Opts{
		ClusterDomain: "example.com",
		ListenAddr:    "127.0.0.1:18054",
		HasV4:         true,
		DNSGetter:     &tstEmptyDNSGetter{},
	})
	assert.Nil(t, err)
	assert.Nil(t, srv.Run())

	time.Sleep(1 * time.Second)

	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeMX} {
		c := dns.Client{}
		m := dns.Msg{}
		m.SetQuestion("svc1.local.example.com.", typ)

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)

		r, _, err := c.ExchangeContext(ctx, &m, "127.0.0.1:18054")
		cancel()

		assert.Nil(t, err)
		assert.Equal(t, dns.RcodeServerFailure, r.Rcode)
	}

	assert.Nil(t, srv.Close())
}

func TestServer(t *testing.T) {

	srv, err := NewDNSServer(&Opts{
		ClusterDomain: "example.com",
		ListenAddr:    "127.0.0.1:18053",
		HasV4:         true,
		DNSGetter:     &tstDNSGetter{},
	})
	assert.Nil(t, err)
	err = srv.Run()
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

	{
		c := dns.Client{}
		m := dns.Msg{}

		domain := "google.com."
		typ := dns.TypeA

		m.SetQuestion(domain, typ)

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		_, _, err := c.ExchangeContext(ctx, &m, "127.0.0.1:18053")
		assert.Nil(t, err)

	}

	{
		assert.Equal(t, "127.0.0.1", srv.ListenHost())
	}

	{
		assert.True(t, srv.isClusterName("svc1."))
		assert.True(t, srv.isClusterName("svc1.local."))
		assert.True(t, srv.isClusterName("svc1.ns1.local."))
		assert.True(t, srv.isClusterName("svc1.local.example.com."))
		assert.True(t, srv.isClusterName("SVC1.Local.Example.COM."))
		assert.True(t, srv.isClusterName("svc1.example.com.local."))

		assert.False(t, srv.isClusterName("svc1.com."))
		assert.False(t, srv.isClusterName("svc1.io."))
		assert.False(t, srv.isClusterName("svc1.default."))
		assert.False(t, srv.isClusterName("example.com."))
		assert.False(t, srv.isClusterName("portal.example.com."))
		assert.False(t, srv.isClusterName("something.cloud."))
		assert.False(t, srv.isClusterName("foo.online."))
	}

	err = srv.Close()
	assert.Nil(t, err)
}

func TestServerRunReportsBindFailure(t *testing.T) {
	addr := "127.0.0.1:18055"

	blocker, err := net.ListenPacket("udp", addr)
	assert.Nil(t, err)
	defer blocker.Close()

	srv, err := NewDNSServer(&Opts{
		ClusterDomain: "example.com",
		ListenAddr:    addr,
		HasV4:         true,
		DNSGetter:     &tstDNSGetter{},
	})
	assert.Nil(t, err)

	assert.NotNil(t, srv.Run())
	assert.Nil(t, srv.Close())
}

func TestServerRunBindFailureKeepsItsCause(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	undo := zap.ReplaceGlobals(zap.New(core))
	defer undo()

	blocker, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer blocker.Close()
	addr := blocker.LocalAddr().String()

	srv, err := NewDNSServer(&Opts{
		ClusterDomain: "example.com",
		ListenAddr:    addr,
		HasV4:         true,
		DNSGetter:     &tstDNSGetter{},
	})
	require.NoError(t, err)

	err = srv.Run()
	require.Error(t, err)
	var opErr *net.OpError
	assert.ErrorAs(t, err, &opErr)
	if runtime.GOOS != "windows" {
		assert.ErrorIs(t, err, syscall.EADDRINUSE)
	}
	assert.Contains(t, err.Error(), "Could not listen on the local DNS address "+addr)
	assert.Zero(t, logs.Len(), "a bind failure is reported by the caller")
	assert.Nil(t, srv.Close())
}

func TestServerRunIsListeningWhenItReturns(t *testing.T) {
	addr := "127.0.0.1:18056"

	srv, err := NewDNSServer(&Opts{
		ClusterDomain: "example.com",
		ListenAddr:    addr,
		HasV4:         true,
		DNSGetter:     &tstDNSGetter{},
	})
	assert.Nil(t, err)
	assert.Nil(t, srv.Run())

	c := dns.Client{Timeout: 5 * time.Second}
	m := dns.Msg{}
	m.SetQuestion("svc1.local.example.com.", dns.TypeA)

	_, _, err = c.Exchange(&m, addr)
	assert.Nil(t, err)

	assert.Nil(t, srv.Close())
}

type tstResponseWriter struct {
	msg *dns.Msg
}

func (w *tstResponseWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53}
}

func (w *tstResponseWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}
}

func (w *tstResponseWriter) WriteMsg(m *dns.Msg) error {
	w.msg = m
	return nil
}

func (w *tstResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *tstResponseWriter) Close() error                { return nil }
func (w *tstResponseWriter) TsigStatus() error           { return nil }
func (w *tstResponseWriter) TsigTimersOnly(bool)         {}
func (w *tstResponseWriter) Hijack()                     {}

func TestWriteUpstreamReplyPreservesRcodeAndFlags(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("nope.local.example.com.", dns.TypeA)

	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeNameError)
	resp.Authoritative = true
	resp.Id = 4242

	w := &tstResponseWriter{}
	writeUpstreamReply(w, req, resp)

	assert.NotNil(t, w.msg)
	assert.Equal(t, dns.RcodeNameError, w.msg.Rcode)
	assert.True(t, w.msg.Authoritative)
	assert.True(t, w.msg.Response)
	assert.True(t, w.msg.RecursionAvailable)
	assert.Equal(t, req.Id, w.msg.Id)
	assert.Equal(t, req.Question, w.msg.Question)
}

func TestWriteUpstreamReplyTruncatesToRequestSize(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("big.local.example.com.", dns.TypeTXT)

	resp := new(dns.Msg)
	resp.SetReply(req)
	for i := range 20 {
		resp.Answer = append(resp.Answer, &dns.TXT{
			Hdr: dns.RR_Header{
				Name: req.Question[0].Name, Rrtype: dns.TypeTXT,
				Class: dns.ClassINET, Ttl: 60,
			},
			Txt: []string{strings.Repeat("x", 200) + string(rune('a'+i))},
		})
	}
	assert.True(t, resp.Len() > dns.MinMsgSize)

	w := &tstResponseWriter{}
	writeUpstreamReply(w, req, resp)

	assert.NotNil(t, w.msg)
	assert.True(t, w.msg.Truncated)
	assert.True(t, w.msg.Len() <= dns.MinMsgSize)
}

func TestWriteUpstreamReplyHonorsEdns0Size(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("big.local.example.com.", dns.TypeTXT)
	req.SetEdns0(4096, false)

	assert.Equal(t, 4096, getRequestUDPSize(req))

	resp := new(dns.Msg)
	resp.SetReply(req)
	for i := range 5 {
		resp.Answer = append(resp.Answer, &dns.TXT{
			Hdr: dns.RR_Header{
				Name: req.Question[0].Name, Rrtype: dns.TypeTXT,
				Class: dns.ClassINET, Ttl: 60,
			},
			Txt: []string{strings.Repeat("x", 200) + string(rune('a'+i))},
		})
	}

	w := &tstResponseWriter{}
	writeUpstreamReply(w, req, resp)

	assert.NotNil(t, w.msg)
	assert.False(t, w.msg.Truncated)
	assert.Equal(t, 5, len(w.msg.Answer))
}

func TestGetRequestUDPSizeDefaultsToMin(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("a.", dns.TypeA)
	assert.Equal(t, dns.MinMsgSize, getRequestUDPSize(req))

	req.SetEdns0(100, false)
	assert.Equal(t, dns.MinMsgSize, getRequestUDPSize(req))
}

func TestGetBootstrapDomains(t *testing.T) {
	assert.Equal(t, []string{"example.com.", "octelium-api.example.com."},
		getBootstrapDomains("example.com"))

	assert.Equal(t, []string{"example.com.", "octelium-api.example.com."},
		getBootstrapDomains("Example.COM."))

	assert.Nil(t, getBootstrapDomains(""))
	assert.Nil(t, getBootstrapDomains("   "))
	assert.Nil(t, getBootstrapDomains("example com"))
}

func TestBootstrapCache(t *testing.T) {
	c := newBootstrapCache()

	domain := "octelium-api.example.com."

	assert.Nil(t, c.get(domain, dns.TypeA))

	c.set(domain, []net.IP{net.ParseIP("1.2.3.4"), net.ParseIP("fd00::1")})

	res := c.get(domain, dns.TypeA)
	assert.NotNil(t, res)
	assert.Equal(t, 1, len(res.Answer))
	assert.Equal(t, "1.2.3.4", res.Answer[0].(*dns.A).A.String())
	assert.Equal(t, uint32(bootstrapTTL), res.Answer[0].Header().Ttl)

	res.Answer[0].Header().Ttl = 1
	assert.Equal(t, uint32(bootstrapTTL), c.get(domain, dns.TypeA).Answer[0].Header().Ttl)

	res = c.get(domain, dns.TypeAAAA)
	assert.NotNil(t, res)
	assert.Equal(t, 1, len(res.Answer))
	assert.Equal(t, "fd00::1", res.Answer[0].(*dns.AAAA).AAAA.String())

	assert.NotNil(t, c.get("OCTELIUM-API.Example.COM.", dns.TypeA))
	assert.Nil(t, c.get("example.com.", dns.TypeA))
	assert.Nil(t, c.get(domain, dns.TypeMX))
}

func TestBootstrapCacheWithoutAddrs(t *testing.T) {
	c := newBootstrapCache()

	domain := "octelium-api.example.com."

	c.set(domain, nil)
	assert.Nil(t, c.get(domain, dns.TypeA))

	c.set(domain, []net.IP{net.ParseIP("1.2.3.4")})

	res := c.get(domain, dns.TypeAAAA)
	assert.NotNil(t, res)
	assert.Equal(t, 0, len(res.Answer))
	assert.Equal(t, dns.RcodeSuccess, res.Rcode)
}

func newTestFullDNSServer(t *testing.T, listenAddr string, getter DNSGetter) *Server {
	srv, err := NewDNSServer(&Opts{
		ClusterDomain: "example.com",
		ListenAddr:    listenAddr,
		HasV4:         true,
		HasV6:         true,
		DNSGetter:     getter,
		IsFullDNS:     true,
		LookupIPFn: func(ctx context.Context, host string) ([]net.IP, error) {
			switch host {
			case "octelium-api.example.com":
				return []net.IP{net.ParseIP("1.2.3.4")}, nil
			case "example.com":
				return []net.IP{net.ParseIP("5.6.7.8")}, nil
			default:
				return nil, errors.Errorf("Unknown host: %s", host)
			}
		},
	})
	assert.Nil(t, err)

	return srv
}

func TestServerBootstrapAnswersWithoutClusterDNSServers(t *testing.T) {
	addr := "127.0.0.1:18057"

	srv := newTestFullDNSServer(t, addr, &tstEmptyDNSGetter{})
	assert.Nil(t, srv.Run())

	c := dns.Client{Timeout: 5 * time.Second}

	{
		m := dns.Msg{}
		m.SetQuestion("octelium-api.example.com.", dns.TypeA)

		r, _, err := c.Exchange(&m, addr)
		assert.Nil(t, err)
		assert.Equal(t, dns.RcodeSuccess, r.Rcode)
		assert.Equal(t, 1, len(r.Answer))
		assert.Equal(t, "1.2.3.4", r.Answer[0].(*dns.A).A.String())
	}

	{
		m := dns.Msg{}
		m.SetQuestion("EXAMPLE.com.", dns.TypeA)

		r, _, err := c.Exchange(&m, addr)
		assert.Nil(t, err)
		assert.Equal(t, dns.RcodeSuccess, r.Rcode)
		assert.Equal(t, 1, len(r.Answer))
		assert.Equal(t, "5.6.7.8", r.Answer[0].(*dns.A).A.String())
	}

	{
		m := dns.Msg{}
		m.SetQuestion("octelium-api.example.com.", dns.TypeAAAA)

		r, _, err := c.Exchange(&m, addr)
		assert.Nil(t, err)
		assert.Equal(t, dns.RcodeSuccess, r.Rcode)
		assert.Equal(t, 0, len(r.Answer))
	}

	{
		m := dns.Msg{}
		m.SetQuestion("google.com.", dns.TypeA)

		r, _, err := c.Exchange(&m, addr)
		assert.Nil(t, err)
		assert.Equal(t, dns.RcodeServerFailure, r.Rcode)
	}

	assert.Nil(t, srv.Close())
}

func TestServerRunRetriesAfterBindFailureWithFirstBootstrapAnswers(t *testing.T) {
	blocker, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := blocker.LocalAddr().String()

	var lookups []string
	answer := "5.6.7.8"
	srv, err := NewDNSServer(&Opts{
		ClusterDomain: "example.com",
		ListenAddr:    addr,
		HasV4:         true,
		DNSGetter:     &tstEmptyDNSGetter{},
		IsFullDNS:     true,
		LookupIPFn: func(ctx context.Context, host string) ([]net.IP, error) {
			lookups = append(lookups, host)
			return []net.IP{net.ParseIP(answer)}, nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.Nil(t, srv.Close()) })

	assert.NotNil(t, srv.Run())
	assert.ElementsMatch(t, []string{"example.com", "octelium-api.example.com"}, lookups)

	require.NoError(t, blocker.Close())
	answer = "192.0.2.1"
	require.NoError(t, srv.Run())
	assert.Len(t, lookups, 2, "a retry must keep the bootstrap answers resolved before the DNS was changed")

	c := dns.Client{Timeout: 5 * time.Second}
	m := dns.Msg{}
	m.SetQuestion("example.com.", dns.TypeA)
	r, _, err := c.Exchange(&m, addr)
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeSuccess, r.Rcode)
	require.Len(t, r.Answer, 1)
	assert.Equal(t, "5.6.7.8", r.Answer[0].(*dns.A).A.String())
}

func TestServerBootstrapAnswersOnUpstreamFailure(t *testing.T) {
	srv := newTestFullDNSServer(t, "127.0.0.1:18058", &tstDNSGetter{})
	srv.setBootstrapAnswers(context.Background())

	unreachable := []string{"127.0.0.1:1"}

	{
		ret, err := srv.getExchangeAnswer("octelium-api.example.com.", dns.TypeA, unreachable)
		assert.Nil(t, err)
		assert.NotNil(t, ret)
		assert.Equal(t, "1.2.3.4", ret.Answer[0].(*dns.A).A.String())
	}

	{
		ret, err := srv.getExchangeAnswer("google.com.", dns.TypeA, unreachable)
		assert.NotNil(t, err)
		assert.Nil(t, ret)
	}

	{
		ret, err := srv.getExchangeAnswer("octelium-api.example.com.", dns.TypeA, nil)
		assert.Nil(t, err)
		assert.NotNil(t, ret)
	}
}

func TestServerSkipsBootstrapAnswersInSplitDNSMode(t *testing.T) {
	srv, err := NewDNSServer(&Opts{
		ClusterDomain: "example.com",
		ListenAddr:    "127.0.0.1:18059",
		HasV4:         true,
		DNSGetter:     &tstEmptyDNSGetter{},
		LookupIPFn: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("1.2.3.4")}, nil
		},
	})
	assert.Nil(t, err)

	srv.setBootstrapAnswers(context.Background())

	assert.Nil(t, srv.getBootstrapAnswer("octelium-api.example.com.", dns.TypeA))

	ret, err := srv.getExchangeAnswer("octelium-api.example.com.", dns.TypeA, nil)
	assert.NotNil(t, err)
	assert.Nil(t, ret)
}

type tstFailingHandler struct {
}

func (h *tstFailingHandler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	msg := new(dns.Msg)
	msg.SetRcode(r, dns.RcodeServerFailure)
	w.WriteMsg(msg)
}

func TestServerBootstrapAnswersOnUnsuccessfulClusterReply(t *testing.T) {
	addr := "127.0.0.1:18060"

	startedCh := make(chan struct{})
	upstream := &dns.Server{
		Addr:              addr,
		Net:               "udp",
		Handler:           &tstFailingHandler{},
		NotifyStartedFunc: func() { close(startedCh) },
	}
	go upstream.ListenAndServe()
	<-startedCh
	defer upstream.Shutdown()

	srv := newTestFullDNSServer(t, "127.0.0.1:18061", &tstDNSGetter{})
	srv.setBootstrapAnswers(context.Background())

	{
		ret, err := srv.getExchangeAnswer("octelium-api.example.com.", dns.TypeA, []string{addr})
		assert.Nil(t, err)
		assert.Equal(t, dns.RcodeSuccess, ret.Rcode)
		assert.Equal(t, "1.2.3.4", ret.Answer[0].(*dns.A).A.String())
	}

	{
		ret, err := srv.getExchangeAnswer("google.com.", dns.TypeA, []string{addr})
		assert.Nil(t, err)
		assert.Equal(t, dns.RcodeServerFailure, ret.Rcode)
	}
}

type tstUpstreamHandler struct {
	answers map[string]string
}

func (h *tstUpstreamHandler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	msg := new(dns.Msg)
	msg.SetReply(r)

	addr, ok := h.answers[strings.ToLower(r.Question[0].Name)]
	if !ok || r.Question[0].Qtype != dns.TypeA {
		msg.SetRcode(r, dns.RcodeNameError)
		w.WriteMsg(msg)
		return
	}

	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{
			Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60,
		},
		A: net.ParseIP(addr),
	})

	w.WriteMsg(msg)
}

func newTestUpstream(t *testing.T, addr string, answers map[string]string) {
	startedCh := make(chan struct{})
	srv := &dns.Server{
		Addr:              addr,
		Net:               "udp",
		Handler:           &tstUpstreamHandler{answers: answers},
		NotifyStartedFunc: func() { close(startedCh) },
	}

	go srv.ListenAndServe()
	<-startedCh

	t.Cleanup(func() {
		srv.Shutdown()
	})
}

type tstAddrDNSGetter struct {
	servers []string
}

func (s *tstAddrDNSGetter) GetClusterDNSServers() []string {
	return s.servers
}

func TestGetFallbackServerAddrs(t *testing.T) {
	assert.Nil(t, getFallbackServerAddrs(nil, "127.0.0.1:53"))

	assert.Equal(t, []string{"10.96.0.10:53"},
		getFallbackServerAddrs([]string{" 10.96.0.10 "}, "127.0.0.1:53"))

	assert.Equal(t, []string{"10.96.0.10:5353"},
		getFallbackServerAddrs([]string{"10.96.0.10:5353"}, "127.0.0.1:53"))

	assert.Equal(t, []string{"[::1]:53"},
		getFallbackServerAddrs([]string{"::1"}, "127.0.0.1:53"))

	assert.Nil(t, getFallbackServerAddrs([]string{"127.0.0.1"}, "127.0.0.1:53"))

	assert.Nil(t, getFallbackServerAddrs([]string{"", "not an addr"}, "127.0.0.1:53"))

	assert.Equal(t, []string{"1.1.1.1:53"},
		getFallbackServerAddrs([]string{"1.1.1.1", "1.1.1.1"}, "127.0.0.1:53"))
}

func TestGetFallbackDomains(t *testing.T) {
	assert.Nil(t, getFallbackDomains(nil))

	assert.Equal(t, []string{"cluster.local."},
		getFallbackDomains([]string{" Cluster.Local. "}))

	assert.Equal(t, []string{"cluster.local."},
		getFallbackDomains([]string{"cluster.local", "cluster.local."}))

	assert.Nil(t, getFallbackDomains([]string{"", "not a domain"}))
}

func TestIsFallbackName(t *testing.T) {
	srv, err := NewDNSServer(&Opts{
		ClusterDomain:   "example.com",
		ListenAddr:      "127.0.0.1:18062",
		HasV4:           true,
		DNSGetter:       &tstDNSGetter{},
		FallbackServers: []string{"10.96.0.10"},
		FallbackDomains: []string{"cluster.local"},
	})
	assert.Nil(t, err)

	assert.True(t, srv.isFallbackName("cluster.local."))
	assert.True(t, srv.isFallbackName("nginx.default.svc.cluster.local."))
	assert.True(t, srv.isFallbackName("NGINX.default.svc.Cluster.Local."))
	assert.True(t, srv.isFallbackName("nginx.default.svc.cluster.local"))

	assert.False(t, srv.isFallbackName("svc1.local.example.com."))
	assert.False(t, srv.isFallbackName("svc1."))
	assert.False(t, srv.isFallbackName("notcluster.local."))
	assert.False(t, srv.isFallbackName("google.com."))
}

func TestGetQueryRouteWithoutFallback(t *testing.T) {
	srv, err := NewDNSServer(&Opts{
		ClusterDomain: "example.com",
		ListenAddr:    "127.0.0.1:18063",
		HasV4:         true,
		DNSGetter:     &tstDNSGetter{},
	})
	assert.Nil(t, err)

	for _, domain := range []string{
		"svc1.", "svc1.local.example.com.", "nginx.default.svc.cluster.local.", "google.com.",
	} {
		assert.Equal(t, queryRouteCluster, srv.getQueryRoute(domain))
	}
}

func TestGetQueryRoute(t *testing.T) {
	srv, err := NewDNSServer(&Opts{
		ClusterDomain:   "example.com",
		ListenAddr:      "127.0.0.1:18064",
		HasV4:           true,
		DNSGetter:       &tstDNSGetter{},
		FallbackServers: []string{"10.96.0.10"},
		FallbackDomains: []string{"cluster.local"},
	})
	assert.Nil(t, err)

	for _, domain := range []string{
		"svc1.local.example.com.", "svc1.ns1.local.example.com.",
		"svc1.local.", "svc1.example.com.local.",
	} {
		assert.Equal(t, queryRouteCluster, srv.getQueryRoute(domain))
	}

	for _, domain := range []string{
		"nginx.default.svc.cluster.local.", "cluster.local.",
		"kubernetes.default.svc.cluster.local.",
		"google.com.", "example.com.", "octelium-api.example.com.",
	} {
		assert.Equal(t, queryRouteFallback, srv.getQueryRoute(domain))
	}

	assert.Equal(t, queryRouteClusterThenFallback, srv.getQueryRoute("svc1."))
	assert.Equal(t, queryRouteClusterThenFallback, srv.getQueryRoute("db."))
}

func TestGetQueryRouteFullDNS(t *testing.T) {
	srv, err := NewDNSServer(&Opts{
		ClusterDomain:   "example.com",
		ListenAddr:      "127.0.0.1:18065",
		HasV4:           true,
		DNSGetter:       &tstDNSGetter{},
		IsFullDNS:       true,
		FallbackServers: []string{"10.96.0.10"},
		FallbackDomains: []string{"cluster.local"},
	})
	assert.Nil(t, err)

	for _, domain := range []string{"svc1.", "svc1.local.example.com.", "google.com."} {
		assert.Equal(t, queryRouteCluster, srv.getQueryRoute(domain))
	}

	assert.Equal(t, queryRouteFallback, srv.getQueryRoute("nginx.default.svc.cluster.local."))
}

func TestServerSplitDNSInContainerMode(t *testing.T) {
	fallbackAddr := "127.0.0.1:18067"
	listenAddr := "127.0.0.1:18068"

	newTestUpstream(t, fallbackAddr, map[string]string{
		"nginx.default.svc.cluster.local.": "10.96.0.20",
		"google.com.":                      "1.2.3.4",
		"db.":                              "172.18.0.3",
		"svc1.local.example.com.":          "1.1.1.1",
	})

	srv, err := NewDNSServer(&Opts{
		ClusterDomain:   "example.com",
		ListenAddr:      listenAddr,
		HasV4:           true,
		DNSGetter:       &tstAddrDNSGetter{servers: []string{"127.0.0.253"}},
		FallbackServers: []string{fallbackAddr},
		FallbackDomains: []string{"cluster.local"},
	})
	assert.Nil(t, err)
	assert.Equal(t, []string{fallbackAddr}, srv.fallbackServerAddrs)

	assert.Nil(t, srv.Run())
	defer srv.Close()

	c := dns.Client{Timeout: 10 * time.Second}

	exchange := func(domain string) *dns.Msg {
		m := dns.Msg{}
		m.SetQuestion(domain, dns.TypeA)

		r, _, err := c.Exchange(&m, listenAddr)
		assert.Nil(t, err)

		return r
	}

	{
		r := exchange("nginx.default.svc.cluster.local.")
		assert.Equal(t, dns.RcodeSuccess, r.Rcode)
		assert.Equal(t, "10.96.0.20", r.Answer[0].(*dns.A).A.String())
	}

	{
		r := exchange("google.com.")
		assert.Equal(t, dns.RcodeSuccess, r.Rcode)
		assert.Equal(t, "1.2.3.4", r.Answer[0].(*dns.A).A.String())
	}

	{
		r := exchange("svc1.local.example.com.")
		assert.Equal(t, dns.RcodeServerFailure, r.Rcode)
	}

	{
		r := exchange("db.")
		assert.Equal(t, dns.RcodeSuccess, r.Rcode)
		assert.Equal(t, "172.18.0.3", r.Answer[0].(*dns.A).A.String())
	}

	{
		r := exchange("unknown.default.svc.cluster.local.")
		assert.Equal(t, dns.RcodeNameError, r.Rcode)
	}
}

func TestServerSingleLabelFallsBackOnClusterFailure(t *testing.T) {
	fallbackAddr := "127.0.0.1:18069"
	listenAddr := "127.0.0.1:18070"

	newTestUpstream(t, fallbackAddr, map[string]string{
		"db.": "172.18.0.3",
	})

	srv, err := NewDNSServer(&Opts{
		ClusterDomain:   "example.com",
		ListenAddr:      listenAddr,
		HasV4:           true,
		DNSGetter:       &tstAddrDNSGetter{servers: []string{"127.0.0.253"}},
		FallbackServers: []string{fallbackAddr},
	})
	assert.Nil(t, err)
	assert.Nil(t, srv.Run())
	defer srv.Close()

	c := dns.Client{Timeout: 10 * time.Second}
	m := dns.Msg{}
	m.SetQuestion("db.", dns.TypeA)

	r, _, err := c.Exchange(&m, listenAddr)
	assert.Nil(t, err)
	assert.Equal(t, dns.RcodeSuccess, r.Rcode)
	assert.Equal(t, "172.18.0.3", r.Answer[0].(*dns.A).A.String())
}

func TestServerSingleLabelUsesFallbackOnUnsupportedQtype(t *testing.T) {
	fallbackAddr := "127.0.0.1:18071"
	listenAddr := "127.0.0.1:18072"

	newTestUpstream(t, fallbackAddr, map[string]string{
		"db.": "172.18.0.3",
	})

	srv, err := NewDNSServer(&Opts{
		ClusterDomain:   "example.com",
		ListenAddr:      listenAddr,
		HasV6:           true,
		DNSGetter:       &tstAddrDNSGetter{servers: []string{"::1"}},
		FallbackServers: []string{fallbackAddr},
	})
	assert.Nil(t, err)
	assert.Nil(t, srv.Run())
	defer srv.Close()

	c := dns.Client{Timeout: 10 * time.Second}
	m := dns.Msg{}
	m.SetQuestion("db.", dns.TypeA)

	r, _, err := c.Exchange(&m, listenAddr)
	assert.Nil(t, err)
	assert.Equal(t, dns.RcodeSuccess, r.Rcode)
	assert.Equal(t, "172.18.0.3", r.Answer[0].(*dns.A).A.String())
}

func TestIsClusterNoData(t *testing.T) {
	newMsg := func(rcode int, isAuthoritative bool) *dns.Msg {
		ret := new(dns.Msg)
		ret.Rcode = rcode
		ret.Authoritative = isAuthoritative
		return ret
	}

	assert.True(t, isClusterNoData(newMsg(dns.RcodeSuccess, true)))
	assert.False(t, isClusterNoData(newMsg(dns.RcodeSuccess, false)))
	assert.False(t, isClusterNoData(newMsg(dns.RcodeNameError, true)))
	assert.False(t, isClusterNoData(newMsg(dns.RcodeServerFailure, false)))
	assert.False(t, isClusterNoData(nil))

	msg := newTestCachedMsg("svc1.", 60)
	msg.Authoritative = true
	assert.False(t, isClusterNoData(msg))
}

func TestServerSingleLabelKeepsClusterServiceFromFallback(t *testing.T) {
	clusterConn, err := net.ListenPacket("udp4", "127.0.0.101:53")
	if err != nil {
		t.Skipf("Could not listen on port 53: %+v", err)
	}

	startServer := func(conn net.PacketConn, handler dns.HandlerFunc) {
		startedCh := make(chan struct{})
		srv := &dns.Server{
			PacketConn:        conn,
			Handler:           handler,
			NotifyStartedFunc: func() { close(startedCh) },
		}
		go srv.ActivateAndServe()
		<-startedCh
		t.Cleanup(func() {
			srv.Shutdown()
		})
	}

	startServer(clusterConn, func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		if r.Question[0].Name == "svc1." {
			msg.Authoritative = true
		} else {
			msg.Rcode = dns.RcodeNameError
		}
		w.WriteMsg(msg)
	})

	fallbackConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)

	fallbackCh := make(chan string, 10)
	fallbackHandler := &tstUpstreamHandler{answers: map[string]string{
		"svc1.": "172.18.0.2",
		"db.":   "172.18.0.3",
	}}
	startServer(fallbackConn, func(w dns.ResponseWriter, r *dns.Msg) {
		fallbackCh <- r.Question[0].Name
		fallbackHandler.ServeDNS(w, r)
	})

	listenAddr := "127.0.0.1:18073"
	srv, err := NewDNSServer(&Opts{
		ClusterDomain:   "example.com",
		ListenAddr:      listenAddr,
		HasV4:           true,
		HasV6:           true,
		DNSGetter:       &tstAddrDNSGetter{servers: []string{"127.0.0.101"}},
		FallbackServers: []string{fallbackConn.LocalAddr().String()},
	})
	require.NoError(t, err)
	require.NoError(t, srv.Run())
	defer srv.Close()

	c := dns.Client{Timeout: 10 * time.Second}

	exchange := func(domain string, typ uint16) *dns.Msg {
		m := dns.Msg{}
		m.SetQuestion(domain, typ)

		r, _, err := c.Exchange(&m, listenAddr)
		require.NoError(t, err)

		return r
	}

	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
		r := exchange("svc1.", typ)
		assert.Equal(t, dns.RcodeSuccess, r.Rcode)
		assert.Empty(t, r.Answer)
		assert.Empty(t, fallbackCh)
	}

	{
		r := exchange("db.", dns.TypeA)
		assert.Equal(t, dns.RcodeSuccess, r.Rcode)
		assert.Equal(t, "172.18.0.3", r.Answer[0].(*dns.A).A.String())
		assert.Equal(t, "db.", <-fallbackCh)
	}
}

func TestCacheExpirationCleanupAndCopyIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCache()
		original := newTestCachedMsg("short.local.example.com.", 10)
		c.set("short.local.example.com.", dns.TypeA, original)
		c.set("long.local.example.com.", dns.TypeA, newTestCachedMsg("long.local.example.com.", 60))
		original.Answer[0].(*dns.A).A = net.ParseIP("192.0.2.99")
		require.Equal(t, "1.2.3.4", c.get("short.local.example.com.", dns.TypeA).Answer[0].(*dns.A).A.String())
		time.Sleep(11 * time.Second)
		assert.Nil(t, c.get("short.local.example.com.", dns.TypeA))
		assert.NotNil(t, c.get("long.local.example.com.", dns.TypeA))
		c.doCleanup()
		assert.Len(t, c.cMap, 1)
		time.Sleep(time.Minute)
		c.doCleanup()
		assert.Empty(t, c.cMap)
	})
}

func TestCacheCleanupLoopStopsOnCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCache()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			c.startCleanupLoop(ctx)
			close(done)
		}()
		c.set("short.local.example.com.", dns.TypeA, newTestCachedMsg("short.local.example.com.", 10))
		synctest.Wait()
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		assert.Empty(t, c.cMap)
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("the DNS cache cleanup loop must stop when its context is canceled")
		}
	})
}

func TestDNSKnownIssues(t *testing.T) {
	if os.Getenv("OCTELIUM_TEST_KNOWN_ISSUES") != "true" {
		t.Skip("set OCTELIUM_TEST_KNOWN_ISSUES=true to reproduce CL-010 in tmp/client-test-report.md")
	}
	t.Run("CL-010-local-DNS-TCP-fallback", func(t *testing.T) {
		reserved, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := reserved.LocalAddr().String()
		require.NoError(t, reserved.Close())
		srv, err := NewDNSServer(&Opts{
			ClusterDomain: "example.com", ListenAddr: addr, HasV4: true, DNSGetter: &tstEmptyDNSGetter{},
		})
		require.NoError(t, err)
		require.NoError(t, srv.Run())
		defer srv.Close()
		msg := new(dns.Msg)
		msg.SetQuestion("web.local.example.com.", dns.TypeA)
		udpClient := &dns.Client{Timeout: time.Second}
		_, _, err = udpClient.Exchange(msg, addr)
		require.NoError(t, err)
		tcpClient := &dns.Client{Net: "tcp", Timeout: time.Second}
		_, _, err = tcpClient.Exchange(msg, addr)
		assert.NoError(t, err)
	})
}
