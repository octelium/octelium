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

package udp

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/vigil/vigil/logentry"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/protobuf/proto"
)

type tstUDPLogProcessor struct {
	records chan *corev1.AccessLog
}

func (p *tstUDPLogProcessor) Enabled(ctx context.Context, param sdklog.EnabledParameters) bool {
	return true
}

func (p *tstUDPLogProcessor) OnEmit(ctx context.Context, record *sdklog.Record) error {
	for _, field := range record.Body().AsMap() {
		if field.Key == "kind" && field.Value.AsString() == "AccessLog" {
			logE := &corev1.AccessLog{}
			if err := pbutils.UnmarshalJSONStrict([]byte(record.Body().String()), logE); err != nil {
				return err
			}
			p.records <- logE
			break
		}
	}
	return nil
}

func (p *tstUDPLogProcessor) Shutdown(ctx context.Context) error {
	return nil
}

func (p *tstUDPLogProcessor) ForceFlush(ctx context.Context) error {
	return nil
}

func newUDPLogRecorder(t *testing.T) <-chan *corev1.AccessLog {
	t.Helper()
	previous := otel.GetLoggerProvider()
	processor := &tstUDPLogProcessor{records: make(chan *corev1.AccessLog, 1024)}
	provider := sdklog.NewLoggerProvider(sdklog.WithProcessor(processor))
	otel.SetLoggerProvider(provider)
	t.Cleanup(func() {
		otel.SetLoggerProvider(previous)
		assert.Nil(t, provider.Shutdown(context.Background()))
	})
	return processor.records
}

func nextUDPAccessLog(t *testing.T, records <-chan *corev1.AccessLog, svcUID string) *corev1.AccessLog {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case logE := <-records:
			if logE.Entry.Common.ServiceRef.Uid == svcUID {
				return logE
			}
		case <-timeout:
			t.Fatal("Timed out waiting for a UDP access log")
			return nil
		}
	}
}

func assertNoUDPAccessLog(t *testing.T, records <-chan *corev1.AccessLog, svcUID string) {
	t.Helper()
	timeout := time.After(100 * time.Millisecond)
	for {
		select {
		case logE := <-records:
			assert.NotEqual(t, svcUID, logE.Entry.Common.ServiceRef.Uid, "Unexpected access log %+v", logE)
		case <-timeout:
			return
		}
	}
}

func assertUDPAccessLog(t *testing.T, logE *corev1.AccessLog, typ corev1.AccessLog_Entry_Info_UDP_Type,
	status corev1.AccessLog_Entry_Common_Status, sessUID string) {
	t.Helper()
	assert.Equal(t, typ, logE.Entry.Info.GetUdp().GetType())
	assert.Equal(t, status, logE.Entry.Common.Status)
	assert.Equal(t, sessUID, logE.Entry.Common.SessionRef.GetUid())
}

func getUDPEvaluationFailureCount(t *testing.T, reader *sdkmetric.ManualReader) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.Nil(t, reader.Collect(t.Context(), &rm))
	var ret int64
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != metrics.AuthorizationEvaluationFailures.Name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok)
			for _, point := range sum.DataPoints {
				ret += point.Value
			}
		}
	}
	return ret
}

func getUDPAttr(point metricdata.DataPoint[int64], key attribute.Key) string {
	val, _ := point.Attributes.Value(key)
	return val.AsString()
}

func getUDPDecisionCount(t *testing.T, reader *sdkmetric.ManualReader, decision, reason string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.Nil(t, reader.Collect(t.Context(), &rm))
	var ret int64
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != metrics.AccessDecisions.Name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok)
			for _, point := range sum.DataPoints {
				if getUDPAttr(point, metrics.AttrDecision) == decision &&
					(reason == "" || getUDPAttr(point, metrics.AttrReason) == reason) {
					ret += point.Value
				}
			}
		}
	}
	return ret
}

func getTestUDPDctx(srv *Server, addr net.Addr) *dctx {
	srv.dctxMap.mu.Lock()
	defer srv.dctxMap.mu.Unlock()
	return srv.dctxMap.dctxMap[netip.MustParseAddrPort(addr.String())]
}

func setTestUDPTimeouts(t *testing.T, refresh, timeout time.Duration) {
	t.Helper()
	prevConnTrack, prevRefresh, prevTimeout := udpConnTrackTimeout, udpAuthorizationRefresh, udpAuthorizationTimeout
	udpConnTrackTimeout, udpAuthorizationRefresh, udpAuthorizationTimeout = 30*time.Second, refresh, timeout
	t.Cleanup(func() {
		udpConnTrackTimeout, udpAuthorizationRefresh, udpAuthorizationTimeout = prevConnTrack, prevRefresh, prevTimeout
	})
}

func setTestUDPSession(t *testing.T, srv *Server, fn func(sess *corev1.Session)) *corev1.Session {
	t.Helper()
	sess, err := srv.octovigilC.GetCache().GetSession("127.0.0.1")
	require.Nil(t, err)
	sess = pbutils.Clone(sess).(*corev1.Session)
	fn(sess)
	require.Nil(t, srv.octovigilC.GetCache().SetSession(sess))
	return sess
}

func setTestUDPSessionLabel(t *testing.T, srv *Server, value string) *corev1.Session {
	t.Helper()
	return setTestUDPSession(t, srv, func(sess *corev1.Session) {
		sess.Metadata.Labels = nil
		if value != "" {
			sess.Metadata.Labels = map[string]string{"udp": value}
		}
	})
}

func updateTestUDPService(t *testing.T, srv *Server, fn func(svc *corev1.Service)) {
	t.Helper()
	svc := srv.vCache.GetService()
	fn(svc)
	svc, err := srv.octeliumC.CoreC().UpdateService(t.Context(), svc)
	require.Nil(t, err)
	srv.vCache.SetService(svc)
}

func newTestUDPFlowServer(t *testing.T, upstream string) *Server {
	t.Helper()
	srv := newTestUDPServer(t, upstream)
	updateTestUDPService(t, srv, func(svc *corev1.Service) {
		svc.Spec.Authorization.InlinePolicies[0].Spec.Rules[0].Condition = &corev1.Condition{
			Type: &corev1.Condition_Match{Match: `ctx.session.metadata.labels.udp == "allow" ||
				(ctx.session.metadata.labels.udp == "error" && int(ctx.session.metadata.labels.udp) == 0)`},
		}
	})
	setTestUDPSessionLabel(t, srv, "allow")
	return srv
}

func newTestUDPFlowClient(t *testing.T, srv *Server) *net.UDPConn {
	t.Helper()
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{
		IP: net.IPv4(127, 0, 0, 1), Port: srv.lis.LocalAddr().(*net.UDPAddr).Port,
	})
	require.Nil(t, err)
	t.Cleanup(func() { client.Close() })
	return client
}

func assertUDPNotForwarded(t *testing.T, upstream *net.UDPConn) {
	t.Helper()
	require.Nil(t, upstream.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	_, _, err := upstream.ReadFromUDP(make([]byte, 65535))
	var netErr net.Error
	require.ErrorAs(t, err, &netErr)
	assert.True(t, netErr.Timeout())
}

func isTestUDPDctxClosed(c *dctx) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.isClosed
}

func getTestUDPRefreshedAt(c *dctx) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refreshedAt
}

func isTestUDPReauthorized(c *dctx) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refreshedAt.After(c.createdAt)
}

func waitTestUDPAuthorization(t *testing.T, c *dctx) bool {
	t.Helper()
	var ret bool
	require.Eventually(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		ret = c.isClosed
		return c.isClosed || !c.isAuthorizing
	}, 3*time.Second, time.Millisecond)
	return ret
}

func sendUDPForwarded(t *testing.T, client, upstream *net.UDPConn, request []byte) {
	t.Helper()
	_, err := client.Write(request)
	require.Nil(t, err)
	require.Nil(t, upstream.SetReadDeadline(time.Now().Add(3*time.Second)))
	buf := make([]byte, 65535)
	n, _, err := upstream.ReadFromUDP(buf)
	require.Nil(t, err)
	assert.Equal(t, request, buf[:n])
}

func sendUDPDenied(t *testing.T, srv *Server, client, upstream *net.UDPConn, request []byte) {
	t.Helper()
	current := srv.getDctx(netip.MustParseAddrPort(client.LocalAddr().String()))
	_, err := client.Write(request)
	require.Nil(t, err)
	require.Eventually(t, func() bool {
		return isTestUDPDctxClosed(current) && getTestUDPDctx(srv, client.LocalAddr()) == nil
	}, 3*time.Second, time.Millisecond)
	assertUDPNotForwarded(t, upstream)
}

func TestUDPFlowRoute(t *testing.T) {
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.Nil(t, err)
	defer upstream.Close()
	conn, err := net.DialUDP("udp4", nil, upstream.LocalAddr().(*net.UDPAddr))
	require.Nil(t, err)
	defer conn.Close()
	svc := &corev1.Service{}
	now := time.Now()
	newTestDctx := func() *dctx {
		return newDctx(netip.MustParseAddrPort("127.0.0.1:1234"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234})
	}
	newAuthorizedDctx := func() *dctx {
		ret := newTestDctx()
		ret.connUpstream = conn
		ret.svc = svc
		ret.authorizedAt = now
		ret.refreshedAt = now
		return ret
	}

	t.Run("New", func(t *testing.T) {
		c := newTestDctx()
		buf := []byte("first")
		ret, doAuthorize := c.route(buf, svc, now)
		assert.Nil(t, ret)
		assert.True(t, doAuthorize)
		copy(buf, "xxxxx")
		ret, doAuthorize = c.route([]byte("second"), svc, now)
		assert.Nil(t, ret)
		assert.False(t, doAuthorize)
		assert.Equal(t, [][]byte{[]byte("first"), []byte("second")}, c.pending)
		assert.Equal(t, 11, c.pendingSize)
		assert.True(t, c.isAuthorizing)
		assert.True(t, c.isQueueing)
	})

	t.Run("Authorized", func(t *testing.T) {
		c := newAuthorizedDctx()
		for _, at := range []time.Time{now, now.Add(udpAuthorizationRefresh - 1)} {
			ret, doAuthorize := c.route([]byte("datagram"), svc, at)
			assert.Same(t, conn, ret)
			assert.False(t, doAuthorize)
		}
		assert.Empty(t, c.pending)
		assert.False(t, c.isAuthorizing)
		assert.False(t, c.isQueueing)
	})

	t.Run("Refresh", func(t *testing.T) {
		c := newAuthorizedDctx()
		ret, doAuthorize := c.route([]byte("datagram"), svc, now.Add(udpAuthorizationRefresh))
		assert.Same(t, conn, ret)
		assert.True(t, doAuthorize)
		assert.True(t, c.isAuthorizing)
		for _, at := range []time.Time{now.Add(udpAuthorizationRefresh), now.Add(udpAuthorizationTimeout - 1)} {
			ret, doAuthorize = c.route([]byte("datagram"), svc, at)
			assert.Same(t, conn, ret)
			assert.False(t, doAuthorize)
		}
		assert.Empty(t, c.pending)
		assert.False(t, c.isQueueing)
	})

	t.Run("RefreshAfterFailedAttempt", func(t *testing.T) {
		c := newAuthorizedDctx()
		c.refreshedAt = now.Add(udpAuthorizationRefresh)
		ret, doAuthorize := c.route([]byte("datagram"), svc, now.Add(2*udpAuthorizationRefresh-1))
		assert.Same(t, conn, ret)
		assert.False(t, doAuthorize)
		ret, doAuthorize = c.route([]byte("datagram"), svc, now.Add(2*udpAuthorizationRefresh))
		assert.Same(t, conn, ret)
		assert.True(t, doAuthorize)
	})

	t.Run("Expired", func(t *testing.T) {
		c := newAuthorizedDctx()
		ret, doAuthorize := c.route([]byte("first"), svc, now.Add(udpAuthorizationTimeout))
		assert.Nil(t, ret)
		assert.True(t, doAuthorize)
		ret, doAuthorize = c.route([]byte("second"), svc, now)
		assert.Nil(t, ret)
		assert.False(t, doAuthorize)
		assert.Equal(t, [][]byte{[]byte("first"), []byte("second")}, c.pending)
	})

	t.Run("ServiceChanged", func(t *testing.T) {
		c := newAuthorizedDctx()
		ret, doAuthorize := c.route([]byte("datagram"), &corev1.Service{}, now)
		assert.Nil(t, ret)
		assert.True(t, doAuthorize)
		assert.Equal(t, [][]byte{[]byte("datagram")}, c.pending)
	})

	t.Run("Queueing", func(t *testing.T) {
		c := newAuthorizedDctx()
		c.isAuthorizing = true
		c.isQueueing = true
		ret, doAuthorize := c.route([]byte("first"), svc, now)
		assert.Nil(t, ret)
		assert.False(t, doAuthorize)
		ret, doAuthorize = c.route([]byte("second"), svc, now)
		assert.Nil(t, ret)
		assert.False(t, doAuthorize)
		assert.Equal(t, [][]byte{[]byte("first"), []byte("second")}, c.pending)
	})

	t.Run("RefreshWithServiceChange", func(t *testing.T) {
		c := newAuthorizedDctx()
		ret, doAuthorize := c.route([]byte("first"), svc, now.Add(udpAuthorizationRefresh))
		assert.Same(t, conn, ret)
		assert.True(t, doAuthorize)
		ret, doAuthorize = c.route([]byte("second"), &corev1.Service{}, now.Add(udpAuthorizationRefresh))
		assert.Nil(t, ret)
		assert.False(t, doAuthorize)
		ret, doAuthorize = c.route([]byte("third"), svc, now.Add(udpAuthorizationRefresh))
		assert.Nil(t, ret)
		assert.False(t, doAuthorize)
		assert.Equal(t, [][]byte{[]byte("second"), []byte("third")}, c.pending)
		assert.True(t, c.isQueueing)
	})

	t.Run("Closed", func(t *testing.T) {
		for _, c := range []*dctx{newTestDctx(), newAuthorizedDctx()} {
			c.isClosed = true
			ret, doAuthorize := c.route([]byte("datagram"), svc, now)
			assert.Nil(t, ret)
			assert.False(t, doAuthorize)
			assert.Empty(t, c.pending)
		}
	})

	t.Run("EmptyDatagrams", func(t *testing.T) {
		c := newTestDctx()
		c.route(nil, svc, now)
		c.route([]byte{}, svc, now)
		c.route(make([]byte, 8)[:0], svc, now)
		require.Len(t, c.pending, 3)
		assert.Nil(t, c.pending[0])
		assert.NotNil(t, c.pending[1])
		assert.NotNil(t, c.pending[2])
		assert.Zero(t, c.pendingSize)
	})

	t.Run("MaxDatagrams", func(t *testing.T) {
		c := newTestDctx()
		for i := range udpMaxPendingDatagrams + 8 {
			c.route([]byte{byte(i)}, svc, now)
		}
		require.Len(t, c.pending, udpMaxPendingDatagrams)
		for i, buf := range c.pending {
			assert.Equal(t, []byte{byte(i)}, buf)
		}
		assert.Equal(t, udpMaxPendingDatagrams, c.pendingSize)
	})

	t.Run("MaxBytes", func(t *testing.T) {
		c := newTestDctx()
		large := bytes.Repeat([]byte("l"), udpMaxPendingBytes/4)
		for range 4 {
			c.route(large, svc, now)
		}
		c.route([]byte("x"), svc, now)
		c.route(nil, svc, now)
		require.Len(t, c.pending, 5)
		assert.Equal(t, udpMaxPendingBytes, c.pendingSize)
		assert.Nil(t, c.pending[4])
		c = newTestDctx()
		c.route(bytes.Repeat([]byte("l"), udpMaxPendingBytes+1), svc, now)
		c.route([]byte("x"), svc, now)
		assert.Equal(t, [][]byte{[]byte("x")}, c.pending)
	})
}

func TestUDPFlowGetDctx(t *testing.T) {
	srv := &Server{}
	srv.dctxMap.dctxMap = make(map[netip.AddrPort]*dctx)
	mapped := srv.getDctx(netip.MustParseAddrPort("[::ffff:127.0.0.1]:1234"))
	assert.Same(t, mapped, srv.getDctx(netip.MustParseAddrPort("127.0.0.1:1234")))
	assert.Equal(t, netip.MustParseAddrPort("127.0.0.1:1234"), mapped.key)
	assert.Equal(t, "127.0.0.1:1234", mapped.addr.String())
	assert.Len(t, mapped.addr.IP, net.IPv6len)
	assert.True(t, proto.Equal(&corev1.AccessLog_Entry_Common_Network{
		Downstream: &corev1.AccessLog_Entry_Common_Network_Endpoint{Ip: "127.0.0.1", Port: 1234},
	}, logentry.GetNetwork(mapped.addr)))
	req := mapped.getDownstreamRequest()
	assert.Equal(t, "127.0.0.1", req.Source.Address)
	assert.Equal(t, int32(1234), req.Source.Port)

	v6 := srv.getDctx(netip.MustParseAddrPort("[fe80::1%lo]:53"))
	assert.NotSame(t, mapped, v6)
	assert.Same(t, v6, srv.getDctx(netip.MustParseAddrPort("[fe80::1%lo]:53")))
	assert.NotSame(t, v6, srv.getDctx(netip.MustParseAddrPort("[fe80::1]:53")))
	assert.Equal(t, "[fe80::1%lo]:53", v6.addr.String())
	assert.Equal(t, "fe80::1", v6.getDownstreamRequest().Source.Address)
	assert.NotSame(t, mapped, srv.getDctx(netip.MustParseAddrPort("127.0.0.1:1235")))
	assert.Len(t, srv.dctxMap.dctxMap, 4)

	replaced := newDctx(mapped.key, mapped.addr)
	srv.dctxMap.dctxMap[mapped.key] = replaced
	srv.removeDctx(mapped)
	assert.True(t, mapped.isClosed)
	assert.Same(t, replaced, srv.getDctx(netip.MustParseAddrPort("127.0.0.1:1234")))
	srv.removeDctx(replaced)
	assert.NotSame(t, replaced, srv.getDctx(netip.MustParseAddrPort("127.0.0.1:1234")))
}

func TestUDPFlowAuthorization(t *testing.T) {
	setTestUDPTimeouts(t, 10*time.Second, 30*time.Second)
	reader := setTestMeterProvider(t)
	records := newUDPLogRecorder(t)
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.Nil(t, err)
	defer upstream.Close()
	srv := newTestUDPServer(t, upstream.LocalAddr().String())
	svcUID := srv.vCache.GetServiceReadOnly().Metadata.Uid
	sess, err := srv.octovigilC.GetCache().GetSession("127.0.0.1")
	require.Nil(t, err)
	client := newTestUDPFlowClient(t, srv)
	var source *net.UDPAddr
	var received int64
	for i := range 32 {
		request := utilrand.GetRandomBytesMust(i * 64)
		peer := exchangeUDPTestDatagram(t, client, upstream, request, fmt.Appendf(nil, "reply-%d", i))
		if source == nil {
			source = peer
		}
		assert.Equal(t, source.String(), peer.String())
		received += int64(len(request))
	}
	require.Nil(t, upstream.SetReadDeadline(time.Now().Add(3*time.Second)))
	for i := range 48 {
		_, err := client.Write(fmt.Appendf(nil, "burst-%02d", i))
		require.Nil(t, err)
	}
	buf := make([]byte, 64)
	for i := range 48 {
		n, peer, err := upstream.ReadFromUDP(buf)
		require.Nil(t, err)
		assert.Equal(t, fmt.Sprintf("burst-%02d", i), string(buf[:n]))
		assert.Equal(t, source.String(), peer.String())
		received += int64(n)
	}
	current := getTestUDPDctx(srv, client.LocalAddr())
	require.NotNil(t, current)
	require.Eventually(t, func() bool {
		return current.packetsFromClient.Load() == 80 && current.bytesFromClient.Load() == received
	}, time.Second, time.Millisecond)
	assert.Equal(t, int64(1), getUDPDecisionCount(t, reader, metrics.DecisionAllowed, ""))
	assert.False(t, isTestUDPReauthorized(current))
	assert.Zero(t, getUDPDecisionCount(t, reader, metrics.DecisionDenied, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH.String()))

	start := nextUDPAccessLog(t, records, svcUID)
	assertUDPAccessLog(t, start, corev1.AccessLog_Entry_Info_UDP_START, corev1.AccessLog_Entry_Common_ALLOWED, sess.Metadata.Uid)
	assert.Equal(t, current.id, start.Entry.Common.ConnectionID)
	assert.Equal(t, corev1.AccessLog_Entry_Common_Reason_POLICY_MATCH, start.Entry.Common.Reason.GetType())
	assert.True(t, proto.Equal(current.network, start.Entry.Common.Network))
	assert.True(t, proto.Equal(logentry.GetEndpoint(client.LocalAddr()), start.Entry.Common.Network.Downstream))
	assert.True(t, proto.Equal(logentry.GetEndpoint(source), start.Entry.Common.Network.UpstreamLocal))
	assert.True(t, proto.Equal(logentry.GetEndpoint(upstream.LocalAddr()), start.Entry.Common.Network.UpstreamRemote))
	assertNoUDPAccessLog(t, records, svcUID)

	require.Nil(t, srv.Close())
	end := nextUDPAccessLog(t, records, svcUID)
	assertUDPAccessLog(t, end, corev1.AccessLog_Entry_Info_UDP_END, corev1.AccessLog_Entry_Common_ALLOWED, sess.Metadata.Uid)
	assert.Equal(t, current.id, end.Entry.Common.ConnectionID)
	assert.Nil(t, end.Entry.Common.Reason)
	assert.True(t, proto.Equal(current.network, end.Entry.Common.Network))
	assertNoUDPAccessLog(t, records, svcUID)
}

func TestUDPFlowPendingDatagrams(t *testing.T) {
	for _, established := range []bool{false, true} {
		t.Run(fmt.Sprintf("Established%t", established), func(t *testing.T) {
			setTestUDPTimeouts(t, time.Hour, 200*time.Millisecond)
			upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.Nil(t, err)
			defer upstream.Close()
			srv := newTestUDPServer(t, upstream.LocalAddr().String())
			client := newTestUDPFlowClient(t, srv)
			var current *dctx
			if established {
				exchangeUDPTestDatagram(t, client, upstream, []byte("request"), []byte("reply"))
				current = getTestUDPDctx(srv, client.LocalAddr())
				require.NotNil(t, current)
				time.Sleep(250 * time.Millisecond)
			}
			bodies := make([][]byte, udpMaxPendingDatagrams)
			for i := range bodies {
				bodies[i] = append([]byte{byte(i)}, utilrand.GetRandomBytesMust([]int{0, 17, 1501, 1024}[i%4])...)
				_, err := client.Write(bodies[i])
				require.Nil(t, err)
			}
			require.Nil(t, upstream.SetReadDeadline(time.Now().Add(3*time.Second)))
			buf := make([]byte, 65535)
			for i := range bodies {
				n, _, err := upstream.ReadFromUDP(buf)
				require.Nil(t, err)
				require.True(t, bytes.Equal(bodies[i], buf[:n]), "The UDP datagram %d was reordered or changed", i)
			}
			if established {
				assert.Same(t, current, getTestUDPDctx(srv, client.LocalAddr()))
			}
		})
	}
}

func TestUDPFlowLease(t *testing.T) {
	setTestUDPTimeouts(t, time.Hour, time.Hour)
	reader := setTestMeterProvider(t)
	records := newUDPLogRecorder(t)
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.Nil(t, err)
	defer upstream.Close()
	srv := newTestUDPFlowServer(t, upstream.LocalAddr().String())
	svcUID := srv.vCache.GetServiceReadOnly().Metadata.Uid
	client := newTestUDPFlowClient(t, srv)
	source := exchangeUDPTestDatagram(t, client, upstream, []byte("request"), []byte("reply"))
	current := getTestUDPDctx(srv, client.LocalAddr())
	require.NotNil(t, current)
	sess := setTestUDPSessionLabel(t, srv, "deny")
	for i := range 8 {
		exchangeUDPTestDatagram(t, client, upstream, fmt.Appendf(nil, "request-%d", i), fmt.Appendf(nil, "reply-%d", i))
	}
	assert.Same(t, current, getTestUDPDctx(srv, client.LocalAddr()))
	assert.Equal(t, int64(1), getUDPDecisionCount(t, reader, metrics.DecisionAllowed, ""))
	assert.False(t, isTestUDPReauthorized(current))
	start := nextUDPAccessLog(t, records, svcUID)
	assertUDPAccessLog(t, start, corev1.AccessLog_Entry_Info_UDP_START, corev1.AccessLog_Entry_Common_ALLOWED, sess.Metadata.Uid)
	assertNoUDPAccessLog(t, records, svcUID)

	updateTestUDPService(t, srv, func(svc *corev1.Service) {
		svc.Metadata.Labels = map[string]string{"updated": "true"}
	})
	sendUDPDenied(t, srv, client, upstream, []byte("denied"))
	assert.Equal(t, int64(1), getUDPDecisionCount(t, reader, metrics.DecisionAllowed, ""))
	assert.Equal(t, int64(1), getUDPDecisionCount(t, reader, metrics.DecisionDenied, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH.String()))
	logs := []*corev1.AccessLog{nextUDPAccessLog(t, records, svcUID), nextUDPAccessLog(t, records, svcUID)}
	if logs[0].Entry.Info.GetUdp().GetType() == corev1.AccessLog_Entry_Info_UDP_END {
		logs[0], logs[1] = logs[1], logs[0]
	}
	assertUDPAccessLog(t, logs[0], corev1.AccessLog_Entry_Info_UDP_START, corev1.AccessLog_Entry_Common_DENIED, sess.Metadata.Uid)
	assert.Empty(t, logs[0].Entry.Common.ConnectionID)
	assert.Equal(t, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH, logs[0].Entry.Common.Reason.GetType())
	assert.True(t, proto.Equal(logentry.GetNetwork(client.LocalAddr()), logs[0].Entry.Common.Network))
	assertUDPAccessLog(t, logs[1], corev1.AccessLog_Entry_Info_UDP_END, corev1.AccessLog_Entry_Common_ALLOWED, sess.Metadata.Uid)
	assert.Equal(t, current.id, logs[1].Entry.Common.ConnectionID)
	assert.True(t, isTestUDPDctxClosed(current))

	_, err = upstream.WriteToUDP([]byte("late reply"), source)
	require.Nil(t, err)
	require.Nil(t, client.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	_, err = client.Read(make([]byte, 64))
	var netErr net.Error
	require.ErrorAs(t, err, &netErr)
	assert.True(t, netErr.Timeout())

	sendUDPDenied(t, srv, client, upstream, []byte("denied again"))
	assert.Equal(t, int64(2), getUDPDecisionCount(t, reader, metrics.DecisionDenied, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH.String()))
	denied := nextUDPAccessLog(t, records, svcUID)
	assertUDPAccessLog(t, denied, corev1.AccessLog_Entry_Info_UDP_START, corev1.AccessLog_Entry_Common_DENIED, sess.Metadata.Uid)
	assertNoUDPAccessLog(t, records, svcUID)

	setTestUDPSessionLabel(t, srv, "allow")
	exchangeUDPTestDatagram(t, client, upstream, []byte("allowed"), []byte("reply"))
	next := getTestUDPDctx(srv, client.LocalAddr())
	require.NotNil(t, next)
	assert.NotSame(t, current, next)
	start = nextUDPAccessLog(t, records, svcUID)
	assertUDPAccessLog(t, start, corev1.AccessLog_Entry_Info_UDP_START, corev1.AccessLog_Entry_Common_ALLOWED, sess.Metadata.Uid)
	assert.Equal(t, next.id, start.Entry.Common.ConnectionID)
}

func TestUDPFlowRefresh(t *testing.T) {
	for _, tc := range []struct {
		name            string
		update          func(t *testing.T, srv *Server)
		isClosed        bool
		denied          int64
		unauthenticated int64
		failures        int64
	}{
		{
			name: "Allowed",
			update: func(t *testing.T, srv *Server) {
				setTestUDPSessionLabel(t, srv, "allow")
			},
		},
		{
			name: "Error",
			update: func(t *testing.T, srv *Server) {
				setTestUDPSessionLabel(t, srv, "error")
			},
			failures: 1,
		},
		{
			name: "Denied",
			update: func(t *testing.T, srv *Server) {
				setTestUDPSessionLabel(t, srv, "deny")
			},
			isClosed: true,
			denied:   1,
		},
		{
			name: "Unauthenticated",
			update: func(t *testing.T, srv *Server) {
				sess, err := srv.octovigilC.GetCache().GetSession("127.0.0.1")
				require.Nil(t, err)
				require.Nil(t, srv.octovigilC.GetCache().DeleteSession(sess))
			},
			isClosed:        true,
			unauthenticated: 1,
		},
		{
			name: "SessionChanged",
			update: func(t *testing.T, srv *Server) {
				sess, err := srv.octovigilC.GetCache().GetSession("127.0.0.1")
				require.Nil(t, err)
				require.Nil(t, srv.octovigilC.GetCache().DeleteSession(sess))
				sess = pbutils.Clone(sess).(*corev1.Session)
				sess.Metadata.Uid = utilrand.GetRandomString(36)
				sess.Metadata.Name = utilrand.GetRandomStringCanonical(8)
				require.Nil(t, srv.octovigilC.GetCache().SetSession(sess))
			},
			isClosed: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setTestUDPTimeouts(t, 100*time.Millisecond, time.Hour)
			reader := setTestMeterProvider(t)
			upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.Nil(t, err)
			defer upstream.Close()
			srv := newTestUDPFlowServer(t, upstream.LocalAddr().String())
			client := newTestUDPFlowClient(t, srv)
			exchangeUDPTestDatagram(t, client, upstream, []byte("request"), []byte("reply"))
			current := getTestUDPDctx(srv, client.LocalAddr())
			require.NotNil(t, current)
			assert.False(t, isTestUDPReauthorized(current))
			tc.update(t, srv)
			time.Sleep(150 * time.Millisecond)
			sendUDPForwarded(t, client, upstream, []byte("refresh"))
			assert.Equal(t, tc.isClosed, waitTestUDPAuthorization(t, current))
			assert.Equal(t, tc.denied, getUDPDecisionCount(t, reader, metrics.DecisionDenied, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH.String()))
			assert.Equal(t, tc.unauthenticated, getUDPDecisionCount(t, reader, metrics.DecisionDenied, metrics.DecisionReasonUnauthenticated))
			if tc.isClosed {
				require.Eventually(t, func() bool {
					return getTestUDPDctx(srv, client.LocalAddr()) == nil
				}, time.Second, time.Millisecond)
				if tc.name == "SessionChanged" {
					exchangeUDPTestDatagram(t, client, upstream, []byte("new flow"), []byte("reply"))
					next := getTestUDPDctx(srv, client.LocalAddr())
					require.NotNil(t, next)
					assert.NotSame(t, current, next)
					next.mu.Lock()
					assert.NotEqual(t, current.sessUID, next.sessUID)
					next.mu.Unlock()
				} else {
					sendUDPDenied(t, srv, client, upstream, []byte("denied"))
				}
				return
			}
			assert.True(t, isTestUDPReauthorized(current))
			assert.Equal(t, tc.failures, getUDPEvaluationFailureCount(t, reader))
			exchangeUDPTestDatagram(t, client, upstream, []byte("after refresh"), []byte("reply"))
			assert.Same(t, current, getTestUDPDctx(srv, client.LocalAddr()))
		})
	}
}

func TestUDPFlowExpired(t *testing.T) {
	setTestUDPTimeouts(t, time.Hour, 300*time.Millisecond)
	reader := setTestMeterProvider(t)
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.Nil(t, err)
	defer upstream.Close()
	srv := newTestUDPFlowServer(t, upstream.LocalAddr().String())
	client := newTestUDPFlowClient(t, srv)
	exchangeUDPTestDatagram(t, client, upstream, []byte("request"), []byte("reply"))
	current := getTestUDPDctx(srv, client.LocalAddr())
	require.NotNil(t, current)

	time.Sleep(350 * time.Millisecond)
	exchangeUDPTestDatagram(t, client, upstream, []byte("reauthorized"), []byte("reply"))
	assert.Same(t, current, getTestUDPDctx(srv, client.LocalAddr()))
	assert.True(t, isTestUDPReauthorized(current))
	refreshedAt := getTestUDPRefreshedAt(current)
	exchangeUDPTestDatagram(t, client, upstream, []byte("renewed"), []byte("reply"))
	assert.Equal(t, refreshedAt, getTestUDPRefreshedAt(current))

	setTestUDPSessionLabel(t, srv, "error")
	time.Sleep(350 * time.Millisecond)
	for i := range 3 {
		_, err := client.Write(fmt.Appendf(nil, "error-%d", i))
		require.Nil(t, err)
		require.Eventually(t, func() bool {
			return getUDPEvaluationFailureCount(t, reader) == int64(1+i)
		}, 3*time.Second, time.Millisecond)
		assert.False(t, waitTestUDPAuthorization(t, current))
		assertUDPNotForwarded(t, upstream)
		assert.Same(t, current, getTestUDPDctx(srv, client.LocalAddr()))
	}
	assert.Equal(t, int64(3), getUDPEvaluationFailureCount(t, reader))
	assert.Zero(t, getUDPDecisionCount(t, reader, metrics.DecisionDenied, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH.String()))
	assert.Equal(t, int64(3), current.packetsFromClient.Load())

	setTestUDPSessionLabel(t, srv, "allow")
	exchangeUDPTestDatagram(t, client, upstream, []byte("recovered"), []byte("reply"))
	assert.Same(t, current, getTestUDPDctx(srv, client.LocalAddr()))

	setTestUDPSessionLabel(t, srv, "deny")
	time.Sleep(350 * time.Millisecond)
	sendUDPDenied(t, srv, client, upstream, []byte("denied"))
	assert.True(t, isTestUDPDctxClosed(current))
	assert.Equal(t, int64(1), getUDPDecisionCount(t, reader, metrics.DecisionDenied, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH.String()))
}

func TestUDPFlowNewDenied(t *testing.T) {
	setTestUDPTimeouts(t, 10*time.Second, 30*time.Second)
	reader := setTestMeterProvider(t)
	records := newUDPLogRecorder(t)
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.Nil(t, err)
	defer upstream.Close()
	srv := newTestUDPFlowServer(t, upstream.LocalAddr().String())
	svcUID := srv.vCache.GetServiceReadOnly().Metadata.Uid
	client := newTestUDPFlowClient(t, srv)

	sess := setTestUDPSessionLabel(t, srv, "deny")
	for i := range 3 {
		sendUDPDenied(t, srv, client, upstream, fmt.Appendf(nil, "denied-%d", i))
		logE := nextUDPAccessLog(t, records, svcUID)
		assertUDPAccessLog(t, logE, corev1.AccessLog_Entry_Info_UDP_START, corev1.AccessLog_Entry_Common_DENIED, sess.Metadata.Uid)
		assert.Empty(t, logE.Entry.Common.ConnectionID)
		assert.Equal(t, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH, logE.Entry.Common.Reason.GetType())
		assert.Equal(t, int64(i+1), getUDPDecisionCount(t, reader, metrics.DecisionDenied, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH.String()))
	}

	setTestUDPSessionLabel(t, srv, "error")
	sendUDPDenied(t, srv, client, upstream, []byte("error"))
	assert.Equal(t, int64(3), getUDPDecisionCount(t, reader, metrics.DecisionDenied, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH.String()))
	assert.Equal(t, int64(1), getUDPDecisionCount(t, reader, metrics.DecisionDenied, metrics.DecisionReasonAuthorizationError))

	require.Nil(t, srv.octovigilC.GetCache().DeleteSession(sess))
	sendUDPDenied(t, srv, client, upstream, []byte("unauthenticated"))
	assert.Equal(t, int64(3), getUDPDecisionCount(t, reader, metrics.DecisionDenied, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH.String()))
	assert.Equal(t, int64(1), getUDPDecisionCount(t, reader, metrics.DecisionDenied, metrics.DecisionReasonUnauthenticated))
	assertNoUDPAccessLog(t, records, svcUID)

	updateTestUDPService(t, srv, func(svc *corev1.Service) {
		svc.Spec.IsDisabled = true
	})
	require.Nil(t, srv.octovigilC.GetCache().SetSession(sess))
	setTestUDPSessionLabel(t, srv, "allow")
	_, err = client.Write([]byte("disabled"))
	require.Nil(t, err)
	assertUDPNotForwarded(t, upstream)
	assert.Nil(t, getTestUDPDctx(srv, client.LocalAddr()))
	assert.Equal(t, int64(3), getUDPDecisionCount(t, reader, metrics.DecisionDenied, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH.String()))
	assert.Equal(t, int64(1), getUDPDecisionCount(t, reader, metrics.DecisionDenied, metrics.DecisionReasonUnauthenticated))
	assertNoUDPAccessLog(t, records, svcUID)

	updateTestUDPService(t, srv, func(svc *corev1.Service) {
		svc.Spec.IsDisabled = false
	})
	exchangeUDPTestDatagram(t, client, upstream, []byte("allowed"), []byte("reply"))
}

func TestUDPFlowUpstreamError(t *testing.T) {
	setTestUDPTimeouts(t, 10*time.Second, 30*time.Second)
	records := newUDPLogRecorder(t)
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.Nil(t, err)
	defer upstream.Close()
	srv := newTestUDPServer(t, upstream.LocalAddr().String())
	svcUID := srv.vCache.GetServiceReadOnly().Metadata.Uid
	sess, err := srv.octovigilC.GetCache().GetSession("127.0.0.1")
	require.Nil(t, err)
	client := newTestUDPFlowClient(t, srv)
	svc := srv.vCache.GetService()
	svc.Spec.Config.Upstream.Type = &corev1.Service_Spec_Config_Upstream_Url{Url: "udp://127.0.0.1:99999"}
	srv.vCache.SetService(svc)
	for range 2 {
		sendUDPDenied(t, srv, client, upstream, []byte("request"))
		start := nextUDPAccessLog(t, records, svcUID)
		assertUDPAccessLog(t, start, corev1.AccessLog_Entry_Info_UDP_START, corev1.AccessLog_Entry_Common_ALLOWED, sess.Metadata.Uid)
		assert.NotEmpty(t, start.Entry.Common.ConnectionID)
		assert.True(t, proto.Equal(logentry.GetNetwork(client.LocalAddr()), start.Entry.Common.Network))
		end := nextUDPAccessLog(t, records, svcUID)
		assertUDPAccessLog(t, end, corev1.AccessLog_Entry_Info_UDP_END, corev1.AccessLog_Entry_Common_ALLOWED, sess.Metadata.Uid)
		assert.Equal(t, start.Entry.Common.ConnectionID, end.Entry.Common.ConnectionID)
	}
	assertNoUDPAccessLog(t, records, svcUID)
}

func TestUDPFlowServerClose(t *testing.T) {
	setTestUDPTimeouts(t, 10*time.Second, 30*time.Second)
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.Nil(t, err)
	defer upstream.Close()
	srv := newTestUDPServer(t, upstream.LocalAddr().String())
	client := newTestUDPFlowClient(t, srv)
	exchangeUDPTestDatagram(t, client, upstream, []byte("request"), []byte("reply"))
	current := getTestUDPDctx(srv, client.LocalAddr())
	require.NotNil(t, current)
	pending := srv.getDctx(netip.MustParseAddrPort("127.0.0.1:1"))
	_, doAuthorize := pending.route([]byte("pending"), srv.vCache.GetServiceReadOnly(), time.Now())
	require.True(t, doAuthorize)
	require.Nil(t, srv.Close())
	assert.True(t, isTestUDPDctxClosed(current))
	assert.True(t, isTestUDPDctxClosed(pending))
	srv.authorize(t.Context(), pending)
	assert.Nil(t, pending.connUpstream)
	assert.Empty(t, pending.pending)
	srv.dctxMap.mu.Lock()
	assert.Empty(t, srv.dctxMap.dctxMap)
	srv.dctxMap.mu.Unlock()
}

func TestUDPFlowStopAuthorizing(t *testing.T) {
	vc, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	srv := &Server{vCache: vc}
	srv.dctxMap.dctxMap = make(map[netip.AddrPort]*dctx)
	for _, svc := range []*corev1.Service{
		nil,
		{Spec: &corev1.Service_Spec{IsDisabled: true}},
		{Metadata: &metav1.Metadata{Uid: "panic"}, Spec: &corev1.Service_Spec{}},
	} {
		if svc != nil {
			vc.SetService(svc)
		}
		current := srv.getDctx(netip.MustParseAddrPort("127.0.0.1:1234"))
		_, doAuthorize := current.route([]byte("pending"), &corev1.Service{}, time.Now())
		require.True(t, doAuthorize)
		srv.authorize(t.Context(), current)
		assert.True(t, current.isClosed)
		assert.Empty(t, current.pending)
		assert.Empty(t, srv.dctxMap.dctxMap)
	}

	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.Nil(t, err)
	defer upstream.Close()
	conn, err := net.DialUDP("udp4", nil, upstream.LocalAddr().(*net.UDPAddr))
	require.Nil(t, err)
	vc.SetService(&corev1.Service{Spec: &corev1.Service_Spec{IsDisabled: true}})
	current := srv.getDctx(netip.MustParseAddrPort("127.0.0.1:1234"))
	current.connUpstream = conn
	current.svc = &corev1.Service{}
	current.authorizedAt = time.Now()
	_, doAuthorize := current.route([]byte("pending"), srv.vCache.GetServiceReadOnly(), time.Now())
	require.True(t, doAuthorize)
	srv.authorize(t.Context(), current)
	assert.False(t, current.isClosed)
	assert.False(t, current.isAuthorizing)
	assert.False(t, current.isQueueing)
	assert.Empty(t, current.pending)
	assert.Same(t, current, srv.getDctx(netip.MustParseAddrPort("127.0.0.1:1234")))
	assertUDPNotForwarded(t, upstream)
	require.Nil(t, current.close())
}

func TestUDPFlowDisabled(t *testing.T) {
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.Nil(t, err)
	defer upstream.Close()
	conn, err := net.DialUDP("udp4", nil, upstream.LocalAddr().(*net.UDPAddr))
	require.Nil(t, err)
	defer conn.Close()
	vc, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	vc.SetService(&corev1.Service{Spec: &corev1.Service_Spec{IsDisabled: true}})
	srv := &Server{vCache: vc}
	srv.dctxMap.dctxMap = make(map[netip.AddrPort]*dctx)
	current := srv.getDctx(netip.MustParseAddrPort("127.0.0.1:1234"))
	current.connUpstream = conn
	current.svc = vc.GetServiceReadOnly()
	current.authorizedAt = time.Now()
	current.refreshedAt = time.Now()
	require.Nil(t, srv.handlePacket(t.Context(), []byte("disabled"), netip.MustParseAddrPort("127.0.0.1:1234")))
	require.Nil(t, srv.handlePacket(t.Context(), []byte("disabled"), netip.MustParseAddrPort("127.0.0.1:1235")))
	assertUDPNotForwarded(t, upstream)
	assert.Zero(t, current.packetsFromClient.Load())
	srv.dctxMap.mu.Lock()
	assert.Len(t, srv.dctxMap.dctxMap, 1)
	srv.dctxMap.mu.Unlock()
}

func TestUDPFlowFlushPending(t *testing.T) {
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.Nil(t, err)
	defer upstream.Close()
	conn, err := net.DialUDP("udp4", nil, upstream.LocalAddr().(*net.UDPAddr))
	require.Nil(t, err)
	defer conn.Close()
	srv := &Server{}
	newPendingDctx := func() *dctx {
		ret := newDctx(netip.MustParseAddrPort("127.0.0.1:1234"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234})
		ret.connUpstream = conn
		ret.isAuthorizing = true
		ret.isQueueing = true
		ret.pending = [][]byte{[]byte("first"), {}, []byte("third")}
		ret.pendingSize = 10
		return ret
	}

	c := newPendingDctx()
	srv.flushPending(c)
	assert.False(t, c.isAuthorizing)
	assert.False(t, c.isQueueing)
	assert.Empty(t, c.pending)
	assert.Zero(t, c.pendingSize)
	require.Nil(t, upstream.SetReadDeadline(time.Now().Add(time.Second)))
	buf := make([]byte, 64)
	for _, want := range []string{"first", "", "third"} {
		n, _, err := upstream.ReadFromUDP(buf)
		require.Nil(t, err)
		assert.Equal(t, want, string(buf[:n]))
	}
	assert.Equal(t, int64(3), c.packetsFromClient.Load())
	assert.Equal(t, int64(10), c.bytesFromClient.Load())

	c = newPendingDctx()
	c.isClosed = true
	srv.flushPending(c)
	assert.False(t, c.isAuthorizing)
	assert.False(t, c.isQueueing)
	assertUDPNotForwarded(t, upstream)
}

func TestUDPFlowServiceUpdate(t *testing.T) {
	setTestUDPTimeouts(t, time.Hour, time.Hour)
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.Nil(t, err)
	defer upstream.Close()
	srv := newTestUDPServer(t, upstream.LocalAddr().String())
	client := newTestUDPFlowClient(t, srv)
	exchangeUDPTestDatagram(t, client, upstream, []byte("request"), []byte("reply"))
	current := getTestUDPDctx(srv, client.LocalAddr())
	require.NotNil(t, current)

	updateTestUDPService(t, srv, func(svc *corev1.Service) {
		svc.Metadata.Labels = map[string]string{"updated": "true"}
	})
	exchangeUDPTestDatagram(t, client, upstream, []byte("updated"), []byte("reply"))
	assert.Same(t, current, getTestUDPDctx(srv, client.LocalAddr()))
	assert.True(t, isTestUDPReauthorized(current))
	refreshedAt := getTestUDPRefreshedAt(current)
	exchangeUDPTestDatagram(t, client, upstream, []byte("cached"), []byte("reply"))
	assert.Equal(t, refreshedAt, getTestUDPRefreshedAt(current))

	updateTestUDPService(t, srv, func(svc *corev1.Service) {
		svc.Spec.IsDisabled = true
	})
	_, err = client.Write([]byte("disabled"))
	require.Nil(t, err)
	assertUDPNotForwarded(t, upstream)
	assert.Equal(t, refreshedAt, getTestUDPRefreshedAt(current))
	updateTestUDPService(t, srv, func(svc *corev1.Service) {
		svc.Spec.IsDisabled = false
	})
	exchangeUDPTestDatagram(t, client, upstream, []byte("enabled"), []byte("reply"))
	assert.Same(t, current, getTestUDPDctx(srv, client.LocalAddr()))
	assert.True(t, getTestUDPRefreshedAt(current).After(refreshedAt))

	done := make(chan struct{})
	updated := make(chan struct{})
	go func() {
		defer close(updated)
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			case <-time.After(500 * time.Microsecond):
			}
			svc := srv.vCache.GetService()
			svc.Metadata.Labels = map[string]string{"updated": fmt.Sprintf("%d", i)}
			srv.vCache.SetService(svc)
		}
	}()
	for i := range 200 {
		exchangeUDPTestDatagram(t, client, upstream, fmt.Appendf(nil, "request-%d", i), fmt.Appendf(nil, "reply-%d", i))
	}
	close(done)
	<-updated
	exchangeUDPTestDatagram(t, client, upstream, []byte("last"), []byte("reply"))
	assert.Same(t, current, getTestUDPDctx(srv, client.LocalAddr()))
	assert.False(t, waitTestUDPAuthorization(t, current))
	current.mu.Lock()
	assert.False(t, current.isQueueing)
	assert.Empty(t, current.pending)
	current.mu.Unlock()
	assert.Equal(t, int64(205), current.packetsFromClient.Load())
}
