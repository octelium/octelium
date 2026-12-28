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

package quicv0

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/main/quicv0"
	"github.com/octelium/octelium/cluster/common/jwkctl"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/pkg/errors"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
)

func newTstMetricsController() *QUICController {
	return &QUICController{
		mtu:        1280,
		tunReadCh:  make(chan []byte, 16),
		tunWriteCh: make(chan []byte, 16),
		dctxMap:    dctxMap{dctxMap: make(map[string]*dctx)},
		lookupMap:  lookupMap{lookupMap: make(map[string]*dctx)},
	}
}

func TestPacketMetrics(t *testing.T) {
	reader := metricstest.New(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	receiveAttr := metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionReceive)
	transmitAttr := metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionTransmit)
	getDrops := func(directionAttr attribute.KeyValue, reason string) float64 {
		return reader.GetValue(metrics.TunnelPacketDrops.Definition,
			tunnelTypeAttr, directionAttr, metrics.AttrReason.String(reason))
	}

	var mu sync.Mutex
	var writeErr error
	setWriteErr := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		writeErr = err
	}

	ctl := newTstMetricsController()
	ctl.svcCIDRs = []netip.Prefix{netip.MustParsePrefix("100.64.1.0/24")}
	ctl.tundev = &tstTunDevice{
		writeFn: func(bufs [][]byte, _ int) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			return len(bufs), writeErr
		},
	}
	ctl.observeMetrics()

	assert.Len(t, reader.ListPoints(metrics.TunnelPacketDrops.Definition), 8)
	assert.Zero(t, reader.GetValue(metrics.TunnelPacketDrops.Definition))
	for _, def := range []*metrics.Definition{metrics.TunnelIO.Definition, metrics.TunnelPackets.Definition} {
		assert.Len(t, reader.ListPoints(def, tunnelTypeAttr), 2)
		assert.Zero(t, reader.GetValue(def))
	}
	assert.Zero(t, reader.GetValue(metrics.TunnelPeerCount.Definition))

	server, client := newTstQUICPair(t)
	d := newDctx(newTstQUICSession(), server, ctl.tunWriteCh, ctl.svcCIDRs, ctl.mtu, &ctl.stats)
	require.Nil(t, ctl.addDctx(d))
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		d.runAndWait(ctx)
	}()
	go ctl.startTunSendToDevLoop(ctx)
	go ctl.startProcessPacketLoop(ctx)

	assert.Equal(t, 1.0, reader.GetValue(metrics.TunnelPeerCount.Definition, tunnelTypeAttr,
		metrics.AttrTunnelPeerState.String(metrics.TunnelPeerStateActive)))

	clientAddr, svcAddr := netip.MustParseAddr("100.66.0.10"), netip.MustParseAddr("100.64.1.16")
	send := func(pkt []byte, count int) {
		for range count {
			require.Nil(t, client.SendDatagram(pkt))
		}
	}
	send(genTstIPPacketV4(clientAddr, svcAddr, 100), 5)
	send(genTstIPPacketV4(netip.MustParseAddr("100.66.0.11"), svcAddr, 100), 4)
	send(genTstIPPacketV4(clientAddr, netip.MustParseAddr("10.0.0.1"), 100), 3)
	send(genTstIPPacketV4(clientAddr, netip.MustParseAddr("100.64.1.1"), 100), 1)
	send(make([]byte, 60), 2)
	send(make([]byte, 3), 1)

	require.Eventually(t, func() bool {
		return ctl.stats.received.packets.Load() == 5 &&
			ctl.stats.received.drops[dropReasonMalformed].Load() == 3
	}, 5*time.Second, time.Millisecond)

	setWriteErr(fmt.Errorf("write failed"))
	send(genTstIPPacketV4(clientAddr, svcAddr, 100), 2)
	require.Eventually(t, func() bool {
		return ctl.stats.received.drops[dropReasonSend].Load() == 2
	}, 5*time.Second, time.Millisecond)

	assert.Equal(t, 500.0, reader.GetValue(metrics.TunnelIO.Definition, tunnelTypeAttr, receiveAttr))
	assert.Equal(t, 5.0, reader.GetValue(metrics.TunnelPackets.Definition, tunnelTypeAttr, receiveAttr))
	assert.Equal(t, 4.0, getDrops(receiveAttr, metrics.TunnelPacketDropReasonInvalidSource))
	assert.Equal(t, 4.0, getDrops(receiveAttr, metrics.TunnelPacketDropReasonInvalidDestination))
	assert.Equal(t, 3.0, getDrops(receiveAttr, metrics.TunnelPacketDropReasonMalformed))
	assert.Equal(t, 2.0, getDrops(receiveAttr, metrics.TunnelPacketDropReasonSend))

	ctl.tunReadCh <- genTstIPPacketV4(svcAddr, clientAddr, 200)
	ctl.tunReadCh <- genTstIPPacketV4(svcAddr, clientAddr, 200)
	ctl.tunReadCh <- genTstIPPacketV4(svcAddr, netip.MustParseAddr("100.66.0.12"), 200)
	d.sendCh <- make([]byte, 5000)
	require.Eventually(t, func() bool {
		return ctl.stats.sent.packets.Load() == 2 && ctl.stats.sent.drops[dropReasonTooLarge].Load() == 1
	}, 5*time.Second, time.Millisecond)
	assert.Equal(t, 400.0, reader.GetValue(metrics.TunnelIO.Definition, tunnelTypeAttr, transmitAttr))
	assert.Equal(t, 2.0, reader.GetValue(metrics.TunnelPackets.Definition, tunnelTypeAttr, transmitAttr))
	assert.Equal(t, 1.0, getDrops(transmitAttr, metrics.TunnelPacketDropReasonNoRoute))
	assert.Equal(t, 1.0, getDrops(transmitAttr, metrics.TunnelPacketDropReasonTooLarge))
	assert.Zero(t, getDrops(transmitAttr, metrics.TunnelPacketDropReasonQueueFull))

	require.Nil(t, client.CloseWithError(0, ""))
	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("The data context did not stop")
	}
	ctl.removeDctx(d)
	assert.Zero(t, reader.GetValue(metrics.TunnelPeerCount.Definition))
	assert.Len(t, reader.ListPoints(metrics.TunnelPeerCount.Definition), 1)
	assert.Equal(t, 500.0, reader.GetValue(metrics.TunnelIO.Definition, receiveAttr),
		"the traffic of a client that left must be kept")
	assert.Len(t, reader.ListPoints(metrics.TunnelPacketDrops.Definition), 8)
}

func TestPacketMetricsQueueFull(t *testing.T) {
	reader := metricstest.New(t)
	ctl := newTstMetricsController()
	ctl.observeMetrics()

	d := newDctx(newTstQUICSession(), nil, nil, nil, 1280, &ctl.stats)
	require.Nil(t, ctl.addDctx(d))
	pkt := genTstIPPacketV4(netip.MustParseAddr("100.64.1.16"), netip.MustParseAddr("100.66.0.10"), 100)
	for range cap(d.sendCh) + 7 {
		ctl.doProcessTunPacket(pkt)
	}

	assert.Equal(t, 7.0, reader.GetValue(metrics.TunnelPacketDrops.Definition, tunnelTypeAttr,
		metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionTransmit),
		metrics.AttrReason.String(metrics.TunnelPacketDropReasonQueueFull)))
	assert.Equal(t, 7.0, reader.GetValue(metrics.TunnelPacketDrops.Definition))
	assert.Zero(t, reader.GetValue(metrics.TunnelPackets.Definition), "a queued packet is not sent yet")
}

func TestSendDropsClosedConnection(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctl := newTstMetricsController()
	server, _ := newTstQUICPair(t)
	require.Nil(t, server.CloseWithError(0, ""))
	d := newDctx(newTstQUICSession(), server, nil, nil, 1280, &ctl.stats)
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		d.startSendLoop(ctx)
	}()
	d.sendCh <- make([]byte, 100)
	require.Eventually(t, func() bool { return len(d.sendCh) == 0 }, 5*time.Second, time.Millisecond)
	cancel()
	<-doneCh
	assert.Zero(t, ctl.stats.sent.packets.Load())
	for i := range ctl.stats.sent.drops {
		assert.Zero(t, ctl.stats.sent.drops[i].Load())
	}
}

func TestSetupMetrics(t *testing.T) {
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	signer, err := jwkctl.NewJWKController(t.Context(), tst.C.OcteliumC, nil)
	require.Nil(t, err)

	reader := metricstest.New(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	sess := newTstQUICSession()
	token, err := signer.CreateAccessToken(sess)
	require.Nil(t, err)
	ctl, err := New(ctx, tst.C.OcteliumC, "gateway")
	require.Nil(t, err)
	ctl.octeliumC = &tstQUICClient{core: &tstQUICCoreClient{session: sess}}
	ctl.mtu = 1280

	assert.Equal(t, 0.0, reader.GetValue(metrics.TunnelRunning.Definition, tunnelTypeAttr))
	assert.Len(t, reader.ListPoints(metrics.TunnelRunning.Definition, tunnelTypeAttr), 1)

	assertSetups := func(t *testing.T, want float64, outcome, reason string) {
		t.Helper()
		attrs := []attribute.KeyValue{tunnelTypeAttr, metrics.AttrOutcome.String(outcome)}
		if reason != "" {
			attrs = append(attrs, metrics.AttrReason.String(reason))
		}
		points := reader.ListPoints(metrics.TunnelSetups.Definition, attrs...)
		require.Len(t, points, 1)
		assert.Equal(t, want, points[0].Value)
		assert.Equal(t, len(attrs), points[0].Attributes.Len())
	}

	connect := func(t *testing.T) (*quic.Conn, chan struct{}) {
		t.Helper()
		server, client := newTstQUICPair(t)
		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			ctl.handleConnection(ctx, server)
		}()
		return client, doneCh
	}
	wait := func(t *testing.T, doneCh chan struct{}) {
		t.Helper()
		select {
		case <-doneCh:
		case <-time.After(10 * time.Second):
			t.Fatal("The connection was not handled")
		}
	}
	sendInit := func(t *testing.T, client *quic.Conn) *quic.Stream {
		t.Helper()
		stream, err := client.OpenStreamSync(ctx)
		require.Nil(t, err)
		buf, err := encodeMsg(&quicv0.InitRequest{AccessToken: token}, 1)
		require.Nil(t, err)
		_, err = stream.Write(buf)
		require.Nil(t, err)
		return stream
	}

	client, connectedCh := connect(t)
	_, _, err = decodeMsg(sendInit(t, client))
	require.Nil(t, err)
	require.Eventually(t, func() bool { return len(ctl.listDctxs()) == 1 }, 5*time.Second, time.Millisecond)

	t.Run("alreadyConnected", func(t *testing.T) {
		client, doneCh := connect(t)
		sendInit(t, client)
		wait(t, doneCh)
		assertSetups(t, 1, metrics.OutcomeRejected, metrics.TunnelSetupReasonAlreadyConnected)
	})

	t.Run("invalidRequest", func(t *testing.T) {
		client, doneCh := connect(t)
		stream, err := client.OpenStreamSync(ctx)
		require.Nil(t, err)
		_, err = stream.Write([]byte{0, 0, 0, 1, 0, 0, 0, 0, 1})
		require.Nil(t, err)
		wait(t, doneCh)

		client, doneCh = connect(t)
		stream, err = client.OpenStreamSync(ctx)
		require.Nil(t, err)
		_, err = stream.Write([]byte{0, 0})
		require.Nil(t, err)
		require.Nil(t, stream.Close())
		wait(t, doneCh)
		assertSetups(t, 2, metrics.OutcomeRejected, metrics.TunnelSetupReasonInvalidRequest)
	})

	t.Run("timeout", func(t *testing.T) {
		_, doneCh := connect(t)

		client, slowDoneCh := connect(t)
		stream, err := client.OpenStreamSync(ctx)
		require.Nil(t, err)
		_, err = stream.Write([]byte{0, 0})
		require.Nil(t, err)

		wait(t, doneCh)
		wait(t, slowDoneCh)
		assertSetups(t, 2, metrics.OutcomeRejected, metrics.TunnelSetupReasonTimeout)
	})

	t.Run("clientLeft", func(t *testing.T) {
		client, doneCh := connect(t)
		require.Nil(t, client.CloseWithError(0, ""))
		wait(t, doneCh)

		client, doneCh = connect(t)
		stream, err := client.OpenStreamSync(ctx)
		require.Nil(t, err)
		_, err = stream.Write([]byte{0, 0})
		require.Nil(t, err)
		time.Sleep(100 * time.Millisecond)
		require.Nil(t, client.CloseWithError(0, ""))
		wait(t, doneCh)
		assertSetups(t, 2, metrics.OutcomeCancelled, "")

		client, doneCh = connect(t)
		stream, err = client.OpenStreamSync(ctx)
		require.Nil(t, err)
		_, err = stream.Write([]byte{0, 0})
		require.Nil(t, err)
		stream.CancelWrite(1)
		wait(t, doneCh)
		assertSetups(t, 3, metrics.OutcomeCancelled, "")
	})

	t.Run("certificateMissing", func(t *testing.T) {
		cfg, err := ctl.getTLSConfig(ctx)
		require.Nil(t, err)
		_, err = cfg.GetCertificate(&tls.ClientHelloInfo{})
		assert.NotNil(t, err)
		require.Nil(t, ctl.SetClusterCertificate(newTstQUICCertificate(t)))
		_, err = cfg.GetCertificate(&tls.ClientHelloInfo{})
		assert.Nil(t, err)
		assertSetups(t, 1, metrics.OutcomeFailure, metrics.TunnelSetupReasonCertificateMissing)
	})

	t.Run("shutdown", func(t *testing.T) {
		_, doneCh := connect(t)
		cancel()
		wait(t, doneCh)
		wait(t, connectedCh)
		assertSetups(t, 4, metrics.OutcomeCancelled, "")
		assertSetups(t, 1, metrics.OutcomeSuccess, "")
		assert.Empty(t, ctl.listDctxs())
	})
}

func TestSetupResult(t *testing.T) {
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	for _, tc := range []struct {
		name    string
		ctx     context.Context
		err     error
		outcome string
		reason  string
	}{
		{name: "success", outcome: metrics.OutcomeSuccess},
		{
			name: "lookupTimeout", err: newSetupError(metrics.TunnelSetupReasonInternal, context.DeadlineExceeded),
			outcome: metrics.OutcomeFailure, reason: metrics.TunnelSetupReasonInternal,
		},
		{
			name: "lookupClosed", err: newSetupError(metrics.TunnelSetupReasonInternal, net.ErrClosed),
			outcome: metrics.OutcomeFailure, reason: metrics.TunnelSetupReasonInternal,
		},
		{
			name: "rejected", err: newSetupError(metrics.TunnelSetupReasonSessionLocked, errors.New("locked")),
			outcome: metrics.OutcomeRejected, reason: metrics.TunnelSetupReasonSessionLocked,
		},
		{name: "idle", err: &quic.IdleTimeoutError{}, outcome: metrics.OutcomeCancelled},
		{name: "stream", err: &quic.StreamError{Remote: true}, outcome: metrics.OutcomeCancelled},
		{
			name: "timeout", err: context.DeadlineExceeded,
			outcome: metrics.OutcomeRejected, reason: metrics.TunnelSetupReasonTimeout,
		},
		{
			name: "invalid", err: errors.New("Invalid msg type"),
			outcome: metrics.OutcomeRejected, reason: metrics.TunnelSetupReasonInvalidRequest,
		},
		{
			name: "shutdown", ctx: canceledCtx, err: newSetupError(metrics.TunnelSetupReasonInternal, context.Canceled),
			outcome: metrics.OutcomeCancelled,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := tc.ctx
			if ctx == nil {
				ctx = t.Context()
			}
			outcome, reason := getSetupResult(ctx, tc.err)
			assert.Equal(t, tc.outcome, outcome)
			assert.Equal(t, tc.reason, reason)
		})
	}
}

func TestListenerStopped(t *testing.T) {
	for _, isShutdown := range []bool{false, true} {
		t.Run(fmt.Sprint(isShutdown), func(t *testing.T) {
			reader := metricstest.New(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			ctl := newTstMetricsController()
			require.Nil(t, ctl.SetClusterCertificate(newTstQUICCertificate(t)))
			var err error
			ctl.lis, err = quic.ListenAddr("127.0.0.1:0", &tls.Config{
				GetCertificate: ctl.crtMan.GetCertificate, NextProtos: []string{"h3"},
			}, nil)
			require.Nil(t, err)
			ctl.isRunning.Store(true)
			ctl.observeMetrics()

			doneCh := make(chan struct{})
			go func() {
				defer close(doneCh)
				ctl.startLoop(ctx)
			}()
			assert.Equal(t, 1.0, reader.GetValue(metrics.TunnelRunning.Definition, tunnelTypeAttr))

			if isShutdown {
				cancel()
			}
			require.Nil(t, ctl.lis.Close())
			select {
			case <-doneCh:
			case <-time.After(5 * time.Second):
				t.Fatal("The loop did not stop with its listener")
			}

			want := 0.0
			if isShutdown {
				want = 1
			}
			assert.Equal(t, want, reader.GetValue(metrics.TunnelRunning.Definition, tunnelTypeAttr))
		})
	}
}

func TestCloseConnectedClients(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	ctl := newTstMetricsController()
	ctl.cancelFn = cancel

	var clients []*quic.Conn
	var wg sync.WaitGroup
	for i := range 32 {
		server, client := newTstQUICPair(t)
		clients = append(clients, client)
		sess := newTstQUICSession()
		sess.Status.Connection.StartedAt = pbutils.Now()
		sess.Status.Connection.Addresses = []*metav1.DualStackNetwork{{V4: fmt.Sprintf("100.66.0.%d/32", i+1)}}
		d := newDctx(sess, server, ctl.tunWriteCh, nil, 1280, &ctl.stats)
		require.Nil(t, ctl.addDctx(d))
		wg.Go(func() {
			defer ctl.removeDctx(d)
			d.runAndWait(ctx)
		})
	}

	require.Nil(t, ctl.Close())
	require.Nil(t, ctl.Close())
	wg.Wait()
	assert.Empty(t, ctl.listDctxs())

	for _, client := range clients {
		select {
		case <-client.Context().Done():
			assert.Contains(t, fmt.Sprint(context.Cause(client.Context())), "0xc")
		case <-time.After(5 * time.Second):
			t.Fatal("The client was not told that the connection is closed")
		}
	}
}
