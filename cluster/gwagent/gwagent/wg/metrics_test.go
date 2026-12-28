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

package wg

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	gwtests "github.com/octelium/octelium/cluster/gwagent/internal/tests"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestCountActivePeers(t *testing.T) {
	now := time.Now()
	assert.Zero(t, countActivePeers(nil, now))
	assert.Equal(t, int64(2), countActivePeers([]wgtypes.Peer{
		{},
		{LastHandshakeTime: now},
		{LastHandshakeTime: now.Add(-peerActiveTimeout + time.Second)},
		{LastHandshakeTime: now.Add(-peerActiveTimeout)},
		{LastHandshakeTime: now.Add(-time.Hour)},
	}, now))
}

func TestOperationOutcome(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	err := fmt.Errorf("operation failed")
	assert.Equal(t, metrics.OutcomeSuccess, getOperationOutcome(ctx, nil))
	assert.Equal(t, metrics.OutcomeFailure, getOperationOutcome(ctx, err))
	cancel()
	assert.Equal(t, metrics.OutcomeSuccess, getOperationOutcome(ctx, nil))
	assert.Equal(t, metrics.OutcomeCancelled, getOperationOutcome(ctx, err))
}

func TestMetricsMissingDev(t *testing.T) {
	if _, err := netlink.LinkByName(devName); err == nil {
		t.Skip("The WireGuard device exists")
	}

	reader := metricstest.New(t)
	client, err := wgctrl.New()
	require.Nil(t, err)
	t.Cleanup(func() { client.Close() })
	(&Wg{client: client}).observeMetrics()

	require.Len(t, reader.ListPoints(metrics.TunnelRunning.Definition), 1)
	assert.Zero(t, reader.GetValue(metrics.TunnelRunning.Definition, tunnelTypeAttr))
	for _, def := range []*metrics.Definition{
		metrics.TunnelPeerCount.Definition, metrics.TunnelIO.Definition, metrics.TunnelPackets.Definition,
		metrics.TunnelPacketDrops.Definition, metrics.TunnelKeyAge.Definition,
	} {
		assert.Empty(t, reader.ListPoints(def), def.Name)
	}
}

func TestFirewallDrops(t *testing.T) {
	dir := t.TempDir()
	statsPath := filepath.Join(dir, "stats")
	setStats := func(name string, drops ...int) {
		t.Helper()
		ret := "Chain test (1 references)\n    pkts      bytes target     prot opt in     out     source               destination\n"
		ret += "      50     5000 ACCEPT     0    --  octelium-wg *       100.65.0.0/16        100.64.1.0/24\n"
		for _, count := range drops {
			ret += fmt.Sprintf("%8d     5000 DROP       0    --  octelium-wg *       100.65.0.0/16        0.0.0.0/0\n", count)
		}
		require.Nil(t, os.WriteFile(statsPath+"-"+name, []byte(ret), 0600))
	}
	for _, name := range []string{"iptables", "ip6tables"} {
		script := `#!/bin/sh
case "$*" in
*--version*) echo "iptables v1.8.13 (nf_tables)" ;;
*"-L ` + fwChain + ` "*) cat ` + statsPath + "-" + name + `-fw ;;
*"-L ` + inputChain + ` "*) cat ` + statsPath + "-" + name + `-in ;;
*) exit 4 ;;
esac
`
		require.Nil(t, os.WriteFile(filepath.Join(dir, name), []byte(script), 0700))
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))

	gw := newTstFWGW("100.64.1.0/24", "fdee::100:0/112")
	drops := &firewallDrops{}
	assertDrops := func(want uint64) {
		t.Helper()
		require.Nil(t, drops.set(gw))
		assert.Equal(t, want, drops.total.Load())
	}

	setStats("iptables-fw", 0, 0)
	setStats("iptables-in", 0, 0)
	setStats("ip6tables-fw", 0, 0)
	setStats("ip6tables-in", 0, 0)
	assert.False(t, drops.isSet.Load())
	assertDrops(0)
	assert.True(t, drops.isSet.Load())

	setStats("iptables-fw", 3, 4)
	setStats("iptables-in", 0, 2)
	setStats("ip6tables-fw", 1, 0)
	setStats("ip6tables-in", 0, 10)
	assertDrops(20)
	assertDrops(20)

	setStats("iptables-fw", 2, 0)
	setStats("ip6tables-in", 0, 100)
	assertDrops(112)

	gw.Status.Cidr.V6 = ""
	setStats("ip6tables-in", 0, 200)
	setStats("iptables-in", 1, 2)
	assertDrops(113)

	require.Nil(t, os.Remove(statsPath+"-iptables-in"))
	assert.NotNil(t, drops.set(gw))
	assert.Equal(t, uint64(113), drops.total.Load())
}

func TestRestoreFirewallMetrics(t *testing.T) {
	if !isTstRoot(t) {
		return
	}
	gwtests.LockGateway(t)

	reader := metricstest.New(t)
	getValue := func(operation, outcome string) float64 {
		return reader.GetValue(metrics.TunnelOperations.Definition, tunnelTypeAttr,
			metrics.AttrOperation.String(operation), metrics.AttrOutcome.String(outcome))
	}

	gw, cc := newTstFWGW("100.64.1.0/24", "fdee::100:0/112"), newTstFWCC()
	ipt, err := newIPTables()
	require.Nil(t, err)
	ipt.OnDelete(true, true)
	t.Cleanup(func() { ipt.OnDelete(true, true) })

	require.Nil(t, ipt.OnAdd(gw, cc, true, true))
	require.Nil(t, ipt.Ensure(t.Context(), gw, cc))
	assert.Empty(t, reader.ListPoints(metrics.TunnelOperations.Definition))

	wipeTstFW(t, ipt.iptv4)
	require.Nil(t, ipt.Ensure(t.Context(), gw, cc))
	require.Nil(t, ipt.Ensure(t.Context(), gw, cc))
	assert.Equal(t, 1.0, getValue(metrics.TunnelOperationRestoreFirewall, metrics.OutcomeSuccess))

	dir := t.TempDir()
	writeTstFakeIPTables(t, dir, filepath.Join(dir, "calls"))
	t.Setenv("PATH", dir)
	ctx, cancel := context.WithCancel(t.Context())
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		(&Wg{gw: gw, cc: cc}).runFirewallLoop(ctx)
	}()
	require.Eventually(t, func() bool {
		return getValue(metrics.TunnelOperationCheckFirewall, metrics.OutcomeFailure) == 1
	}, 2*firewallCheckPeriod, 100*time.Millisecond)
	cancel()
	<-doneCh
	assert.Equal(t, 1.0, getValue(metrics.TunnelOperationRestoreFirewall, metrics.OutcomeSuccess))
}

func runInTstNetNS(t *testing.T, l netlink.Link, fn func() error) {
	t.Helper()

	openNetNS := func() (int, error) {
		return unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	}

	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		errCh <- func() error {
			mainNSFd, err := openNetNS()
			if err != nil {
				return err
			}
			defer unix.Close(mainNSFd)
			if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
				return err
			}
			nsFd, err := openNetNS()
			if err != nil {
				return err
			}
			defer unix.Close(nsFd)
			if err := unix.Setns(mainNSFd, unix.CLONE_NEWNET); err != nil {
				return err
			}
			if err := netlink.LinkSetNsFd(l, nsFd); err != nil {
				return err
			}
			if err := unix.Setns(nsFd, unix.CLONE_NEWNET); err != nil {
				return err
			}
			return fn()
		}()
	}()

	require.Nil(t, <-errCh)
}

func setTstAddrs(devName string, addrs, routes []string) error {
	l, err := netlink.LinkByName(devName)
	if err != nil {
		return err
	}
	for _, addrStr := range addrs {
		addr, err := netlink.ParseAddr(addrStr)
		if err != nil {
			return err
		}
		addr.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(l, addr); err != nil {
			return err
		}
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return err
	}
	for _, routeStr := range routes {
		_, dst, err := net.ParseCIDR(routeStr)
		if err != nil {
			return err
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: dst}); err != nil {
			return err
		}
	}
	return nil
}

func sendTstPackets(src, dst string, count int) error {
	conn, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(src)}, &net.UDPAddr{IP: net.ParseIP(dst), Port: 9999})
	if err != nil {
		return err
	}
	defer conn.Close()
	for range count {
		if _, err := conn.Write(make([]byte, 100)); err != nil {
			return err
		}
	}
	return nil
}

func TestDevMetrics(t *testing.T) {
	if !isTstRoot(t) {
		return
	}
	gwtests.LockGateway(t)

	const clientDevName = "octelium-wg-tst"
	require.Nil(t, doCleanupDev())
	t.Cleanup(func() {
		doCleanupDev()
		if l, err := netlink.LinkByName(clientDevName); err == nil {
			netlink.LinkDel(l)
		}
	})

	client, err := wgctrl.New()
	require.Nil(t, err)
	t.Cleanup(func() { client.Close() })
	newKey := func() wgtypes.Key {
		key, err := wgtypes.GeneratePrivateKey()
		require.Nil(t, err)
		return key
	}
	parseNets := func(vals ...string) []net.IPNet {
		var ret []net.IPNet
		for _, val := range vals {
			_, ipNet, err := net.ParseCIDR(val)
			require.Nil(t, err)
			ret = append(ret, *ipNet)
		}
		return ret
	}
	addDev := func(name string) {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		require.Nil(t, netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs}))
	}

	lo, err := netlink.LinkByName("lo")
	require.Nil(t, err)
	require.Nil(t, netlink.LinkSetUp(lo))

	gwKey, clientKey, offlineKey := newKey(), newKey(), newKey()
	addDev(devName)
	require.Nil(t, client.ConfigureDevice(devName, wgtypes.Config{
		PrivateKey: &gwKey,
		ListenPort: new(53820),
		Peers: []wgtypes.PeerConfig{
			{PublicKey: clientKey.PublicKey(), AllowedIPs: parseNets("100.65.0.10/32", "fdee::1:0:0:10/128")},
			{PublicKey: offlineKey.PublicKey(), AllowedIPs: parseNets("100.65.0.11/32")},
		},
	}))
	require.Nil(t, setTstAddrs(devName, []string{"100.64.1.1/32", "10.11.12.13/32", "fdee::100:1/128", "fd99::1/128"},
		[]string{"100.65.0.0/16", "fdee::1:0:0:0/80"}))

	gw, cc := newTstFWGW("100.64.1.0/24", "fdee::100:0/112"), newTstFWCC()
	ipt, err := newIPTables()
	require.Nil(t, err)
	ipt.OnDelete(true, true)
	require.Nil(t, ipt.OnAdd(gw, cc, true, true))

	reader := metricstest.New(t)
	ctl := &Wg{client: client, gw: gw, cc: cc}
	ctl.observeMetrics()

	receiveAttr := metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionReceive)
	transmitAttr := metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionTransmit)
	getDrops := func(directionAttr attribute.KeyValue, reason string) float64 {
		return reader.GetValue(metrics.TunnelPacketDrops.Definition,
			tunnelTypeAttr, directionAttr, metrics.AttrReason.String(reason))
	}
	getPeers := func(state string) float64 {
		return reader.GetValue(metrics.TunnelPeerCount.Definition,
			tunnelTypeAttr, metrics.AttrTunnelPeerState.String(state))
	}

	assert.Equal(t, 1.0, reader.GetValue(metrics.TunnelRunning.Definition, tunnelTypeAttr))
	assert.Equal(t, 0.0, getPeers(metrics.TunnelPeerStateActive))
	assert.Equal(t, 2.0, getPeers(metrics.TunnelPeerStateInactive))
	assert.Len(t, reader.ListPoints(metrics.TunnelPeerCount.Definition), 2)
	assert.Len(t, reader.ListPoints(metrics.TunnelIO.Definition, tunnelTypeAttr), 2)
	assert.Zero(t, reader.GetValue(metrics.TunnelIO.Definition))
	assert.Len(t, reader.ListPoints(metrics.TunnelPacketDrops.Definition), 4,
		"the drops of the firewall rules are not known yet")
	assert.Zero(t, reader.GetValue(metrics.TunnelPacketDrops.Definition))

	addDev(clientDevName)
	require.Nil(t, client.ConfigureDevice(clientDevName, wgtypes.Config{
		PrivateKey: &clientKey,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:  gwKey.PublicKey(),
			Endpoint:   &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53820},
			AllowedIPs: parseNets("0.0.0.0/0", "::/0"),
		}},
	}))
	clientLink, err := netlink.LinkByName(clientDevName)
	require.Nil(t, err)

	runInTstNetNS(t, clientLink, func() error {
		if err := setTstAddrs(clientDevName,
			[]string{"100.65.0.10/32", "100.65.0.66/32", "fdee::1:0:0:10/128"},
			[]string{"0.0.0.0/0", "::/0"}); err != nil {
			return err
		}
		for _, itm := range []struct {
			src, dst string
			count    int
		}{
			{src: "100.65.0.10", dst: "100.64.1.1", count: 1},
			{src: "100.65.0.66", dst: "100.64.1.1", count: 7},
			{src: "100.65.0.10", dst: "100.64.1.1", count: 5},
			{src: "100.65.0.10", dst: "10.11.12.13", count: 4},
			{src: "fdee::1:0:0:10", dst: "fd99::1", count: 3},
		} {
			if err := sendTstPackets(itm.src, itm.dst, itm.count); err != nil {
				return err
			}
			time.Sleep(300 * time.Millisecond)
		}
		return nil
	})
	assert.ErrorIs(t, sendTstPackets("100.64.1.1", "100.65.0.12", 1), unix.ENOKEY)

	require.Nil(t, ctl.fwDrops.set(gw))
	assert.Equal(t, 1.0, getPeers(metrics.TunnelPeerStateActive))
	assert.Equal(t, 1.0, getPeers(metrics.TunnelPeerStateInactive))
	assert.Equal(t, 7.0, getDrops(receiveAttr, metrics.TunnelPacketDropReasonInvalidSource))
	assert.Equal(t, 13.0, getDrops(receiveAttr, metrics.TunnelPacketDropReasonInvalidDestination))
	assert.Equal(t, 1.0, getDrops(transmitAttr, metrics.TunnelPacketDropReasonNoRoute))
	assert.Len(t, reader.ListPoints(metrics.TunnelPacketDrops.Definition), 5)

	dev, err := client.Device(devName)
	require.Nil(t, err)
	var received, sent int64
	for _, peer := range dev.Peers {
		received += peer.ReceiveBytes
		sent += peer.TransmitBytes
	}
	assert.NotZero(t, received)
	assert.NotZero(t, sent)
	assert.Equal(t, float64(received), reader.GetValue(metrics.TunnelIO.Definition, tunnelTypeAttr, receiveAttr))
	assert.Equal(t, float64(sent), reader.GetValue(metrics.TunnelIO.Definition, tunnelTypeAttr, transmitAttr))
	assert.GreaterOrEqual(t, reader.GetValue(metrics.TunnelPackets.Definition, tunnelTypeAttr, receiveAttr), 13.0)

	require.Nil(t, removeAllPeers())
	assert.Zero(t, reader.GetValue(metrics.TunnelPeerCount.Definition))
	assert.Equal(t, float64(received), reader.GetValue(metrics.TunnelIO.Definition, tunnelTypeAttr, receiveAttr),
		"the traffic of a removed client must be kept")
}
