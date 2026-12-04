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

package controller

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/client/cliconfigv1"
	"github.com/octelium/octelium/apis/client/daemonv1"
	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/client/common/db"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/octelium/octelium/pkg/utils/wgpsk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func newTestPresharedKeyGateway(t *testing.T, id string, usePresharedKey bool) *userv1.Gateway {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	return &userv1.Gateway{
		Id:        id,
		Addresses: []string{"192.0.2.1"},
		CIDRs:     []string{"100.64.200.0/24"},
		Wireguard: &userv1.Gateway_WireGuard{
			Port:            51820,
			PublicKey:       k.PublicKey().String(),
			UsePresharedKey: usePresharedKey,
		},
	}
}

func getTestPresharedKey(t *testing.T, root []byte, gwID string) wgtypes.Key {
	t.Helper()
	psk, err := wgpsk.DerivePresharedKey(root, gwID)
	require.NoError(t, err)
	ret, err := wgtypes.NewKey(psk)
	require.NoError(t, err)
	return ret
}

func getTestPeerPresharedKeys(t *testing.T, uapi string) map[string]wgtypes.Key {
	t.Helper()
	ret := make(map[string]wgtypes.Key)
	for _, peer := range fromUAPI(uapi).Peers {
		if peer.PresharedKey == nil {
			ret[peer.PublicKey.String()] = wgtypes.Key{}
		} else {
			ret[peer.PublicKey.String()] = *peer.PresharedKey
		}
	}
	return ret
}

func TestGetGatewayPresharedKey(t *testing.T) {
	root := utilrand.GetRandomBytesMust(32)
	id := "a7k2m9qx"

	c := newTestGatewayCtl(nil)

	for _, gw := range []*userv1.Gateway{
		nil,
		{},
		newTestPresharedKeyGateway(t, id, false),
		newTestPresharedKeyGateway(t, id, true),
		newTestPresharedKeyGateway(t, "", true),
	} {
		psk, err := c.getGatewayPresharedKey(gw)
		require.NoError(t, err)
		assert.Equal(t, wgtypes.Key{}, psk)
	}

	c.c.Connection.WireguardPresharedKeyRoot = root

	for _, gw := range []*userv1.Gateway{
		nil,
		{},
		newTestPresharedKeyGateway(t, id, false),
		newTestPresharedKeyGateway(t, "", false),
	} {
		psk, err := c.getGatewayPresharedKey(gw)
		require.NoError(t, err)
		assert.Equal(t, wgtypes.Key{}, psk)
	}

	psk, err := c.getGatewayPresharedKey(newTestPresharedKeyGateway(t, id, true))
	require.NoError(t, err)
	assert.Equal(t, getTestPresharedKey(t, root, id), psk)

	other, err := c.getGatewayPresharedKey(newTestPresharedKeyGateway(t, "b4n8p1zt", true))
	require.NoError(t, err)
	assert.NotEqual(t, psk, other)

	_, err = c.getGatewayPresharedKey(newTestPresharedKeyGateway(t, "", true))
	assert.Error(t, err)

	c.c.Connection.WireguardPresharedKeyRoot = []byte{1, 2, 3}
	_, err = c.getGatewayPresharedKey(newTestPresharedKeyGateway(t, id, true))
	assert.Error(t, err)
}

func TestToUAPIPresharedKey(t *testing.T) {
	root := utilrand.GetRandomBytesMust(32)
	pskGW := newTestPresharedKeyGateway(t, "a7k2m9qx", true)
	plainGW := newTestPresharedKeyGateway(t, "b4n8p1zt", false)
	plainGW.Addresses = []string{"192.0.2.2"}

	c := newTestGatewayCtl([]*userv1.Gateway{pskGW, plainGW})

	uapi, err := c.toUAPI()
	require.NoError(t, err)
	assert.NotContains(t, uapi, "preshared_key=")

	c.c.Connection.WireguardPresharedKeyRoot = root

	uapi, err = c.toUAPI()
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(uapi, "preshared_key="))

	expected := getTestPresharedKey(t, root, pskGW.Id)
	assert.Contains(t, uapi, fmt.Sprintf("public_key=%s\npreshared_key=%s\n",
		wgKeyB64ToHex(pskGW.Wireguard.PublicKey), hex.EncodeToString(expected[:])))

	keys := getTestPeerPresharedKeys(t, uapi)
	assert.Equal(t, expected, keys[pskGW.Wireguard.PublicKey])
	assert.Equal(t, wgtypes.Key{}, keys[plainGW.Wireguard.PublicKey])
}

func newTestPresharedKeyNetstackController(t *testing.T, root []byte, gws ...*userv1.Gateway) *Controller {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("This test needs the Linux WireGuard netstack configuration")
	}
	return newTestPresharedKeyNetstackControllerWithConfig(t, genConnectionConfig(t, "example.com"), root, gws...)
}

func newTestPresharedKeyNetstackControllerWithConfig(t *testing.T,
	connCfg *cliconfigv1.Connection, root []byte, gws ...*userv1.Gateway) *Controller {
	t.Helper()
	connCfg.Connection.Dns.Servers = nil
	connCfg.Connection.Gateways = gws
	connCfg.Connection.WireguardPresharedKeyRoot = root
	connCfg.Preferences.IgnoreDNS = true
	connCfg.Preferences.UserHome = t.TempDir()
	c, err := NewController(connCfg)
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	require.NoError(t, c.Start(t.Context()))
	require.True(t, c.isNetstack)
	return c
}

func getTestControllerPresharedKeys(t *testing.T, c *Controller) map[string]wgtypes.Key {
	t.Helper()
	uapi, err := c.dev.IpcGet()
	require.NoError(t, err)
	return getTestPeerPresharedKeys(t, uapi)
}

func TestControllerNetstackPresharedKey(t *testing.T) {
	root := utilrand.GetRandomBytesMust(32)
	pskGW := newTestPresharedKeyGateway(t, "a7k2m9qx", true)

	c := newTestPresharedKeyNetstackController(t, root, pskGW)
	keys := getTestControllerPresharedKeys(t, c)
	require.Len(t, keys, 1)
	assert.Equal(t, getTestPresharedKey(t, root, pskGW.Id), keys[pskGW.Wireguard.PublicKey])

	plainGW := newTestPresharedKeyGateway(t, "b4n8p1zt", false)
	plainGW.Addresses = []string{"192.0.2.2"}
	plainGW.CIDRs = []string{"100.64.201.0/24"}
	require.NoError(t, c.AddGateway(t.Context(), plainGW))
	keys = getTestControllerPresharedKeys(t, c)
	require.Len(t, keys, 2)
	assert.Equal(t, getTestPresharedKey(t, root, pskGW.Id), keys[pskGW.Wireguard.PublicKey])
	assert.Equal(t, wgtypes.Key{}, keys[plainGW.Wireguard.PublicKey])

	{
		k, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		updated := pbutils.Clone(pskGW).(*userv1.Gateway)
		updated.Wireguard.PublicKey = k.PublicKey().String()
		updated.Wireguard.UsePresharedKey = false
		require.NoError(t, c.UpdateGateway(t.Context(), updated))
		keys = getTestControllerPresharedKeys(t, c)
		require.Len(t, keys, 2)
		assert.Equal(t, wgtypes.Key{}, keys[updated.Wireguard.PublicKey])
		pskGW = updated
	}

	{
		k, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		updated := pbutils.Clone(plainGW).(*userv1.Gateway)
		updated.Wireguard.PublicKey = k.PublicKey().String()
		updated.Wireguard.UsePresharedKey = true
		require.NoError(t, c.UpdateGateway(t.Context(), updated))
		keys = getTestControllerPresharedKeys(t, c)
		require.Len(t, keys, 2)
		assert.Equal(t, getTestPresharedKey(t, root, updated.Id), keys[updated.Wireguard.PublicKey])
		assert.Equal(t, wgtypes.Key{}, keys[pskGW.Wireguard.PublicKey])
		plainGW = updated
	}

	{
		newRoot := utilrand.GetRandomBytesMust(32)
		state := pbutils.Clone(c.c.Connection).(*userv1.ConnectionState)
		state.WireguardPresharedKeyRoot = newRoot
		require.NoError(t, c.SetConnectionState(state))
		keys = getTestControllerPresharedKeys(t, c)
		require.Len(t, keys, 2)
		assert.Equal(t, getTestPresharedKey(t, newRoot, plainGW.Id), keys[plainGW.Wireguard.PublicKey])
		assert.Equal(t, wgtypes.Key{}, keys[pskGW.Wireguard.PublicKey])

		state = pbutils.Clone(c.c.Connection).(*userv1.ConnectionState)
		state.WireguardPresharedKeyRoot = nil
		require.NoError(t, c.SetConnectionState(state))
		keys = getTestControllerPresharedKeys(t, c)
		require.Len(t, keys, 2)
		assert.Equal(t, wgtypes.Key{}, keys[plainGW.Wireguard.PublicKey])
		assert.Equal(t, wgtypes.Key{}, keys[pskGW.Wireguard.PublicKey])
	}
}

func newTestPresharedKeyPeerDevice(t *testing.T, privateKey wgtypes.Key, peerPublicKey wgtypes.Key, psk *wgtypes.Key) (*device.Device, int) {
	t.Helper()
	tunDev, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("100.64.200.1")}, nil, 1280)
	require.NoError(t, err)
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)

	var cfg strings.Builder
	fmt.Fprintf(&cfg, "private_key=%s\nlisten_port=0\n", hex.EncodeToString(privateKey[:]))
	fmt.Fprintf(&cfg, "public_key=%s\n", hex.EncodeToString(peerPublicKey[:]))
	if psk != nil {
		fmt.Fprintf(&cfg, "preshared_key=%s\n", hex.EncodeToString(psk[:]))
	}
	cfg.WriteString("allowed_ip=100.64.1.2/32\n")
	require.NoError(t, dev.IpcSet(cfg.String()))
	require.NoError(t, dev.Up())

	uapi, err := dev.IpcGet()
	require.NoError(t, err)
	for line := range strings.SplitSeq(uapi, "\n") {
		if val, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, err := strconv.Atoi(val)
			require.NoError(t, err)
			return dev, port
		}
	}

	t.Fatal("Could not find the listen port of the peer device")
	return nil, 0
}

func hasTestHandshake(t *testing.T, dev *device.Device) bool {
	t.Helper()
	uapi, err := dev.IpcGet()
	require.NoError(t, err)
	for line := range strings.SplitSeq(uapi, "\n") {
		if val, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok && val != "0" {
			return true
		}
	}
	return false
}

func TestControllerNetstackPresharedKeyHandshake(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("This test needs the Linux WireGuard netstack configuration")
	}

	id := "a7k2m9qx"

	for _, tc := range []struct {
		name            string
		hasRoot         bool
		usePresharedKey bool
		peerHasPSK      bool
		expected        bool
	}{
		{name: "psk", hasRoot: true, usePresharedKey: true, peerHasPSK: true, expected: true},
		{name: "gateway-without-psk", hasRoot: true, usePresharedKey: false, peerHasPSK: false, expected: true},
		{name: "client-without-root", hasRoot: false, usePresharedKey: true, peerHasPSK: false, expected: true},
		{name: "legacy", hasRoot: false, usePresharedKey: false, peerHasPSK: false, expected: true},
		{name: "mismatch", hasRoot: true, usePresharedKey: true, peerHasPSK: false, expected: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := utilrand.GetRandomBytesMust(32)
			gwKey, err := wgtypes.GeneratePrivateKey()
			require.NoError(t, err)

			connCfg := genConnectionConfig(t, "example.com")
			clientKey, err := wgtypes.NewKey(connCfg.Connection.X25519Key)
			require.NoError(t, err)

			var psk *wgtypes.Key
			if tc.peerHasPSK {
				psk = new(getTestPresharedKey(t, root, id))
			}
			peerDev, port := newTestPresharedKeyPeerDevice(t, gwKey, clientKey.PublicKey(), psk)

			gw := &userv1.Gateway{
				Id:        id,
				Addresses: []string{"127.0.0.1"},
				CIDRs:     []string{"100.64.200.0/24"},
				Wireguard: &userv1.Gateway_WireGuard{
					Port:            int32(port),
					PublicKey:       gwKey.PublicKey().String(),
					UsePresharedKey: tc.usePresharedKey,
				},
			}

			c := newTestPresharedKeyNetstackControllerWithConfig(t, connCfg, func() []byte {
				if tc.hasRoot {
					return root
				}
				return nil
			}(), gw)
			assert.Equal(t, clientKey, c.wgPrivateKey)

			if tc.expected {
				assert.Eventually(t, func() bool {
					return hasTestHandshake(t, peerDev) && hasTestHandshake(t, c.dev)
				}, 10*time.Second, 50*time.Millisecond)
			} else {
				assert.Never(t, func() bool {
					return hasTestHandshake(t, peerDev) || hasTestHandshake(t, c.dev)
				}, 3*time.Second, 100*time.Millisecond)
			}
		})
	}
}

type testPresharedKeyTransportGateway struct {
	gw   *userv1.Gateway
	dev  *device.Device
	net  *netstack.Net
	urls []string
}

func (g *testPresharedKeyTransportGateway) configure(t *testing.T, client wgtypes.Key, root []byte, enabled bool) {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	g.gw.Wireguard.PublicKey = key.PublicKey().String()
	g.gw.Wireguard.UsePresharedKey = enabled
	var cfg strings.Builder
	fmt.Fprintf(&cfg, "private_key=%s\nreplace_peers=true\npublic_key=%s\n",
		hex.EncodeToString(key[:]), hex.EncodeToString(client[:]))
	if enabled {
		psk := getTestPresharedKey(t, root, g.gw.Id)
		fmt.Fprintf(&cfg, "preshared_key=%s\n", hex.EncodeToString(psk[:]))
	}
	cfg.WriteString("allowed_ip=100.64.0.2/32\nallowed_ip=fd00::2/128\n")
	require.NoError(t, g.dev.IpcSet(cfg.String()))
}

func newTestPresharedKeyTransportGateway(t *testing.T, id string, subnet int,
	client wgtypes.Key, root []byte, mode userv1.ConnectionState_L3Mode) *testPresharedKeyTransportGateway {
	t.Helper()
	v4 := netip.MustParseAddr(fmt.Sprintf("100.64.%d.1", subnet))
	v6 := netip.MustParseAddr(fmt.Sprintf("fd00:%d::1", subnet))
	var addrs []netip.Addr
	if mode != userv1.ConnectionState_V6 {
		addrs = append(addrs, v4)
	}
	if mode != userv1.ConnectionState_V4 {
		addrs = append(addrs, v6)
	}
	tun, tnet, err := netstack.CreateNetTUN(addrs, nil, 1280)
	require.NoError(t, err)
	dev := device.NewDevice(tun, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	g := &testPresharedKeyTransportGateway{
		gw: &userv1.Gateway{
			Id:        id,
			Addresses: []string{"127.0.0.1"},
			CIDRs:     []string{fmt.Sprintf("100.64.%d.0/24", subnet), fmt.Sprintf("fd00:%d::/64", subnet)},
			Wireguard: &userv1.Gateway_WireGuard{},
		},
		dev: dev,
		net: tnet,
	}
	g.configure(t, client, root, true)
	require.NoError(t, dev.Up())
	uapi, err := dev.IpcGet()
	require.NoError(t, err)
	for line := range strings.SplitSeq(uapi, "\n") {
		if raw, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, err := strconv.Atoi(raw)
			require.NoError(t, err)
			g.gw.Wireguard.Port = int32(port)
		}
	}
	require.Positive(t, g.gw.Wireguard.Port)
	for _, addr := range addrs {
		lis, err := tnet.ListenTCP(&net.TCPAddr{IP: addr.AsSlice(), Port: 8080})
		require.NoError(t, err)
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Gateway-ID", id)
			io.Copy(w, r.Body)
		})}
		go server.Serve(lis)
		t.Cleanup(func() { assert.NoError(t, server.Close()) })
		g.urls = append(g.urls, "http://"+net.JoinHostPort(addr.String(), "8080"))
	}
	return g
}

func TestPresharedKeyTransportGatewayLifecycle(t *testing.T) {
	for _, mode := range testControllerIPModes {
		t.Run(mode.name, func(t *testing.T) {
			c := newTestPlatformController(t, mode.mode)
			c.isQUIC = false
			c.c.Preferences.ConnectionType = cliconfigv1.Connection_Preferences_CONNECTION_TYPE_WG
			c.c.Preferences.Mtu = 1280
			root := utilrand.GetRandomBytesMust(32)
			c.c.Connection.WireguardPresharedKeyRoot = root
			first := newTestPresharedKeyTransportGateway(t, "gateway-one", 200, c.wgPrivateKey.PublicKey(), root, mode.mode)
			second := newTestPresharedKeyTransportGateway(t, "gateway-two", 201, c.wgPrivateKey.PublicKey(), root, mode.mode)
			c.c.Connection.Gateways = []*userv1.Gateway{
				pbutils.Clone(first.gw).(*userv1.Gateway),
				pbutils.Clone(second.gw).(*userv1.Gateway),
			}
			require.NoError(t, c.doInitDevNetstack(t.Context()))
			t.Cleanup(func() { assert.NoError(t, c.Close()) })
			transport := &http.Transport{DialContext: c.GetNetstackNet().DialContext, DisableKeepAlives: true}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
			payload := bytes.Repeat([]byte("wireguard-psk\x00\xff\x01"), 4096)
			checkTraffic := func(t *testing.T) {
				t.Helper()
				for _, g := range []*testPresharedKeyTransportGateway{first, second} {
					for _, url := range g.urls {
						req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, bytes.NewReader(payload))
						require.NoError(t, err)
						resp, err := client.Do(req)
						require.NoError(t, err, "%s", url)
						body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(payload)+1)))
						require.NoError(t, resp.Body.Close())
						require.NoError(t, err)
						require.Equal(t, http.StatusOK, resp.StatusCode)
						require.Equal(t, g.gw.Id, resp.Header.Get("X-Gateway-ID"))
						require.True(t, bytes.Equal(payload, body), "the encrypted request/response payload changed")
					}
				}
			}
			t.Run("protected-gateways", checkTraffic)
			for _, tc := range []struct {
				name string
				use  bool
			}{
				{name: "gateway-rollback"},
				{name: "gateway-upgrade", use: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					previous := first.gw.Wireguard.PublicKey
					first.configure(t, c.wgPrivateKey.PublicKey(), root, tc.use)
					require.NotEqual(t, previous, first.gw.Wireguard.PublicKey)
					require.NoError(t, c.UpdateGateway(t.Context(), pbutils.Clone(first.gw).(*userv1.Gateway)))
					keys := getTestControllerPresharedKeys(t, c)
					require.Len(t, keys, 2)
					require.NotContains(t, keys, previous)
					if tc.use {
						assert.Equal(t, getTestPresharedKey(t, root, first.gw.Id), keys[first.gw.Wireguard.PublicKey])
					} else {
						assert.Equal(t, wgtypes.Key{}, keys[first.gw.Wireguard.PublicKey])
					}
					assert.Equal(t, getTestPresharedKey(t, root, second.gw.Id), keys[second.gw.Wireguard.PublicKey])
					checkTraffic(t)
				})
			}
		})
	}
}

func TestControllerPresharedKeyIsNotPersisted(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("This test needs the Linux WireGuard netstack configuration")
	}
	for _, encrypted := range []bool{false, true} {
		name := "plain-database"
		if encrypted {
			name = "encrypted-database"
		}
		t.Run(name, func(t *testing.T) {
			opts := &db.Opts{Path: t.TempDir()}
			if encrypted {
				opts.EncryptionKey = utilrand.GetRandomBytesMust(32)
			}
			dbC, err := db.OpenWithOpts(opts)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, dbC.Close()) })
			require.NoError(t, dbC.SetSessionToken("example.com", &authv1.SessionToken{
				AccessToken: "test-access-token", RefreshToken: "test-refresh-token",
			}))
			require.NoError(t, dbC.SetDomainSettings("example.com", &daemonv1.DomainSettings{
				Domain: "example.com", AutoConnect: true,
			}))
			endpoint, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, endpoint.Close()) })
			cfg := genConnectionConfig(t, "example.com")
			cfg.Connection.WireguardPresharedKeyRoot = utilrand.GetRandomBytesMust(32)
			cfg.Connection.Dns.Servers = nil
			cfg.Preferences.IgnoreDNS = true
			cfg.Preferences.UserHome = t.TempDir()
			gw := newTestPresharedKeyGateway(t, "gateway-one", true)
			gw.Addresses = []string{"127.0.0.1"}
			gw.Wireguard.Port = int32(endpoint.LocalAddr().(*net.UDPAddr).Port)
			cfg.Connection.Gateways = []*userv1.Gateway{gw}
			c, err := NewControllerWithDB(cfg, dbC)
			require.NoError(t, err)
			c.cleanupStore = &cleanupStore{dbC: dbC}
			t.Cleanup(func() { assert.NoError(t, c.Close()) })
			require.NoError(t, c.Start(t.Context()))
			root := cfg.Connection.WireguardPresharedKeyRoot
			psk := getTestPresharedKey(t, root, gw.Id)
			require.Equal(t, psk, getTestControllerPresharedKeys(t, c)[gw.Wireguard.PublicKey])
			require.Equal(t, root, c.GetConnectionConfig().Connection.WireguardPresharedKeyRoot)
			check := func(t *testing.T) {
				t.Helper()
				raw, err := os.ReadFile(dbC.Path())
				require.NoError(t, err)
				stored, err := dbC.Get("example.com")
				require.NoError(t, err)
				require.Equal(t, "test-refresh-token", stored.SessionToken.RefreshToken)
				require.True(t, stored.Settings.AutoConnect)
				decoded, err := pbutils.Marshal(stored)
				require.NoError(t, err)
				for _, secret := range [][]byte{root, psk[:], cfg.Connection.X25519Key} {
					for _, encoded := range [][]byte{
						secret, []byte(hex.EncodeToString(secret)), []byte(base64.StdEncoding.EncodeToString(secret)),
					} {
						assert.False(t, bytes.Contains(raw, encoded), "the database contains connection key material")
						assert.False(t, bytes.Contains(decoded, encoded), "the decoded state contains connection key material")
					}
				}
			}
			check(t)
			cleanup, err := dbC.GetConnectionCleanup("example.com")
			require.NoError(t, err)
			require.NotNil(t, cleanup)
			assert.Empty(t, cleanup.OpaqueData)
			require.NoError(t, c.Close())
			check(t)
			reopened, err := db.OpenWithOpts(opts)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, reopened.Close()) })
			stored, err := reopened.Get("example.com")
			require.NoError(t, err)
			assert.Nil(t, stored.ConnectionCleanup)
			assert.Equal(t, "test-refresh-token", stored.SessionToken.RefreshToken)
		})
	}
}
