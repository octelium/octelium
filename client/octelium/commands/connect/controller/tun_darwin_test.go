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
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func newTestDarwinNativeController(t *testing.T) (*Controller, context.Context) {
	t.Helper()
	if os.Getenv("OCTELIUM_TEST_DARWIN_NATIVE") != "1" {
		t.Skip("Native macOS TUN tests require OCTELIUM_TEST_DARWIN_NATIVE=1")
	}
	require.Zero(t, os.Geteuid(), "native macOS TUN tests must run as root")

	c := newTestPlatformController(t, userv1.ConnectionState_BOTH)
	c.isNetstack = false
	c.isQUIC = false
	c.c.Preferences.DeviceName = "utun"
	c.c.Preferences.KeepAliveSeconds = 1

	wgC, err := wgctrl.New()
	require.NoError(t, err)
	c.wgC = wgC

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { assert.NoError(t, c.doClose()) })

	return c, ctx
}

func startTestDarwinNativeDev(t *testing.T, ctx context.Context, c *Controller) {
	t.Helper()
	require.NoError(t, c.doInitDevTUN(ctx))
	require.True(t, strings.HasPrefix(c.c.Preferences.DeviceName, "utun"))
	require.NotEqual(t, "utun", c.c.Preferences.DeviceName)
	require.NoError(t, c.doSetDevUp())
	require.NoError(t, c.setWGDev())
}

func getTestDarwinNativePeers(t *testing.T, c *Controller) map[string]wgtypes.Peer {
	t.Helper()
	dev, err := c.wgC.Device(c.c.Preferences.DeviceName)
	require.NoError(t, err)
	ret := make(map[string]wgtypes.Peer)
	for _, peer := range dev.Peers {
		ret[peer.PublicKey.String()] = peer
	}
	return ret
}

func waitTestDarwinNativeHandshake(t *testing.T, c *Controller, g *testPresharedKeyTransportGateway) {
	t.Helper()
	require.Eventually(t, func() bool {
		dev, err := c.wgC.Device(c.c.Preferences.DeviceName)
		if err != nil {
			return false
		}
		for _, peer := range dev.Peers {
			if peer.PublicKey.String() == g.gw.Wireguard.PublicKey {
				return !peer.LastHandshakeTime.IsZero() && hasTestHandshake(t, g.dev)
			}
		}
		return false
	}, 15*time.Second, 50*time.Millisecond, "no WireGuard handshake with the Gateway %s", g.gw.Id)
}

func TestDarwinNativePresharedKeyNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		root    bool
		capable bool
	}{
		{name: "protected", root: true, capable: true},
		{name: "legacy-client", capable: true},
		{name: "legacy-gateway", root: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx := newTestDarwinNativeController(t)
			root := utilrand.GetRandomBytesMust(32)
			if tc.root {
				c.c.Connection.WireguardPresharedKeyRoot = root
			}
			remote := newTestPresharedKeyTransportGateway(t, "native-psk", 200, c.wgPrivateKey.PublicKey(), root, userv1.ConnectionState_BOTH)
			remote.configure(t, c.wgPrivateKey.PublicKey(), root, tc.root && tc.capable)
			remote.gw.Wireguard.UsePresharedKey = tc.capable
			c.c.Connection.Gateways = []*userv1.Gateway{pbutils.Clone(remote.gw).(*userv1.Gateway)}

			startTestDarwinNativeDev(t, ctx, c)

			peers := getTestDarwinNativePeers(t, c)
			require.Len(t, peers, 1)
			want := wgtypes.Key{}
			if tc.root && tc.capable {
				want = getTestPresharedKey(t, root, remote.gw.Id)
			}
			assert.Equal(t, want, peers[remote.gw.Wireguard.PublicKey].PresharedKey)

			waitTestDarwinNativeHandshake(t, c, remote)
		})
	}
}

func TestDarwinNativePresharedKeyGatewayUpdate(t *testing.T) {
	c, ctx := newTestDarwinNativeController(t)
	root := utilrand.GetRandomBytesMust(32)
	c.c.Connection.WireguardPresharedKeyRoot = root
	first := newTestPresharedKeyTransportGateway(t, "gateway-one", 200, c.wgPrivateKey.PublicKey(), root, userv1.ConnectionState_BOTH)
	second := newTestPresharedKeyTransportGateway(t, "gateway-two", 201, c.wgPrivateKey.PublicKey(), root, userv1.ConnectionState_BOTH)
	c.c.Connection.Gateways = []*userv1.Gateway{
		pbutils.Clone(first.gw).(*userv1.Gateway),
		pbutils.Clone(second.gw).(*userv1.Gateway),
	}

	startTestDarwinNativeDev(t, ctx, c)

	peers := getTestDarwinNativePeers(t, c)
	require.Len(t, peers, 2)
	assert.Equal(t, getTestPresharedKey(t, root, first.gw.Id), peers[first.gw.Wireguard.PublicKey].PresharedKey)
	assert.Equal(t, getTestPresharedKey(t, root, second.gw.Id), peers[second.gw.Wireguard.PublicKey].PresharedKey)
	assert.NotEqual(t, peers[first.gw.Wireguard.PublicKey].PresharedKey, peers[second.gw.Wireguard.PublicKey].PresharedKey)
	waitTestDarwinNativeHandshake(t, c, first)
	waitTestDarwinNativeHandshake(t, c, second)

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

			peers := getTestDarwinNativePeers(t, c)
			require.Len(t, peers, 2)
			require.NotContains(t, peers, previous)
			want := wgtypes.Key{}
			if tc.use {
				want = getTestPresharedKey(t, root, first.gw.Id)
			}
			assert.Equal(t, want, peers[first.gw.Wireguard.PublicKey].PresharedKey)
			assert.Equal(t, getTestPresharedKey(t, root, second.gw.Id), peers[second.gw.Wireguard.PublicKey].PresharedKey)

			waitTestDarwinNativeHandshake(t, c, first)
		})
	}
}

func TestDarwinNativeCloseKeepsOtherFilesOpen(t *testing.T) {
	for range 5 {
		c, ctx := newTestDarwinNativeController(t)
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()

		startTestDarwinNativeDev(t, ctx, c)
		getTestDarwinNativePeers(t, c)

		cancel()
		time.Sleep(50 * time.Millisecond)

		files := openTestFiles(t)
		assert.NoError(t, c.DeleteDev())
		assert.NoError(t, c.doClose())
		assertTestFilesOpen(t, files)
		assert.NoFileExists(t, "/var/run/wireguard/"+c.c.Preferences.DeviceName+".sock")
	}
}
