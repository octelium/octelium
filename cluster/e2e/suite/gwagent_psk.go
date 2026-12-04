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
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/cluster/e2e/harness"
	"github.com/octelium/octelium/cluster/e2e/scenario"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/octelium/octelium/pkg/utils/wgpsk"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pskEnv = "OCTELIUM_WG_PSK=true"

	pskRejectWindow = 15 * time.Second
	pskGetTimeout   = 3 * time.Second
)

type pskClient struct {
	name     string
	request  bool
	override func(gw *userv1.Gateway) []byte
	vc       *harness.VClient
	dp       *harness.DataPlane
}

type pskCheck func(gw *corev1.Gateway, psk string) error

func pskAbsent(gw *corev1.Gateway, psk string) error {
	if psk != "" {
		return errors.Errorf("the Gateway %s set a preshared key for a client that did not request one",
			gw.Metadata.Name)
	}
	return nil
}

func pskPresent(gw *corev1.Gateway, psk string) error {
	if psk == "" {
		return errors.Errorf("the Gateway %s has no preshared key for the Session peer", gw.Metadata.Name)
	}
	return nil
}

func pskDerived(root []byte) pskCheck {
	return func(gw *corev1.Gateway, psk string) error {
		want, err := wgpsk.DerivePresharedKey(root, gw.Status.Id)
		if err != nil {
			return err
		}
		if psk != base64.StdEncoding.EncodeToString(want) {
			return errors.Errorf("the preshared key of the Gateway %s differs from the one the client derives",
				gw.Metadata.Name)
		}
		return nil
	}
}

func pskTarget(t *testing.T, h *harness.H) (*corev1.Service, string) {
	t.Helper()

	svc := h.NewPublicService(t, "default")

	svc.Spec.Authorization = &corev1.Service_Spec_Authorization{
		InlinePolicies: harness.InlineAllowAny("allow-psk"),
	}
	svc = h.UpdateService(t, svc)

	h.MustWaitService(t, svc.Metadata.Name)

	var url string
	h.Eventually(t, "the Service to publish an IPv4 address", harness.DecisionBudget,
		func(ctx context.Context) error {
			cur, err := h.CoreC().GetService(ctx, &metav1.GetOptions{Uid: svc.Metadata.Uid})
			if err != nil {
				return err
			}
			if cur.GetStatus().GetPort() == 0 {
				return errors.Errorf("the Service has no port yet")
			}
			for _, addr := range cur.Status.Addresses {
				if ip := addr.GetDualStackIP().GetIpv4(); ip != "" {
					url = fmt.Sprintf("http://%s/",
						net.JoinHostPort(ip, strconv.Itoa(int(cur.Status.Port))))
					return nil
				}
			}
			return errors.Errorf("the Service has no IPv4 address yet")
		})

	return svc, url
}

func pskGatewayPeer(ctx context.Context, h *harness.H, gw *corev1.Gateway, pub []byte) (*harness.WGPeer, error) {
	peers, err := h.GatewayWGPeers(ctx, gw)
	if err != nil {
		return nil, err
	}

	key := base64.StdEncoding.EncodeToString(pub)
	for _, peer := range peers {
		if peer.PublicKey == key {
			return peer, nil
		}
	}

	return nil, errors.Errorf("the Gateway %s has no peer for the Session", gw.Metadata.Name)
}

func waitGatewayPSK(t *testing.T, h *harness.H, gws []*corev1.Gateway, pub []byte, check pskCheck) {
	t.Helper()

	h.Eventually(t, "the Gateways to configure the preshared key of the Session peer", harness.ConnectBudget,
		func(ctx context.Context) error {
			for _, gw := range gws {
				peer, err := pskGatewayPeer(ctx, h, gw, pub)
				if err != nil {
					return err
				}
				if err := check(gw, peer.PresharedKey); err != nil {
					return err
				}
			}
			return nil
		})
}

func pskConnect(t *testing.T, h *harness.H, pool *harness.VConnPool, sess *harness.FleetSession,
	tunnel userv1.ConnectRequest_Initialize_ConnectionType, request bool) *harness.VClient {
	t.Helper()

	c := harness.NewVClient(sess, pool, harness.VClientOpts{
		Tunnel:       tunnel,
		L3Mode:       userv1.ConnectRequest_Initialize_V4,
		PresharedKey: request,
	})

	ctx, cancel := context.WithTimeout(t.Context(), 2*harness.VClientInitBudget)
	defer cancel()

	_, err := connectWithRetry(ctx, c, 5)
	require.NoError(t, err)
	t.Cleanup(func() { c.Disconnect(context.Background()) })

	return c
}

func assertPSKState(t *testing.T, h *harness.H, c *harness.VClient, want bool) {
	t.Helper()

	state := c.State()
	require.NotNil(t, state)

	if want {
		assert.Len(t, state.WireguardPresharedKeyRoot, wgpsk.RootSize)
	} else {
		assert.Empty(t, state.WireguardPresharedKeyRoot)
	}

	for _, gw := range state.Gateways {
		assert.True(t, gw.GetWireguard().GetUsePresharedKey(),
			"the Gateway %s is not advertised to the client as preshared key capable", gw.Id)
	}

	sess, err := h.CoreC().GetSession(t.Context(), &metav1.GetOptions{Uid: c.Session.UID})
	require.NoError(t, err)
	require.NotNil(t, sess.Status.Connection, "the Session %s is not connected", c.Session.UID)
	assert.Equal(t, want, sess.Status.Connection.WireguardPresharedKey)
}

func pskGet(ctx context.Context, dp *harness.DataPlane, url string) error {
	code, _, err := dp.Get(ctx, url, pskGetTimeout)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return errUnexpectedStatus(code, http.StatusOK)
	}
	return nil
}

func pskRejected(ctx context.Context, dp *harness.DataPlane, url string) error {
	if code, _, err := dp.Get(ctx, url, pskGetTimeout); err == nil {
		return errors.Errorf("GET %s got the status %d over the tunnel", url, code)
	}

	stats, err := dp.Stats()
	if err != nil {
		return err
	}
	for id, s := range stats {
		if !s.LastHandshake.IsZero() {
			return errors.Errorf("the client completed a handshake with the Gateway %s", id)
		}
	}
	return nil
}

func testGatewayPresharedKey(t *testing.T, h *harness.H) {
	gws := h.Gateways(t)
	require.NotEmpty(t, gws)

	for _, gw := range gws {
		require.NotNil(t, gw.Status.Wireguard)
		require.Equal(t, gw.Status.Wireguard.PublicKey, gw.Status.Wireguard.PresharedKeyPublicKey,
			"the Gateway %s does not support preshared keys for its current WireGuard key", gw.Metadata.Name)
	}

	inspect := h.CanInspectWireGuard(t.Context()) == nil
	if !inspect {
		t.Log("wireguard-tools are not usable on this host, the Gateway peers are not inspected")
	}

	svc, url := pskTarget(t, h)

	population := []*pskClient{
		{name: "PresharedKey", request: true},
		{name: "WithoutPresharedKey"},
		{name: "SecondPresharedKey", request: true},
		{name: "SecondWithoutPresharedKey"},
	}

	rejected := []*pskClient{
		{
			name:     "MissingPresharedKey",
			request:  true,
			override: func(*userv1.Gateway) []byte { return nil },
		},
		{
			name:     "WrongPresharedKey",
			request:  true,
			override: func(*userv1.Gateway) []byte { return utilrand.GetRandomBytesMust(wgpsk.KeySize) },
		},
		{
			name:     "UnexpectedPresharedKey",
			override: func(*userv1.Gateway) []byte { return utilrand.GetRandomBytesMust(wgpsk.KeySize) },
		},
	}

	fleet, err := h.NewFleet(t.Context(), harness.FleetOpts{
		Sessions: len(population) + len(rejected) + 1,
		Users:    1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { fleet.Close(context.Background()) })

	dialer, err := h.IngressDialer(h.APIServerName())
	require.NoError(t, err)
	pool := harness.NewVConnPool(dialer, 1)
	t.Cleanup(pool.Close)

	for i, c := range population {
		c.vc = pskConnect(t, h, pool, fleet.Sessions[i], userv1.ConnectRequest_Initialize_WIREGUARD, c.request)

		c.dp, err = c.vc.DataPlane(harness.DataPlaneOpts{})
		require.NoError(t, err)
		t.Cleanup(c.dp.Close)
	}

	checkPopulation := func(t *testing.T) {
		t.Helper()

		for _, c := range population {
			h.Eventually(t, fmt.Sprintf("the %s client to reach the Service", c.name), harness.ConnectBudget,
				func(ctx context.Context) error {
					return pskGet(ctx, c.dp, url)
				})
		}
	}

	t.Run("Clients", func(t *testing.T) {
		for _, c := range population {
			t.Run(c.name, func(t *testing.T) {
				assertPSKState(t, h, c.vc, c.request)

				h.Eventually(t, "the client to reach the Service", harness.ConnectBudget,
					func(ctx context.Context) error {
						return pskGet(ctx, c.dp, url)
					})

				if !inspect {
					return
				}

				pub, err := c.vc.X25519PublicKey()
				require.NoError(t, err)

				check := pskAbsent
				if c.request {
					check = pskDerived(c.vc.State().WireguardPresharedKeyRoot)
				}
				waitGatewayPSK(t, h, gws, pub, check)
			})
		}

		assert.NotEqual(t, population[0].vc.State().WireguardPresharedKeyRoot,
			population[2].vc.State().WireguardPresharedKeyRoot,
			"two Sessions must not share the same preshared key root")

		checkPopulation(t)
	})

	t.Run("Connect", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mode string
			env  []string
			want bool
			caps []scenario.Capability
		}{
			{
				name: "PresharedKey",
				env:  []string{pskEnv},
				want: true,
			},
			{
				name: "WithoutPresharedKey",
			},
			{
				name: "QUICv0",
				mode: "quicv0",
				env:  []string{pskEnv},
				caps: []scenario.Capability{capQUICv0},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h.Require(t, tc.caps...)

				conn := h.Connect(t, harness.ConnectOpts{
					TunnelMode: tc.mode,
					Publish:    map[string]int{svc.Metadata.Name: h.Port()},
					Env:        tc.env,
				})

				h.WaitGetStatus(t, h.HTTP(), conn.URL(svc.Metadata.Name), http.StatusOK)

				sess := h.GetSession(t, h.Status(t).Session.Metadata.Name)
				require.NotNil(t, sess.Status.Connection)
				assert.Equal(t, tc.want, sess.Status.Connection.WireguardPresharedKey)

				if inspect && tc.mode == "" {
					check := pskAbsent
					if tc.want {
						check = pskPresent
					}
					waitGatewayPSK(t, h, gws, sess.Status.Connection.X25519PublicKey, check)
				}

				checkPopulation(t)
			})
		}
	})

	t.Run("Kernel", func(t *testing.T) {
		h.Require(t, capRootTUN)
		requireKernelWireGuard(t, h)
		if !inspect {
			t.Skip("wireguard-tools are not usable on this host")
		}

		h.Connect(t, harness.ConnectOpts{
			Root: true,
			Args: []string{"--no-dns", "--implementation kernel"},
			Env:  []string{pskEnv},
		})

		dev, err := h.TunDevice(t)
		require.Nil(t, err, "could not determine the tunnel device")

		sess := h.GetSession(t, h.Status(t).Session.Metadata.Name)
		require.NotNil(t, sess.Status.Connection)
		require.True(t, sess.Status.Connection.WireguardPresharedKey)

		h.Eventually(t, "the kernel WireGuard device to handshake with every Gateway using its preshared key",
			harness.ConnectBudget, func(ctx context.Context) error {
				peers, err := h.DeviceWGPeers(ctx, dev)
				if err != nil {
					return err
				}

				for _, gw := range gws {
					idx := slices.IndexFunc(peers, func(p *harness.WGPeer) bool {
						return p.PublicKey == gw.Status.Wireguard.PublicKey
					})
					if idx < 0 {
						return errors.Errorf("the %s device has no peer for the Gateway %s", dev, gw.Metadata.Name)
					}

					remote, err := pskGatewayPeer(ctx, h, gw, sess.Status.Connection.X25519PublicKey)
					if err != nil {
						return err
					}

					switch local := peers[idx]; {
					case local.PresharedKey == "":
						return errors.Errorf("the %s device has no preshared key for the Gateway %s",
							dev, gw.Metadata.Name)
					case local.PresharedKey != remote.PresharedKey:
						return errors.Errorf("the %s device and the Gateway %s use different preshared keys",
							dev, gw.Metadata.Name)
					case local.LatestHandshake.IsZero():
						return errors.Errorf("the %s device has no handshake with the Gateway %s yet",
							dev, gw.Metadata.Name)
					}
				}
				return nil
			})

		checkPopulation(t)
	})

	t.Run("Rejection", func(t *testing.T) {
		for i, c := range rejected {
			c.vc = pskConnect(t, h, pool, fleet.Sessions[len(population)+i],
				userv1.ConnectRequest_Initialize_WIREGUARD, c.request)
			assertPSKState(t, h, c.vc, c.request)

			if inspect {
				pub, err := c.vc.X25519PublicKey()
				require.NoError(t, err)

				check := pskAbsent
				if c.request {
					check = pskDerived(c.vc.State().WireguardPresharedKeyRoot)
				}
				waitGatewayPSK(t, h, gws, pub, check)
			}

			c.dp, err = c.vc.DataPlane(harness.DataPlaneOpts{PresharedKeyOverride: c.override})
			require.NoError(t, err)
			t.Cleanup(c.dp.Close)
		}

		h.Consistently(t, "the Gateways to reject the clients whose preshared key differs from theirs",
			pskRejectWindow, func(ctx context.Context) error {
				for _, c := range rejected {
					if err := pskRejected(ctx, c.dp, url); err != nil {
						return errors.Errorf("%s: %+v", c.name, err)
					}
				}
				return nil
			})

		for _, c := range rejected {
			c.dp.Close()

			if inspect {
				pub, err := c.vc.X25519PublicKey()
				require.NoError(t, err)

				for _, gw := range gws {
					peer, err := pskGatewayPeer(t.Context(), h, gw, pub)
					require.NoError(t, err)
					assert.True(t, peer.LatestHandshake.IsZero(),
						"the Gateway %s completed a handshake with the %s client", gw.Metadata.Name, c.name)
				}
			}

			dp, err := c.vc.DataPlane(harness.DataPlaneOpts{})
			require.NoError(t, err)
			t.Cleanup(dp.Close)

			h.Eventually(t, fmt.Sprintf("the %s Session to reach the Service with its expected key", c.name),
				harness.ConnectBudget, func(ctx context.Context) error {
					return pskGet(ctx, dp, url)
				})
		}

		checkPopulation(t)
	})

	t.Run("QUICv0", func(t *testing.T) {
		h.Require(t, capQUICv0)

		c := pskConnect(t, h, pool, fleet.Sessions[len(population)+len(rejected)],
			userv1.ConnectRequest_Initialize_QUICV0, true)
		assertPSKState(t, h, c, false)
	})

	t.Run("ClientsAfterChanges", checkPopulation)
}

func waitRetiredPresharedKeyPeers(t *testing.T, h *harness.H, gws []*corev1.Gateway, keys []string) {
	t.Helper()
	h.Eventually(t, "the Gateways to remove retired Connection peers", harness.ConnectBudget,
		func(ctx context.Context) error {
			for _, gw := range gws {
				peers, err := h.GatewayWGPeers(ctx, gw)
				if err != nil {
					return err
				}
				for _, peer := range peers {
					if slices.Contains(keys, peer.PublicKey) {
						return errors.Errorf("the Gateway %s still accepts a retired Connection peer", gw.Metadata.Name)
					}
				}
			}
			return nil
		})
}

func waitPresharedKeyTraffic(t *testing.T, h *harness.H, c *harness.VClient,
	dp *harness.DataPlane, gws []*corev1.Gateway, url string) {
	t.Helper()
	h.Eventually(t, "the Connection to use the current Gateway keys and reach the Service", harness.ConnectBudget,
		func(ctx context.Context) error {
			if !c.IsConnected() {
				return errors.Errorf("the client lost its Connect stream")
			}
			current := dp.Gateways()
			stats, err := dp.Stats()
			if err != nil {
				return err
			}
			for _, gw := range gws {
				idx := slices.IndexFunc(current, func(cur *userv1.Gateway) bool { return cur.Id == gw.Status.Id })
				if idx < 0 || current[idx].GetWireguard().GetPublicKey() != gw.Status.Wireguard.PublicKey {
					return errors.Errorf("the client has not applied the current key of the Gateway %s", gw.Metadata.Name)
				}
				if stats[gw.Status.Id].LastHandshake.IsZero() {
					return errors.Errorf("the client has no handshake with the Gateway %s", gw.Metadata.Name)
				}
			}
			return pskGet(ctx, dp, url)
		})
}

func testGatewayPresharedKeyLifecycle(t *testing.T, h *harness.H) {
	gws := h.Gateways(t)
	require.NotEmpty(t, gws)
	for _, gw := range gws {
		require.NotNil(t, gw.Status.Wireguard)
		require.NotEmpty(t, gw.Status.Wireguard.PresharedKeyPublicKey)
		require.Equal(t, gw.Status.Wireguard.PublicKey, gw.Status.Wireguard.PresharedKeyPublicKey)
	}
	_, url := pskTarget(t, h)
	fleet, err := h.NewFleet(t.Context(), harness.FleetOpts{Sessions: 2, Users: 1})
	require.NoError(t, err)
	t.Cleanup(func() { fleet.Close(context.Background()) })
	dialer, err := h.IngressDialer(h.APIServerName())
	require.NoError(t, err)
	pool := harness.NewVConnPool(dialer, 1)
	t.Cleanup(pool.Close)
	inspect := h.CanInspectWireGuard(t.Context()) == nil
	if !inspect {
		t.Log("wireguard-tools are unavailable; checking transport behavior without inspecting Gateway peers")
	}
	dataPlane := func(t *testing.T, c *harness.VClient) *harness.DataPlane {
		t.Helper()
		dp, err := c.DataPlane(harness.DataPlaneOpts{KeepAliveSeconds: 1})
		require.NoError(t, err)
		t.Cleanup(dp.Close)
		waitPresharedKeyTraffic(t, h, c, dp, gws, url)
		return dp
	}

	t.Run("GatewayRestart", func(t *testing.T) {
		protected := pskConnect(t, h, pool, fleet.Sessions[0], userv1.ConnectRequest_Initialize_WIREGUARD, true)
		plain := pskConnect(t, h, pool, fleet.Sessions[1], userv1.ConnectRequest_Initialize_WIREGUARD, false)
		protectedDP, plainDP := dataPlane(t, protected), dataPlane(t, plain)
		state := protected.State()
		require.Len(t, state.WireguardPresharedKeyRoot, wgpsk.RootSize)
		oldKeys := make(map[string]string, len(gws))
		for _, gw := range gws {
			oldKeys[gw.Status.Id] = gw.Status.Wireguard.PublicKey
		}
		h.RestartComponent(t, "gwagent")
		h.Eventually(t, "every Gateway to publish a fresh PSK-capable key", harness.ConnectBudget,
			func(ctx context.Context) error {
				current, err := h.ListGateways(ctx)
				if err != nil {
					return err
				}
				if len(current) != len(oldKeys) {
					return errors.Errorf("the Gateway count changed during restart")
				}
				for _, gw := range current {
					old, ok := oldKeys[gw.Status.Id]
					wg := gw.Status.GetWireguard()
					if !ok || wg.GetPublicKey() == "" || old == wg.GetPublicKey() || wg.GetPresharedKeyPublicKey() != wg.GetPublicKey() {
						return errors.Errorf("the Gateway %s has not published its replacement key and marker", gw.Metadata.Name)
					}
				}
				gws = current
				return nil
			})
		waitPresharedKeyTraffic(t, h, protected, protectedDP, gws, url)
		waitPresharedKeyTraffic(t, h, plain, plainDP, gws, url)
		assert.True(t, bytes.Equal(state.WireguardPresharedKeyRoot, protected.State().WireguardPresharedKeyRoot))
		assert.True(t, bytes.Equal(state.X25519Key, protected.State().X25519Key))
		assert.Equal(t, 1, protected.Connects())
		assert.Equal(t, 1, plain.Connects())
		assertPSKState(t, h, protected, true)
		assertPSKState(t, h, plain, false)
		if inspect {
			pub, err := protected.X25519PublicKey()
			require.NoError(t, err)
			waitGatewayPSK(t, h, gws, pub, pskDerived(state.WireguardPresharedKeyRoot))
			pub, err = plain.X25519PublicKey()
			require.NoError(t, err)
			waitGatewayPSK(t, h, gws, pub, pskAbsent)
		}
	})

	t.Run("Reconnect", func(t *testing.T) {
		var retired []string
		var previousRoot []byte
		for _, tc := range []struct {
			name string
			psk  bool
		}{
			{name: "protected", psk: true},
			{name: "without-psk"},
			{name: "protected-again", psk: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := pskConnect(t, h, pool, fleet.Sessions[0], userv1.ConnectRequest_Initialize_WIREGUARD, tc.psk)
				assertPSKState(t, h, c, tc.psk)
				pub, err := c.X25519PublicKey()
				require.NoError(t, err)
				key := base64.StdEncoding.EncodeToString(pub)
				require.NotContains(t, retired, key)
				dp := dataPlane(t, c)
				if inspect {
					waitRetiredPresharedKeyPeers(t, h, gws, retired)
					check := pskAbsent
					if tc.psk {
						check = pskDerived(c.State().WireguardPresharedKeyRoot)
					}
					waitGatewayPSK(t, h, gws, pub, check)
				}
				if tc.psk && len(previousRoot) > 0 {
					require.False(t, bytes.Equal(previousRoot, c.State().WireguardPresharedKeyRoot), "reconnect reused a PSK root")
					staleRoot := bytes.Clone(previousRoot)
					bad, err := c.DataPlane(harness.DataPlaneOpts{PresharedKeyOverride: func(gw *userv1.Gateway) []byte {
						key, err := wgpsk.DerivePresharedKey(staleRoot, gw.Id)
						if err != nil {
							return nil
						}
						return key
					}})
					require.NoError(t, err)
					t.Cleanup(bad.Close)
					h.Consistently(t, "the Gateways to reject the PSK from the previous Connection", pskRejectWindow,
						func(ctx context.Context) error { return pskRejected(ctx, bad, url) })
					bad.Close()
					waitPresharedKeyTraffic(t, h, c, dp, gws, url)
				}
				if tc.psk {
					previousRoot = c.State().WireguardPresharedKeyRoot
				}
				dp.Close()
				require.NoError(t, c.Disconnect(t.Context()))
				retired = append(retired, key)
				if inspect {
					waitRetiredPresharedKeyPeers(t, h, gws, retired)
				}
			})
		}
	})

	t.Run("Takeover", func(t *testing.T) {
		for _, protectedFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("protected-first-%t", protectedFirst), func(t *testing.T) {
				first := pskConnect(t, h, pool, fleet.Sessions[0], userv1.ConnectRequest_Initialize_WIREGUARD, protectedFirst)
				dataPlane(t, first)
				old, err := first.X25519PublicKey()
				require.NoError(t, err)
				second := pskConnect(t, h, pool, fleet.Sessions[0], userv1.ConnectRequest_Initialize_WIREGUARD, !protectedFirst)
				ctx, cancel := context.WithTimeout(t.Context(), harness.ConnectBudget)
				defer cancel()
				require.NoError(t, first.WaitDone(ctx))
				require.True(t, first.DisconnectedByServer())
				require.NoError(t, first.Disconnect(ctx))
				assertPSKState(t, h, second, !protectedFirst)
				dataPlane(t, second)
				pub, err := second.X25519PublicKey()
				require.NoError(t, err)
				require.False(t, bytes.Equal(old, pub), "takeover reused the client public key")
				if inspect {
					waitRetiredPresharedKeyPeers(t, h, gws, []string{base64.StdEncoding.EncodeToString(old)})
					check := pskAbsent
					if !protectedFirst {
						check = pskDerived(second.State().WireguardPresharedKeyRoot)
					}
					waitGatewayPSK(t, h, gws, pub, check)
				}
			})
		}
	})
}
