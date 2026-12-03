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
	"net/netip"

	"github.com/pkg/errors"
	"go.uber.org/zap"
	"golang.zx2c4.com/wireguard/windows/conf"
)

func (c *Controller) getWgConf() (*conf.Config, error) {

	var keepalive uint16
	if seconds := c.c.Preferences.KeepAliveSeconds; seconds > 0 && seconds <= 65535 {
		keepalive = uint16(seconds)
	}

	pk, err := conf.NewPrivateKeyFromString(c.wgPrivateKey.String())
	if err != nil {
		return nil, err
	}

	addrs := []netip.Prefix{}

	for _, addr := range c.c.Connection.Addresses {
		if c.ipv4Supported && addr.V4 != "" {
			naddr, err := netip.ParsePrefix(addr.V4)
			if err != nil {
				return nil, err
			}
			addrs = append(addrs, naddr)
		}

		if c.ipv6Supported && addr.V6 != "" {
			naddr, err := netip.ParsePrefix(addr.V6)
			if err != nil {
				return nil, err
			}
			addrs = append(addrs, naddr)
		}
	}

	var dnsAddrs []netip.Addr

	for _, dnsAddr := range c.getDNSServers() {
		naddr, err := netip.ParseAddr(dnsAddr)
		if err != nil {
			zap.L().Warn("Skipping invalid DNS server address",
				zap.String("addr", dnsAddr), zap.Error(err))
			continue
		}
		dnsAddrs = append(dnsAddrs, naddr)
	}

	peers := []conf.Peer{}

	for _, gw := range c.c.Connection.Gateways {
		if gw == nil || gw.Wireguard == nil || len(gw.Addresses) == 0 {
			zap.L().Debug("Skipping Gateway without WireGuard info", zap.Any("gw", gw))
			continue
		}

		key, err := conf.NewPrivateKeyFromString(gw.Wireguard.PublicKey)
		if err != nil {
			return nil, err
		}
		endpoint, err := c.getGatewayEndpoint(gw)
		if err != nil {
			return nil, err
		}

		psk, err := c.getGatewayPresharedKey(gw)
		if err != nil {
			return nil, err
		}

		allowedIPs := []netip.Prefix{}
		for _, svcCIDR := range gw.CIDRs {

			netaddr, err := netip.ParsePrefix(svcCIDR)
			if err != nil {
				return nil, err
			}

			if netaddr.Addr().Is4() && c.ipv4Supported {
				allowedIPs = append(allowedIPs, netaddr)
			} else if netaddr.Addr().Is6() && c.ipv6Supported {
				allowedIPs = append(allowedIPs, netaddr)
			}
		}

		peers = append(peers, conf.Peer{
			PublicKey:           *key,
			PresharedKey:        conf.Key(psk),
			AllowedIPs:          allowedIPs,
			PersistentKeepalive: keepalive,
			Endpoint: conf.Endpoint{
				Host: endpoint.IP.String(),
				Port: uint16(gw.Wireguard.Port),
			},
		})
	}

	return &conf.Config{
		Name: c.c.Preferences.DeviceName,
		Interface: conf.Interface{
			PrivateKey: *pk,
			Addresses:  addrs,
			DNS:        dnsAddrs,
			DNSSearch:  []string{c.c.Info.Cluster.Domain},
		},
		Peers: peers,
	}, nil
}

func (c *Controller) setWGDev() error {
	if c.isQUIC {
		return nil
	}

	if c.isNetstack {
		if c.dev == nil {
			return errors.Errorf("The WireGuard device is not initialized")
		}
		uapi, err := c.toUAPI()
		if err != nil {
			return err
		}
		return c.dev.IpcSet(uapi)
	}

	conf, err := c.getWgConf()
	if err != nil {
		return err
	}

	if c.opts.adapter == nil {
		return errors.Errorf("The WireGuard adapter is not initialized")
	}

	return c.opts.adapter.SetConfiguration(conf.ToDriverConfiguration())
}
