//go:build !windows
// +build !windows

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
	"time"

	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/pkg/errors"
	"go.uber.org/zap"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func (c *Controller) SetGatewayWGPeer(gw *userv1.Gateway) error {
	zap.L().Debug("Setting gw", zap.Any("gw", gw))
	if gw == nil || gw.Wireguard == nil || len(gw.Addresses) == 0 {
		return errors.Errorf("Gateway does not have WireGuard info")
	}

	allowedIPs, err := c.getWGPeerAllowedIPs(gw)
	if err != nil {
		return err
	}

	gwPubK, err := wgtypes.ParseKey(gw.Wireguard.PublicKey)
	if err != nil {
		return err
	}
	endpoint, err := c.getGatewayEndpoint(gw)
	if err != nil {
		return err
	}

	psk, err := c.getGatewayPresharedKey(gw)
	if err != nil {
		return err
	}

	peerCfg := wgtypes.PeerConfig{
		PublicKey:         gwPubK,
		PresharedKey:      &psk,
		AllowedIPs:        allowedIPs,
		ReplaceAllowedIPs: true,
		Endpoint:          endpoint,

		PersistentKeepaliveInterval: func() *time.Duration {
			if c.c.Preferences.KeepAliveSeconds == 0 {
				return nil
			}

			ret := time.Duration(c.c.Preferences.KeepAliveSeconds) * time.Second
			return &ret
		}(),
	}

	wgCfg := wgtypes.Config{
		PrivateKey:   &c.wgPrivateKey,
		ReplacePeers: false,
		Peers: []wgtypes.PeerConfig{
			peerCfg,
		},
	}

	if c.wgC == nil {
		return errors.Errorf("The WireGuard control client is not available")
	}

	if err := c.wgC.ConfigureDevice(c.c.Preferences.DeviceName, wgCfg); err != nil {
		return err
	}

	return nil
}

func (c *Controller) UnsetGatewayWGPeer(gw *userv1.Gateway) error {
	if gw == nil || gw.Wireguard == nil {
		return nil
	}

	gwPubK, err := wgtypes.ParseKey(gw.Wireguard.PublicKey)
	if err != nil {
		return err
	}

	wgCfg := wgtypes.Config{
		PrivateKey:   &c.wgPrivateKey,
		ReplacePeers: false,
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey: gwPubK,
				Remove:    true,
			},
		},
	}

	if c.wgC == nil {
		return errors.Errorf("The WireGuard control client is not available")
	}

	if err := c.wgC.ConfigureDevice(c.c.Preferences.DeviceName, wgCfg); err != nil {
		return err
	}

	return nil
}
