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

package connect

import (
	"os"

	"github.com/octelium/octelium/apis/client/cliconfigv1"
	"github.com/octelium/octelium/client/common/cliutils/vhome"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

type Opts struct {
	L3Mode             string
	IgnoreDNS          bool
	ServeServices      []string
	ServeAll           bool
	PublishServices    []*PublishedService
	ImplementationMode string

	UseESSH    bool
	ESSHUser   string
	UseESOCKS5 bool

	UseLocalDNS        bool
	LocalDNSListenAddr string
	UseFullDNS         bool

	UserHome string

	SSHTrustUsers []string

	TunnelMode string

	WGPSKMode string

	MTU int32

	RenewAccessToken bool

	OnEvent func(ev *Event)
}

const (
	wgPSKModeEnabled  = "enabled"
	wgPSKModeDisabled = "disabled"
)

type PublishedService struct {
	Name    string
	Address string
	Port    int
}

type EventType int

const (
	EventTypeConnecting EventType = iota + 1
	EventTypeConnected
	EventTypeReconnecting
	EventTypeDisconnected
)

type Event struct {
	Type              EventType
	Connection        *cliconfigv1.Connection
	Err               error
	IsClosedByCluster bool
}

type Connector struct {
	domain string
	opts   *Opts
}

func NewConnector(domain string, opts *Opts) (*Connector, error) {
	if domain == "" {
		return nil, errors.Errorf("The Cluster domain is not set")
	}

	if opts == nil {
		opts = &Opts{}
	}

	if _, err := isWGPSKModeEnabled(opts.WGPSKMode); err != nil {
		return nil, err
	}

	return &Connector{
		domain: domain,
		opts:   opts,
	}, nil
}

func (c *Connector) setEvent(ev *Event) {
	if c.opts.OnEvent == nil {
		return
	}

	c.opts.OnEvent(ev)
}

func (c *Connector) isQUICV0() bool {
	return c.opts.TunnelMode == "quicv0" || os.Getenv("OCTELIUM_QUIC") == "true"
}

func (c *Connector) isWGPSK() bool {
	if c.isQUICV0() {
		return false
	}

	ret, err := isWGPSKModeEnabled(c.opts.WGPSKMode)
	return err == nil && ret
}

func isWGPSKModeEnabled(mode string) (bool, error) {
	src := "--wg-psk-mode"
	if mode == "" {
		mode = os.Getenv("OCTELIUM_WG_PSK_MODE")
		src = "OCTELIUM_WG_PSK_MODE"
	}

	switch mode {
	case "", wgPSKModeEnabled:
		return true, nil
	case wgPSKModeDisabled:
		return false, nil
	default:
		return false, errors.Errorf("Invalid %s value: %q. The available values are %q and %q",
			src, mode, wgPSKModeEnabled, wgPSKModeDisabled)
	}
}

func (c *Connector) isFullDNS() bool {
	return c.opts.UseFullDNS || os.Getenv("OCTELIUM_FULL_DNS") == "true"
}

func (c *Connector) isESSH() bool {
	return c.opts.UseESSH || os.Getenv("OCTELIUM_ESSH") == "true"
}

func (c *Connector) getESSHUser() string {
	if c.opts.ESSHUser != "" {
		return c.opts.ESSHUser
	}
	if val := os.Getenv("OCTELIUM_ESSH_USER"); val != "" {
		return val
	}
	if !c.isESSH() {
		return ""
	}

	return getESSHInvokingUser()
}

func getESSHInvokingUser() string {
	usr, err := vhome.GetInvokingUser()
	if err != nil {
		zap.L().Warn("Could not find the OS user that invoked Octelium. eSSH sessions will run as root",
			zap.Error(err))
		return ""
	}
	if usr == nil {
		return ""
	}

	return usr.Username
}
