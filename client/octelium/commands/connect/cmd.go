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
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"

	"github.com/octelium/octelium/client/common/authenticator"
	"github.com/octelium/octelium/client/common/cliutils"
	"github.com/octelium/octelium/client/common/cliutils/vhome"
	"github.com/octelium/octelium/client/octelium/commands/connect/controller"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"go.uber.org/zap"
)

const ExitCodeRejected = 3

type args struct {
	L3Mode    string
	IgnoreDNS bool
	Token     string
	TokenFile string

	ServeServices      []string
	ServeAll           bool
	Detached           bool
	DBHome             string
	PublishServices    []string
	ImplementationMode string

	UseESSH    bool
	UseESOCKS5 bool
	ESSHUser   string

	Assertion string
	Scopes    []string

	UseLocalDNS        bool
	LocalDNSListenAddr string
	UseFullDNS         bool

	TunnelMode string

	WGPSKMode string

	SSHTrustUsers []string
}

var example = `
# Connect to a Cluster
octelium connect
# OR via the detached mode in background
octelium connect -d

# Publish/map the Service svc1 to localhost:8080
octelium connect -p svc1:8080

# Publish multiple Services
octelium connect -p svc1:8080 -p svc2:3000 -p svc3:ns1:9090

# Publish the Service svc1 to 0.0.0.0:8080 of the host
octelium connect -p svc1:0.0.0.0:8080


# Serve the Service svc1
octelium connect --serve svc1
# Serve multiple Services
octelium connect --serve svc1 --serve svc2 --serve svc3.ns1
# Serve all available Services for the User
octelium connect --serve-all

# Serve the SSH Service ssh1 and trust the Cluster SSH CA for the root user of the host
octelium connect --serve ssh1 --ssh-trust-user root

# Serve embedded SSH Services
octelium connect --essh

# Connect with an Authentication Token
octelium connect --detach --auth-token <AUTHENTICATION_TOKEN>
# OR read the Authentication Token from a file
octelium connect --detach --auth-token-file /path/to/token

# Connect using IPv4 only and skip using the Cluster DNS
octelium connect --ip-mode v4 --no-dns
`

var Cmd = &cobra.Command{
	Use:     "connect",
	Short:   "Connect to a Cluster",
	Example: example,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return doCmd(cmd, args)
	},
}

var cmdArgs args

func init() {
	Cmd.PersistentFlags().StringVar(&cmdArgs.L3Mode, "ip-mode", "",
		"Set the IP/Layer-3 networking mode. `v4` for IPv4-only networking, `v6` for IPv6-only networking, `both` for both modes are valid")
	Cmd.PersistentFlags().BoolVar(&cmdArgs.IgnoreDNS, "no-dns", false, "Skip setting the Cluster private DNS")
	Cmd.PersistentFlags().StringVar(&cmdArgs.Token, "auth-token", "",
		"Connect using an authentication Token without having to be logged in")
	Cmd.PersistentFlags().StringVar(&cmdArgs.TokenFile, "auth-token-file", "",
		"Connect using an authentication Token read from a file without having to be logged in")
	Cmd.PersistentFlags().BoolVar(&cmdArgs.ServeAll, "serve-all", false,
		"Serve all services assigned to the User")
	Cmd.PersistentFlags().StringSliceVar(&cmdArgs.ServeServices, "serve", nil,
		"Select the service names assigned to this user to be served")
	Cmd.PersistentFlags().StringSliceVarP(&cmdArgs.PublishServices, "publish", "p", nil,
		`Publish a Service to a host port. For example you can map the Service "svc1"
in the Namespace "ns1" to the host port "8080" as "svc1.ns1:8080".
For Services in the "default" Namespace you can simply use the format "service:port".
By default the listener host address is set to localhost. But you can explicitly set a specific listener address
in the format "service:host:port" (e.g. "svc1:0.0.0.0:8000", "svc1.ns1:0.0.0.0:8001")`)
	Cmd.PersistentFlags().BoolVarP(&cmdArgs.Detached, "detach", "d", false,
		"Run in the background")

	Cmd.PersistentFlags().BoolVar(&cmdArgs.UseESSH, "essh", false, "Enable serving SSH Services via embedded SSH")
	Cmd.PersistentFlags().StringVar(&cmdArgs.ESSHUser, "essh-user", "", `Force a host user to be used for eSSH sessions. This only works if Octelium is running as root.
By default, eSSH sessions run as the user who ran Octelium via sudo, pkexec or --detach, otherwise as the user running Octelium`)
	Cmd.PersistentFlags().StringVar(&cmdArgs.ImplementationMode, "implementation", "",
		`Force implementation mode. Current values are "kernel" which is the kernel mode and currently works for WireGuard on Linux,
"tun" which is the TUN device mode and "gvisor" which is a pure userspace implementation. By default, Octelium would try
to find the best mode performance-wise and only resorts to the gvisor implementation if it does not have enough OS permissions.`)

	Cmd.PersistentFlags().StringVar(&cmdArgs.Assertion, "assertion", "", "Authenticate using assertion. Refer to the docs for more details.")

	Cmd.PersistentFlags().StringSliceVar(&cmdArgs.Scopes, "scope", nil,
		`
Scope is a way to limit the access to certain Services and Octelium APIs that works similarly to OAuth2.
This flag is used ONLY while authenticating using the --auth-token, --auth-token-file or --assertion flags.
You can use this flag also using the login subcommand.
For example, you can only limit the Session to access the Service "svc1.ns1" only using the scope "service:svc1.ns1"
You can also limit yourself to access only Services belonging to the Namespace "ns2" using the scope "service:ns2/*"
You can also use multiple scopes in the same command as follows "--scope service:svc1 --scope service:ns3/*"
`)

	Cmd.PersistentFlags().BoolVar(&cmdArgs.UseLocalDNS, "localdns", false, "Enable local DNS server")
	Cmd.PersistentFlags().StringVar(&cmdArgs.LocalDNSListenAddr, "localdns-addr", "",
		`Local DNS server listen address.`)
	Cmd.PersistentFlags().BoolVar(&cmdArgs.UseFullDNS, "full-dns", false,
		`Route all DNS queries to the Cluster DNS server instead of only the ones belonging to the Cluster domain.
This mode implicitly enables the local DNS server.`)
	Cmd.PersistentFlags().StringVar(&cmdArgs.TunnelMode, "tunnel-mode", "",
		`
	The tunneling mode for the  connection. The current available values are "wg", "wireguard" which use WireGuard (i.e. the default tunneling mode)
	and "quicv0" which uses QUIC. Currently "quicv0" is experimental and not suitable for production environments`)

	Cmd.PersistentFlags().BoolVar(&cmdArgs.UseESOCKS5, "esocks5", false, "Run embedded SOCKS5 server")

	Cmd.PersistentFlags().StringVar(&cmdArgs.WGPSKMode, "wg-psk-mode", "",
		`The WireGuard preshared key mode. The current available values are "enabled" which mixes a per-Session preshared key
into the WireGuard handshake with every Gateway that supports it to protect the tunnel against future quantum computers (i.e. the default mode)
and "disabled" which never uses a preshared key. You can also set the mode via the OCTELIUM_WG_PSK_MODE environment variable.
This flag has no effect in the "quicv0" tunnel mode.`)

	Cmd.PersistentFlags().StringSliceVar(&cmdArgs.SSHTrustUsers, "ssh-trust-user", nil,
		`Trust the Cluster SSH CA in the authorized_keys file of the given host OS user while serving Services.
This lets the served SSH Services log in as that user (e.g. "root") to an SSH server running on this host.
You can use this flag multiple times to trust the CA for multiple users. This only works if Octelium is running as root
or as that user. By default, only the user who ran Octelium via sudo, pkexec or --detach, otherwise the user running Octelium,
trusts the CA. The CA is removed from the authorized_keys files once Octelium disconnects`)

	Cmd.MarkFlagsMutuallyExclusive("auth-token", "auth-token-file")
	Cmd.MarkFlagsMutuallyExclusive("auth-token-file", "assertion")
}

func (a *args) toOpts() (*Opts, error) {
	ret := &Opts{
		L3Mode:             a.L3Mode,
		IgnoreDNS:          a.IgnoreDNS,
		ServeServices:      a.ServeServices,
		ServeAll:           a.ServeAll,
		ImplementationMode: a.ImplementationMode,
		UseESSH:            a.UseESSH,
		ESSHUser:           a.ESSHUser,
		UseESOCKS5:         a.UseESOCKS5,
		UseLocalDNS:        a.UseLocalDNS,
		LocalDNSListenAddr: a.LocalDNSListenAddr,
		UseFullDNS:         a.UseFullDNS,
		TunnelMode:         a.TunnelMode,
		WGPSKMode:          a.WGPSKMode,
		RenewAccessToken:   true,
	}

	if _, err := isWGPSKModeEnabled(a.WGPSKMode); err != nil {
		return nil, err
	}

	sshTrustUsers, err := controller.ValidateSSHTrustUsers(a.SSHTrustUsers)
	if err != nil {
		return nil, err
	}
	if len(sshTrustUsers) > 0 && !a.ServeAll && len(a.ServeServices) == 0 {
		return nil, errors.Errorf("The --ssh-trust-user flag can only be used while serving Services via the --serve or --serve-all flags")
	}
	ret.SSHTrustUsers = sshTrustUsers

	for _, arg := range a.PublishServices {
		res, err := parsePublishedService(arg)
		if err != nil {
			return nil, err
		}

		ret.PublishServices = append(ret.PublishServices, &PublishedService{
			Name:    res.svc,
			Address: res.addr,
			Port:    res.port,
		})
	}

	return ret, nil
}

func doCmd(cmd *cobra.Command, args []string) error {
	i, err := cliutils.GetCLIInfo(cmd, args)
	if err != nil {
		return err
	}

	domain := i.Domain

	opts, err := cmdArgs.toOpts()
	if err != nil {
		return err
	}

	ctx := cmd.Context()
	if !cmdArgs.Detached {
		controller.ReconcileConnectionCleanup(cliutils.GetDBFromCtx(ctx), domain)
	}

	authOpts := &authenticator.AuthenticateOpts{
		Domain:        domain,
		AuthToken:     cmdArgs.Token,
		AuthTokenFile: cmdArgs.TokenFile,
		Scopes:        cmdArgs.Scopes,
	}
	if cmdArgs.Assertion != "" {
		authOpts.Assertion = &authenticator.AuthenticateOptsAssertion{
			Arg: cmdArgs.Assertion,
		}
	}

	if err := authenticator.Authenticate(ctx, authOpts); err != nil {
		return err
	}

	/*
		if _, err := postauth.DoPostAuth(ctx, &postauth.DoPostAuthReq{
			Domain: i.Domain,
		}); err != nil {
			zap.L().Debug("Could not doPostAuth", zap.Error(err))
		}
	*/

	if cmdArgs.Detached {
		return runDetached(cmd, domain)
	}

	authenticator.StartGetAccessToken(ctx, domain)

	c, err := NewConnector(domain, opts)
	if err != nil {
		return err
	}

	if err := doConnect(ctx, c); err != nil {
		if isRejectedErr(err) {
			return &cliutils.ExitError{
				Code: ExitCodeRejected,
				Err:  err,
			}
		}
		return err
	}

	return nil
}

func runDetached(cmd *cobra.Command, domain string) error {

	args := []string{"connect", fmt.Sprintf("--domain=%s", domain)}

	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		switch f.Name {
		case "detach", "homedir", "domain", "auth-token", "auth-token-file", "assertion":
			return
		}
		if !f.Changed {
			return
		}

		if sv, ok := f.Value.(pflag.SliceValue); ok {
			for _, v := range sv.GetSlice() {
				args = append(args, fmt.Sprintf("--%s=%s", f.Name, v))
			}
			return
		}

		args = append(args, fmt.Sprintf("--%s=%s", f.Name, f.Value.String()))
	})

	if val := getDetachedESSHUser(&cmdArgs); val != "" {
		args = append(args, fmt.Sprintf("--essh-user=%s", val))
	}

	if cmd.Flags() != nil && cmd.Flags().Lookup("homedir") != nil && cmd.Flags().Lookup("homedir").Value.String() != "" {
		args = append(args, fmt.Sprintf("--homedir=%s", cmd.Flags().Lookup("homedir").Value.String()))
	} else {
		vHome, err := vhome.GetOcteliumHome()
		if err != nil {
			return err
		}
		args = append(args, fmt.Sprintf("--homedir=%s", vHome))
	}

	if err := doRunDetached(domain, args); err != nil {
		return err
	}

	cliutils.LineNotify("Octelium has started running in detached mode.\n")

	return nil
}

func getDetachedESSHUser(a *args) string {
	if cliutils.IsWindows() || a.ESSHUser != "" || os.Getenv("OCTELIUM_ESSH_USER") != "" {
		return ""
	}
	if !a.UseESSH && os.Getenv("OCTELIUM_ESSH") != "true" {
		return ""
	}
	if os.Getuid() == 0 {
		return getESSHInvokingUser()
	}

	usr, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		zap.L().Warn("Could not find the current OS user. eSSH sessions will run as root", zap.Error(err))
		return ""
	}

	return usr.Username
}

func getDetachedModeEnvVars() map[string]string {
	ret := make(map[string]string)

	env := os.Environ()

	for _, envVar := range env {
		if !strings.HasPrefix(envVar, "OCTELIUM_") {
			continue
		}

		parts := strings.SplitN(envVar, "=", 2)
		if len(parts) == 2 {
			ret[parts[0]] = parts[1]
		}
	}

	if val, err := vhome.GetOcteliumUserHome(); err == nil && val != "" {
		ret["OCTELIUM_USER_HOME"] = val
	}

	return ret
}
