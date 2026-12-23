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
	"context"
	stderrors "errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/octelium/octelium/apis/client/cliconfigv1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/client/common/authenticator"
	"github.com/octelium/octelium/client/common/client"
	"github.com/octelium/octelium/client/common/cliutils"
	"github.com/octelium/octelium/client/octelium/commands/connect/controller"
	"github.com/octelium/octelium/client/octelium/commands/connect/l3mode"
	"github.com/octelium/octelium/client/octelium/commands/connect/pprofsrv"
	"github.com/octelium/octelium/client/octelium/commands/connect/proxy"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/ldflags"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	defaultESSHPort    = 22022
	defaultESOCKS5Port = 1080
)

func (c *Connector) sendInitializeRequest(streamC userv1.MainService_ConnectClient,
	publishedServices []*cliconfigv1.Connection_Preferences_PublishedService) error {

	l3Mode, err := l3mode.GetL3Mode(c.opts.L3Mode)
	if err != nil {
		return err
	}

	var servedServices []*userv1.ConnectRequest_Initialize_ServiceOptions_Service
	for _, svcStr := range c.opts.ServeServices {
		_, err := cliutils.ParseServiceNamespace(svcStr)
		if err != nil {
			return err
		}

		servedServices = append(servedServices, &userv1.ConnectRequest_Initialize_ServiceOptions_Service{
			Name: cliutils.GetServiceFullNameFromName(svcStr),
		})
	}

	req := &userv1.ConnectRequest{
		Type: &userv1.ConnectRequest_Initialize_{
			Initialize: &userv1.ConnectRequest_Initialize{
				ConnectionType: func() userv1.ConnectRequest_Initialize_ConnectionType {
					if c.isQUICV0() {
						return userv1.ConnectRequest_Initialize_QUICV0
					}
					return userv1.ConnectRequest_Initialize_UNSET
				}(),
				L3Mode: l3Mode,
				PublishedServices: func() []*userv1.ConnectRequest_Initialize_PublishedService {
					var ret []*userv1.ConnectRequest_Initialize_PublishedService
					for _, svc := range publishedServices {
						ret = append(ret, &userv1.ConnectRequest_Initialize_PublishedService{
							Name:    svc.Name,
							Port:    uint32(svc.HostPort),
							Address: svc.HostAddress,
						})
					}
					return ret
				}(),

				IgnoreDNS: c.opts.IgnoreDNS,

				ServiceOptions: func() *userv1.ConnectRequest_Initialize_ServiceOptions {
					if c.opts.ServeAll {
						return &userv1.ConnectRequest_Initialize_ServiceOptions{
							ServeAll:  true,
							PortStart: int32(utilrand.GetRandomRangeMath(20000, 24000)),
						}
					}

					if len(c.opts.ServeServices) > 0 {
						return &userv1.ConnectRequest_Initialize_ServiceOptions{
							Services:  servedServices,
							PortStart: int32(utilrand.GetRandomRangeMath(20000, 24000)),
						}
					}

					return nil
				}(),
				ESSHEnable: c.isESSH(),
				ESSHPort: func() int32 {
					if port, err := strconv.ParseInt(os.Getenv("OCTELIUM_ESSH_PORT"), 10, 32); err == nil {
						return int32(port)
					}

					return defaultESSHPort
				}(),
				ESOCKS5Enable: c.opts.UseESOCKS5 || os.Getenv("OCTELIUM_ESOCKS5") == "true",
				ESOCKS5Port: func() int32 {
					if port, err := strconv.ParseInt(os.Getenv("OCTELIUM_ESOCKS5_PORT"), 10, 32); err == nil {
						return int32(port)
					}

					return defaultESOCKS5Port
				}(),
				WireguardPresharedKey: c.isWGPSK(),
			},
		},
	}

	zap.L().Debug("Sending init request", zap.Any("req", req))

	return streamC.Send(req)
}

const initialStateTimeout = 60 * time.Second

func getStateMsg(ctx context.Context, streamC userv1.MainService_ConnectClient) (*userv1.ConnectionState, *timestamppb.Timestamp, error) {
	ctx, cancel := context.WithTimeout(ctx, initialStateTimeout)
	defer cancel()

	errCh := make(chan error, 10)
	resCh := make(chan *userv1.ConnectResponse, 10)

	go func(ctx context.Context) {
		for {
			select {
			case <-ctx.Done():
				return
			default:
				msg, err := streamC.Recv()
				if err != nil {
					errCh <- err
					return
				}

				if msg.GetState() != nil {
					resCh <- msg
					return
				}

				zap.L().Debug("Found an initial msg that is not state", zap.Any("msg", msg))
			}
		}
	}(ctx)
	select {
	case <-ctx.Done():
		return nil, nil, errors.Errorf("Could not get initial state message after a timeout")
	case res := <-resCh:
		return res.GetState(), res.CreatedAt, nil
	case err := <-errCh:
		return nil, nil, err
	}
}

func (c *Connector) getConnectionConfig(ctx context.Context,
	streamC userv1.MainService_ConnectClient,
	publishedSevices []*cliconfigv1.Connection_Preferences_PublishedService) (*cliconfigv1.Connection, *timestamppb.Timestamp, error) {

	resp, initAt, err := getStateMsg(ctx, streamC)
	if err != nil {
		return nil, nil, err
	}

	connCfg := &cliconfigv1.Connection{
		Connection: resp,
		CreatedAt:  pbutils.Now(),
		Info: &cliconfigv1.Connection_Info{
			Cluster: &cliconfigv1.Connection_Info_Cluster{
				Domain: c.domain,
			},
		},

		Preferences: &cliconfigv1.Connection_Preferences{
			RuntimeMode: cliconfigv1.Connection_Preferences_MACHINE,
			DeviceName:  fmt.Sprintf("octelium-%s", utilrand.GetRandomStringLowercase(6)),

			ConnectionType: func() cliconfigv1.Connection_Preferences_ConnectionType {
				if c.isQUICV0() {
					return cliconfigv1.Connection_Preferences_CONNECTION_TYPE_QUICV0
				}
				return cliconfigv1.Connection_Preferences_CONNECTION_TYPE_UNSET
			}(),

			IgnoreDNS:         c.opts.IgnoreDNS,
			PublishedServices: publishedSevices,
			KeepAliveSeconds: func() int32 {
				ka, err := strconv.ParseInt(os.Getenv("OCTELIUM_KEEPALIVE"), 10, 32)
				if err != nil {
					return 0
				}
				if ka < 0 {
					return 0
				}
				return int32(ka)
			}(),
			Mtu: func() int32 {
				if c.opts.MTU > 0 && c.opts.MTU <= 1500 {
					return c.opts.MTU
				}
				mtu, err := strconv.ParseInt(os.Getenv("OCTELIUM_MTU"), 10, 32)
				if err != nil {
					return 0
				}
				if mtu < 0 || mtu > 1500 {
					return 0
				}
				return int32(mtu)
			}(),

			L3Mode: func() cliconfigv1.Connection_Preferences_L3Mode {
				switch resp.L3Mode {
				case userv1.ConnectionState_V4:
					return cliconfigv1.Connection_Preferences_V4
				case userv1.ConnectionState_V6:
					return cliconfigv1.Connection_Preferences_V6
				default:
					return cliconfigv1.Connection_Preferences_BOTH
				}
			}(),

			ServeOpts: &cliconfigv1.Connection_Preferences_ServeOpts{
				IsEnabled: func() bool {
					if c.opts.ServeAll || len(c.opts.ServeServices) > 0 {
						return true
					}
					return false
				}(),
				ProxyMode: cliconfigv1.Connection_Preferences_ServeOpts_USERSPACE,
				Ssh: func() *cliconfigv1.Connection_Preferences_ServeOpts_SSH {
					if len(c.opts.SSHTrustUsers) == 0 || (!c.opts.ServeAll && len(c.opts.ServeServices) == 0) {
						return nil
					}
					return &cliconfigv1.Connection_Preferences_ServeOpts_SSH{
						TrustUsers: c.opts.SSHTrustUsers,
					}
				}(),
			},
			ESSH: &cliconfigv1.Connection_Preferences_ESSH{
				IsEnabled: c.isESSH(),
				User:      c.getESSHUser(),
				Port: func() int32 {
					if port, err := strconv.ParseInt(os.Getenv("OCTELIUM_ESSH_PORT"), 10, 32); err == nil {
						return int32(port)
					}

					return defaultESSHPort
				}(),

				ListenIPAddresses: func() []string {
					ipAddrsStr := os.Getenv("OCTELIUM_ESSH_IP_ADDRS")
					if ipAddrsStr == "" {
						return nil
					}

					ipStrs := strings.Split(ipAddrsStr, ",")

					var ret []string
					for _, ipStr := range ipStrs {
						ret = append(ret, strings.TrimSpace(ipStr))
					}
					return ret
				}(),
			},

			ESOCKS5: &cliconfigv1.Connection_Preferences_ESOCKS5{
				IsEnabled: c.opts.UseESOCKS5 || os.Getenv("OCTELIUM_ESOCKS5") == "true",
				Port: func() int32 {
					if port, err := strconv.ParseInt(os.Getenv("OCTELIUM_ESOCKS5_PORT"), 10, 32); err == nil {
						return int32(port)
					}

					return defaultESOCKS5Port
				}(),

				ListenIPAddresses: func() []string {
					ipAddrsStr := os.Getenv("OCTELIUM_ESOCKS5_IP_ADDRS")
					if ipAddrsStr == "" {
						return nil
					}

					ipStrs := strings.Split(ipAddrsStr, ",")

					var ret []string
					for _, ipStr := range ipStrs {
						ret = append(ret, strings.TrimSpace(ipStr))
					}
					return ret
				}(),
			},

			UserHome: c.opts.UserHome,

			FullDNS: c.isFullDNS(),

			LocalDNS: &cliconfigv1.Connection_Preferences_LocalDNS{
				IsEnabled: c.opts.UseLocalDNS || c.isFullDNS() ||
					os.Getenv("OCTELIUM_LOCAL_DNS_SERVER") == "true",
				ListenAddress: func() string {
					if c.opts.LocalDNSListenAddr != "" {
						if _, _, err := net.SplitHostPort(c.opts.LocalDNSListenAddr); err == nil {
							return c.opts.LocalDNSListenAddr
						}
						if govalidator.IsIP(c.opts.LocalDNSListenAddr) {
							return net.JoinHostPort(c.opts.LocalDNSListenAddr, "53")
						}
						return ""
					}
					return ""
				}(),
			},
		},
	}

	if connCfg.Preferences.KeepAliveSeconds == 0 {
		connCfg.Preferences.KeepAliveSeconds = 30
	}

	switch {
	case cliutils.IsLinux():
		connCfg.Preferences.LinuxPrefs = &cliconfigv1.Connection_Preferences_Linux{
			ImplementationMode: func() cliconfigv1.Connection_Preferences_Linux_ImplementationMode {
				switch c.opts.ImplementationMode {
				case "kernel":
					return cliconfigv1.Connection_Preferences_Linux_WG_KERNEL
				case "tun":
					return cliconfigv1.Connection_Preferences_Linux_WG_USERSPACE
				case "gvisor":
					return cliconfigv1.Connection_Preferences_Linux_WG_NETSTACK
				default:
					return cliconfigv1.Connection_Preferences_Linux_WG_KERNEL
				}
			}(),
			EnforceImplementationMode: c.opts.ImplementationMode != "",
		}
	case cliutils.IsWindows():
		connCfg.Preferences.WindowsPrefs = &cliconfigv1.Connection_Preferences_Windows{}
		connCfg.Preferences.DeviceName = "octelium"
	case cliutils.IsDarwin():
		connCfg.Preferences.MacosPrefs = &cliconfigv1.Connection_Preferences_MacOS{}
		connCfg.Preferences.DeviceName = "utun"
	}

	if cliutils.IsLinux() && cliutils.IsContainerRuntime() {
		connCfg.Preferences.RuntimeMode = cliconfigv1.Connection_Preferences_CONTAINER
	}

	if connCfg.Preferences.ESSH.IsEnabled && cliutils.IsWindows() {
		cliutils.LineWarn("eSSH is not current supported on Windows. Ignoring using eSSH\n")
		connCfg.Preferences.ESSH.IsEnabled = false
	}

	if connCfg.Preferences.ServeOpts.Ssh != nil && cliutils.IsWindows() {
		cliutils.LineWarn("Trusting the Cluster SSH CA for other OS users is not currently supported on Windows. Ignoring the SSH trust users\n")
		connCfg.Preferences.ServeOpts.Ssh = nil
	}

	return connCfg, initAt, nil
}

func (c *Connector) getPublishedServices(ctx context.Context,
	cl userv1.MainServiceClient) ([]*cliconfigv1.Connection_Preferences_PublishedService, error) {
	return c.getPublishedServicesFor(ctx, cl, c.opts.PublishServices)
}

func (c *Connector) getPublishedServicesFor(ctx context.Context,
	cl userv1.MainServiceClient, services []*PublishedService) ([]*cliconfigv1.Connection_Preferences_PublishedService, error) {
	if len(services) > 128 {
		return nil, status.Error(codes.InvalidArgument, "Too many published Services")
	}
	for _, svc := range services {
		if svc == nil || svc.Port < 1 || svc.Port > 65535 {
			return nil, status.Error(codes.InvalidArgument, "Invalid published Service port")
		}
		name, err := cliutils.ParseServiceNamespace(svc.Name)
		if err != nil || name.Service == "" || name.Namespace == "" {
			return nil, status.Errorf(codes.InvalidArgument, "Invalid published Service name: %s", svc.Name)
		}
		if svc.Address != "" && svc.Address != "localhost" && !govalidator.IsIP(svc.Address) {
			return nil, status.Errorf(codes.InvalidArgument, "Invalid published Service address: %s", svc.Address)
		}
	}

	var ret []*cliconfigv1.Connection_Preferences_PublishedService

	for _, svc := range services {
		publishedService, err := c.doGetPublishedService(ctx, cl, svc)
		if err != nil {
			if grpcerr.IsUnimplemented(err) {
				return c.getPublishedServicesWithListFor(ctx, cl, services)
			}
			if grpcerr.IsNotFound(err) {
				zap.L().Debug("The published Service does not exist yet", zap.String("svc", svc.Name))
				continue
			}
			return nil, err
		}

		zap.L().Debug("Published Service added", zap.Any("svc", publishedService))
		ret = append(ret, publishedService)
	}

	return ret, nil
}

func (c *Connector) doGetPublishedService(ctx context.Context,
	cl userv1.MainServiceClient, arg *PublishedService) (*cliconfigv1.Connection_Preferences_PublishedService, error) {
	ctx, cancel := context.WithTimeout(ctx, publishedServiceLookupTimeout)
	defer cancel()

	svc, err := cl.GetService(ctx, &metav1.GetOptions{
		Name: cliutils.GetServiceFullNameFromName(arg.Name),
	})
	if err != nil {
		return nil, err
	}
	if svc.GetMetadata() == nil || svc.GetSpec() == nil || svc.GetStatus() == nil {
		return nil, errors.Errorf("The published Service %s has an incomplete configuration", arg.Name)
	}

	return c.getPublishedServiceFromService(svc, arg), nil
}

const (
	publishedServiceRetryInterval = 5 * time.Second
	publishedServiceLookupTimeout = 10 * time.Second
)

func (c *Connector) getPendingPublishedServices(active []*cliconfigv1.Connection_Preferences_PublishedService) []*PublishedService {
	var ret []*PublishedService
	for _, svc := range c.opts.PublishServices {
		if !slices.ContainsFunc(active, func(itm *cliconfigv1.Connection_Preferences_PublishedService) bool {
			return cliutils.GetServiceFullNameFromName(itm.Name) == cliutils.GetServiceFullNameFromName(svc.Name) &&
				itm.HostAddress == svc.Address && int(itm.HostPort) == svc.Port
		}) {
			ret = append(ret, svc)
		}
	}
	return ret
}

func (c *Connector) retryPublishedServices(ctx context.Context, cl userv1.MainServiceClient,
	addService func(*cliconfigv1.Connection_Preferences_PublishedService) error,
	published []*cliconfigv1.Connection_Preferences_PublishedService) {
	active := slices.Clone(published)
	pending := c.getPendingPublishedServices(active)
	ticker := time.NewTicker(publishedServiceRetryInterval)
	defer ticker.Stop()

	for len(pending) > 0 {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		resolved, err := c.getPublishedServicesFor(ctx, cl, pending)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			zap.L().Debug("Could not resolve pending published Services", zap.Error(err))
			continue
		}
		for _, svc := range resolved {
			if ctx.Err() != nil {
				return
			}
			if err := addService(svc); err != nil {
				zap.L().Debug("Could not add a pending published Service", zap.String("svc", svc.Name), zap.Error(err))
				continue
			}
			active = append(active, svc)
			zap.L().Info("The pending Service is now published", zap.String("svc", svc.Name))
		}
		pending = c.getPendingPublishedServices(active)
	}
}

func (c *Connector) getPublishedServiceFromService(svc *userv1.Service,
	arg *PublishedService) *cliconfigv1.Connection_Preferences_PublishedService {
	return &cliconfigv1.Connection_Preferences_PublishedService{
		Fqdn:        fmt.Sprintf("%s.local.%s", svc.Metadata.Name, c.domain),
		Name:        svc.Metadata.Name,
		Namespace:   svc.Status.Namespace,
		Port:        int32(svc.Spec.Port),
		HostPort:    int32(arg.Port),
		HostAddress: arg.Address,
		L4Type: func() cliconfigv1.Connection_Preferences_PublishedService_L4Type {
			switch svc.Spec.Type {
			case userv1.Service_Spec_UDP, userv1.Service_Spec_DNS:
				return cliconfigv1.Connection_Preferences_PublishedService_UDP
			default:
				return cliconfigv1.Connection_Preferences_PublishedService_TCP
			}
		}(),
	}
}

const shutdownWaitHint = 30 * time.Second

const (
	reconnectBackoffMin = 2 * time.Second
	reconnectBackoffMax = 5 * time.Second
)

const maxRejectedAttempts = 5

const (
	accessTokenRenewTimeout  = 10 * time.Second
	accessTokenRenewInterval = time.Minute
)

type ctl struct {
	devCtl          *controller.Controller
	proxyCtl        *proxy.Controller
	stateController *stateController
	mu              sync.Mutex
	isClosed        bool
	closeErr        error
	cancelFn        context.CancelFunc
}

func newCtl(ctx context.Context,
	streamC userv1.MainService_ConnectClient,
	connCfg *cliconfigv1.Connection,
	initAt *timestamppb.Timestamp) (*ctl, error) {
	var err error
	ret := &ctl{}

	zap.L().Debug("Creating dev controller")
	ret.devCtl, err = controller.NewControllerWithDB(connCfg, cliutils.GetDBFromCtx(ctx))
	if err != nil {
		return nil, err
	}

	if connCfg.Preferences != nil && connCfg.Preferences.ServeOpts != nil &&
		connCfg.Preferences.ServeOpts.IsEnabled {
		ret.proxyCtl, err = proxy.NewController(ctx, connCfg, ret.devCtl)
		if err != nil {
			if err := ret.devCtl.Close(); err != nil {
				zap.L().Debug("Could not close the dev controller", zap.Error(err))
			}
			return nil, err
		}
	}

	ret.stateController = newStateController(connCfg, ret.devCtl, ret.proxyCtl, streamC)
	if initAt != nil {
		ret.stateController.initAt = initAt.AsTime()
	}

	return ret, nil
}

func (c *ctl) start(ctx context.Context) (err error) {
	ctx, cancelFn := context.WithCancel(ctx)
	c.cancelFn = cancelFn

	defer func() {
		if err == nil {
			return
		}
		zap.L().Debug("Closing the controller after a startup error", zap.Error(err))
		if closeErr := c.close(); closeErr != nil {
			zap.L().Debug("Could not close the controller after a startup error", zap.Error(closeErr))
			err = stderrors.Join(err, closeErr)
		}
	}()

	zap.L().Debug("Starting dev controller...")
	if err := c.devCtl.Start(ctx); err != nil {
		zap.L().Warn("Could not start dev controller", zap.Error(err))
		return err
	}

	if c.proxyCtl != nil {
		zap.L().Debug("Starting proxy controller...")
		if err := c.proxyCtl.Start(ctx); err != nil {
			zap.L().Warn("Could not start proxy controller", zap.Error(err))
			return err
		}
	}

	zap.L().Debug("Starting state controller...")
	if err := c.stateController.Start(ctx); err != nil {
		zap.L().Warn("Could not start state controller", zap.Error(err))
		return err
	}

	return nil
}

func (c *ctl) close() error {
	zap.L().Debug("Closing controller...")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isClosed {
		return c.closeErr
	}
	c.isClosed = true

	if c.cancelFn != nil {
		c.cancelFn()
	}

	var retErr error

	if c.proxyCtl != nil {
		if err := c.proxyCtl.Close(); err != nil {
			retErr = stderrors.Join(retErr, err)
		}
	}

	if err := c.devCtl.Close(); err != nil {
		retErr = stderrors.Join(retErr, err)
	}

	c.closeErr = retErr
	return retErr
}

func (c *Connector) Run(ctx context.Context) error {
	if ldflags.IsDev() || os.Getenv("OCTELIUM_PPROF") == "true" {
		srv := pprofsrv.New()
		if err := srv.Run(ctx); err != nil {
			return err
		}

		defer srv.Close()
	}

	c.setEvent(&Event{
		Type: EventTypeConnecting,
	})

	var isConnected bool
	var attempt int
	var rejectedAttempts int
	var renewedAt time.Time

	for {
		ret := make(chan tryConnectRet, 1)
		go func() {
			ret <- c.tryConnect(ctx)
		}()

		select {
		case <-ctx.Done():
			zap.L().Debug("Waiting for tryConnect to exit...")
			ret := <-ret
			zap.L().Debug("tryConnect done...")

			c.setEvent(&Event{
				Type: EventTypeDisconnected,
				Err:  ret.cleanupErr,
			})

			return ret.cleanupErr
		case ret := <-ret:
			if ctx.Err() != nil {
				c.setEvent(&Event{
					Type: EventTypeDisconnected,
					Err:  ret.cleanupErr,
				})
				return ret.cleanupErr
			}

			if ret.isConnected {
				isConnected = true
				attempt = 0
				renewedAt = time.Time{}
			}

			if !isConnected && isRejectedErr(ret.err) {
				rejectedAttempts++
			}

			if !shouldReconnect(ret, isConnected) && !shouldRetryRejection(ret, rejectedAttempts) {
				zap.L().Debug("No reconnection needed. Exiting...", zap.Error(ret.err))

				c.setEvent(&Event{
					Type:              EventTypeDisconnected,
					Err:               ret.err,
					IsClosedByCluster: ret.isClosedByCluster,
				})

				return ret.err
			}

			c.setEvent(&Event{
				Type: func() EventType {
					if isConnected {
						return EventTypeReconnecting
					}
					return EventTypeConnecting
				}(),
				Err: ret.err,
			})

			if ret.err != nil {
				cliutils.LineWarn("Could not connect due to err: %s. Reconnecting...\n", ret.err.Error())
			}

			if ret.isResumed {
				continue
			}

			if c.shouldRenewAccessToken(ret, renewedAt) {
				if err := c.renewAccessToken(ctx); err != nil {
					zap.L().Warn("Could not renew the access token", zap.Error(err))
				} else {
					renewedAt = time.Now()
				}
			}

			attempt++

			select {
			case <-ctx.Done():
				c.setEvent(&Event{
					Type: EventTypeDisconnected,
				})
				return nil
			case <-time.After(getReconnectBackoff(attempt)):
			}
		}
	}
}

func getReconnectBackoff(attempt int) time.Duration {
	ret := reconnectBackoffMin << min(attempt-1, 6)
	if ret > reconnectBackoffMax {
		ret = reconnectBackoffMax
	}

	jitterMax := min(ret/2, reconnectBackoffMax-ret)
	return ret + time.Duration(utilrand.GetRandomRangeMath(0,
		int(jitterMax/time.Millisecond)))*time.Millisecond
}

type tryConnectRet struct {
	err               error
	cleanupErr        error
	needsReconnect    bool
	isConnected       bool
	isResumed         bool
	isClosedByCluster bool
	isAuthErr         bool
}

func isRejectedErr(err error) bool {
	return grpcerr.IsInvalidArg(err) ||
		grpcerr.IsPermissionDenied(err) ||
		grpcerr.IsNotFound(err)
}

func shouldReconnect(ret tryConnectRet, wasConnected bool) bool {
	if !ret.needsReconnect {
		return false
	}

	return wasConnected || !isRejectedErr(ret.err)
}

func isTransientRejectedErr(err error) bool {
	return grpcerr.IsPermissionDenied(err) ||
		grpcerr.IsNotFound(err)
}

func shouldRetryRejection(ret tryConnectRet, rejectedAttempts int) bool {
	return ret.needsReconnect && isTransientRejectedErr(ret.err) &&
		rejectedAttempts < maxRejectedAttempts
}

func (c *Connector) shouldRenewAccessToken(ret tryConnectRet, renewedAt time.Time) bool {
	return c.opts.RenewAccessToken && !ret.isAuthErr && grpcerr.IsUnauthenticated(ret.err) &&
		time.Since(renewedAt) >= accessTokenRenewInterval
}

func (c *Connector) renewAccessToken(ctx context.Context) error {
	zap.L().Debug("Renewing the access token since it was rejected by the Cluster",
		zap.String("domain", c.domain))

	ctx, cancel := context.WithTimeout(authenticator.WithNonInteractive(ctx), accessTokenRenewTimeout)
	defer cancel()

	_, err := authenticator.RenewAccessToken(ctx, c.domain)
	return err
}

func (c *Connector) tryConnect(ctx context.Context) (ret tryConnectRet) {
	conn, err := client.GetGRPCClientConn(ctx, c.domain)
	if err != nil {
		return tryConnectRet{
			err:            err,
			needsReconnect: true,
			isAuthErr:      true,
		}
	}
	defer conn.Close()

	cl := userv1.NewMainServiceClient(conn)

	var publishedServices []*cliconfigv1.Connection_Preferences_PublishedService

	if len(c.opts.PublishServices) > 0 {
		publishedServices, err = c.getPublishedServices(ctx, cl)
		if err != nil {
			return tryConnectRet{
				err:            err,
				needsReconnect: true,
			}
		}
	}

	zap.L().Debug("Connecting to API Server...")
	streamC, err := cl.Connect(ctx)
	if err != nil {
		return tryConnectRet{
			err:            errors.Wrap(err, "Could not connect to API Server"),
			needsReconnect: true,
		}
	}

	if err := c.sendInitializeRequest(streamC, publishedServices); err != nil {
		return tryConnectRet{
			err:            errors.Wrap(err, "Could not send init request to API Server"),
			needsReconnect: true,
		}
	}

	connCfg, initAt, err := c.getConnectionConfig(ctx, streamC, publishedServices)
	if err != nil {
		return tryConnectRet{
			err:            err,
			needsReconnect: true,
		}
	}

	ctl, err := newCtl(ctx, streamC, connCfg, initAt)
	if err != nil {
		return tryConnectRet{
			err:            errors.Wrap(err, "Could not initialize controller"),
			needsReconnect: ctx.Err() == nil,
		}
	}

	if err := ctl.start(ctx); err != nil {
		zap.L().Warn("Could not start controller", zap.Error(err))
		if ctx.Err() == nil {
			ctl.devCtl.ReconcileCleanup()
		}
		return tryConnectRet{
			err:            errors.Wrap(err, "Could not start controller"),
			needsReconnect: ctx.Err() == nil,
		}
	}
	defer func() {
		if err := ctl.close(); err != nil {
			zap.L().Warn("Could not cleanly close the controller", zap.Error(err))
			ret.cleanupErr = err
			if ret.err == nil {
				ret.err = errors.Errorf("Could not cleanly close the controller: %+v", err)
			}
			if ret.needsReconnect && ctx.Err() == nil {
				ctl.devCtl.ReconcileCleanup()
			}
		}
	}()

	cliutils.LineNotify("Connected successfully...\n")

	if c.opts.OnEvent != nil {
		c.setEvent(&Event{
			Type:       EventTypeConnected,
			Connection: ctl.devCtl.GetConnectionConfig(),
		})
	}
	if pending := c.getPendingPublishedServices(publishedServices); len(pending) > 0 {
		for _, svc := range pending {
			cliutils.LineWarn("The Service %s does not exist yet. Its published port will be retried while connected.\n", svc.Name)
		}
		retryCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			c.retryPublishedServices(retryCtx, cl, ctl.devCtl.AddPublishedService, publishedServices)
		}()
		defer func() {
			cancel()
			<-done
		}()
	}

	ret = ctl.stateController.waitDisconnected(ctx, func(ctx context.Context) error {
		return probeConnection(ctx, cl)
	})
	return
}

func (c *Connector) getPublishedServicesWithList(ctx context.Context,
	cl userv1.MainServiceClient) ([]*cliconfigv1.Connection_Preferences_PublishedService, error) {
	return c.getPublishedServicesWithListFor(ctx, cl, c.opts.PublishServices)
}

func (c *Connector) getPublishedServicesWithListFor(ctx context.Context,
	cl userv1.MainServiceClient, services []*PublishedService) ([]*cliconfigv1.Connection_Preferences_PublishedService, error) {
	ctx, cancel := context.WithTimeout(ctx, publishedServiceLookupTimeout)
	defer cancel()

	zap.L().Debug("Listing available Services to publish ports")
	found := make([]*cliconfigv1.Connection_Preferences_PublishedService, len(services))
	var previous []string
	for page := uint32(0); ; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		svcList, err := cl.ListService(ctx, &userv1.ListServiceOptions{Common: &metav1.CommonListOptions{Page: page}})
		if err != nil {
			return nil, err
		}
		if svcList == nil {
			return nil, errors.Errorf("The API Server returned an empty Service list response")
		}
		var names []string
		for _, svc := range svcList.Items {
			names = append(names, svc.GetMetadata().GetName())
		}
		if page > 0 && len(names) > 0 && slices.Equal(previous, names) {
			return nil, errors.Errorf("The API Server returned the same Service list page repeatedly")
		}
		previous = names
		var missing int
		for i, svc := range services {
			if found[i] != nil {
				continue
			}
			published, err := c.doGetPublishedServiceWithList(svcList, svc)
			if grpcerr.IsNotFound(err) {
				missing++
				continue
			}
			if err != nil {
				return nil, err
			}
			found[i] = published
		}
		if missing == 0 || !svcList.GetListResponseMeta().GetHasMore() {
			break
		}
	}
	var ret []*cliconfigv1.Connection_Preferences_PublishedService
	for _, svc := range found {
		if svc != nil {
			ret = append(ret, svc)
		}
	}

	return ret, nil
}

func (c *Connector) doGetPublishedServiceWithList(svcList *userv1.ServiceList,
	arg *PublishedService) (*cliconfigv1.Connection_Preferences_PublishedService, error) {

	getService := func(svcList *userv1.ServiceList, name string) *userv1.Service {
		for _, itm := range svcList.Items {
			if itm.GetMetadata() != nil && cliutils.GetServiceFullNameFromName(itm.Metadata.Name) == cliutils.GetServiceFullNameFromName(name) {
				return itm
			}
		}
		return nil
	}

	svc := getService(svcList, arg.Name)
	if svc == nil {
		return nil, status.Errorf(codes.NotFound, "The Service %s does not exist", arg.Name)
	}
	if svc.GetSpec() == nil || svc.GetStatus() == nil {
		return nil, errors.Errorf("The published Service %s has an incomplete configuration", arg.Name)
	}

	return c.getPublishedServiceFromService(svc, arg), nil
}

type parsePublishedServiceResult struct {
	svc  string
	addr string
	port int
}

func parsePublishedService(arg string) (*parsePublishedServiceResult, error) {
	parts := strings.SplitN(arg, ":", 2)
	if len(parts) != 2 {
		return nil, errors.Errorf(
			"Invalid published Service %s. It must be: `service:hostPort`, `service.namespace:hostPort` or `service:hostAddress:hostPort`", arg)
	}

	ret := &parsePublishedServiceResult{
		svc: parts[0],
	}

	_, err := cliutils.ParseServiceNamespace(ret.svc)
	if err != nil {
		return nil, err
	}

	if strings.Contains(parts[1], ":") {
		addr, port, err := net.SplitHostPort(parts[1])
		if err != nil {
			return nil, err
		}

		switch addr {
		case "localhost":
		default:
			if !govalidator.IsIP(addr) {
				return nil, errors.Errorf("Invalid IP address: %s", addr)
			}
		}

		ret.addr = addr

		hostPort, err := strconv.ParseInt(port, 10, 32)
		if err != nil {
			return nil, err
		}

		if !govalidator.IsPort(fmt.Sprintf("%d", hostPort)) {
			return nil, errors.Errorf("Invalid port: %d", hostPort)
		}

		ret.port = int(hostPort)
	} else {
		ret.addr = "localhost"

		hostPort, err := strconv.ParseInt(parts[1], 10, 32)
		if err != nil {
			return nil, err
		}

		if !govalidator.IsPort(fmt.Sprintf("%d", hostPort)) {
			return nil, errors.Errorf("Invalid port: %d", hostPort)
		}

		ret.port = int(hostPort)
	}

	return ret, nil
}
