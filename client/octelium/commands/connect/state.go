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
	"time"

	"github.com/octelium/octelium/apis/client/cliconfigv1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/client/common/authenticator"
	"github.com/octelium/octelium/client/common/cliutils"
	"github.com/octelium/octelium/client/octelium/commands/connect/controller"
	"github.com/octelium/octelium/client/octelium/commands/connect/proxy"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

type stateController struct {
	c                     *cliconfigv1.Connection
	initAt                time.Time
	ctl                   *controller.Controller
	proxy                 *proxy.Controller
	getConnErrCh          chan error
	apiserverDisconnectCh chan struct{}
	resumeCh              chan time.Duration
	streamC               userv1.MainService_ConnectClient
}

func newStateController(c *cliconfigv1.Connection,
	ctl *controller.Controller,
	proxy *proxy.Controller,

	streamC userv1.MainService_ConnectClient,
) *stateController {

	return &stateController{
		c:                     c,
		ctl:                   ctl,
		proxy:                 proxy,
		getConnErrCh:          make(chan error, 1),
		apiserverDisconnectCh: make(chan struct{}),
		resumeCh:              make(chan time.Duration, 1),
		streamC:               streamC,
	}
}

func (c *stateController) Start(ctx context.Context) error {
	zap.L().Debug("Starting state controller")
	go c.doStartLoop(ctx)
	go c.doStartKeepAliveLoop(ctx)
	go c.doStartSuspendLoop(ctx)
	return nil
}

func (c *stateController) doStartSuspendLoop(ctx context.Context) {
	tickerCh := time.NewTicker(suspendCheckInterval)
	defer tickerCh.Stop()

	defer zap.L().Debug("doStartSuspendLoop exiting....")

	watchSuspend(ctx, tickerCh.C, time.Now, c.resumeCh)
}

func (c *stateController) waitDisconnected(ctx context.Context,
	probeFn func(ctx context.Context) error) tryConnectRet {
	for {
		select {
		case <-ctx.Done():
			cliutils.LineInfo("Received shutdown signal\n")
			return tryConnectRet{
				isConnected: true,
			}
		case err := <-c.getConnErrCh:
			return tryConnectRet{
				err:            err,
				needsReconnect: true,
				isConnected:    true,
			}
		case <-c.apiserverDisconnectCh:
			cliutils.LineInfo("Disconnected by API Server\n")
			return tryConnectRet{
				isConnected:       true,
				isClosedByCluster: true,
			}
		case suspended := <-c.resumeCh:
			zap.L().Debug("Checking the Connection after the host has resumed",
				zap.Duration("suspended", suspended))

			if err := probeFn(ctx); err != nil {
				if ctx.Err() != nil {
					continue
				}

				return tryConnectRet{
					err:            errors.Wrap(err, "Lost the Connection while the host was suspended"),
					needsReconnect: true,
					isConnected:    true,
					isResumed:      true,
				}
			}

			zap.L().Debug("The Connection is still alive after the host has resumed")
		}
	}
}

func (c *stateController) doStartKeepAliveLoop(ctx context.Context) {
	tickerCh := time.NewTicker(5 * time.Minute)
	defer tickerCh.Stop()

	defer zap.L().Debug("doStartKeepAliveLoop exiting....")
	for {
		select {
		case <-ctx.Done():
			return
		case <-tickerCh.C:
			if err := c.streamC.Send(&userv1.ConnectRequest{
				Type: &userv1.ConnectRequest_KeepAlive_{
					KeepAlive: &userv1.ConnectRequest_KeepAlive{
						SetAt: pbutils.Now(),
					},
				},
			}); err != nil {
				zap.L().Debug("Could not send keepAlive in doStartKeepAliveLoop", zap.Error(err))
			}
		}
	}
}

func (c *stateController) doStartLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			zap.L().Debug("State controller loop ctx done")
			return
		default:
			resp, err := c.streamC.Recv()
			if err != nil {
				zap.L().Debug("Error in receiving the stream", zap.Error(err))
				c.getConnErrCh <- errors.Wrap(err, "Abruptly disconnected by API Server")
				return
			}

			if resp == nil || resp.Event == nil {
				zap.L().Debug("Skipping a ConnectResponse with no known event")
				continue
			}

			if c.shouldSkipConnectResponseMessage(resp) {
				zap.L().Debug("Skipping old response message", zap.Any("resp", resp))
				continue
			}

			if c.isDisconnect(resp) {
				zap.L().Debug("Got disconnected msg")
				close(c.apiserverDisconnectCh)
				return
			}

			if err := c.handleState(ctx, resp); err != nil {
				zap.L().Error("Could not handle state", zap.Error(err))
				c.getConnErrCh <- errors.Wrap(err, "Could not apply connection state")
				return
			}
		}
	}
}

func (c *stateController) shouldSkipConnectResponseMessage(r *userv1.ConnectResponse) bool {
	if c.initAt.IsZero() || r == nil ||
		r.CreatedAt == nil || !r.CreatedAt.IsValid() || r.CreatedAt.AsTime().IsZero() {
		return false
	}

	return r.CreatedAt.AsTime().Before(c.initAt)
}

func (c *stateController) isDisconnect(state *userv1.ConnectResponse) bool {
	switch state.GetEvent().(type) {
	case *userv1.ConnectResponse_Disconnect_:
		return true
	default:
		return false
	}
}

func (c *stateController) handleState(ctx context.Context, state *userv1.ConnectResponse) error {

	switch event := state.GetEvent().(type) {
	case *userv1.ConnectResponse_AddGateway_:
		gw := state.Event.(*userv1.ConnectResponse_AddGateway_).AddGateway.Gateway
		zap.L().Debug("Adding Gateway", zap.Any("gw", gw))
		if err := c.ctl.AddGateway(ctx, gw); err != nil {
			return errors.Errorf("Could not add gw: %+v", err)
		}

	case *userv1.ConnectResponse_UpdateGateway_:
		gw := state.Event.(*userv1.ConnectResponse_UpdateGateway_).UpdateGateway.Gateway
		zap.L().Debug("Updating Gateway", zap.Any("gw", gw))
		if err := c.ctl.UpdateGateway(ctx, gw); err != nil {
			return errors.Errorf("Could not update gw: %+v", err)
		}

	case *userv1.ConnectResponse_DeleteGateway_:
		gwID := state.Event.(*userv1.ConnectResponse_DeleteGateway_).DeleteGateway.Id
		zap.L().Debug("Deleting Gateway", zap.String("id", gwID))
		if err := c.ctl.DeleteGateway(ctx, gwID); err != nil {
			return errors.Errorf("Could not add gw: %+v", err)
		}

	case *userv1.ConnectResponse_UpdateDNS_:
		dns := state.Event.(*userv1.ConnectResponse_UpdateDNS_).UpdateDNS.Dns
		zap.L().Debug("Updating DNS", zap.Any("dns", dns))
		if err := c.ctl.UpdateDNS(dns); err != nil {
			return errors.Errorf("Could not set DNS: %+v", err)
		}
	case *userv1.ConnectResponse_AddService_:
		if c.c.GetPreferences().GetServeOpts().GetProxyMode() == cliconfigv1.Connection_Preferences_ServeOpts_NONE || c.proxy == nil {
			return nil
		}
		if event == nil {
			return errors.Errorf("Missing add Service event")
		}
		svc := state.GetAddService().GetService()
		zap.L().Debug("Adding Service", zap.Any("svc", svc))
		return c.proxy.AddService(svc)

	case *userv1.ConnectResponse_UpdateService_:
		if c.c.GetPreferences().GetServeOpts().GetProxyMode() == cliconfigv1.Connection_Preferences_ServeOpts_NONE || c.proxy == nil {
			return nil
		}
		if event == nil {
			return errors.Errorf("Missing update Service event")
		}
		svc := state.GetUpdateService().GetService()
		zap.L().Debug("Updating Service", zap.Any("svc", svc))
		return c.proxy.UpdateService(svc)

	case *userv1.ConnectResponse_DeleteService_:
		if c.c.GetPreferences().GetServeOpts().GetProxyMode() == cliconfigv1.Connection_Preferences_ServeOpts_NONE || c.proxy == nil {
			return nil
		}
		if event == nil {
			return errors.Errorf("Missing delete Service event")
		}
		svcName := state.GetDeleteService().GetName()
		zap.L().Debug("Deleting Service", zap.String("svc", svcName))
		return c.proxy.DeleteService(svcName)

	case *userv1.ConnectResponse_State:
		zap.L().Debug("Setting the state")
		connection := state.Event.(*userv1.ConnectResponse_State).State
		if err := c.ctl.SetConnectionState(connection); err != nil {
			return err
		}

	case *userv1.ConnectResponse_Reauthenticate_:
		go c.reauthenticate(ctx)

	default:
		zap.L().Warn("Unhandled event", zap.Any("state", state))
	}

	return nil
}

func (c *stateController) reauthenticate(ctx context.Context) {
	if err := authenticator.Reauthenticate(ctx, c.c.GetInfo().GetCluster().GetDomain()); err != nil {
		zap.L().Warn("Could not reauthenticate", zap.Error(err))
		cliutils.LineWarn("Your Session requires authentication with an Authenticator. " +
			"Use the \"octelium auth authenticator\" command to regain access\n")
		return
	}

	zap.L().Debug("Successfully reauthenticated")
}
