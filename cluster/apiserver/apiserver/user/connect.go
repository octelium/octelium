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

package user

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"sync"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/serr"
	"github.com/octelium/octelium/cluster/common/apivalidation"
	"github.com/octelium/octelium/cluster/common/grpcutils"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/upstream"
	"github.com/octelium/octelium/cluster/common/userctx"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/common/wgutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"go.uber.org/zap"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	connectStateTimeout      = 30 * time.Second
	connectInitializeTimeout = 30 * time.Second

	lastSeenUpdateInterval = 15 * time.Minute
	lastSeenUpdateJitter   = 5 * time.Minute
	lastSeenRetryInterval  = 1 * time.Minute
	lastSeenUpdateTimeout  = 30 * time.Second

	connectMaxAttempts    = 5
	disconnectMaxAttempts = 5

	hostedServicesPageSize    = 500
	hostedServicesMaxPageSize = 32 * 1024 * 1024
)

func checkIfCanConnect(i *userctx.UserCtx) error {
	switch {
	case ucorev1.ToSession(i.Session).IsClient():
		return nil
	default:
		return serr.InvalidArg("Invalid Session type")
	}
}

func (s *Server) Connect(stream userv1.MainService_ConnectServer) error {
	ctx := stream.Context()

	i, err := userctx.GetUserCtx(ctx)
	if err != nil {
		return err
	}

	if err := checkIfCanConnect(i); err != nil {
		return err
	}

	initReq, err := recvConnectInitialize(stream, connectInitializeTimeout)
	if err != nil {
		return err
	}
	req := initReq.GetInitialize()
	if req == nil {
		return serr.InvalidArg("First message must be initialize")
	}

	connType := getConnectionType(req)
	startedAt := time.Now()

	connState, curConn, err := s.setupConnection(ctx, i, req)
	if err != nil {
		recordConnectionSetup(ctx, connType, startedAt, err)
		return err
	}

	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := s.doDisconnectConnection(ctx, i, curConn); err != nil {
			zap.L().Warn("Could not disconnect the Connection",
				zap.String("name", i.Session.Metadata.Name), zap.Error(err))
			if !grpcerr.IsNotFound(err) {
				metrics.ClientConnectionCleanupFailures.Add(ctx, 1)
			}
		}
	}()

	if err := stream.Send(connState); err != nil {
		recordConnectionSetup(ctx, connType, startedAt, errSendState)
		return serr.InternalWithErr(err)
	}

	recordConnectionSetup(ctx, connType, startedAt, nil)

	zap.L().Debug("Starting the connect loop", zap.String("sessionName", i.Session.Metadata.Name))

	lastSeenTimer := time.NewTimer(getLastSeenUpdateInterval())
	defer lastSeenTimer.Stop()

	cs := s.connServer.addConnectedSess(stream.Context(), i, curConn, stream)
	defer s.connServer.removeConnectedSess(cs)

	recvErrCh := make(chan error, 1)
	go func() {
		defer zap.L().Debug("Exiting Connect recv loop", zap.String("session", i.Session.Metadata.Name))
		for {
			msg, err := recvConnectRequest(stream)
			if err != nil {
				recvErrCh <- err
				return
			}
			switch msg.Type.(type) {
			case *userv1.ConnectRequest_KeepAlive_:
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			zap.L().Debug("Exiting GetConnectionState",
				zap.String("sessName", i.Session.Metadata.Name), zap.Error(ctx.Err()))
			return nil
		case <-cs.Done():
			zap.L().Debug("connectedSession closed",
				zap.String("sessName", i.Session.Metadata.Name))
			return nil
		case err := <-recvErrCh:
			zap.L().Debug("Client stream closed", zap.Error(err))
			return nil
		case <-lastSeenTimer.C:
			isActive, err := s.setConnectionLastSeen(ctx, i.Session.Metadata.Uid, curConn)
			if err != nil {
				zap.L().Warn("Could not update the lastSeen of the Connection",
					zap.String("name", i.Session.Metadata.Name), zap.Error(err))
			}
			if !isActive {
				zap.L().Debug("The Connection is no longer active. Exiting the loop",
					zap.String("name", i.Session.Metadata.Name))
				cs.setDisconnected()
				return nil
			}

			lastSeenTimer.Reset(getNextLastSeenUpdateInterval(err))
		}
	}
}

func (s *Server) setupConnection(ctx context.Context, i *userctx.UserCtx,
	req *userv1.ConnectRequest_Initialize) (
	*userv1.ConnectResponse, *corev1.Session_Status_Connection, error) {

	release, err := s.setupLimiter.acquire(ctx, i.Session.Metadata.Uid)
	if err != nil {
		return nil, nil, err
	}
	defer release()

	s.connServer.setReplacing(i.Session.Metadata.Uid, true)

	if _, err := s.doDisconnect(ctx, i); err != nil {
		s.connServer.setReplacing(i.Session.Metadata.Uid, false)
		return nil, nil, err
	}

	return s.doInitConnect(ctx, req)
}

func getConnectionType(req *userv1.ConnectRequest_Initialize) corev1.Session_Status_Connection_Type {
	switch req.ConnectionType {
	case userv1.ConnectRequest_Initialize_QUICV0:
		return corev1.Session_Status_Connection_QUICV0
	default:
		return corev1.Session_Status_Connection_WIREGUARD
	}
}

func getLastSeenUpdateInterval() time.Duration {
	return lastSeenUpdateInterval +
		time.Duration(utilrand.GetRandomRangeMath(0, int(lastSeenUpdateJitter)))
}

func getNextLastSeenUpdateInterval(err error) time.Duration {
	if err != nil {
		return lastSeenRetryInterval
	}

	return getLastSeenUpdateInterval()
}

func (s *Server) setConnectionLastSeen(ctx context.Context,
	sessUID string, curConn *corev1.Session_Status_Connection) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, lastSeenUpdateTimeout)
	defer cancel()

	sess, err := s.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: sessUID})
	if err != nil {
		if grpcerr.IsNotFound(err) {
			return false, nil
		}
		return true, err
	}

	if !isSameConnection(sess.Status.Connection, curConn) {
		return false, nil
	}

	sess.Status.Connection.LastSeenAt = pbutils.Now()
	if _, err := s.octeliumC.CoreC().UpdateSession(ctx, sess); err != nil {
		if grpcerr.IsNotFound(err) {
			return false, nil
		}
		return true, err
	}

	return true, nil
}

func recvConnectInitialize(stream userv1.MainService_ConnectServer,
	timeout time.Duration) (*userv1.ConnectRequest, error) {

	type recvResult struct {
		msg *userv1.ConnectRequest
		err error
	}

	resCh := make(chan recvResult, 1)
	go func() {
		msg, err := recvConnectRequest(stream)
		resCh <- recvResult{
			msg: msg,
			err: err,
		}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case res := <-resCh:
		if res.err != nil {
			return nil, serr.InternalWithErr(res.err)
		}
		return res.msg, nil
	case <-timer.C:
		return nil, status.Errorf(codes.DeadlineExceeded,
			"The initialize message has not been received within %s", timeout)
	case <-stream.Context().Done():
		return nil, status.FromContextError(stream.Context().Err()).Err()
	}
}

func recvConnectRequest(
	stream userv1.MainService_ConnectServer) (msg *userv1.ConnectRequest, err error) {
	defer vutils.RecoverErr(&err)

	return stream.Recv()
}

func (s *Server) DoInitConnect(ctx context.Context,
	req *userv1.ConnectRequest_Initialize) (*userv1.ConnectResponse, error) {
	connState, _, err := s.doInitConnect(ctx, req)
	return connState, err
}

func (s *Server) doInitConnect(ctx context.Context,
	req *userv1.ConnectRequest_Initialize) (
	*userv1.ConnectResponse, *corev1.Session_Status_Connection, error) {

	i, err := userctx.GetUserCtx(ctx)
	if err != nil {
		return nil, nil, err
	}

	var sess *corev1.Session
	var cc *corev1.ClusterConfig
	var sessErr, ccErr error

	{
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			defer vutils.RecoverErr(&sessErr)
			sess, sessErr = s.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: i.Session.Metadata.Uid})
		}()

		go func() {
			defer wg.Done()
			defer vutils.RecoverErr(&ccErr)
			cc, ccErr = s.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		}()

		wg.Wait()
	}

	if sessErr != nil {
		return nil, nil, serr.InternalWithErr(sessErr)
	}

	if ccErr != nil {
		return nil, nil, serr.InternalWithErr(ccErr)
	}

	hasV4 := req.L3Mode == userv1.ConnectRequest_Initialize_V4 || req.L3Mode == userv1.ConnectRequest_Initialize_BOTH
	hasV6 := req.L3Mode == userv1.ConnectRequest_Initialize_V6 || req.L3Mode == userv1.ConnectRequest_Initialize_BOTH

	if hasV4 && !ucorev1.ToClusterConfig(cc).HasV4() {
		return nil, nil, serr.InvalidArg("The Cluster does not support v4 only networking")
	}

	if hasV6 && !ucorev1.ToClusterConfig(cc).HasV6() {
		return nil, nil, serr.InvalidArg("The Cluster does not support v6 only networking")
	}

	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, nil, serr.InternalWithErr(err)
	}

	reqServices, err := func() ([]*corev1.Session_Status_Connection_ServiceOptions_RequestedService, error) {
		if req.ServiceOptions == nil {
			return nil, nil
		}

		if req.ServiceOptions.PortStart != 0 {
			if err := apivalidation.ValidatePort(int(req.ServiceOptions.PortStart)); err != nil {
				return nil, err
			}
		}

		if len(req.ServiceOptions.Services) == 0 {
			return nil, nil
		}

		if len(req.ServiceOptions.Services) > 256 {
			return nil, serr.InvalidArg("Too many Services to serve")
		}

		var ret []*corev1.Session_Status_Connection_ServiceOptions_RequestedService
		for _, svcReq := range req.ServiceOptions.Services {

			svcName := vutils.GetServiceFullNameFromName(svcReq.Name)
			if err := apivalidation.ValidateName(svcName, 0, 1); err != nil {
				return nil, err
			}

			svc, err := s.octeliumC.CoreC().GetService(ctx,
				&rmetav1.GetOptions{Name: svcName})
			if err != nil {
				switch {
				case grpcerr.IsNotFound(err):
					zap.L().Debug("The served Service does not exist. Skipping....", zap.String("svc", svcReq.Name))
					continue
				default:
					return nil, serr.InternalWithErr(err)
				}
			}

			if err := apivalidation.CheckIsUserHidden(svc); err != nil {
				return nil, err
			}

			ret = append(ret, &corev1.Session_Status_Connection_ServiceOptions_RequestedService{
				ServiceRef:   umetav1.GetObjectReference(svc),
				NamespaceRef: svc.Status.NamespaceRef,
			})
		}
		return ret, nil
	}()
	if err != nil {
		return nil, nil, err
	}

	publishedServices, err := func() ([]*corev1.Session_Status_Connection_PublishedService, error) {
		if len(req.PublishedServices) == 0 {
			return nil, nil
		}
		if len(req.PublishedServices) > 128 {
			return nil, serr.InvalidArg("Too many published Services")
		}

		var ret []*corev1.Session_Status_Connection_PublishedService
		for _, svcReq := range req.PublishedServices {
			svcName := vutils.GetServiceFullNameFromName(svcReq.Name)
			if err := apivalidation.ValidateName(svcName, 0, 1); err != nil {
				return nil, err
			}

			svc, err := s.octeliumC.CoreC().GetService(ctx,
				&rmetav1.GetOptions{
					Name: svcName,
				})
			if err != nil {
				switch {
				case grpcerr.IsNotFound(err):
					zap.L().Debug("The published Service does not exist. Skipping....", zap.String("svc", svcReq.Name))
					continue
				default:
					return nil, serr.InternalWithErr(err)
				}
			}
			if err := apivalidation.CheckIsUserHidden(svc); err != nil {
				return nil, err
			}

			if !govalidator.IsPort(fmt.Sprintf("%d", svcReq.Port)) {
				return nil, serr.InvalidArg("Invalid port: %d", svcReq.Port)
			}

			switch svcReq.Address {
			case "", "localhost":
			default:
				if !govalidator.IsIP(svcReq.Address) {
					return nil, serr.InvalidArg("Invalid address: %s", svcReq.Address)
				}
			}

			ret = append(ret, &corev1.Session_Status_Connection_PublishedService{
				ServiceRef: umetav1.GetObjectReference(svc),
				Port:       int32(svcReq.Port),
				Address: func() string {
					if svcReq.Address != "" {
						return svcReq.Address
					}
					return "localhost"
				}(),
			})
		}
		return ret, nil
	}()
	if err != nil {
		return nil, nil, err
	}

	if req.ESSHPort != 0 {
		if err := apivalidation.ValidatePort(int(req.ESSHPort)); err != nil {
			return nil, nil, err
		}
	}

	if req.ESOCKS5Port != 0 {
		if err := apivalidation.ValidatePort(int(req.ESOCKS5Port)); err != nil {
			return nil, nil, err
		}
	}

	sess.Status.IsConnected = true
	pubKey := privateKey.PublicKey()
	ed25519Pub, ed25519Priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, grpcutils.InternalWithErr(err)
	}

	sess.Status.Connection = &corev1.Session_Status_Connection{
		StartedAt:         pbutils.Now(),
		Type:              getConnectionType(req),
		PublishedServices: publishedServices,
		IgnoreDNS:         req.IgnoreDNS,

		X25519PublicKey:  pubKey[:],
		Ed25519PublicKey: ed25519Pub[:],
		ESSHEnable:       req.ESSHEnable,
		ESSHPort: func() int32 {
			if !req.ESSHEnable {
				return 0
			}
			if req.ESSHPort != 0 {
				return req.ESSHPort
			}
			return 22022
		}(),
		ESOCKS5Enable: req.ESOCKS5Enable,
		ESOCKS5Port: func() int32 {
			if !req.ESOCKS5Enable {
				return 0
			}
			if req.ESOCKS5Port != 0 {
				return req.ESOCKS5Port
			}
			return 1080
		}(),

		L3Mode: func() corev1.Session_Status_Connection_L3Mode {
			var ret corev1.Session_Status_Connection_L3Mode
			switch ucorev1.ToClusterConfig(cc).GetNetworkMode() {
			case corev1.ClusterConfig_Status_NetworkConfig_DUAL_STACK:
				ret = corev1.Session_Status_Connection_BOTH
			case corev1.ClusterConfig_Status_NetworkConfig_V4_ONLY:
				ret = corev1.Session_Status_Connection_V4
			case corev1.ClusterConfig_Status_NetworkConfig_V6_ONLY:
				ret = corev1.Session_Status_Connection_V6
			}

			if ret == corev1.Session_Status_Connection_BOTH {
				if req.L3Mode == userv1.ConnectRequest_Initialize_V4 {
					ret = corev1.Session_Status_Connection_V4
				}
				if req.L3Mode == userv1.ConnectRequest_Initialize_V6 {
					ret = corev1.Session_Status_Connection_V6
				}
			}

			return ret
		}(),

		ServiceOptions: func() *corev1.Session_Status_Connection_ServiceOptions {
			opts := req.ServiceOptions
			if opts == nil {
				return nil
			}

			return &corev1.Session_Status_Connection_ServiceOptions{
				ServeAll:          opts.ServeAll,
				RequestedServices: reqServices,

				PortStart: func() int32 {
					if opts.PortStart != 0 {
						return opts.PortStart
					}
					return 23000
				}(),
			}
		}(),
	}

	sess.Status.TotalConnections = sess.Status.TotalConnections + 1

	if err := s.addrManager.AddAddress(ctx, sess, cc); err != nil {
		return nil, nil, serr.InternalWithErr(err)
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), connectStateTimeout)
	defer cancel()

	needsRelease := true
	defer func() {
		if needsRelease {
			s.releaseConnectionAddresses(ctx, sess)
		}
	}()

	if req.ServiceOptions != nil {
		svcOpts := req.ServiceOptions

		if svcOpts.ServeAll || len(svcOpts.Services) > 0 {
			if err := s.setConnectionUpstreams(ctx, i.User, sess); err != nil {
				return nil, nil, serr.InternalWithErr(err)
			}
		}
	}

	wgPSKRoot := s.getWireGuardPresharedKeyRoot(ctx, req, sess)
	if len(wgPSKRoot) > 0 {
		sess.Status.Connection.WireguardPresharedKey = true
	}

	connState, err := getConnectionState(ctx, s.octeliumC, sess, cc, privateKey, ed25519Priv)
	if err != nil {
		return nil, nil, err
	}

	connState.GetState().WireguardPresharedKeyRoot = wgPSKRoot

	needsRelease = false
	if err := s.setSessionConnection(ctx, sess); err != nil {
		needsRelease = grpcerr.IsNotFound(err) || grpcerr.IsResourceChanged(err)
		return nil, nil, serr.InternalWithErr(err)
	}

	return connState, sess.Status.Connection, nil
}

func (s *Server) setConnectionUpstreams(ctx context.Context, usr *corev1.User, sess *corev1.Session) error {
	for page := uint32(0); ; page++ {
		svcs, err := s.octeliumC.CoreC().ListService(ctx, &rmetav1.ListOptions{
			SpecLabels: map[string]string{
				fmt.Sprintf("host-user-%s", usr.Metadata.Name): usr.Metadata.Uid,
			},
			Paginate:     true,
			Page:         page,
			ItemsPerPage: hostedServicesPageSize,
		}, grpc.MaxCallRecvMsgSize(hostedServicesMaxPageSize))
		if err != nil {
			if page > 0 && grpcerr.IsNotFound(err) {
				return nil
			}
			return err
		}

		zap.L().Debug("Found candidate Services to serve by User",
			zap.Int("len", len(svcs.Items)), zap.Uint32("page", page), zap.String("user", usr.Metadata.Name))

		for _, svc := range svcs.Items {
			if upstream.ServeService(svc, sess) {
				if err := upstream.SetConnectionUpstreams(ctx, s.octeliumC, sess, svc); err != nil {
					return err
				}
			}
		}

		if svcs.ListResponseMeta == nil || !svcs.ListResponseMeta.HasMore {
			return nil
		}
	}
}

func (s *Server) setSessionConnection(ctx context.Context, sess *corev1.Session) error {
	conn := sess.Status.Connection

	for attempt := 1; ; attempt++ {
		_, err := s.octeliumC.CoreC().UpdateSession(ctx, sess)
		if err == nil || !grpcerr.IsResourceChanged(err) {
			return err
		}

		cur, getErr := s.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: sess.Metadata.Uid})
		if getErr != nil {
			return getErr
		}

		if isSameConnection(cur.Status.Connection, conn) {
			return nil
		}

		if attempt >= connectMaxAttempts || !canRetryConnection(cur, sess) {
			return err
		}

		zap.L().Debug("The Session has changed while connecting it. Retrying...",
			zap.String("uid", sess.Metadata.Uid), zap.Int("attempt", attempt))

		sess = cur
		sess.Status.IsConnected = true
		sess.Status.Connection = conn
		sess.Status.TotalConnections = sess.Status.TotalConnections + 1
	}
}

func canRetryConnection(cur, sess *corev1.Session) bool {
	return cur.Status.TotalConnections+1 == sess.Status.TotalConnections &&
		cur.Status.IsLocked == sess.Status.IsLocked &&
		cur.Status.AuthenticatorAction == sess.Status.AuthenticatorAction &&
		pbutils.IsEqual(cur.Spec, sess.Spec)
}

func (s *Server) getWireGuardPresharedKeyRoot(ctx context.Context,
	req *userv1.ConnectRequest_Initialize, sess *corev1.Session) []byte {
	if !req.WireguardPresharedKey ||
		sess.Status.Connection.Type != corev1.Session_Status_Connection_WIREGUARD {
		return nil
	}

	seed, err := wgutils.GetPresharedKeySeed(ctx, s.octeliumC)
	if err != nil {
		zap.L().Warn("Could not get the WireGuard preshared key seed", zap.Error(err))
		return nil
	}

	ret, err := wgutils.DerivePresharedKeyRoot(seed,
		sess.Metadata.Uid, sess.Status.Connection.X25519PublicKey)
	if err != nil {
		zap.L().Warn("Could not derive the WireGuard preshared key root", zap.Error(err))
		return nil
	}

	return ret
}

func (s *Server) releaseConnectionAddresses(ctx context.Context, sess *corev1.Session) {
	if err := s.addrManager.RemoveAllAddresses(ctx, sess); err != nil {
		zap.L().Warn("Could not release the addresses of the Connection",
			zap.String("sess", sess.Metadata.Name), zap.Error(err))
	}
}

func (s *Server) Disconnect(ctx context.Context, req *userv1.DisconnectRequest) (*userv1.DisconnectResponse, error) {

	i, err := userctx.GetUserCtx(ctx)
	if err != nil {
		return nil, err
	}

	_, err = s.doDisconnect(ctx, i)
	if err != nil {
		return nil, err
	}

	return &userv1.DisconnectResponse{}, nil
}

func (s *Server) doDisconnect(ctx context.Context, i *userctx.UserCtx) (*userv1.DisconnectResponse, error) {
	return s.doDisconnectConnection(ctx, i, nil)
}

func (s *Server) doDisconnectConnection(ctx context.Context, i *userctx.UserCtx,
	curConn *corev1.Session_Status_Connection) (*userv1.DisconnectResponse, error) {

	if err := checkIfCanConnect(i); err != nil {
		return nil, err
	}
	zap.L().Debug("Starting disconnecting Session", zap.String("uid", i.Session.Metadata.Uid))

	for attempt := 1; ; attempt++ {
		resp, err := s.tryDisconnectConnection(ctx, i, curConn)
		if err == nil || !grpcerr.IsResourceChanged(err) || attempt >= disconnectMaxAttempts {
			return resp, err
		}

		zap.L().Debug("The Session has changed while disconnecting it. Retrying...",
			zap.String("uid", i.Session.Metadata.Uid), zap.Int("attempt", attempt))
	}
}

func (s *Server) tryDisconnectConnection(ctx context.Context, i *userctx.UserCtx,
	curConn *corev1.Session_Status_Connection) (*userv1.DisconnectResponse, error) {

	sess, err := s.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: i.Session.Metadata.Uid})
	if err != nil {
		if grpcerr.IsNotFound(err) {
			return nil, grpcutils.NotFound("Session has been removed")
		}
		return nil, serr.InternalWithErr(err)
	}

	switch sess.Status.Type {
	case corev1.Session_Status_CLIENT:
	default:
		return nil, serr.InvalidArg("Session type must be CLIENT")
	}

	if !sess.Status.IsConnected || sess.Status.Connection == nil {
		return &userv1.DisconnectResponse{}, nil
	}

	if curConn != nil && !isSameConnection(sess.Status.Connection, curConn) {
		zap.L().Debug(
			"The Session is now using a newer Connection. Nothing to be disconnected...",
			zap.String("uid", sess.Metadata.Uid))
		return &userv1.DisconnectResponse{}, nil
	}

	conn := sess.Status.Connection

	upstream.SetDisconnected(sess, pbutils.Now())

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), connectStateTimeout)
	defer cancel()

	if _, err := s.octeliumC.CoreC().UpdateSession(ctx, sess); err != nil {
		return nil, serr.InternalWithErr(err)
	}

	s.releaseConnectionAddresses(ctx, &corev1.Session{
		Metadata: sess.Metadata,
		Status: &corev1.Session_Status{
			Connection: conn,
		},
	})

	zap.L().Debug("Successfully disconnected Session", zap.String("sess", i.Session.Metadata.Name))

	return &userv1.DisconnectResponse{}, nil
}

func isSameConnection(a, b *corev1.Session_Status_Connection) bool {
	if a == nil || b == nil {
		return false
	}

	if len(a.X25519PublicKey) == 0 || len(b.X25519PublicKey) == 0 {
		return pbutils.IsEqual(a.StartedAt, b.StartedAt)
	}

	return bytes.Equal(a.X25519PublicKey, b.X25519PublicKey)
}
