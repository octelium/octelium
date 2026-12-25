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

package apiserver

import (
	"context"
	"net"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/serr"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/commoninit"
	"github.com/octelium/octelium/cluster/common/healthcheck"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/userctx"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/common/watchers"
	"github.com/octelium/octelium/pkg/grpcerr"
	"go.uber.org/zap"
	"google.golang.org/grpc"

	gwcontroller "github.com/octelium/octelium/cluster/apiserver/apiserver/controllers/gateways"
	svccontroller "github.com/octelium/octelium/cluster/apiserver/apiserver/controllers/services"
	sesscontroller "github.com/octelium/octelium/cluster/apiserver/apiserver/controllers/sessions"
)

const shutdownTimeout = 15 * time.Second

func Run(ctx context.Context) error {

	zap.L().Debug("Starting octelium API server...")

	octeliumC, err := octeliumc.NewClient(ctx)
	if err != nil {
		return err
	}

	if err := commoninit.Run(ctx, nil); err != nil {
		return err
	}

	lis, err := net.Listen("tcp", vutils.ManagedServiceAddr)
	if err != nil {
		return err
	}

	srv := admin.NewServer(&admin.Opts{
		OcteliumC: octeliumC,
	})
	usrSrv := user.NewServer(octeliumC)

	gwCtl := gwcontroller.NewController(octeliumC, usrSrv.ConnServer())
	svcCtl := svccontroller.NewController(octeliumC, usrSrv.ConnServer())
	sessCtl := sesscontroller.NewController(octeliumC, usrSrv.ConnServer())

	{
		watcher := watchers.NewCoreV1(octeliumC)
		if err := watcher.Service(ctx, nil, svcCtl.OnAdd, svcCtl.OnUpdate, svcCtl.OnDelete); err != nil {
			return err
		}

		if err := watcher.Session(ctx, nil, sessCtl.OnAdd, sessCtl.OnUpdate, sessCtl.OnDelete); err != nil {
			return err
		}
	}

	{
		if err := watchers.NewCoreV1(octeliumC).
			Gateway(ctx, nil, gwCtl.OnAdd, gwCtl.OnUpdate, gwCtl.OnDelete); err != nil {
			return err
		}
	}

	zap.L().Debug("starting gRPC server....")

	mdlwr, err := userctx.New(ctx, octeliumC)
	if err != nil {
		return err
	}

	s := newGRPCServer(
		grpc.ChainStreamInterceptor(mdlwr.StreamServerInterceptor()),
		grpc.ChainUnaryInterceptor(mdlwr.UnaryServerInterceptor()),
	)
	corev1.RegisterMainServiceServer(s, srv)
	userv1.RegisterMainServiceServer(s, usrSrv)

	go func() {
		zap.L().Debug("running gRPC server.")
		if err := s.Serve(lis); err != nil {
			zap.L().Info("gRPC server closed", zap.Error(err))
		}
	}()

	healthcheck.Run(vutils.HealthCheckPortManagedService)
	zap.L().Info("API Server is now running")
	<-ctx.Done()
	zap.L().Debug("Shutting down gRPC server")
	if err := stopGRPCServer(s, shutdownTimeout); err != nil {
		zap.L().Warn("Timed out waiting for gRPC server to stop", zap.Error(err))
	}

	return nil
}

func newGRPCServer(opts ...grpc.ServerOption) *grpc.Server {
	return grpc.NewServer(append([]grpc.ServerOption{
		grpc.ReadBufferSize(32 * 1024),
		grpc.WaitForHandlers(true),
		grpc.ChainUnaryInterceptor(unaryErrInterceptor),
		grpc.ChainStreamInterceptor(streamErrInterceptor),
	}, opts...)...)
}

func unaryErrInterceptor(ctx context.Context, req any,
	info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	ret, err := handler(ctx, req)
	return ret, getPublicErr(err)
}

func streamErrInterceptor(srv any, stream grpc.ServerStream,
	info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	return getPublicErr(handler(srv, stream))
}

func getPublicErr(err error) error {
	if grpcerr.IsUnavailable(err) {
		return serr.InternalWithErr(err)
	}

	return err
}

func stopGRPCServer(s *grpc.Server, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	doneCh := make(chan struct{})
	go func() {
		s.Stop()
		close(doneCh)
	}()

	select {
	case <-doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
