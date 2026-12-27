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

package octovigilc

import (
	"context"
	"fmt"
	"math"
	"time"

	grpc_retry "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/retry"
	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/spiffec"
	"github.com/octelium/octelium/pkg/utils/ldflags"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
)

const (
	keepaliveTime         = 30 * time.Second
	keepaliveTimeout      = 10 * time.Second
	keepaliveMinTime      = 15 * time.Second
	maxConnectionAge      = 5 * time.Minute
	maxConnectionAgeGrace = 30 * time.Second
)

type Client struct {
	internalC coctovigilv1.InternalServiceClient
}

func NewClient(ctx context.Context) (*Client, error) {

	host := fmt.Sprintf("octelium-octovigil.octelium.svc:%d", GetPort())
	if ldflags.IsTest() {
		host = fmt.Sprintf("localhost:%d", GetPort())
	}

	opts := getDialOpts()

	cred, err := spiffec.GetGRPCClientCred(ctx, nil)
	if err != nil {
		return nil, err
	}

	opts = append(opts, cred)

	grpcConn, err := grpc.NewClient(
		host,
		opts...,
	)
	if err != nil {
		return nil, err
	}

	ret := &Client{
		internalC: coctovigilv1.NewInternalServiceClient(grpcConn),
	}

	return ret, nil
}

func getDialOpts() []grpc.DialOption {

	unaryTries := uint(3)

	retryCodes := []codes.Code{
		codes.Unavailable,
	}

	unaryMiddlewares := []grpc.UnaryClientInterceptor{
		metrics.UnaryClientInterceptor(),
		grpc_retry.UnaryClientInterceptor(
			grpc_retry.WithMax(unaryTries),
			grpc_retry.WithBackoff(grpc_retry.BackoffLinearWithJitter(100*time.Millisecond, 0.2)),
			grpc_retry.WithCodes(retryCodes...)),
	}

	streamMiddlewares := []grpc.StreamClientInterceptor{
		grpc_retry.StreamClientInterceptor(
			grpc_retry.WithMax(math.MaxUint32),
			grpc_retry.WithBackoff(grpc_retry.BackoffLinear(1000*time.Millisecond)),
			grpc_retry.WithCodes(retryCodes...)),
	}

	return []grpc.DialOption{
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(16*1024*1024),
			grpc.MaxCallSendMsgSize(16*1024*1024),
		),
		grpc.WithChainUnaryInterceptor(unaryMiddlewares...),
		grpc.WithChainStreamInterceptor(streamMiddlewares...),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                keepaliveTime,
			Timeout:             keepaliveTimeout,
			PermitWithoutStream: true,
		}),
	}
}

func GetServerKeepaliveOpts() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionAge:      maxConnectionAge,
			MaxConnectionAgeGrace: maxConnectionAgeGrace,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             keepaliveMinTime,
			PermitWithoutStream: true,
		}),
	}
}

func (c *Client) InternalC() coctovigilv1.InternalServiceClient {
	return c.internalC
}

type ClientInterface interface {
	InternalC() coctovigilv1.InternalServiceClient
}

func GetPort() int {
	if ldflags.IsTest() {
		return 48234
	}
	return 8080
}
