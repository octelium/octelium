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

package metrics

import (
	"context"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func UnaryServerInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any,
		info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		startedAt := time.Now()

		resp, err := handler(ctx, req)

		statusCode := getStatusCode(err)
		RPCServerCallDuration.RecordSince(ctx, startedAt,
			getRPCAttributes(info.FullMethod, statusCode, isServerError(statusCode))...)

		return resp, err
	}
}

type rpcClientAttributesKey struct{}

func WithRPCClientAttributes(ctx context.Context, attrs ...attribute.KeyValue) context.Context {
	return context.WithValue(ctx, rpcClientAttributesKey{}, attrs)
}

func getRPCClientAttributes(ctx context.Context) []attribute.KeyValue {
	ret, _ := ctx.Value(rpcClientAttributesKey{}).([]attribute.KeyValue)
	return ret
}

func UnaryClientInterceptor() grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any,
		cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		startedAt := time.Now()

		err := invoker(ctx, method, req, reply, cc, opts...)

		statusCode := getStatusCode(err)
		RPCClientCallDuration.RecordSince(ctx, startedAt,
			append(getRPCAttributes(method, statusCode, statusCode != codes.OK),
				getRPCClientAttributes(ctx)...)...)

		return err
	}
}

func getStatusCode(err error) codes.Code {
	if st, ok := status.FromError(err); ok {
		return st.Code()
	}

	return status.FromContextError(err).Code()
}

func isServerError(arg codes.Code) bool {
	switch arg {
	case codes.Unknown,
		codes.DeadlineExceeded,
		codes.Unimplemented,
		codes.Internal,
		codes.Unavailable,
		codes.DataLoss:
		return true
	default:
		return false
	}
}

func getRPCAttributes(fullMethod string, statusCode codes.Code, isError bool) []attribute.KeyValue {
	val := code.Code(statusCode).String()

	ret := []attribute.KeyValue{
		AttrRPCSystemName.String("grpc"),
		AttrRPCMethod.String(strings.TrimPrefix(fullMethod, "/")),
		AttrRPCResponseStatusCode.String(val),
	}

	if isError {
		ret = append(ret, AttrErrorType.String(val))
	}

	return ret
}
