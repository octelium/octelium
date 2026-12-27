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

package otelutils

import (
	"context"

	"github.com/octelium/octelium/cluster/common/components"
	"github.com/octelium/octelium/cluster/common/components/otelcore"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/pkg/grpcerr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/log"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

type otelErrorHandler struct {
}

func (h *otelErrorHandler) Handle(err error) {
	switch {
	case grpcerr.IsUnavailable(err):
		return
	}
	zap.L().Debug("OTEL error", zap.Error(err))
}

func RunOTEL(ctx context.Context) error {

	conn, err := getGRPCConn(ctx, "")
	if err != nil {
		return err
	}

	if err := runMetrics(ctx, conn); err != nil {
		return err
	}

	logProvider, err := newLoggerProvider(ctx, conn)
	if err != nil {
		return err
	}

	otel.SetLoggerProvider(logProvider)
	components.OnExit(getShutdownFn(conn, logProvider.Shutdown))

	zap.ReplaceGlobals(newZapLogger(zap.L(), getComponentLogger()))

	return nil
}

func RunMetrics(ctx context.Context) error {

	conn, err := getGRPCConn(ctx, "")
	if err != nil {
		return err
	}

	return runMetrics(ctx, conn)
}

func runMetrics(ctx context.Context, conn *grpc.ClientConn) error {

	metricProvider, err := newMetricsProvider(ctx, conn)
	if err != nil {
		return err
	}

	otel.SetErrorHandler(&otelErrorHandler{})
	otel.SetMeterProvider(metricProvider)
	components.OnExit(getShutdownFn(conn, metricProvider.Shutdown))

	metrics.ObserveProcess()

	return nil
}

func getShutdownFn(conn *grpc.ClientConn,
	fn func(ctx context.Context) error) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		if conn.GetState() == connectivity.TransientFailure {
			return nil
		}

		return fn(ctx)
	}
}

func newZapLogger(stdLogger *zap.Logger, logger log.Logger) *zap.Logger {
	return zap.New(zapcore.NewTee(stdLogger.Core(), otelcore.NewOTELCore(logger, stdLogger.Level())))
}
