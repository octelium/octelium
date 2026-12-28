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
	"os"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"google.golang.org/grpc"
)

var defaultAddr = "octelium-collector.octelium.svc:8080"

const (
	defaultCardinalityLimit = 20000
	metricExportInterval    = 30 * time.Second

	envPerSeriesStartTimestamps = "OTEL_GO_X_PER_SERIES_START_TIMESTAMPS"
)

func CreateMetricsProvider(ctx context.Context, addr string) (*sdkmetric.MeterProvider, error) {

	conn, err := getGRPCConn(ctx, addr)
	if err != nil {
		return nil, err
	}

	return newMetricsProvider(ctx, conn)
}

func newMetricsProvider(ctx context.Context, conn *grpc.ClientConn) (*sdkmetric.MeterProvider, error) {

	exporter, err := otlpmetricgrpc.New(ctx,
		otlpmetricgrpc.WithGRPCConn(conn),
		otlpmetricgrpc.WithTemporalitySelector(sdkmetric.DefaultTemporalitySelector),
		otlpmetricgrpc.WithAggregationSelector(sdkmetric.DefaultAggregationSelector))
	if err != nil {
		return nil, err
	}

	return newMetricsProviderWithReader(ctx,
		sdkmetric.NewPeriodicReader(exporter, sdkmetric.WithInterval(metricExportInterval)))
}

func newMetricsProviderWithReader(ctx context.Context, reader sdkmetric.Reader) (*sdkmetric.MeterProvider, error) {

	resource, err := getResource(ctx)
	if err != nil {
		return nil, err
	}

	if os.Getenv(envPerSeriesStartTimestamps) == "" {
		if err := os.Setenv(envPerSeriesStartTimestamps, "true"); err != nil {
			return nil, err
		}
	}

	return sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(resource),
		sdkmetric.WithReader(reader),
		sdkmetric.WithCardinalityLimit(defaultCardinalityLimit),
	), nil
}

func GetMeter() metric.Meter {
	return metrics.GetMeter()
}
