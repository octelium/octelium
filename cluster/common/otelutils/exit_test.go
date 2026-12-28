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
	"net"
	"sync"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/components"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	collogpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricpb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	metricpb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"go.uber.org/zap"
	"google.golang.org/grpc"
)

type testCollector struct {
	mu      sync.Mutex
	sums    map[metricpb.AggregationTemporality]int
	bounds  map[string][]float64
	logs    map[string]int
	metrics map[string]int
	svcs    map[string]int
}

type testCollectorLogs struct {
	collogpb.UnimplementedLogsServiceServer
	c *testCollector
}

type testCollectorMetrics struct {
	colmetricpb.UnimplementedMetricsServiceServer
	c *testCollector
}

func (s *testCollectorLogs) Export(ctx context.Context,
	req *collogpb.ExportLogsServiceRequest) (*collogpb.ExportLogsServiceResponse, error) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()

	for _, resource := range req.ResourceLogs {
		for _, scope := range resource.ScopeLogs {
			s.c.logs[scope.Scope.Name] += len(scope.LogRecords)
		}
	}

	return &collogpb.ExportLogsServiceResponse{}, nil
}

func (s *testCollectorMetrics) Export(ctx context.Context,
	req *colmetricpb.ExportMetricsServiceRequest) (*colmetricpb.ExportMetricsServiceResponse, error) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()

	for _, resource := range req.ResourceMetrics {
		for _, attr := range resource.Resource.Attributes {
			if attr.Key == "service.instance.id" {
				s.c.svcs[attr.Value.GetStringValue()]++
			}
		}
		for _, scope := range resource.ScopeMetrics {
			for _, metric := range scope.Metrics {
				s.c.metrics[metric.Name]++
				if sum := metric.GetSum(); sum != nil {
					s.c.sums[sum.AggregationTemporality]++
				}
				for _, point := range metric.GetHistogram().GetDataPoints() {
					s.c.bounds[metric.Name] = point.ExplicitBounds
				}
			}
		}
	}

	return &colmetricpb.ExportMetricsServiceResponse{}, nil
}

func runTestCollector(t *testing.T) *testCollector {
	t.Helper()

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.Nil(t, err)

	ret := &testCollector{
		logs:    make(map[string]int),
		metrics: make(map[string]int),
		svcs:    make(map[string]int),
		sums:    make(map[metricpb.AggregationTemporality]int),
		bounds:  make(map[string][]float64),
	}

	srv := grpc.NewServer()
	collogpb.RegisterLogsServiceServer(srv, &testCollectorLogs{c: ret})
	colmetricpb.RegisterMetricsServiceServer(srv, &testCollectorMetrics{c: ret})
	go srv.Serve(lis)

	previousAddr := defaultAddr
	previousLogger := zap.L()
	previousLoggerProvider := otel.GetLoggerProvider()
	previousMeterProvider := otel.GetMeterProvider()

	defaultAddr = lis.Addr().String()
	t.Cleanup(func() {
		defaultAddr = previousAddr
		zap.ReplaceGlobals(previousLogger)
		otel.SetLoggerProvider(previousLoggerProvider)
		otel.SetMeterProvider(previousMeterProvider)
		srv.Stop()
	})

	return ret
}

func TestRunOTELFlushOnExit(t *testing.T) {
	c := runTestCollector(t)

	components.RunComponent(func(ctx context.Context) error {
		require.Nil(t, RunOTEL(ctx))
		metrics.PanicRecoveries.Add(ctx, 1)
		EmitAccessLog(&corev1.AccessLog{
			Metadata: &metav1.LogMetadata{
				CreatedAt: pbutils.Now(),
			},
		})
		zap.L().Warn("The last message")
		return nil
	}, nil)

	c.mu.Lock()
	defer c.mu.Unlock()

	assert.Equal(t, map[string]int{
		accessLoggerName:    1,
		componentLoggerName: 1,
	}, c.logs)
	assert.Equal(t, map[string]int{components.MyComponentUID(): 1}, c.svcs)
	for _, name := range []string{
		metrics.PanicRecoveries.Name,
		metrics.LogRecords.Name,
		metrics.ProcessCPUTime.Name,
		metrics.GoMemoryUsed.Name,
	} {
		assert.Equal(t, 1, c.metrics[name], "%s", name)
	}
}

func TestRunOTELEnvironment(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE", "delta")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_DEFAULT_HISTOGRAM_AGGREGATION", "base2_exponential_bucket_histogram")
	c := runTestCollector(t)

	components.RunComponent(func(ctx context.Context) error {
		require.Nil(t, RunMetrics(ctx))
		metrics.PanicRecoveries.Add(ctx, 1)
		metrics.ClientConnectionSetupDuration.Record(ctx, 1)
		return nil
	}, nil)

	c.mu.Lock()
	defer c.mu.Unlock()

	assert.Equal(t, 1, c.metrics[metrics.PanicRecoveries.Name])
	assert.Positive(t, c.sums[metricpb.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE])
	assert.Zero(t, c.sums[metricpb.AggregationTemporality_AGGREGATION_TEMPORALITY_DELTA])
	assert.Equal(t, metrics.ClientConnectionSetupDuration.Buckets, c.bounds[metrics.ClientConnectionSetupDuration.Name])
}

func TestRunMetricsFlushOnExit(t *testing.T) {
	c := runTestCollector(t)

	components.RunComponent(func(ctx context.Context) error {
		require.Nil(t, RunMetrics(ctx))
		zap.L().Warn("The last message")
		return nil
	}, nil)

	c.mu.Lock()
	defer c.mu.Unlock()

	assert.Empty(t, c.logs)
	assert.Equal(t, 1, c.metrics[metrics.ProcessUptime.Name])
}
