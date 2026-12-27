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
	"testing"
	"time"

	"github.com/octelium/octelium/cluster/common/components"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/pkg/utils/ldflags"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/grpc/connectivity"
)

func TestGetResource(t *testing.T) {
	res, err := getResource(t.Context())
	require.Nil(t, err)

	for key, want := range map[attribute.Key]string{
		"service.namespace":            components.MyComponentNamespace(),
		"service.name":                 components.MyComponentType(),
		"service.instance.id":          components.MyComponentUID(),
		"service.version":              ldflags.GetVersion(),
		"octelium.component.type":      components.MyComponentType(),
		"octelium.component.uid":       components.MyComponentUID(),
		"octelium.component.namespace": components.MyComponentNamespace(),
	} {
		val, ok := res.Set().Value(key)
		assert.True(t, ok, "%s", key)
		assert.Equal(t, want, val.AsString(), "%s", key)
	}
}

func TestMetricsProviderStartTimestamps(t *testing.T) {
	t.Setenv(envPerSeriesStartTimestamps, "")
	require.Nil(t, os.Unsetenv(envPerSeriesStartTimestamps))

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	reader := sdkmetric.NewManualReader()
	provider, err := newMetricsProviderWithReader(ctx, reader)
	require.Nil(t, err)
	startedAt := time.Now()

	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(previous)
		assert.Nil(t, provider.Shutdown(context.Background()))
	})

	time.Sleep(100 * time.Millisecond)
	metrics.PanicRecoveries.Add(ctx, 1)

	res := &metricdata.ResourceMetrics{}
	require.Nil(t, reader.Collect(ctx, res))
	require.Len(t, res.ScopeMetrics, 1)
	assert.Equal(t, metrics.ScopeName, res.ScopeMetrics[0].Scope.Name)
	require.Len(t, res.ScopeMetrics[0].Metrics, 1)

	data, ok := res.ScopeMetrics[0].Metrics[0].Data.(metricdata.Sum[int64])
	require.True(t, ok)
	assert.Equal(t, metricdata.CumulativeTemporality, data.Temporality)
	assert.True(t, data.IsMonotonic)
	require.Len(t, data.DataPoints, 1)
	assert.Equal(t, int64(1), data.DataPoints[0].Value)
	assert.True(t, data.DataPoints[0].StartTime.Sub(startedAt) >= 90*time.Millisecond,
		"%s", data.DataPoints[0].StartTime.Sub(startedAt))
}

func TestShutdownOnExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	conn, err := getGRPCConn(ctx, "127.0.0.1:1")
	require.Nil(t, err)
	t.Cleanup(func() {
		assert.Nil(t, conn.Close())
	})

	var count int
	fn := getShutdownFn(conn, func(ctx context.Context) error {
		count++
		return nil
	})

	require.Nil(t, fn(ctx))
	assert.Equal(t, 1, count)

	conn.Connect()
	for conn.GetState() != connectivity.TransientFailure {
		require.True(t, conn.WaitForStateChange(ctx, conn.GetState()))
	}

	require.Nil(t, fn(ctx))
	assert.Equal(t, 1, count)
}
