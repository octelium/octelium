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

package envoy

import (
	"crypto/elliptic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func setTstMeterProvider(t *testing.T) *sdkmetric.ManualReader {
	t.Helper()
	prevProvider := otel.GetMeterProvider()
	t.Cleanup(func() { otel.SetMeterProvider(prevProvider) })
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	return reader
}

func collectTstMetrics(t *testing.T, reader *sdkmetric.ManualReader) map[string]metricdata.Aggregation {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.Nil(t, reader.Collect(t.Context(), &rm))
	ret := make(map[string]metricdata.Aggregation)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			ret[m.Name] = m.Data
		}
	}
	return ret
}

func TestSnapshotMetrics(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "region")
	reader := setTstMeterProvider(t)
	synctest.Test(t, func(t *testing.T) {
		b := &tstBackend{}
		s := newTstServer(t, b)
		assert.NotContains(t, collectTstMetrics(t, reader), "snapshot.age")
		require.Nil(t, s.doSnapshot(t.Context()))
		time.Sleep(10 * time.Second)
		b.set(true)
		for range 2 {
			require.NotNil(t, s.doSnapshot(t.Context()))
		}
		metrics := collectTstMetrics(t, reader)
		total := make(map[bool]int64)
		for _, dp := range metrics["snapshot.total"].(metricdata.Sum[int64]).DataPoints {
			val, ok := dp.Attributes.Value(attribute.Key("error"))
			require.True(t, ok)
			total[val.AsBool()] = dp.Value
		}
		assert.Equal(t, map[bool]int64{false: 1, true: 2}, total)
		var count uint64
		for _, dp := range metrics["snapshot.duration"].(metricdata.Histogram[float64]).DataPoints {
			count += dp.Count
		}
		assert.Equal(t, uint64(3), count)
		getGauge := func(name string) int64 {
			dps := collectTstMetrics(t, reader)[name].(metricdata.Gauge[int64]).DataPoints
			require.Len(t, dps, 1)
			return dps[0].Value
		}
		assert.Equal(t, int64(10), getGauge("snapshot.age"))
		b.set(false)
		require.Nil(t, s.doSnapshot(t.Context()))
		assert.Zero(t, getGauge("snapshot.age"))

		assert.Zero(t, getGauge("cert.unusable"))
		valid := newTstCertificate(t, "first", elliptic.P256(), nil)
		invalid := newTstCertificate(t, "second", elliptic.P224(), nil)
		s.getCerts([]*corev1.Secret{valid, invalid})
		assert.Equal(t, int64(1), getGauge("cert.unusable"))
		s.getCerts([]*corev1.Secret{valid})
		assert.Zero(t, getGauge("cert.unusable"))
	})
}
