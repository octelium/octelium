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

package metricutils

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func newTestSvc() *corev1.Service {
	return &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: "svc1",
		},
		Spec: &corev1.Service_Spec{},
		Status: &corev1.Service_Status{
			NamespaceRef: &metav1.ObjectReference{Name: "ns1"},
			RegionRef:    &metav1.ObjectReference{Name: "region1"},
		},
	}
}

func TestBoundedCardinalityConcurrent(t *testing.T) {
	b := NewBoundedValues(8)
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			for range 16 {
				got := b.Get(fmt.Sprintf("route-%d", i))
				assert.True(t, got == ValueOther || got == fmt.Sprintf("route-%d", i))
			}
		})
	}
	wg.Wait()
	assert.Len(t, b.vals, 8)
	for value := range b.vals {
		assert.Equal(t, value, b.Get(value))
	}
	for _, max := range []int{0, -1} {
		bounded := NewBoundedValues(max)
		assert.Equal(t, "first", bounded.Get("first"))
		assert.Equal(t, ValueOther, bounded.Get("second"))
	}
	assert.Equal(t, "allowed", Bounded("allowed", map[string]struct{}{"allowed": {}}))
	assert.Equal(t, ValueOther, Bounded("unknown", nil))
	assert.Equal(t, ValueUnset, Bounded("", nil))
	assert.Equal(t, "allowed", BoundedSlice("allowed", []string{"allowed"}))
	assert.Equal(t, ValueOther, BoundedSlice("unknown", nil))
	assert.Equal(t, ValueUnset, BoundedSlice("", nil))
}

func TestPacketCountersSkipNonPositiveValues(t *testing.T) {
	reader := setTestMeterProvider(t)
	m, err := NewCommonMetrics(t.Context(), newTestSvc())
	assert.Nil(t, err)
	m.AddPacketsTransferred(3, 5, metric.WithAttributes(attribute.String("state", "ALLOWED")))
	m.AddPacketsTransferred(0, -1)
	var rm metricdata.ResourceMetrics
	assert.Nil(t, reader.Collect(t.Context(), &rm))
	sent := findSumDataPoint(t, &rm, "req.packets_sent")
	received := findSumDataPoint(t, &rm, "req.packets_received")
	assert.Equal(t, int64(3), sent.Value)
	assert.Equal(t, int64(5), received.Value)
	value, ok := sent.Attributes.Value("state")
	assert.True(t, ok)
	assert.Equal(t, "ALLOWED", value.AsString())
}

func setTestMeterProvider(t *testing.T) *sdkmetric.ManualReader {
	prevProvider := otel.GetMeterProvider()
	t.Cleanup(func() {
		otel.SetMeterProvider(prevProvider)
	})

	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))

	return reader
}

func findSumDataPoint(t *testing.T, rm *metricdata.ResourceMetrics, name string) metricdata.DataPoint[int64] {
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			assert.True(t, ok, name)
			assert.Len(t, sum.DataPoints, 1)
			return sum.DataPoints[0]
		}
	}
	t.Fatalf("metric %s not found", name)
	return metricdata.DataPoint[int64]{}
}

func findHistogramDataPoint(t *testing.T, rm *metricdata.ResourceMetrics, name string) metricdata.HistogramDataPoint[float64] {
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			his, ok := m.Data.(metricdata.Histogram[float64])
			assert.True(t, ok, name)
			assert.Len(t, his.DataPoints, 1)
			return his.DataPoints[0]
		}
	}
	t.Fatalf("metric %s not found", name)
	return metricdata.HistogramDataPoint[float64]{}
}

func TestAtRequestEndWithAdditionalAttrs(t *testing.T) {
	ctx := context.Background()
	reader := setTestMeterProvider(t)

	m, err := NewCommonMetrics(ctx, newTestSvc())
	assert.Nil(t, err)

	m.AtRequestStart()
	m.AtRequestEnd(time.Now(), metric.WithAttributes(attribute.String("state", "DENIED")))

	var rm metricdata.ResourceMetrics
	assert.Nil(t, reader.Collect(ctx, &rm))

	totalDP := findSumDataPoint(t, &rm, "req.total")
	stateVal, ok := totalDP.Attributes.Value("state")
	assert.True(t, ok)
	assert.Equal(t, "DENIED", stateVal.AsString())

	svcVal, ok := totalDP.Attributes.Value(attribute.Key(GetKey("name")))
	assert.True(t, ok)
	assert.Equal(t, "svc1", svcVal.AsString())

	durationDP := findHistogramDataPoint(t, &rm, "req.duration")
	stateVal2, ok := durationDP.Attributes.Value("state")
	assert.True(t, ok)
	assert.Equal(t, "DENIED", stateVal2.AsString())
}

func TestAtRequestEndWithoutAdditionalAttrs(t *testing.T) {
	ctx := context.Background()
	reader := setTestMeterProvider(t)

	m, err := NewCommonMetrics(ctx, newTestSvc())
	assert.Nil(t, err)

	m.AtRequestStart()
	m.AtRequestEnd(time.Now(), nil)

	var rm metricdata.ResourceMetrics
	assert.Nil(t, reader.Collect(ctx, &rm))

	totalDP := findSumDataPoint(t, &rm, "req.total")
	_, ok := totalDP.Attributes.Value("state")
	assert.False(t, ok)

	svcVal, ok := totalDP.Attributes.Value(attribute.Key(GetKey("name")))
	assert.True(t, ok)
	assert.Equal(t, "svc1", svcVal.AsString())
}

func TestAddBytesTransferred(t *testing.T) {
	ctx := context.Background()
	reader := setTestMeterProvider(t)

	m, err := NewCommonMetrics(ctx, newTestSvc())
	assert.Nil(t, err)

	m.AddBytesTransferred(100, 42)

	var rm metricdata.ResourceMetrics
	assert.Nil(t, reader.Collect(ctx, &rm))

	sentDP := findSumDataPoint(t, &rm, "req.bytes_sent")
	assert.Equal(t, int64(100), sentDP.Value)

	receivedDP := findSumDataPoint(t, &rm, "req.bytes_received")
	assert.Equal(t, int64(42), receivedDP.Value)
}

func TestAddBytesTransferredSkipsZero(t *testing.T) {
	ctx := context.Background()
	reader := setTestMeterProvider(t)

	m, err := NewCommonMetrics(ctx, newTestSvc())
	assert.Nil(t, err)

	m.AddBytesTransferred(0, 0)

	var rm metricdata.ResourceMetrics
	assert.Nil(t, reader.Collect(ctx, &rm))

	for _, sm := range rm.ScopeMetrics {
		for _, mt := range sm.Metrics {
			assert.NotEqual(t, "req.bytes_sent", mt.Name)
			assert.NotEqual(t, "req.bytes_received", mt.Name)
		}
	}
}

func TestAtSessionEndWithDurationAttrs(t *testing.T) {
	ctx := context.Background()
	reader := setTestMeterProvider(t)

	m, err := NewCommonMetrics(ctx, newTestSvc())
	assert.Nil(t, err)

	for i := 0; i < 3; i++ {
		m.AtSessionStart()
		m.AtSessionEnd(time.Now(),
			metric.WithAttributes(attribute.String("state", "ALLOWED")))
	}

	var rm metricdata.ResourceMetrics
	assert.Nil(t, reader.Collect(ctx, &rm))

	activeDP := findSumDataPoint(t, &rm, "session.active")
	assert.Equal(t, int64(0), activeDP.Value)

	_, ok := activeDP.Attributes.Value("state")
	assert.False(t, ok)

	durationDP := findHistogramDataPoint(t, &rm, "session.duration")
	assert.Equal(t, uint64(3), durationDP.Count)

	stateVal, ok := durationDP.Attributes.Value("state")
	assert.True(t, ok)
	assert.Equal(t, "ALLOWED", stateVal.AsString())
}

func TestAddConnRejected(t *testing.T) {
	ctx := context.Background()
	reader := setTestMeterProvider(t)

	m, err := NewCommonMetrics(ctx, newTestSvc())
	assert.Nil(t, err)

	m.AddConnRejected("HANDSHAKE")

	var rm metricdata.ResourceMetrics
	assert.Nil(t, reader.Collect(ctx, &rm))

	dp := findSumDataPoint(t, &rm, "conn.rejected")
	assert.Equal(t, int64(1), dp.Value)

	stageVal, ok := dp.Attributes.Value("stage")
	assert.True(t, ok)
	assert.Equal(t, "HANDSHAKE", stageVal.AsString())
}

func TestAddUpstreamFailover(t *testing.T) {
	ctx := context.Background()
	reader := setTestMeterProvider(t)

	m, err := NewCommonMetrics(ctx, newTestSvc())
	assert.Nil(t, err)

	m.AddUpstreamFailover("default", "STATUS_CODE")

	var rm metricdata.ResourceMetrics
	assert.Nil(t, reader.Collect(ctx, &rm))

	dp := findSumDataPoint(t, &rm, "upstream.failover")
	assert.Equal(t, int64(1), dp.Value)

	val, ok := dp.Attributes.Value("config")
	assert.True(t, ok)
	assert.Equal(t, "default", val.AsString())

	val, ok = dp.Attributes.Value("result")
	assert.True(t, ok)
	assert.Equal(t, "STATUS_CODE", val.AsString())

	val, ok = dp.Attributes.Value(attribute.Key(GetKey("name")))
	assert.True(t, ok)
	assert.Equal(t, "svc1", val.AsString())
}

func TestBoundedValues(t *testing.T) {
	b := NewBoundedValues(2)

	assert.Equal(t, ValueUnset, b.Get(""))
	assert.Equal(t, "a", b.Get("a"))
	assert.Equal(t, "b", b.Get("b"))
	assert.Equal(t, "a", b.Get("a"))
	assert.Equal(t, ValueOther, b.Get("c"))

	assert.Equal(t, ValueOther,
		NewBoundedValues(8).Get(strings.Repeat("x", maxBoundedValueLen+1)))
}

func TestAddUsageSkipsOverflow(t *testing.T) {
	ctx := context.Background()
	reader := setTestMeterProvider(t)

	m, err := NewLLMMetrics(ctx, newTestSvc())
	assert.Nil(t, err)

	m.AddUsage(&LLMUsageOpts{
		InputTokens:  math.MaxUint64,
		OutputTokens: 42,
	}, nil)

	var rm metricdata.ResourceMetrics
	assert.Nil(t, reader.Collect(ctx, &rm))

	outputDP := findSumDataPoint(t, &rm, "llm.tokens.output")
	assert.Equal(t, int64(42), outputDP.Value)

	for _, sm := range rm.ScopeMetrics {
		for _, mt := range sm.Metrics {
			assert.NotEqual(t, "llm.tokens.input", mt.Name)
		}
	}
}

func TestAddUsageRegistersZeroedCounters(t *testing.T) {
	ctx := context.Background()
	reader := setTestMeterProvider(t)

	m, err := NewLLMMetrics(ctx, newTestSvc())
	assert.Nil(t, err)

	m.AddUsage(&LLMUsageOpts{
		InputTokens:  10,
		OutputTokens: 20,
		TotalTokens:  30,
	}, nil)

	var rm metricdata.ResourceMetrics
	assert.Nil(t, reader.Collect(ctx, &rm))

	for _, name := range []string{
		"llm.tokens.input",
		"llm.tokens.output",
		"llm.tokens.total",
		"llm.tokens.cache_read",
		"llm.tokens.cache_write",
		"llm.tokens.reasoning",
		"llm.stream.events",
	} {
		findSumDataPoint(t, &rm, name)
	}

	assert.Equal(t, int64(0), findSumDataPoint(t, &rm, "llm.tokens.reasoning").Value)
	assert.Equal(t, int64(10), findSumDataPoint(t, &rm, "llm.tokens.input").Value)

	for _, sm := range rm.ScopeMetrics {
		for _, mt := range sm.Metrics {
			assert.NotEqual(t, "llm.ttft", mt.Name)
		}
	}
}

func findGaugeDataPoints(rm *metricdata.ResourceMetrics, name string) []metricdata.DataPoint[int64] {
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			if gauge, ok := m.Data.(metricdata.Gauge[int64]); ok {
				return gauge.DataPoints
			}
		}
	}

	return nil
}

func TestUpstreamHealthMetrics(t *testing.T) {
	ctx := context.Background()
	reader := setTestMeterProvider(t)

	var unhealthy int64 = 2
	m, err := NewUpstreamHealthMetrics(ctx, newTestSvc(), func() int64 {
		return unhealthy
	})
	assert.Nil(t, err)

	m.AddHealthCheck("default", "FAILURE")
	m.AddHealthCheck("default", "FAILURE")

	var rm metricdata.ResourceMetrics
	assert.Nil(t, reader.Collect(ctx, &rm))

	dp := findSumDataPoint(t, &rm, "upstream.health_check")
	assert.Equal(t, int64(2), dp.Value)

	val, ok := dp.Attributes.Value("config")
	assert.True(t, ok)
	assert.Equal(t, "default", val.AsString())

	val, ok = dp.Attributes.Value("result")
	assert.True(t, ok)
	assert.Equal(t, "FAILURE", val.AsString())

	val, ok = dp.Attributes.Value(attribute.Key(GetKey("name")))
	assert.True(t, ok)
	assert.Equal(t, "svc1", val.AsString())

	gauge := findGaugeDataPoints(&rm, "upstream.unhealthy")
	assert.Len(t, gauge, 1)
	assert.Equal(t, int64(2), gauge[0].Value)

	val, ok = gauge[0].Attributes.Value(attribute.Key(GetKey("name")))
	assert.True(t, ok)
	assert.Equal(t, "svc1", val.AsString())

	unhealthy = 0
	rm = metricdata.ResourceMetrics{}
	assert.Nil(t, reader.Collect(ctx, &rm))
	gauge = findGaugeDataPoints(&rm, "upstream.unhealthy")
	assert.Len(t, gauge, 1)
	assert.Equal(t, int64(0), gauge[0].Value)

	assert.Nil(t, m.Close())

	rm = metricdata.ResourceMetrics{}
	assert.Nil(t, reader.Collect(ctx, &rm))
	assert.Empty(t, findGaugeDataPoints(&rm, "upstream.unhealthy"))
}
