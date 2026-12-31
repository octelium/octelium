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

package metrics_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/cluster/common/components"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/semconv/v1.43.0/dbconv"
	"go.opentelemetry.io/otel/semconv/v1.43.0/goconv"
	"go.opentelemetry.io/otel/semconv/v1.43.0/httpconv"
	"go.opentelemetry.io/otel/semconv/v1.43.0/processconv"
	"go.opentelemetry.io/otel/semconv/v1.43.0/rpcconv"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const attrTest = attribute.Key("octelium.test.type")

var (
	tstCounter = metrics.NewCounter(&metrics.Opts{
		Name:        "octelium.test.events",
		Unit:        "{event}",
		Description: "Test events.",
		Components:  []string{"test/test"},
		Attributes:  []attribute.Key{attrTest},
	})

	tstUpDownCounter = metrics.NewUpDownCounter(&metrics.Opts{
		Name:        "octelium.test.active",
		Unit:        "{item}",
		Description: "Test active items.",
		Components:  []string{"test/test"},
		Attributes:  []attribute.Key{attrTest},
	})

	tstHistogram = metrics.NewHistogram(&metrics.Opts{
		Name:        "octelium.test.duration",
		Unit:        "s",
		Description: "Test duration.",
		Components:  []string{"test/test"},
		Attributes:  []attribute.Key{attrTest},
	})

	tstGauge = metrics.NewObservableGauge[float64](&metrics.Opts{
		Name:        "octelium.test.lag",
		Unit:        "s",
		Description: "Test lag.",
		Components:  []string{"test/test"},
	})

	tstObservableCounter = metrics.NewObservableCounter[int64](&metrics.Opts{
		Name:        "octelium.test.cycles",
		Unit:        "{cycle}",
		Description: "Test cycles.",
		Components:  []string{"test/test"},
		Attributes:  []attribute.Key{attrTest},
	})
)

func init() {
	metrics.DefineAttributes(&metrics.AttributeDefinition{
		Key:         attrTest,
		Description: "The type of the test event.",
		Examples:    []string{"a", "b"},
	})
}

func TestDefinitions(t *testing.T) {
	metricstest.CheckDefinitions(t)
}

func TestExportedDefinitions(t *testing.T) {
	metricstest.CheckExportedDefinitions(t, components.ComponentNamespaceOctelium, "metrics.json")
}

func TestInstruments(t *testing.T) {
	ctx := t.Context()
	r := metricstest.New(t)

	a, b := attrTest.String("A"), attrTest.String("B")

	assert.Empty(t, r.ListPoints(tstCounter.Definition))

	tstCounter.Add(ctx, 1, a)
	tstCounter.Add(ctx, 2, a)
	tstCounter.AddSet(ctx, 5, attribute.NewSet(b))
	assert.Equal(t, 3.0, r.GetValue(tstCounter.Definition, a))
	assert.Equal(t, 5.0, r.GetValue(tstCounter.Definition, b))
	assert.Equal(t, 8.0, r.GetValue(tstCounter.Definition))
	assert.Len(t, r.ListPoints(tstCounter.Definition), 2)

	tstUpDownCounter.Add(ctx, 3, a)
	tstUpDownCounter.Add(ctx, -1, a)
	assert.Equal(t, 2.0, r.GetValue(tstUpDownCounter.Definition, a))
	tstUpDownCounter.AddSet(ctx, 4, attribute.NewSet(b))
	assert.Equal(t, 4.0, r.GetValue(tstUpDownCounter.Definition, b))

	tstHistogram.Record(ctx, 0.5, a)
	tstHistogram.RecordSince(ctx, time.Now().Add(-2*time.Second), a)
	assert.Equal(t, 2, r.GetCount(tstHistogram.Definition, a))
	assert.InDelta(t, 2.5, r.GetValue(tstHistogram.Definition, a), 0.4)
	tstHistogram.RecordSet(ctx, 3, attribute.NewSet(b))
	assert.Equal(t, 3.0, r.GetValue(tstHistogram.Definition, b))
	assert.Equal(t, metrics.BucketsLatency, tstHistogram.Buckets)

	val := 1.5
	tstGauge.Observe(func(observe metrics.ObserveFn[float64]) {
		observe(val)
	})
	assert.Equal(t, 1.5, r.GetValue(tstGauge.Definition))
	val = 0
	assert.Len(t, r.ListPoints(tstGauge.Definition), 1)
	assert.Equal(t, 0.0, r.GetValue(tstGauge.Definition))

	tstObservableCounter.Observe(func(observe metrics.ObserveFn[int64]) {
		observe(7, a)
		observe(0, b)
	})
	assert.Equal(t, 7.0, r.GetValue(tstObservableCounter.Definition, a))
	assert.Len(t, r.ListPoints(tstObservableCounter.Definition), 2)
}

func TestInstrumentsCanceledContext(t *testing.T) {
	r := metricstest.New(t)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	tstCounter.Add(ctx, 1)
	tstHistogram.Record(ctx, 1)
	assert.Equal(t, 1.0, r.GetValue(tstCounter.Definition))
	assert.Equal(t, 1, r.GetCount(tstHistogram.Definition))
}

func TestInstrumentsProviderChange(t *testing.T) {
	ctx := t.Context()

	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(noop.NewMeterProvider())
	t.Cleanup(func() {
		otel.SetMeterProvider(previous)
	})

	tstCounter.Add(ctx, 1)

	first := metricstest.New(t)
	assert.Empty(t, first.ListPoints(tstCounter.Definition))
	tstCounter.Add(ctx, 2)
	assert.Equal(t, 2.0, first.GetValue(tstCounter.Definition))

	second := metricstest.New(t)
	tstCounter.Add(ctx, 3)
	assert.Equal(t, 2.0, first.GetValue(tstCounter.Definition))
	assert.Equal(t, 3.0, second.GetValue(tstCounter.Definition))
}

func TestInstrumentsConcurrent(t *testing.T) {
	ctx := t.Context()
	r := metricstest.New(t)

	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			for range 100 {
				tstCounter.Add(ctx, 1)
				tstHistogram.Record(ctx, 0.01)
			}
		})
	}
	wg.Wait()

	assert.Equal(t, 3200.0, r.GetValue(tstCounter.Definition))
	assert.Equal(t, 3200, r.GetCount(tstHistogram.Definition))
}

func TestObserveProcess(t *testing.T) {
	r := metricstest.New(t)
	metrics.ObserveProcess()

	for _, def := range []*metrics.Definition{
		metrics.ProcessCPUTime.Definition,
		metrics.ProcessMemoryUsage.Definition,
		metrics.ProcessUptime.Definition,
		metrics.GoMemoryUsed.Definition,
		metrics.GoMemoryGCGoal.Definition,
		metrics.GoGoroutineCount.Definition,
		metrics.GoProcessorLimit.Definition,
	} {
		assert.True(t, r.GetValue(def) > 0, "%s", def.Name)
	}

	assert.Len(t, r.ListPoints(metrics.ProcessCPUTime.Definition), 2)
	assert.Len(t, r.ListPoints(metrics.GoMemoryUsed.Definition), 2)
	assert.Len(t, r.ListPoints(metrics.GoMemoryGCCycles.Definition), 1)
	assert.True(t, r.GetValue(metrics.ProcessMemoryUsage.Definition) > 1024*1024)
	assert.True(t, r.GetValue(metrics.ProcessUptime.Definition) < 3600)
}

func TestUnaryServerInterceptor(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		code      string
		errorType string
	}{
		{"OK", nil, "OK", ""},
		{"NotFound", status.Error(codes.NotFound, "not found"), "NOT_FOUND", ""},
		{"PermissionDenied", status.Error(codes.PermissionDenied, "denied"), "PERMISSION_DENIED", ""},
		{"Internal", status.Error(codes.Internal, "internal"), "INTERNAL", "INTERNAL"},
		{"Unknown", errors.New("unknown"), "UNKNOWN", "UNKNOWN"},
		{"Canceled", context.Canceled, "CANCELLED", ""},
		{"DeadlineExceeded", context.DeadlineExceeded, "DEADLINE_EXCEEDED", "DEADLINE_EXCEEDED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)

			resp, err := metrics.UnaryServerInterceptor()(t.Context(), "req",
				&grpc.UnaryServerInfo{FullMethod: "/octelium.api.main.user.v1.MainService/GetStatus"},
				func(ctx context.Context, req any) (any, error) {
					assert.Equal(t, "req", req)
					return "resp", tc.err
				})
			assert.Equal(t, "resp", resp)
			assert.Equal(t, tc.err, err)

			points := r.ListPoints(metrics.RPCServerCallDuration.Definition)
			require.Len(t, points, 1)
			assert.Equal(t, uint64(1), points[0].Count)

			want := []attribute.KeyValue{
				metrics.AttrRPCSystemName.String("grpc"),
				metrics.AttrRPCMethod.String("octelium.api.main.user.v1.MainService/GetStatus"),
				metrics.AttrRPCStatusCode.String(tc.code),
			}
			if tc.errorType != "" {
				want = append(want, metrics.AttrErrorType.String(tc.errorType))
			}
			assert.Equal(t, attribute.NewSet(want...), points[0].Attributes)
		})
	}
}

func TestUnaryClientInterceptor(t *testing.T) {
	r := metricstest.New(t)

	for _, want := range []error{nil, status.Error(codes.NotFound, "not found")} {
		err := metrics.UnaryClientInterceptor()(t.Context(), "/svc.v1.MainService/Get", nil, nil, nil,
			func(ctx context.Context, method string, req, reply any,
				cc *grpc.ClientConn, opts ...grpc.CallOption) error {
				return want
			})
		assert.Equal(t, want, err)
	}

	def := metrics.RPCClientCallDuration.Definition
	method := metrics.AttrRPCMethod.String("svc.v1.MainService/Get")
	assert.Equal(t, 2, r.GetCount(def, method))
	assert.Equal(t, 1, r.GetCount(def, method, metrics.AttrRPCStatusCode.String("OK")))
	assert.Equal(t, 1, r.GetCount(def, method, metrics.AttrErrorType.String("NOT_FOUND")))
}

func TestUnaryClientInterceptorAttributes(t *testing.T) {
	r := metricstest.New(t)
	invoker := func(ctx context.Context, method string, req, reply any,
		cc *grpc.ClientConn, opts ...grpc.CallOption) error {
		return nil
	}

	interceptor := metrics.UnaryClientInterceptor()
	ctx := metrics.WithRPCClientAttributes(t.Context(), metrics.AttrServiceName.String("svc.ns"))
	require.Nil(t, interceptor(ctx, "/svc.v1.MainService/Get", nil, nil, nil, invoker))
	require.Nil(t, interceptor(t.Context(), "/svc.v1.MainService/Get", nil, nil, nil, invoker))

	def := metrics.RPCClientCallDuration.Definition
	assert.Equal(t, 2, r.GetCount(def))
	assert.Equal(t, 1, r.GetCount(def, metrics.AttrServiceName.String("svc.ns")))
}

func TestStandardDefinitions(t *testing.T) {
	standard := map[string]interface {
		Name() string
		Unit() string
		Description() string
	}{}
	for _, m := range []interface {
		Name() string
		Unit() string
		Description() string
	}{
		processconv.CPUTime{}, processconv.MemoryUsage{}, processconv.Uptime{},
		goconv.MemoryUsed{}, goconv.MemoryLimit{}, goconv.MemoryGCGoal{}, goconv.MemoryGCCycles{},
		goconv.GoroutineCount{}, goconv.ProcessorLimit{},
		rpcconv.ServerCallDuration{}, rpcconv.ClientCallDuration{}, httpconv.ServerRequestDuration{},
		dbconv.ClientOperationDuration{},
	} {
		standard[m.Name()] = m
	}

	var count int
	for _, def := range metrics.ListDefinitions() {
		if strings.HasPrefix(def.Name, "octelium.") {
			continue
		}

		count++
		m, ok := standard[def.Name]
		require.True(t, ok, "%s", def.Name)
		assert.Equal(t, m.Unit(), def.Unit, "%s", def.Name)
		assert.True(t, strings.HasPrefix(def.Description, m.Description()), "%s", def.Name)
	}
	assert.Len(t, standard, count)
}

func BenchmarkCounter(b *testing.B) {
	metricstest.New(b)
	ctx := b.Context()
	set := attribute.NewSet(attrTest.String("A"))

	b.Run("Add", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			tstCounter.Add(ctx, 1, attrTest.String("A"))
		}
	})

	b.Run("AddSet", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			tstCounter.AddSet(ctx, 1, set)
		}
	})

	b.Run("UnaryClientInterceptor", func(b *testing.B) {
		b.ReportAllocs()
		interceptor := metrics.UnaryClientInterceptor()
		invoker := func(ctx context.Context, method string, req, reply any,
			cc *grpc.ClientConn, opts ...grpc.CallOption) error {
			return nil
		}
		for b.Loop() {
			interceptor(ctx, "/svc.v1.MainService/Get", nil, nil, nil, invoker)
		}
	})
}
