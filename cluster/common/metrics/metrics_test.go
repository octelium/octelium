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
		Attributes:  []attribute.Key{attrTest},
	})

	tstUpDownCounter = metrics.NewUpDownCounter(&metrics.Opts{
		Name:        "octelium.test.active",
		Unit:        "{item}",
		Description: "Test active items.",
		Attributes:  []attribute.Key{attrTest},
	})

	tstHistogram = metrics.NewHistogram(&metrics.Opts{
		Name:        "octelium.test.duration",
		Unit:        "s",
		Description: "Test duration.",
		Attributes:  []attribute.Key{attrTest},
	})

	tstGauge = metrics.NewObservableGauge[float64](&metrics.Opts{
		Name:        "octelium.test.lag",
		Unit:        "s",
		Description: "Test lag.",
	})

	tstObservableCounter = metrics.NewObservableCounter[int64](&metrics.Opts{
		Name:        "octelium.test.cycles",
		Unit:        "{cycle}",
		Description: "Test cycles.",
		Attributes:  []attribute.Key{attrTest},
	})
)

func TestDefinitions(t *testing.T) {
	metricstest.CheckDefinitions(t)
}

func TestCatalog(t *testing.T) {
	const tstServiceAttributes = "octelium.service.name octelium.namespace.name octelium.service.mode"

	want := map[string]string{
		"db.client.operation.duration":                        "s db.system.name db.operation.name db.response.status_code error.type",
		"go.goroutine.count":                                  "{goroutine}",
		"go.memory.gc.cycles":                                 "{gc_cycle}",
		"go.memory.gc.goal":                                   "By",
		"go.memory.limit":                                     "By",
		"go.memory.used":                                      "By go.memory.type",
		"go.processor.limit":                                  "{thread}",
		"http.server.request.duration":                        "s " + tstServiceAttributes + " http.request.method http.response.status_code url.scheme error.type",
		"octelium.access.decisions":                           "{decision} " + tstServiceAttributes + " octelium.service.anonymous octelium.decision octelium.decision.source octelium.reason octelium.access.stage",
		"octelium.access.io":                                  "By " + tstServiceAttributes + " network.io.direction",
		"octelium.access.packets":                             "{packet} " + tstServiceAttributes + " network.io.direction",
		"octelium.access.rejections":                          "{rejection} " + tstServiceAttributes + " octelium.reason",
		"octelium.access.request.active":                      "{request} " + tstServiceAttributes,
		"octelium.access.session.active":                      "{session} " + tstServiceAttributes,
		"octelium.access.session.duration":                    "s " + tstServiceAttributes,
		"octelium.authentication.attempts":                    "{attempt} octelium.authentication.type octelium.authentication.method octelium.outcome octelium.reason",
		"octelium.authentication.event.drops":                 "{event} octelium.reason",
		"octelium.authentication.provider.failing.count":      "{provider}",
		"octelium.authentication.provider.operation.duration": "s octelium.authentication.provider.type octelium.operation octelium.outcome",
		"octelium.authentication.registrations":               "{registration} octelium.authentication.registration.type octelium.outcome",
		"octelium.authorization.decision.duration":            "s octelium.decision octelium.outcome",
		"octelium.authorization.evaluation.failures":          "{failure} octelium.evaluation.stage octelium.reason",
		"octelium.authorization.session_validation.failures":  "{failure} octelium.reason",
		"octelium.certificate.unusable.count":                 "{certificate}",
		"octelium.certificate.validity.remaining":             "s octelium.certificate.name",
		"octelium.client.connection.active":                   "{connection} octelium.tunnel.type octelium.user.type",
		"octelium.client.connection.cleanup.failures":         "{failure}",
		"octelium.client.connection.closures":                 "{connection} octelium.reason",
		"octelium.client.connection.setup.duration":           "s octelium.outcome",
		"octelium.client.connection.setups":                   "{setup} octelium.tunnel.type octelium.outcome octelium.reason",
		"octelium.db.commands":                                "{command} " + tstServiceAttributes + " octelium.db.command octelium.decision",
		"octelium.device.count":                               "{device} octelium.device.state",
		"octelium.dns.queries":                                "{query} " + tstServiceAttributes + " octelium.dns.question.type octelium.dns.response_code octelium.outcome",
		"octelium.grpc.calls":                                 "{call} " + tstServiceAttributes + " rpc.method rpc.status_code",
		"octelium.ingress.snapshot.age":                       "s",
		"octelium.ingress.snapshot.duration":                  "s",
		"octelium.ingress.snapshot.updates":                   "{update} octelium.outcome",
		"octelium.ingress.xds.responses":                      "{response} octelium.ingress.xds.type octelium.outcome",
		"octelium.ingress.xds.stream.active":                  "{stream} octelium.ingress.xds.type",
		"octelium.kubernetes.requests":                        "{request} " + tstServiceAttributes + " octelium.kubernetes.verb octelium.kubernetes.resource octelium.kubernetes.subresource",
		"octelium.llm.requests":                               "{request} " + tstServiceAttributes + " octelium.llm.protocol octelium.llm.operation octelium.llm.model octelium.llm.finish_reason",
		"octelium.llm.time_to_first_token":                    "s " + tstServiceAttributes + " octelium.llm.model",
		"octelium.llm.usage.cache_read.input_tokens":          "{token} " + tstServiceAttributes + " octelium.llm.model octelium.llm.operation",
		"octelium.llm.usage.cache_write.input_tokens":         "{token} " + tstServiceAttributes + " octelium.llm.model octelium.llm.operation",
		"octelium.llm.usage.input_tokens":                     "{token} " + tstServiceAttributes + " octelium.llm.model octelium.llm.operation",
		"octelium.llm.usage.output_tokens":                    "{token} " + tstServiceAttributes + " octelium.llm.model octelium.llm.operation",
		"octelium.llm.usage.reasoning.output_tokens":          "{token} " + tstServiceAttributes + " octelium.llm.model octelium.llm.operation",
		"octelium.mcp.operations":                             "{operation} " + tstServiceAttributes + " octelium.mcp.method octelium.mcp.tool octelium.mcp.error",
		"octelium.panic.recoveries":                           "{panic}",
		"octelium.plugin.results":                             "{result} " + tstServiceAttributes + " octelium.plugin.type octelium.plugin.leg octelium.plugin.result",
		"octelium.reconcile.duration":                         "s octelium.resource.api_version octelium.resource.kind",
		"octelium.reconcile.failing.count":                    "{item} octelium.resource.api_version octelium.resource.kind",
		"octelium.reconcile.operations":                       "{operation} octelium.resource.api_version octelium.resource.kind octelium.outcome",
		"octelium.reconcile.queue.size":                       "{item} octelium.resource.api_version octelium.resource.kind",
		"octelium.resource.event.publish.failures":            "{event} octelium.resource.api_version octelium.resource.kind",
		"octelium.resource.event.subscriber.active":           "{subscriber}",
		"octelium.resource.event.subscriber.closures":         "{subscriber} octelium.resource.api_version octelium.resource.kind octelium.reason",
		"octelium.resource.operation.duration":                "s octelium.operation",
		"octelium.resource.operations":                        "{operation} octelium.resource.api_version octelium.resource.kind octelium.operation octelium.outcome",
		"octelium.secret_manager.enabled":                     "1",
		"octelium.session.count":                              "{session} octelium.session.type octelium.session.state",
		"octelium.signing_key.age":                            "s octelium.signing_key.type",
		"octelium.ssh.channel.requests":                       "{request} " + tstServiceAttributes + " octelium.ssh.request.type octelium.outcome",
		"octelium.ssh.channels":                               "{channel} " + tstServiceAttributes + " octelium.ssh.channel.type octelium.outcome",
		"octelium.storage.connection.active":                  "{connection}",
		"octelium.storage.connection.limit":                   "{connection}",
		"octelium.storage.connection.timeouts":                "{timeout} octelium.operation",
		"octelium.storage.connection.wait.duration":           "s octelium.operation",
		"octelium.sweep.age":                                  "s octelium.sweep.type",
		"octelium.sweep.items":                                "{item} octelium.sweep.type octelium.outcome",
		"octelium.telemetry.log.records":                      "{record} octelium.log.type octelium.outcome octelium.reason",
		"octelium.tunnel.io":                                  "By octelium.tunnel.type network.io.direction",
		"octelium.tunnel.key.age":                             "s",
		"octelium.tunnel.operations":                          "{operation} octelium.tunnel.type octelium.operation octelium.outcome",
		"octelium.tunnel.packet.drops":                        "{packet} octelium.tunnel.type network.io.direction octelium.reason",
		"octelium.tunnel.packets":                             "{packet} octelium.tunnel.type network.io.direction",
		"octelium.tunnel.peer.count":                          "{peer} octelium.tunnel.type octelium.tunnel.peer.state",
		"octelium.tunnel.running":                             "1 octelium.tunnel.type",
		"octelium.tunnel.setups":                              "{setup} octelium.tunnel.type octelium.outcome octelium.reason",
		"octelium.upstream.endpoint.unhealthy.count":          "{endpoint} " + tstServiceAttributes,
		"octelium.upstream.failovers":                         "{failover} " + tstServiceAttributes + " octelium.service.config octelium.reason",
		"octelium.upstream.health_checks":                     "{check} " + tstServiceAttributes + " octelium.service.config octelium.outcome",
		"octelium.upstream.operation.duration":                "s " + tstServiceAttributes + " octelium.outcome",
		"octelium.upstream.operations":                        "{operation} " + tstServiceAttributes + " octelium.outcome octelium.reason",
		"octelium.user.count":                                 "{user} octelium.user.type",
		"octelium.watch.event.failures":                       "{event} octelium.resource.api_version octelium.resource.kind",
		"octelium.watch.lag":                                  "s",
		"octelium.watch.reconnects":                           "{reconnect} octelium.resource.api_version octelium.resource.kind octelium.reason",
		"process.cpu.time":                                    "s cpu.mode",
		"process.memory.usage":                                "By",
		"process.uptime":                                      "s",
		"rpc.client.call.duration":                            "s " + tstServiceAttributes + " rpc.system.name rpc.method rpc.status_code error.type",
		"rpc.server.call.duration":                            "s rpc.system.name rpc.method rpc.status_code error.type",
	}

	got := map[string]string{}
	for _, def := range metrics.ListDefinitions() {
		if strings.HasPrefix(def.Name, "octelium.test.") {
			continue
		}

		val := def.Unit
		for _, key := range def.Attributes {
			val = val + " " + string(key)
		}
		got[def.Name] = val
	}

	assert.Equal(t, want, got, "the names, units and attributes are used by dashboards and alerts outside this repo")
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
