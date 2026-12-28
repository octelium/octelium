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
	"errors"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

type blockingLogExporter struct {
	testLogExporter
	startedCh chan struct{}
	releaseCh chan struct{}

	mu     sync.Mutex
	bodies map[string]int
}

func (e *blockingLogExporter) getBodies() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()

	return maps.Clone(e.bodies)
}

func (e *blockingLogExporter) Export(ctx context.Context, records []sdklog.Record) error {
	select {
	case e.startedCh <- struct{}{}:
	default:
	}

	select {
	case <-e.releaseCh:
	case <-ctx.Done():
		return ctx.Err()
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.bodies == nil {
		e.bodies = make(map[string]int)
	}
	for i := range records {
		e.bodies[records[i].Body().AsString()]++
	}

	return nil
}

func newTestLogRecord(val string) log.Record {
	ret := log.Record{}
	ret.SetBody(attribute.StringValue(val))
	return ret
}

func newTestLogProcessor(access, component sdklog.Exporter) *logProcessor {
	return &logProcessor{
		access:    newLogQueue(metrics.LogTypeAccess, access, sdklog.WithExportInterval(time.Hour)),
		component: newLogQueue(metrics.LogTypeComponent, component, sdklog.WithExportInterval(time.Hour)),
	}
}

func getLogRecords(r *metricstest.Reader, logType, outcome string, attrs ...attribute.KeyValue) int {
	return int(r.GetValue(metrics.LogRecords.Definition, append(attrs,
		metrics.AttrLogType.String(logType), metrics.AttrOutcome.String(outcome))...))
}

func TestLogProcessor(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r := metricstest.New(t)

	access := &testLogExporter{
		records:    make(chan sdklog.Record, 16),
		batchSizes: make(chan int, 16),
	}
	component := &testLogExporter{err: errors.New("export failed")}

	provider := sdklog.NewLoggerProvider(sdklog.WithProcessor(newTestLogProcessor(access, component)))
	for range 3 {
		provider.Logger(accessLoggerName).Emit(ctx, newTestLogRecord("access"))
	}
	for range 2 {
		provider.Logger(componentLoggerName).Emit(ctx, newTestLogRecord("component"))
	}
	assert.ErrorIs(t, provider.ForceFlush(ctx), component.err)

	require.Len(t, access.records, 3)
	record := <-access.records
	assert.Equal(t, "access", record.Body().AsString())

	assert.Equal(t, 3, getLogRecords(r, metrics.LogTypeAccess, metrics.OutcomeSuccess))
	assert.Equal(t, 0, getLogRecords(r, metrics.LogTypeAccess, metrics.OutcomeFailure))
	assert.Equal(t, 0, getLogRecords(r, metrics.LogTypeComponent, metrics.OutcomeSuccess))
	assert.Equal(t, 2, getLogRecords(r, metrics.LogTypeComponent, metrics.OutcomeFailure,
		metrics.AttrReason.String(metrics.LogRecordReasonExport)))

	assert.Nil(t, provider.Shutdown(ctx))
	assert.True(t, access.stopped.Load())
	assert.True(t, component.stopped.Load())
}

func TestLogProcessorQueueFull(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	r := metricstest.New(t)

	component := &blockingLogExporter{
		startedCh: make(chan struct{}, 1),
		releaseCh: make(chan struct{}),
	}
	access := &testLogExporter{
		records:    make(chan sdklog.Record, 16),
		batchSizes: make(chan int, 16),
	}

	const batchSize = 512
	const dropped = 100

	processor := newTestLogProcessor(access, component)
	provider := sdklog.NewLoggerProvider(sdklog.WithProcessor(processor))
	logger := provider.Logger(componentLoggerName)

	for range batchSize {
		logger.Emit(ctx, newTestLogRecord("component"))
	}
	select {
	case <-component.startedCh:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	for range logQueueSize {
		logger.Emit(ctx, newTestLogRecord("queued"))
	}
	assert.Equal(t, 0, getLogRecords(r, metrics.LogTypeComponent, metrics.OutcomeFailure))

	for range dropped {
		logger.Emit(ctx, newTestLogRecord("dropped"))
	}
	assert.Equal(t, dropped, getLogRecords(r, metrics.LogTypeComponent, metrics.OutcomeFailure,
		metrics.AttrReason.String(metrics.LogRecordReasonQueueFull)))

	provider.Logger(accessLoggerName).Emit(ctx, newTestLogRecord("access"))

	close(component.releaseCh)
	require.Nil(t, provider.ForceFlush(ctx))

	assert.Equal(t, map[string]int{"component": batchSize, "queued": logQueueSize}, component.getBodies())
	assert.Len(t, access.records, 1)
	assert.Equal(t, 1, getLogRecords(r, metrics.LogTypeAccess, metrics.OutcomeSuccess))
	assert.Equal(t, batchSize+logQueueSize, getLogRecords(r, metrics.LogTypeComponent, metrics.OutcomeSuccess))
	assert.Equal(t, dropped, getLogRecords(r, metrics.LogTypeComponent, metrics.OutcomeFailure))
	assert.Equal(t, int64(0), processor.component.stats.pending.Load())

	assert.Nil(t, provider.Shutdown(ctx))
}

func TestLogProcessorConcurrentQueueFull(t *testing.T) {
	r := metricstest.New(t)

	access := &blockingLogExporter{
		startedCh: make(chan struct{}, 1),
		releaseCh: make(chan struct{}),
	}
	close(access.releaseCh)

	processor := newTestLogProcessor(access, &testLogExporter{})
	provider := sdklog.NewLoggerProvider(sdklog.WithProcessor(processor))
	logger := provider.Logger(accessLoggerName)

	const producers = 8
	const count = 50000

	var wg sync.WaitGroup
	for range producers {
		wg.Go(func() {
			for range count {
				logger.Emit(t.Context(), newTestLogRecord("access"))
			}
		})
	}
	wg.Wait()
	require.Nil(t, provider.ForceFlush(t.Context()))

	exported := access.getBodies()["access"]
	assert.Equal(t, exported, getLogRecords(r, metrics.LogTypeAccess, metrics.OutcomeSuccess))
	assert.Equal(t, producers*count-exported, getLogRecords(r, metrics.LogTypeAccess, metrics.OutcomeFailure))
	assert.Equal(t, int64(0), processor.access.stats.pending.Load())

	assert.Nil(t, provider.Shutdown(t.Context()))
}

func TestLogProcessorShutdownTimeout(t *testing.T) {
	r := metricstest.New(t)

	access := &blockingLogExporter{
		startedCh: make(chan struct{}, 1),
		releaseCh: make(chan struct{}),
	}
	component := &blockingLogExporter{
		startedCh: make(chan struct{}, 1),
		releaseCh: make(chan struct{}),
	}
	close(component.releaseCh)

	provider := sdklog.NewLoggerProvider(sdklog.WithProcessor(newTestLogProcessor(access, component)))
	for range logQueueSize {
		provider.Logger(accessLoggerName).Emit(t.Context(), newTestLogRecord("access"))
	}
	provider.Logger(componentLoggerName).Emit(t.Context(), newTestLogRecord("component"))

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	assert.ErrorIs(t, provider.Shutdown(ctx), context.DeadlineExceeded)

	assert.Equal(t, logQueueSize, getLogRecords(r, metrics.LogTypeAccess, metrics.OutcomeFailure,
		metrics.AttrReason.String(metrics.LogRecordReasonExport)))

	close(access.releaseCh)
	assert.Eventually(t, func() bool {
		return len(access.getBodies()) > 0
	}, 10*time.Second, 5*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, logQueueSize, getLogRecords(r, metrics.LogTypeAccess, metrics.OutcomeFailure))
	assert.Equal(t, 0, getLogRecords(r, metrics.LogTypeAccess, metrics.OutcomeSuccess))
	assert.Equal(t, 1, getLogRecords(r, metrics.LogTypeComponent, metrics.OutcomeSuccess))
	assert.Equal(t, 0, getLogRecords(r, metrics.LogTypeComponent, metrics.OutcomeFailure))
}

func TestLogStatsShutdownWhileExporting(t *testing.T) {
	r := metricstest.New(t)

	s := newLogStats(metrics.LogTypeAccess, logQueueSize)
	for range 5 {
		assert.True(t, s.onEnqueue(t.Context()))
	}
	s.onDequeue(2)
	s.onShutdown(t.Context())
	assert.Equal(t, 5.0, r.GetValue(metrics.LogRecords.Definition,
		metrics.AttrReason.String(metrics.LogRecordReasonExport)))

	s.onExport(t.Context(), 2, nil)
	s.onDequeue(3)
	s.onExport(t.Context(), 3, nil)
	assert.Equal(t, 5.0, r.GetValue(metrics.LogRecords.Definition))
}

func TestLogStatsShutdown(t *testing.T) {
	r := metricstest.New(t)

	const rounds, batches, batchSize = 500, 4, 8
	for range rounds {
		s := newLogStats(metrics.LogTypeAccess, logQueueSize)
		for range batches * batchSize {
			assert.True(t, s.onEnqueue(t.Context()))
		}

		var wg sync.WaitGroup
		for range batches {
			wg.Go(func() {
				s.onDequeue(batchSize)
				s.onExport(t.Context(), batchSize, nil)
			})
		}
		wg.Go(func() {
			s.onShutdown(t.Context())
		})
		wg.Wait()
		s.onShutdown(t.Context())
	}

	assert.Equal(t, rounds*batches*batchSize, int(r.GetValue(metrics.LogRecords.Definition)),
		"every record must be counted exactly once")
}

func BenchmarkLogProcessor(b *testing.B) {
	metricstest.New(b)

	exporter := &blockingLogExporter{
		startedCh: make(chan struct{}, 1),
		releaseCh: make(chan struct{}),
	}
	close(exporter.releaseCh)

	for _, tc := range []struct {
		name      string
		processor sdklog.Processor
	}{
		{"BatchProcessor", sdklog.NewBatchProcessor(exporter)},
		{"LogProcessor", newTestLogProcessor(exporter, exporter)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			logger := sdklog.NewLoggerProvider(sdklog.WithProcessor(tc.processor)).Logger(accessLoggerName)
			record := newTestLogRecord("access")
			for b.Loop() {
				logger.Emit(b.Context(), record)
			}
		})
	}
}
