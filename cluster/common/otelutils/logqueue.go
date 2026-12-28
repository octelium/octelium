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
	"sync"
	"sync/atomic"

	"github.com/octelium/octelium/cluster/common/metrics"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

const (
	accessLoggerName    = "octelium.access"
	componentLoggerName = "octelium.component"

	logQueueSize = 2048
)

type logStats struct {
	size    int64
	pending atomic.Int64

	mu         sync.Mutex
	exporting  int64
	isShutdown bool

	successSet     attribute.Set
	queueFullSet   attribute.Set
	exportErrorSet attribute.Set
}

func newLogStats(logType string, size int) *logStats {
	typ := metrics.AttrLogType.String(logType)

	return &logStats{
		size: int64(size),
		successSet: attribute.NewSet(typ,
			metrics.AttrOutcome.String(metrics.OutcomeSuccess)),
		queueFullSet: attribute.NewSet(typ,
			metrics.AttrOutcome.String(metrics.OutcomeFailure),
			metrics.AttrReason.String(metrics.LogRecordReasonQueueFull)),
		exportErrorSet: attribute.NewSet(typ,
			metrics.AttrOutcome.String(metrics.OutcomeFailure),
			metrics.AttrReason.String(metrics.LogRecordReasonExport)),
	}
}

func (s *logStats) onEnqueue(ctx context.Context) bool {
	if s.pending.Add(1) <= s.size {
		return true
	}

	s.pending.Add(-1)
	metrics.LogRecords.AddSet(ctx, 1, s.queueFullSet)

	return false
}

func (s *logStats) onDequeue(count int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isShutdown {
		return
	}

	s.pending.Add(-int64(count))
	s.exporting += int64(count)
}

func (s *logStats) onExport(ctx context.Context, count int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isShutdown {
		return
	}

	s.exporting -= int64(count)

	if err != nil {
		metrics.LogRecords.AddSet(ctx, int64(count), s.exportErrorSet)
		return
	}

	metrics.LogRecords.AddSet(ctx, int64(count), s.successSet)
}

func (s *logStats) onShutdown(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isShutdown {
		return
	}
	s.isShutdown = true

	if count := s.pending.Swap(0) + s.exporting; count > 0 {
		metrics.LogRecords.AddSet(ctx, count, s.exportErrorSet)
	}
}

type logQueue struct {
	stats        *logStats
	getProcessor func() *sdklog.BatchProcessor
}

func newLogQueue(logType string, exporter sdklog.Exporter, opts ...sdklog.BatchProcessorOption) *logQueue {
	stats := newLogStats(logType, logQueueSize)

	return &logQueue{
		stats: stats,
		getProcessor: sync.OnceValue(func() *sdklog.BatchProcessor {
			return sdklog.NewBatchProcessor(&logExporter{
				Exporter: exporter,
				stats:    stats,
			}, append(opts, sdklog.WithMaxQueueSize(logQueueSize))...)
		}),
	}
}

func (q *logQueue) onEmit(ctx context.Context, record *sdklog.Record) error {
	if !q.stats.onEnqueue(ctx) {
		return nil
	}

	return q.getProcessor().OnEmit(ctx, record)
}

func (q *logQueue) shutdown(ctx context.Context) error {
	defer q.stats.onShutdown(ctx)

	return q.getProcessor().Shutdown(ctx)
}

func (q *logQueue) forceFlush(ctx context.Context) error {
	return q.getProcessor().ForceFlush(ctx)
}

type logProcessor struct {
	access    *logQueue
	component *logQueue
}

func (p *logProcessor) Enabled(context.Context, sdklog.EnabledParameters) bool {
	return true
}

func (p *logProcessor) OnEmit(ctx context.Context, record *sdklog.Record) error {
	if record.InstrumentationScope().Name == accessLoggerName {
		return p.access.onEmit(ctx, record)
	}

	return p.component.onEmit(ctx, record)
}

func (p *logProcessor) Shutdown(ctx context.Context) error {
	return p.doAll(func(q *logQueue) error {
		return q.shutdown(ctx)
	})
}

func (p *logProcessor) ForceFlush(ctx context.Context) error {
	return p.doAll(func(q *logQueue) error {
		return q.forceFlush(ctx)
	})
}

func (p *logProcessor) doAll(fn func(q *logQueue) error) error {
	var wg sync.WaitGroup
	var accessErr, componentErr error

	wg.Go(func() {
		accessErr = fn(p.access)
	})
	wg.Go(func() {
		componentErr = fn(p.component)
	})

	wg.Wait()

	return errors.Join(accessErr, componentErr)
}
