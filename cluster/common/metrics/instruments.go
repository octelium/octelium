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

package metrics

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

type Counter struct {
	instrument[metric.Int64Counter]
}

func NewCounter(o *Opts) *Counter {
	ret := &Counter{}
	ret.Definition = newDefinition(o, KindCounter)
	ret.newFn = func(meter metric.Meter) (metric.Int64Counter, error) {
		return meter.Int64Counter(ret.Name,
			metric.WithUnit(ret.Unit), metric.WithDescription(ret.Description))
	}

	return ret
}

func (c *Counter) Add(ctx context.Context, val int64, attrs ...attribute.KeyValue) {
	c.get().Add(ctx, val, metric.WithAttributes(attrs...))
}

func (c *Counter) AddSet(ctx context.Context, val int64, set attribute.Set) {
	c.get().Add(ctx, val, metric.WithAttributeSet(set))
}

type UpDownCounter struct {
	instrument[metric.Int64UpDownCounter]
}

func NewUpDownCounter(o *Opts) *UpDownCounter {
	ret := &UpDownCounter{}
	ret.Definition = newDefinition(o, KindUpDownCounter)
	ret.newFn = func(meter metric.Meter) (metric.Int64UpDownCounter, error) {
		return meter.Int64UpDownCounter(ret.Name,
			metric.WithUnit(ret.Unit), metric.WithDescription(ret.Description))
	}

	return ret
}

func (c *UpDownCounter) Add(ctx context.Context, val int64, attrs ...attribute.KeyValue) {
	c.get().Add(ctx, val, metric.WithAttributes(attrs...))
}

func (c *UpDownCounter) AddSet(ctx context.Context, val int64, set attribute.Set) {
	c.get().Add(ctx, val, metric.WithAttributeSet(set))
}

type Histogram struct {
	instrument[metric.Float64Histogram]
}

func NewHistogram(o *Opts) *Histogram {
	ret := &Histogram{}
	ret.Definition = newDefinition(o, KindHistogram)
	if len(ret.Buckets) == 0 {
		ret.Buckets = BucketsLatency
	}
	ret.newFn = func(meter metric.Meter) (metric.Float64Histogram, error) {
		return meter.Float64Histogram(ret.Name,
			metric.WithUnit(ret.Unit), metric.WithDescription(ret.Description),
			metric.WithExplicitBucketBoundaries(ret.Buckets...))
	}

	return ret
}

func (h *Histogram) Record(ctx context.Context, val float64, attrs ...attribute.KeyValue) {
	h.get().Record(ctx, val, metric.WithAttributes(attrs...))
}

func (h *Histogram) RecordSet(ctx context.Context, val float64, set attribute.Set) {
	h.get().Record(ctx, val, metric.WithAttributeSet(set))
}

func (h *Histogram) RecordSince(ctx context.Context, startedAt time.Time, attrs ...attribute.KeyValue) {
	h.Record(ctx, time.Since(startedAt).Seconds(), attrs...)
}
