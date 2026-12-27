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

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"
)

type ObserveFn[N int64 | float64] func(val N, attrs ...attribute.KeyValue)

type Observable[N int64 | float64] struct {
	*Definition
}

func NewObservableCounter[N int64 | float64](o *Opts) *Observable[N] {
	return &Observable[N]{
		Definition: newDefinition(o, KindCounter),
	}
}

func NewObservableUpDownCounter[N int64 | float64](o *Opts) *Observable[N] {
	return &Observable[N]{
		Definition: newDefinition(o, KindUpDownCounter),
	}
}

func NewObservableGauge[N int64 | float64](o *Opts) *Observable[N] {
	return &Observable[N]{
		Definition: newDefinition(o, KindGauge),
	}
}

func (o *Observable[N]) Observe(fn func(observe ObserveFn[N])) {
	if err := o.doObserve(GetMeter(), fn); err != nil {
		zap.L().Warn("Could not observe metric", zap.String("name", o.Name), zap.Error(err))
	}
}

func (o *Observable[N]) doObserve(meter metric.Meter, fn func(observe ObserveFn[N])) error {
	switch any(N(0)).(type) {
	case int64:
		inst, err := o.newInt64(meter)
		if err != nil {
			return err
		}

		_, err = meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
			fn(func(val N, attrs ...attribute.KeyValue) {
				observer.ObserveInt64(inst, int64(val), metric.WithAttributes(attrs...))
			})
			return nil
		}, inst)
		return err
	default:
		inst, err := o.newFloat64(meter)
		if err != nil {
			return err
		}

		_, err = meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
			fn(func(val N, attrs ...attribute.KeyValue) {
				observer.ObserveFloat64(inst, float64(val), metric.WithAttributes(attrs...))
			})
			return nil
		}, inst)
		return err
	}
}

func (o *Observable[N]) newInt64(meter metric.Meter) (metric.Int64Observable, error) {
	unit, description := metric.WithUnit(o.Unit), metric.WithDescription(o.Description)

	switch o.Kind {
	case KindCounter:
		return meter.Int64ObservableCounter(o.Name, unit, description)
	case KindUpDownCounter:
		return meter.Int64ObservableUpDownCounter(o.Name, unit, description)
	default:
		return meter.Int64ObservableGauge(o.Name, unit, description)
	}
}

func (o *Observable[N]) newFloat64(meter metric.Meter) (metric.Float64Observable, error) {
	unit, description := metric.WithUnit(o.Unit), metric.WithDescription(o.Description)

	switch o.Kind {
	case KindCounter:
		return meter.Float64ObservableCounter(o.Name, unit, description)
	case KindUpDownCounter:
		return meter.Float64ObservableUpDownCounter(o.Name, unit, description)
	default:
		return meter.Float64ObservableGauge(o.Name, unit, description)
	}
}
