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
	"slices"
	"sync"
	"sync/atomic"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
)

const ScopeName = "octelium"

type Kind string

const (
	KindCounter       Kind = "COUNTER"
	KindUpDownCounter Kind = "UP_DOWN_COUNTER"
	KindGauge         Kind = "GAUGE"
	KindHistogram     Kind = "HISTOGRAM"
)

type Values = map[attribute.Key][]string

type Opts struct {
	Name        string
	Unit        string
	Description string
	Components  []string
	Attributes  []attribute.Key
	Values      Values
	Buckets     []float64
}

type Definition struct {
	Opts
	Kind Kind
}

type registry struct {
	mu          sync.Mutex
	definitions []*Definition
	attributes  map[attribute.Key]*AttributeDefinition
}

var defaultRegistry registry

func newDefinition(o *Opts, kind Kind) *Definition {
	ret := &Definition{
		Opts: *o,
		Kind: kind,
	}

	defaultRegistry.mu.Lock()
	defer defaultRegistry.mu.Unlock()

	defaultRegistry.definitions = append(defaultRegistry.definitions, ret)

	return ret
}

func ListDefinitions() []*Definition {
	defaultRegistry.mu.Lock()
	defer defaultRegistry.mu.Unlock()

	return slices.Clone(defaultRegistry.definitions)
}

func GetMeter() metric.Meter {
	return otel.GetMeterProvider().Meter(ScopeName)
}

type instrument[T any] struct {
	*Definition
	newFn func(meter metric.Meter) (T, error)
	cur   atomic.Pointer[providerInstrument[T]]
}

type providerInstrument[T any] struct {
	provider metric.MeterProvider
	inst     T
}

func (i *instrument[T]) get() T {
	provider := otel.GetMeterProvider()

	if cur := i.cur.Load(); cur != nil && cur.provider == provider {
		return cur.inst
	}

	inst, err := i.newFn(provider.Meter(ScopeName))
	if err != nil {
		zap.L().Warn("Could not create metric", zap.String("name", i.Name), zap.Error(err))
		inst, _ = i.newFn(noop.Meter{})
	}

	i.cur.Store(&providerInstrument[T]{
		provider: provider,
		inst:     inst,
	})

	return inst
}
