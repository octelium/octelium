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
	"sync/atomic"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/pkg/grpcerr"
	"go.opentelemetry.io/otel/attribute"
)

type Sweep struct {
	typeAttr    attribute.KeyValue
	completedAt atomic.Pointer[time.Time]
}

func NewSweep(typ string) *Sweep {
	return &Sweep{
		typeAttr: metrics.AttrSweepType.String(typ),
	}
}

func (s *Sweep) Observe() {
	s.SetCompleted()

	metrics.SweepAge.Observe(func(observe metrics.ObserveFn[float64]) {
		observe(time.Since(*s.completedAt.Load()).Seconds(), s.typeAttr)
	})
}

func (s *Sweep) SetCompleted() {
	now := time.Now()
	s.completedAt.Store(&now)
}

func (s *Sweep) AddItem(ctx context.Context, err error) {
	if grpcerr.IsNotFound(err) {
		return
	}

	metrics.SweepItems.Add(ctx, 1, s.typeAttr, metrics.AttrOutcome.String(getOutcome(ctx, err)))
}
