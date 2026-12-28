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
	"sync"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/pkg/errors"
	"go.opentelemetry.io/otel/attribute"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
)

const K8sAPIVersion = "k8s/core/v1"

type queue interface {
	Len() int
}

type Reconciler struct {
	apiVersion string
	kind       string

	mu      sync.Mutex
	failing map[string]struct{}
}

func NewReconciler(apiVersion, kind string, queue queue) *Reconciler {
	ret := &Reconciler{
		apiVersion: apiVersion,
		kind:       kind,
		failing:    make(map[string]struct{}),
	}

	attrs := getResourceAttributes(apiVersion, kind)

	metrics.ReconcileQueueSize.Observe(func(observe metrics.ObserveFn[int64]) {
		observe(int64(queue.Len()), attrs...)
	})

	metrics.ReconcileFailingCount.Observe(func(observe metrics.ObserveFn[int64]) {
		observe(int64(ret.countFailing()), attrs...)
	})

	return ret
}

func (r *Reconciler) AddResult(ctx context.Context, name string, startedAt time.Time, err error) {
	AddReconcileResult(ctx, r.apiVersion, r.kind, startedAt, err)

	if getOutcome(ctx, err) == metrics.OutcomeCancelled {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if err == nil {
		delete(r.failing, name)
	} else {
		r.failing[name] = struct{}{}
	}
}

func (r *Reconciler) countFailing() int {
	r.mu.Lock()
	defer r.mu.Unlock()

	return len(r.failing)
}

func AddReconcileResult(ctx context.Context, apiVersion, kind string, startedAt time.Time, err error) {
	attrs := getResourceAttributes(apiVersion, kind)

	metrics.ReconcileDuration.RecordSince(ctx, startedAt, attrs...)
	metrics.ReconcileOperations.Add(ctx, 1,
		append(attrs, metrics.AttrOutcome.String(getOutcome(ctx, err)))...)
}

func getResourceAttributes(apiVersion, kind string) []attribute.KeyValue {
	return []attribute.KeyValue{
		metrics.AttrResourceAPIVersion.String(apiVersion),
		metrics.AttrResourceKind.String(kind),
	}
}

func getOutcome(ctx context.Context, err error) string {
	switch {
	case err == nil:
		return metrics.OutcomeSuccess
	case errors.Is(ctx.Err(), context.Canceled):
		return metrics.OutcomeCancelled
	case grpcerr.IsResourceChanged(err), k8serr.IsConflict(err):
		return metrics.OutcomeRejected
	default:
		return metrics.OutcomeFailure
	}
}
