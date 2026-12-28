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
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type tstQueue int

func (q *tstQueue) Len() int {
	return int(*q)
}

func TestReconciler(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reader := metricstest.New(t)
	queue := tstQueue(3)
	r := NewReconciler("core/v1", "Service", &queue)

	kindAttr := metrics.AttrResourceKind.String("Service")
	versionAttr := metrics.AttrResourceAPIVersion.String("core/v1")
	get := func(outcome string) float64 {
		return reader.GetValue(metrics.ReconcileOperations.Definition,
			versionAttr, kindAttr, metrics.AttrOutcome.String(outcome))
	}
	getFailing := func() float64 {
		points := reader.ListPoints(metrics.ReconcileFailingCount.Definition, versionAttr, kindAttr)
		assert.Len(t, points, 1)
		return reader.GetValue(metrics.ReconcileFailingCount.Definition)
	}

	assert.Equal(t, float64(3), reader.GetValue(metrics.ReconcileQueueSize.Definition, versionAttr, kindAttr))
	assert.Zero(t, getFailing(), "a healthy controller must report 0")

	errConflict := k8serr.NewConflict(schema.GroupResource{}, "svc", errors.New("conflict"))
	r.AddResult(ctx, "svc-1", time.Now(), errors.New("could not reconcile"))
	r.AddResult(ctx, "svc-1", time.Now(), context.DeadlineExceeded)
	r.AddResult(ctx, "svc-2", time.Now(), status.Error(codes.OutOfRange, "changed"))
	r.AddResult(ctx, "svc-3", time.Now(), errConflict)
	r.AddResult(ctx, "svc-4", time.Now(), nil)

	assert.Equal(t, float64(2), get(metrics.OutcomeFailure))
	assert.Equal(t, float64(2), get(metrics.OutcomeRejected))
	assert.Equal(t, float64(1), get(metrics.OutcomeSuccess))
	assert.Equal(t, float64(3), getFailing(), "a resource must be counted once")
	assert.Equal(t, 5, reader.GetCount(metrics.ReconcileDuration.Definition, versionAttr, kindAttr))

	r.AddResult(ctx, "svc-1", time.Now(), nil)
	r.AddResult(ctx, "svc-2", time.Now(), nil)
	r.AddResult(ctx, "svc-3", time.Now(), nil)
	assert.Zero(t, getFailing())

	queue = 0
	assert.Zero(t, reader.GetValue(metrics.ReconcileQueueSize.Definition))
	assert.Len(t, reader.ListPoints(metrics.ReconcileQueueSize.Definition), 1)

	cancel()
	r.AddResult(ctx, "svc-1", time.Now(), context.Canceled)
	assert.Equal(t, float64(1), get(metrics.OutcomeCancelled))
	assert.Equal(t, float64(2), get(metrics.OutcomeFailure))
	assert.Zero(t, getFailing(), "a shutdown is not a failure")
}

func TestSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		reader := metricstest.New(t)
		typeAttr := metrics.AttrSweepType.String(metrics.SweepTypeExpiredSession)

		s := NewSweep(metrics.SweepTypeExpiredSession)
		time.Sleep(time.Hour)
		assert.Empty(t, reader.ListPoints(metrics.SweepAge.Definition), "a sweep that does not run must not be reported")

		s.Observe()
		time.Sleep(5 * time.Minute)
		assert.Equal(t, float64(300), reader.GetValue(metrics.SweepAge.Definition, typeAttr))

		s.SetCompleted()
		assert.Zero(t, reader.GetValue(metrics.SweepAge.Definition, typeAttr))
		assert.Len(t, reader.ListPoints(metrics.SweepAge.Definition), 1)

		s.AddItem(ctx, nil)
		s.AddItem(ctx, errors.New("could not delete"))
		s.AddItem(ctx, status.Error(codes.NotFound, "not found"))
		assert.Equal(t, float64(1), reader.GetValue(metrics.SweepItems.Definition,
			typeAttr, metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
		assert.Equal(t, float64(1), reader.GetValue(metrics.SweepItems.Definition,
			typeAttr, metrics.AttrOutcome.String(metrics.OutcomeFailure)))
		assert.Equal(t, float64(2), reader.GetValue(metrics.SweepItems.Definition),
			"an item that is already gone must not be counted")
	})
}
