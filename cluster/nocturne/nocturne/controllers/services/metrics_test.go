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

package svccontroller

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
)

func TestControllerMetrics(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "default")

	synctest.Test(t, func(t *testing.T) {
		reader := metricstest.New(t)
		broken := newTstNamedService("broken.default", "broken-uid")
		panicking := newTstNamedService("panicking.default", "panicking-uid")
		healthy := newTstNamedService("healthy.default", "healthy-uid")
		svcs := newTstServices(broken, panicking, healthy)
		var attempts, panics atomic.Int64
		var isFixed atomic.Bool
		blockCh := make(chan struct{})
		svcs.hook = func(name string) error {
			<-blockCh
			attempts.Add(1)
			switch {
			case isFixed.Load():
			case name == broken.Metadata.Name:
				return errors.New("could not reconcile")
			case name == panicking.Metadata.Name:
				panics.Add(1)
				panic("could not reconcile")
			}
			return nil
		}
		c := NewController(svcs.getOcteliumC(), newTstK8sClient())
		go c.Run(t.Context(), 1)

		attrs := []attribute.KeyValue{
			metrics.AttrResourceAPIVersion.String("core/v1"),
			metrics.AttrResourceKind.String("Service"),
		}
		get := func(outcome string) int64 {
			return int64(reader.GetValue(metrics.ReconcileOperations.Definition,
				append(attrs, metrics.AttrOutcome.String(outcome))...))
		}
		getFailing := func() float64 {
			return reader.GetValue(metrics.ReconcileFailingCount.Definition, attrs...)
		}

		require.Nil(t, c.OnAdd(t.Context(), broken))
		require.Nil(t, c.OnAdd(t.Context(), panicking))
		require.Nil(t, c.OnAdd(t.Context(), healthy))
		synctest.Wait()
		assert.Equal(t, float64(2), reader.GetValue(metrics.ReconcileQueueSize.Definition, attrs...))
		assert.Zero(t, getFailing())

		close(blockCh)
		time.Sleep(time.Minute)
		synctest.Wait()
		assert.Zero(t, reader.GetValue(metrics.ReconcileQueueSize.Definition, attrs...))
		assert.Equal(t, float64(2), getFailing())
		assert.Equal(t, int64(1), get(metrics.OutcomeSuccess))
		assert.Greater(t, get(metrics.OutcomeFailure), int64(4))
		assert.Equal(t, attempts.Load()-1, get(metrics.OutcomeFailure))
		assert.Greater(t, panics.Load(), int64(2))
		assert.Equal(t, float64(panics.Load()), reader.GetValue(metrics.PanicRecoveries.Definition))

		isFixed.Store(true)
		time.Sleep(retryMaxInterval)
		synctest.Wait()
		assert.Zero(t, getFailing())
		assert.Equal(t, int64(3), get(metrics.OutcomeSuccess))
		assert.Equal(t, int(attempts.Load()), reader.GetCount(metrics.ReconcileDuration.Definition, attrs...))
	})
}

func TestControllerDeletedServiceIsNotFailing(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "default")

	synctest.Test(t, func(t *testing.T) {
		reader := metricstest.New(t)
		svc := newTstNamedService("svc.default", "svc-uid")
		svcs := newTstServices(svc)
		var isDeleted atomic.Bool
		svcs.hook = func(name string) error {
			if !isDeleted.Load() {
				return errors.New("could not reconcile")
			}
			return nil
		}
		c := NewController(svcs.getOcteliumC(), newTstK8sClient())
		go c.runWorker(t.Context())
		defer c.queue.ShutDown()

		require.Nil(t, c.OnAdd(t.Context(), svc))
		time.Sleep(time.Second)
		synctest.Wait()
		assert.Equal(t, float64(1), reader.GetValue(metrics.ReconcileFailingCount.Definition))

		isDeleted.Store(true)
		svcs.delete(svc.Metadata.Name)
		time.Sleep(retryMaxInterval)
		synctest.Wait()
		assert.Zero(t, reader.GetValue(metrics.ReconcileFailingCount.Definition))
	})
}

func TestControllerShutdown(t *testing.T) {
	t.Setenv("OCTELIUM_REGION_NAME", "default")

	synctest.Test(t, func(t *testing.T) {
		const workers = 2
		reader := metricstest.New(t)
		ctx, cancel := context.WithCancel(t.Context())
		svcs := newTstServices()
		var attempts atomic.Int64
		svcs.hook = func(name string) error {
			attempts.Add(1)
			<-ctx.Done()
			return ctx.Err()
		}
		c := NewController(svcs.getOcteliumC(), newTstK8sClient())
		doneCh := make(chan struct{})
		go func() {
			c.Run(ctx, workers)
			close(doneCh)
		}()

		for i := range 50 {
			require.Nil(t, c.OnAdd(ctx, newTstNamedService(fmt.Sprintf("svc-%d.default", i), fmt.Sprintf("uid-%d", i))))
		}
		synctest.Wait()

		cancel()
		<-doneCh
		synctest.Wait()
		assert.Equal(t, int64(workers), attempts.Load(), "queued Services must not be started after the shutdown")
		assert.Equal(t, float64(workers), reader.GetValue(metrics.ReconcileOperations.Definition))
		assert.Equal(t, float64(workers), reader.GetValue(metrics.ReconcileOperations.Definition,
			metrics.AttrOutcome.String(metrics.OutcomeCancelled)))
		assert.Zero(t, reader.GetValue(metrics.ReconcileFailingCount.Definition))
	})
}
