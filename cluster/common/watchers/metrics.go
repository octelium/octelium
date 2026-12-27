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

package watchers

import (
	"context"
	"sync"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/vutils"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type lagTracker struct {
	mu       sync.Mutex
	watchers map[*Watcher]struct{}
	provider metric.MeterProvider
}

var defaultLagTracker = &lagTracker{}

func (t *lagTracker) add(w *Watcher) {
	provider := otel.GetMeterProvider()

	t.mu.Lock()
	if t.watchers == nil {
		t.watchers = make(map[*Watcher]struct{})
	}
	t.watchers[w] = struct{}{}

	isObserved := t.provider == provider
	t.provider = provider
	t.mu.Unlock()

	if isObserved {
		return
	}

	metrics.WatchLag.Observe(func(observe metrics.ObserveFn[float64]) {
		observe(t.getLag().Seconds())
	})
}

func (t *lagTracker) remove(w *Watcher) {
	t.mu.Lock()
	defer t.mu.Unlock()

	delete(t.watchers, w)
}

func (t *lagTracker) getLag() time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()

	var ret time.Duration
	for w := range t.watchers {
		ret = max(ret, w.getLag())
	}

	return ret
}

func (w *Watcher) getLag() time.Duration {
	w.mu.Lock()
	ret := w.outOfSyncAt
	w.mu.Unlock()

	if oldestAt := w.queue.getOldestAt(); ret.IsZero() || (!oldestAt.IsZero() && oldestAt.Before(ret)) {
		ret = oldestAt
	}

	if ret.IsZero() {
		return 0
	}

	return time.Since(ret)
}

func (w *Watcher) setOutOfSync() {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.outOfSyncAt.IsZero() {
		w.outOfSyncAt = time.Now()
	}
}

func (w *Watcher) checkInSync() {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.outOfSyncAt.IsZero() && !w.store.hasSnapshot() {
		w.outOfSyncAt = time.Time{}
	}
}

func (w *Watcher) getMetricAttributes() []attribute.KeyValue {
	return []attribute.KeyValue{
		metrics.AttrResourceAPIVersion.String(vutils.GetApiVersion(w.api, w.version)),
		metrics.AttrResourceKind.String(w.kind),
	}
}

func (w *Watcher) recordReconnect(ctx context.Context, err error) {
	metrics.WatchReconnects.Add(ctx, 1, append(w.getMetricAttributes(),
		metrics.AttrReason.String(getReconnectReason(err)))...)
}

func (w *Watcher) recordEventFailure(ctx context.Context) {
	metrics.WatchEventFailures.Add(ctx, 1, w.getMetricAttributes()...)
}

func getReconnectReason(err error) string {
	switch status.Code(err) {
	case codes.Aborted:
		return metrics.WatchReconnectReasonAborted
	case codes.Unavailable:
		return metrics.WatchReconnectReasonUnavailable
	default:
		return metrics.WatchReconnectReasonOther
	}
}
