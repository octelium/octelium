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
	"testing"
	"time"

	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/otel/attribute"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func getTstMetricAttributes(attrs ...attribute.KeyValue) []attribute.KeyValue {
	return append(attrs,
		metrics.AttrResourceAPIVersion.String("core/v1"),
		metrics.AttrResourceKind.String("Service"))
}

func waitForTstLag(t *testing.T, w *Watcher, isInSync bool) {
	t.Helper()

	assert.Eventually(t, func() bool {
		return (w.getLag() == 0) == isInSync
	}, 10*time.Second, 5*time.Millisecond)
}

func TestWatcherLag(t *testing.T) {
	r := metricstest.New(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	assert.Eventually(t, func() bool {
		return defaultLagTracker.getLag() == 0
	}, 10*time.Second, 5*time.Millisecond)

	client := newTstWatchClient()
	unblock := make(chan struct{})
	started := make(chan struct{}, 1)

	w := newTstRunningWatcher(t, ctx, client,
		func(ctx context.Context, item umetav1.ResourceObjectI) error {
			started <- struct{}{}
			<-unblock
			return nil
		}, nil, nil)

	strm := client.waitForStream(t)
	time.Sleep(50 * time.Millisecond)
	assert.True(t, w.getLag() >= 50*time.Millisecond)
	assert.True(t, r.GetValue(metrics.WatchLag.Definition) >= 0.05)

	strm.send(newTstStartEvent())
	time.Sleep(50 * time.Millisecond)
	assert.True(t, w.getLag() >= 100*time.Millisecond)

	strm.send(newTstEndEvent())
	waitForTstLag(t, w, true)
	assert.Len(t, r.ListPoints(metrics.WatchLag.Definition), 1)
	assert.Equal(t, 0.0, r.GetValue(metrics.WatchLag.Definition))

	strm.send(newTstCreateEvent(newTstService(vutils.UUIDv4(), vutils.UUIDv7(), "", 1)))
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("The event was not processed")
	}
	time.Sleep(50 * time.Millisecond)
	assert.True(t, w.getLag() >= 50*time.Millisecond)
	assert.True(t, r.GetValue(metrics.WatchLag.Definition) >= 0.05)

	close(unblock)
	waitForTstLag(t, w, true)

	strm.fail(status.Error(codes.Unavailable, "unavailable"))
	waitForTstLag(t, w, false)

	strm = client.waitForStream(t)
	assert.True(t, w.getLag() >= reconnectBackoff)
	for _, ev := range getTstSnapshotEvents() {
		strm.send(ev)
	}
	waitForTstLag(t, w, true)

	strm.fail(status.Error(codes.Unavailable, "unavailable"))
	waitForTstLag(t, w, false)
	w.Close()
	assert.Eventually(t, func() bool {
		return r.GetValue(metrics.WatchLag.Definition) == 0
	}, 10*time.Second, 5*time.Millisecond)
}

func TestWatcherLagWithoutMarkers(t *testing.T) {
	client := newTstWatchClient()
	r := &tstRecorder{}
	w := newTstRunningWatcher(t, t.Context(), client, r.onCreate, r.onUpdate, r.onDelete)

	strm := client.waitForStream(t)
	assert.True(t, w.getLag() > 0)
	strm.send(newTstCreateEvent(newTstService(vutils.UUIDv4(), vutils.UUIDv7(), "", 1)))
	waitForTstLag(t, w, true)
}

func TestWatcherReconnects(t *testing.T) {
	r := metricstest.New(t)

	client := newTstWatchClient()
	client.errs = []error{status.Error(codes.Unavailable, "unavailable")}
	rec := &tstRecorder{}
	w := newTstRunningWatcher(t, t.Context(), client, rec.onCreate, rec.onUpdate, rec.onDelete)

	strm := client.waitForStream(t)
	def := metrics.WatchReconnects.Definition
	assert.Equal(t, 1.0, r.GetValue(def, getTstMetricAttributes(
		metrics.AttrReason.String(metrics.WatchReconnectReasonUnavailable))...))

	strm.fail(status.Error(codes.Aborted, "aborted"))
	client.waitForStream(t)
	assert.Equal(t, 1.0, r.GetValue(def, getTstMetricAttributes(
		metrics.AttrReason.String(metrics.WatchReconnectReasonAborted))...))
	assert.Equal(t, 2.0, r.GetValue(def))

	w.Close()
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, 2.0, r.GetValue(def))
}

func TestGetReconnectReason(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{status.Error(codes.Aborted, ""), metrics.WatchReconnectReasonAborted},
		{errors.Wrapf(status.Error(codes.Aborted, ""), "terminated"), metrics.WatchReconnectReasonAborted},
		{errors.Wrapf(status.Error(codes.Unavailable, ""), "terminated"), metrics.WatchReconnectReasonUnavailable},
		{status.Error(codes.Internal, ""), metrics.WatchReconnectReasonOther},
		{errors.New("EOF"), metrics.WatchReconnectReasonOther},
	} {
		assert.Equal(t, tc.want, getReconnectReason(tc.err))
	}
}

func TestWatcherEventFailures(t *testing.T) {
	r := metricstest.New(t)

	client := newTstWatchClient()
	w := newTstRunningWatcher(t, t.Context(), client,
		func(ctx context.Context, item umetav1.ResourceObjectI) error {
			if item.GetMetadata().Name == "invalid" {
				return errors.New("invalid")
			}
			return nil
		}, nil, nil)

	strm := client.waitForStream(t)
	strm.send(newTstStartEvent())
	strm.send(newTstEndEvent())
	strm.send(newTstCreateEvent(newTstService(vutils.UUIDv4(), vutils.UUIDv7(), "", 1)))
	waitForTstLag(t, w, true)

	def := metrics.WatchEventFailures.Definition
	assert.Equal(t, 0.0, r.GetValue(def))

	svc := newTstService(vutils.UUIDv4(), vutils.UUIDv7(), "", 1)
	svc.Metadata.Name = "invalid"
	strm.send(newTstCreateEvent(svc))
	assert.Eventually(t, func() bool {
		return r.GetValue(def, getTstMetricAttributes()...) == 1
	}, 20*time.Second, 20*time.Millisecond)

	strm.send(&rmetav1.WatchEvent{
		Event: &rmetav1.WatchEvent_Event{
			Type: &rmetav1.WatchEvent_Event_Create_{
				Create: &rmetav1.WatchEvent_Event_Create{},
			},
		},
	})
	assert.Eventually(t, func() bool {
		return r.GetValue(def) == 2
	}, 10*time.Second, 20*time.Millisecond)
}
