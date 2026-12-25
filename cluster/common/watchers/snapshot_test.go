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
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/anypb"
)

func newTstNamedService(name string) *corev1.Service {
	ret := newTstService(vutils.UUIDv4(), vutils.UUIDv7(), "", 1)
	ret.Metadata.Name = name
	return ret
}

func newTstInitialStateEvent(typ rmetav1.WatchEvent_InitialState_Type, skippedUIDs ...string) *rmetav1.WatchEvent {
	return &rmetav1.WatchEvent{
		InitialState: &rmetav1.WatchEvent_InitialState{
			Type:        typ,
			SkippedUIDs: skippedUIDs,
		},
	}
}

func newTstStartEvent() *rmetav1.WatchEvent {
	return newTstInitialStateEvent(rmetav1.WatchEvent_InitialState_TYPE_START)
}

func newTstEndEvent() *rmetav1.WatchEvent {
	return newTstInitialStateEvent(rmetav1.WatchEvent_InitialState_TYPE_END)
}

func getTstSnapshotEvents(svcs ...*corev1.Service) []*rmetav1.WatchEvent {
	ret := []*rmetav1.WatchEvent{newTstStartEvent()}
	for _, svc := range svcs {
		ret = append(ret, newTstCreateEvent(svc))
	}
	return append(ret, newTstEndEvent())
}

func getTstCallbackTypes(callbacks []tstCallback) []string {
	var ret []string
	for _, c := range callbacks {
		ret = append(ret, c.typ+":"+c.uid)
	}
	return ret
}

func processTstEvents(t *testing.T, w *Watcher, evs ...*rmetav1.WatchEvent) {
	t.Helper()
	for _, ev := range evs {
		assert.Nil(t, w.doProcess(t.Context(), ev))
	}
	waitForTstQueue(t, w)
}

func TestSnapshotMissedDeletes(t *testing.T) {
	r := &tstRecorder{}
	w := newTstRecordingWatcher(r)

	svcA := newTstNamedService("a")
	svcB := newTstNamedService("b")
	svcC := newTstNamedService("c")

	processTstEvents(t, w, getTstSnapshotEvents(svcA, svcB)...)
	assert.ElementsMatch(t, []string{
		"create:" + svcA.Metadata.Uid, "create:" + svcB.Metadata.Uid,
	}, getTstCallbackTypes(r.get()))

	svcB2 := newTstService(svcB.Metadata.Uid, vutils.UUIDv7(), svcB.Metadata.ResourceVersion, 2)
	svcB2.Metadata.Name = "b"
	processTstEvents(t, w, newTstUpdateEvent(svcB2, svcB))

	processTstEvents(t, w, newTstStartEvent(), newTstCreateEvent(svcA), newTstCreateEvent(svcC))
	assert.Len(t, r.get(), 4)
	assert.Len(t, r.getByUID(svcB.Metadata.Uid), 2)

	processTstEvents(t, w, newTstEndEvent())
	assert.Len(t, r.get(), 5)
	assert.Equal(t, tstCallback{
		typ: "delete", uid: svcB.Metadata.Uid, rv: svcB2.Metadata.ResourceVersion, port: 2,
	}, r.get()[4])

	processTstEvents(t, w, newTstDeleteEvent(svcB2), newTstCreateEvent(svcB2), newTstUpdateEvent(svcB2, svcB))
	processTstEvents(t, w, getTstSnapshotEvents(svcA, svcC)...)
	assert.Len(t, r.get(), 5)

	processTstEvents(t, w, getTstSnapshotEvents()...)
	assert.Len(t, r.get(), 7)
	assert.Empty(t, w.store.items)
	assert.Nil(t, w.store.snapshot.names)
}

func TestSnapshotWithoutEnd(t *testing.T) {
	r := &tstRecorder{}
	w := newTstRecordingWatcher(r)

	svcA := newTstNamedService("a")
	svcB := newTstNamedService("b")

	processTstEvents(t, w, newTstCreateEvent(svcA), newTstCreateEvent(svcB))
	assert.Len(t, r.get(), 2)

	processTstEvents(t, w, newTstCreateEvent(svcA))
	processTstEvents(t, w, newTstEndEvent())
	processTstEvents(t, w, newTstStartEvent(), newTstCreateEvent(svcA))
	assert.Len(t, r.get(), 2)

	processTstEvents(t, w, getTstSnapshotEvents(svcA, svcB)...)
	assert.Len(t, r.get(), 2)
	assert.Len(t, w.store.items, 2)
	assert.Empty(t, w.store.tombstones)
}

func TestSnapshotSkippedItems(t *testing.T) {
	r := &tstRecorder{}
	w := newTstRecordingWatcher(r)

	svcA := newTstNamedService("a")
	svcB := newTstNamedService("b")
	svcC := newTstNamedService("c")

	processTstEvents(t, w, getTstSnapshotEvents(svcA, svcB, svcC)...)
	assert.Len(t, r.get(), 3)

	processTstEvents(t, w, newTstStartEvent(), newTstCreateEvent(svcA),
		newTstInitialStateEvent(rmetav1.WatchEvent_InitialState_TYPE_SKIP, svcB.Metadata.Uid, vutils.UUIDv4()),
		newTstEndEvent())
	assert.Len(t, r.get(), 4)
	assert.Equal(t, "delete:"+svcC.Metadata.Uid, getTstCallbackTypes(r.get())[3])
	assert.Len(t, w.store.items, 2)
}

func TestSnapshotRecreated(t *testing.T) {
	r := &tstRecorder{}
	w := newTstRecordingWatcher(r)

	var mu sync.Mutex
	attempts := 0
	w.onDelete = func(ctx context.Context, item umetav1.ResourceObjectI) error {
		mu.Lock()
		attempts++
		cur := attempts
		mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		if cur < 3 {
			return errors.Errorf("fails")
		}
		return r.onDelete(ctx, item)
	}

	svcA := newTstNamedService("a")
	svcB := newTstNamedService("b")
	newSvcA := newTstNamedService("a")

	processTstEvents(t, w, getTstSnapshotEvents(svcA, svcB)...)
	assert.Len(t, r.get(), 2)

	processTstEvents(t, w, newTstStartEvent(), newTstCreateEvent(svcB), newTstCreateEvent(newSvcA))
	assert.Len(t, r.get(), 2)

	processTstEvents(t, w, newTstEndEvent())
	assert.Equal(t, []string{
		"delete:" + svcA.Metadata.Uid, "create:" + newSvcA.Metadata.Uid,
	}, getTstCallbackTypes(r.get())[2:])
	assert.Equal(t, 3, attempts)

	processTstEvents(t, w, getTstSnapshotEvents(svcB, newSvcA)...)
	assert.Len(t, r.get(), 4)

	newSvcA2 := newTstService(newSvcA.Metadata.Uid, vutils.UUIDv7(), newSvcA.Metadata.ResourceVersion, 2)
	newSvcA2.Metadata.Name = "a"
	processTstEvents(t, w, newTstUpdateEvent(newSvcA2, newSvcA))
	assert.Equal(t, "update:"+newSvcA.Metadata.Uid, getTstCallbackTypes(r.get())[4])
}

func TestSnapshotAlreadyReplaced(t *testing.T) {
	r := &tstRecorder{}
	w := newTstRecordingWatcher(r)

	svcA := newTstNamedService("a")
	newSvcA := newTstNamedService("a")

	processTstEvents(t, w, newTstCreateEvent(svcA))
	processTstEvents(t, w, newTstCreateEvent(newSvcA))
	assert.Len(t, r.get(), 2)

	processTstEvents(t, w, getTstSnapshotEvents(newSvcA)...)
	assert.Equal(t, []string{
		"create:" + svcA.Metadata.Uid, "create:" + newSvcA.Metadata.Uid,
		"delete:" + svcA.Metadata.Uid, "create:" + newSvcA.Metadata.Uid,
	}, getTstCallbackTypes(r.get()))

	processTstEvents(t, w, getTstSnapshotEvents(newSvcA)...)
	assert.Len(t, r.get(), 4)

	newerSvcA := newTstNamedService("a")
	newestSvcA := newTstNamedService("a")
	processTstEvents(t, w, newTstCreateEvent(newerSvcA))

	delays := map[string]time.Duration{
		newSvcA.Metadata.Uid:   50 * time.Millisecond,
		newerSvcA.Metadata.Uid: 200 * time.Millisecond,
	}
	w.onDelete = func(ctx context.Context, item umetav1.ResourceObjectI) error {
		time.Sleep(delays[item.GetMetadata().Uid])
		return r.onDelete(ctx, item)
	}
	processTstEvents(t, w, getTstSnapshotEvents(newestSvcA)...)
	callbacks := getTstCallbackTypes(r.get())[5:]
	assert.ElementsMatch(t, []string{
		"delete:" + newSvcA.Metadata.Uid, "delete:" + newerSvcA.Metadata.Uid,
	}, callbacks[:2])
	assert.Equal(t, []string{"create:" + newestSvcA.Metadata.Uid}, callbacks[2:])
}

func TestSnapshotReplacedLater(t *testing.T) {
	for name, getEvents := range map[string]func(svc *corev1.Service) []*rmetav1.WatchEvent{
		"live": func(svc *corev1.Service) []*rmetav1.WatchEvent {
			return []*rmetav1.WatchEvent{newTstCreateEvent(svc)}
		},
		"snapshot": func(svc *corev1.Service) []*rmetav1.WatchEvent {
			return getTstSnapshotEvents(svc)
		},
		"live after another": func(svc *corev1.Service) []*rmetav1.WatchEvent {
			other := newTstNamedService("a")
			return []*rmetav1.WatchEvent{newTstCreateEvent(other), newTstDeleteEvent(other), newTstCreateEvent(svc)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := &tstRecorder{}
			w := newTstRecordingWatcher(r)

			releaseCh := make(chan struct{})
			w.onDelete = func(ctx context.Context, item umetav1.ResourceObjectI) error {
				<-releaseCh
				return r.onDelete(ctx, item)
			}

			svcA := newTstNamedService("a")
			newSvcA := newTstNamedService("a")

			processTstEvents(t, w, getTstSnapshotEvents(svcA)...)
			for _, ev := range append(getTstSnapshotEvents(), getEvents(newSvcA)...) {
				assert.Nil(t, w.doProcess(t.Context(), ev))
			}
			time.Sleep(50 * time.Millisecond)
			assert.Len(t, r.get(), 1)

			close(releaseCh)
			waitForTstQueue(t, w)
			callbacks := getTstCallbackTypes(r.get())
			assert.Equal(t, "delete:"+svcA.Metadata.Uid, callbacks[1])
			assert.Equal(t, "create:"+newSvcA.Metadata.Uid, callbacks[len(callbacks)-1])
			assert.Empty(t, w.queue.barriers)
		})
	}
}

func TestSnapshotDuplicateNames(t *testing.T) {
	r := &tstRecorder{}
	w := newTstRecordingWatcher(r)

	svcA := newTstNamedService("a")
	otherSvcA := newTstNamedService("a")

	processTstEvents(t, w, getTstSnapshotEvents(svcA)...)
	processTstEvents(t, w, newTstStartEvent(), newTstCreateEvent(otherSvcA))
	assert.Len(t, r.get(), 1)

	processTstEvents(t, w, newTstCreateEvent(svcA), newTstEndEvent())
	assert.Equal(t, []string{
		"create:" + svcA.Metadata.Uid, "create:" + otherSvcA.Metadata.Uid,
	}, getTstCallbackTypes(r.get()))

	for range 3 {
		processTstEvents(t, w, getTstSnapshotEvents(svcA, otherSvcA)...)
		processTstEvents(t, w, getTstSnapshotEvents(otherSvcA, svcA)...)
	}
	assert.Len(t, r.get(), 2)
	assert.Len(t, w.store.items, 2)
}

func TestSnapshotRenamed(t *testing.T) {
	r := &tstRecorder{}
	w := newTstRecordingWatcher(r)

	svcA := newTstNamedService("a")
	processTstEvents(t, w, getTstSnapshotEvents(svcA)...)

	renamed := newTstService(svcA.Metadata.Uid, vutils.UUIDv7(), svcA.Metadata.ResourceVersion, 2)
	renamed.Metadata.Name = "b"
	newSvcA := newTstNamedService("a")

	processTstEvents(t, w, getTstSnapshotEvents(renamed, newSvcA)...)
	assert.ElementsMatch(t, []string{
		"create:" + svcA.Metadata.Uid, "update:" + svcA.Metadata.Uid, "create:" + newSvcA.Metadata.Uid,
	}, getTstCallbackTypes(r.get()))
}

func TestSnapshotRestarted(t *testing.T) {
	r := &tstRecorder{}
	w := newTstRecordingWatcher(r)

	svcA := newTstNamedService("a")
	svcB := newTstNamedService("b")
	newSvcA := newTstNamedService("a")
	newestSvcA := newTstNamedService("a")

	processTstEvents(t, w, getTstSnapshotEvents(svcA, svcB)...)
	processTstEvents(t, w, newTstStartEvent(), newTstCreateEvent(newSvcA))
	assert.Len(t, w.store.items, 3)
	assert.Len(t, r.get(), 2)

	processTstEvents(t, w, getTstSnapshotEvents(svcB, newestSvcA)...)
	assert.Equal(t, []string{
		"delete:" + svcA.Metadata.Uid, "create:" + newestSvcA.Metadata.Uid,
	}, getTstCallbackTypes(r.get())[2:])
	assert.Len(t, w.store.items, 2)
}

func TestSnapshotFailedItems(t *testing.T) {
	r := &tstRecorder{}
	w := newTstRecordingWatcher(r)

	var mu sync.Mutex
	isFailing := true
	w.onCreate = func(ctx context.Context, item umetav1.ResourceObjectI) error {
		mu.Lock()
		defer mu.Unlock()
		if isFailing {
			return errors.Errorf("fails")
		}
		return r.onCreate(ctx, item)
	}

	svcA := newTstNamedService("a")
	svcB := newTstNamedService("b")

	processTstEvents(t, w, getTstSnapshotEvents(svcA, svcB)...)
	assert.Empty(t, r.get())

	mu.Lock()
	isFailing = false
	mu.Unlock()

	processTstEvents(t, w, getTstSnapshotEvents(svcB)...)
	assert.ElementsMatch(t, []string{
		"delete:" + svcA.Metadata.Uid, "create:" + svcB.Metadata.Uid,
	}, getTstCallbackTypes(r.get()))

	processTstEvents(t, w, getTstSnapshotEvents(svcB)...)
	assert.Len(t, r.get(), 2)
}

func TestSnapshotInvalid(t *testing.T) {
	badEvent := newTstCreateEvent(newTstNamedService("c"))
	badEvent.Event.GetCreate().Item = &anypb.Any{
		TypeUrl: "type.googleapis.com/octelium.api.main.core.v1.Service",
		Value:   []byte{0xff},
	}

	otherSvc := newTstNamedService("other")
	liveCreateEvent := newTstCreateEvent(otherSvc)
	liveCreateEvent.Id = "1-0"

	for name, ev := range map[string]*rmetav1.WatchEvent{
		"bad item":    badEvent,
		"live create": liveCreateEvent,
		"live update": newTstUpdateEvent(otherSvc, otherSvc),
		"live delete": newTstDeleteEvent(otherSvc),
	} {
		t.Run(name, func(t *testing.T) {
			r := &tstRecorder{}
			w := newTstRecordingWatcher(r)

			svcA := newTstNamedService("a")
			newSvcA := newTstNamedService("a")
			svcB := newTstNamedService("b")

			processTstEvents(t, w, getTstSnapshotEvents(svcA, svcB)...)
			processTstEvents(t, w, newTstStartEvent(), newTstCreateEvent(newSvcA))
			assert.Empty(t, r.getByUID(newSvcA.Metadata.Uid))

			err := w.doProcess(t.Context(), ev)
			assert.Equal(t, name == "bad item", err != nil)
			processTstEvents(t, w, newTstEndEvent())

			assert.Equal(t, []string{"create:" + newSvcA.Metadata.Uid},
				getTstCallbackTypes(r.getByUID(newSvcA.Metadata.Uid)))
			for _, svc := range []*corev1.Service{svcA, svcB} {
				assert.Equal(t, []string{"create:" + svc.Metadata.Uid},
					getTstCallbackTypes(r.getByUID(svc.Metadata.Uid)))
			}

			processTstEvents(t, w, getTstSnapshotEvents(newSvcA)...)
			for _, svc := range []*corev1.Service{svcA, svcB} {
				assert.Equal(t, []string{"create:" + svc.Metadata.Uid, "delete:" + svc.Metadata.Uid},
					getTstCallbackTypes(r.getByUID(svc.Metadata.Uid)))
			}
			var named []string
			for _, c := range getTstCallbackTypes(r.get()) {
				if c == "delete:"+svcA.Metadata.Uid || c == "create:"+newSvcA.Metadata.Uid {
					named = append(named, c)
				}
			}
			assert.Equal(t, "create:"+newSvcA.Metadata.Uid, named[len(named)-1])
		})
	}
}

func TestSnapshotTombstones(t *testing.T) {
	r := &tstRecorder{}
	w := newTstRecordingWatcher(r)

	svcA := newTstNamedService("a")
	svcB := newTstNamedService("b")

	processTstEvents(t, w, getTstSnapshotEvents(svcA)...)
	processTstEvents(t, w, newTstDeleteEvent(svcA))
	processTstEvents(t, w, newTstCreateEvent(svcA))
	assert.Len(t, r.get(), 2)

	processTstEvents(t, w, getTstSnapshotEvents(svcA)...)
	assert.Len(t, r.get(), 3)
	assert.Equal(t, "create:"+svcA.Metadata.Uid, getTstCallbackTypes(r.get())[2])
	assert.Empty(t, w.store.tombstones)

	w.store.startSnapshot()
	assert.True(t, w.store.delete(svcB.Metadata))
	_, ok := w.store.set(svcB.Metadata, pbutils.MessageToAnyMust(svcB))
	assert.False(t, ok)
}

func TestSnapshotSkipMissedDeletes(t *testing.T) {
	r := &tstRecorder{}
	w := newTstRecordingWatcher(r)
	w.opts.SkipMissedDeletes = true

	svcA := newTstNamedService("a")
	svcB := newTstNamedService("b")
	newSvcA := newTstNamedService("a")

	processTstEvents(t, w, getTstSnapshotEvents(svcA, svcB)...)
	processTstEvents(t, w, getTstSnapshotEvents(newSvcA)...)
	assert.Equal(t, []string{"create:" + newSvcA.Metadata.Uid}, getTstCallbackTypes(r.get())[2:])
	assert.Len(t, w.store.items, 1)

	processTstEvents(t, w, newTstDeleteEvent(svcB))
	assert.Len(t, r.get(), 3)
	processTstEvents(t, w, newTstDeleteEvent(newSvcA))
	assert.Equal(t, "delete:"+newSvcA.Metadata.Uid, getTstCallbackTypes(r.get())[3])
}

func TestSnapshotNilHandlers(t *testing.T) {
	w := newTstWatcher()

	svcA := newTstNamedService("a")
	newSvcA := newTstNamedService("a")

	processTstEvents(t, w, getTstSnapshotEvents(svcA)...)
	processTstEvents(t, w, getTstSnapshotEvents(newSvcA)...)
	assert.Len(t, w.store.items, 1)
	assert.Contains(t, w.store.items, newSvcA.Metadata.Uid)
}

func TestSnapshotMetadata(t *testing.T) {
	s := &itemStore{}
	s.discardSnapshot()
	s.startSnapshot()
	for range 2 {
		prev, ok := s.set(&metav1.Metadata{}, nil)
		assert.True(t, ok)
		assert.Nil(t, prev)
	}
	deleted, created := s.endSnapshot(true)
	assert.Empty(t, deleted)
	assert.Empty(t, created)

	deleted, created = s.endSnapshot(true)
	assert.Nil(t, deleted)
	assert.Nil(t, created)
}

func TestWatcherRunMissedDeletes(t *testing.T) {
	client := newTstWatchClient()
	r := &tstRecorder{}

	w := newTstRunningWatcher(t, t.Context(), client, r.onCreate, r.onUpdate, r.onDelete)

	svcA := newTstNamedService("a")
	svcB := newTstNamedService("b")
	newSvcB := newTstNamedService("b")

	strm := client.waitForStream(t)
	for _, ev := range getTstSnapshotEvents(svcA, svcB) {
		strm.send(ev)
	}
	assert.Eventually(t, func() bool {
		return len(r.get()) == 2
	}, 10*time.Second, 10*time.Millisecond)

	strm.fail(errors.Errorf("transient failure"))
	strm = client.waitForStream(t)
	strm.send(newTstStartEvent())
	strm.send(newTstCreateEvent(newSvcB))
	strm.fail(errors.Errorf("transient failure"))

	strm = client.waitForStream(t)
	assert.Len(t, r.get(), 2)
	strm.send(newTstCreateEvent(newSvcB))
	assert.Eventually(t, func() bool {
		return len(r.get()) == 3
	}, 10*time.Second, 10*time.Millisecond)
	assert.Equal(t, "create:"+newSvcB.Metadata.Uid, getTstCallbackTypes(r.get())[2])

	strm.fail(errors.Errorf("transient failure"))
	strm = client.waitForStream(t)
	for _, ev := range getTstSnapshotEvents(newSvcB) {
		strm.send(ev)
	}
	assert.Eventually(t, func() bool {
		return len(r.get()) == 6
	}, 10*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{"create:" + svcA.Metadata.Uid, "delete:" + svcA.Metadata.Uid},
		getTstCallbackTypes(r.getByUID(svcA.Metadata.Uid)))
	assert.Equal(t, []string{"create:" + svcB.Metadata.Uid, "delete:" + svcB.Metadata.Uid},
		getTstCallbackTypes(r.getByUID(svcB.Metadata.Uid)))
	assert.Equal(t, "create:"+newSvcB.Metadata.Uid, getTstCallbackTypes(r.getByUID(newSvcB.Metadata.Uid))[1])
	waitForTstQueue(t, w)

	for _, req := range client.getRequests() {
		assert.True(t, pbutils.IsEqual(&rmetav1.WatchOptions{InitialStateMarkers: true}, req))
	}
}

func TestWatcherRunResync(t *testing.T) {
	client := newTstWatchClient()
	r := &tstRecorder{}

	w, err := NewWatcher("core", "v1", "Service", r.onCreate, r.onUpdate, r.onDelete, client,
		newTstWatcher().newObjFn)
	assert.Nil(t, err)
	w.opts.ResyncInterval = 200 * time.Millisecond
	assert.Nil(t, w.Run(t.Context()))
	t.Cleanup(w.Close)

	assertNoResync := func(strm *tstWatchStream) {
		t.Helper()
		select {
		case <-strm.ctx.Done():
			t.Fatal("The watch stream is closed")
		case <-time.After(600 * time.Millisecond):
		}
	}

	svcA := newTstNamedService("a")
	svcB := newTstNamedService("b")

	strm := client.waitForStream(t)
	strm.send(newTstCreateEvent(svcA))
	assertNoResync(strm)
	strm.send(newTstStartEvent())
	strm.send(newTstCreateEvent(svcA))
	strm.send(newTstCreateEvent(svcB))
	assertNoResync(strm)
	strm.send(newTstEndEvent())
	strm.send(newTstStartEvent())
	assertNoResync(strm)
	strm.send(newTstCreateEvent(svcA))
	strm.send(newTstCreateEvent(svcB))
	strm.send(newTstEndEvent())
	endedAt := time.Now()

	strm = client.waitForStream(t)
	assert.GreaterOrEqual(t, time.Since(endedAt), 200*time.Millisecond)
	assert.Less(t, time.Since(endedAt), 900*time.Millisecond)
	assert.Len(t, r.get(), 2)

	svcA2 := newTstService(svcA.Metadata.Uid, vutils.UUIDv7(), svcA.Metadata.ResourceVersion, 2)
	svcA2.Metadata.Name = "a"
	for _, ev := range getTstSnapshotEvents(svcA2) {
		strm.send(ev)
	}

	strm = client.waitForStream(t)
	waitForTstQueue(t, w)
	assert.ElementsMatch(t, []string{"update:" + svcA.Metadata.Uid, "delete:" + svcB.Metadata.Uid},
		getTstCallbackTypes(r.get())[2:])

	client.mu.Lock()
	client.errs = []error{errors.Errorf("unavailable")}
	client.mu.Unlock()
	for _, ev := range getTstSnapshotEvents(svcA2) {
		strm.send(ev)
	}
	strm = client.waitForStream(t)
	w.Close()
	select {
	case <-strm.ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("The watch stream is not closed")
	}
	calls := client.getCalls()
	assert.Equal(t, 5, calls)
	time.Sleep(600 * time.Millisecond)
	assert.Equal(t, calls, client.getCalls())
	assert.Len(t, r.get(), 4)
}
