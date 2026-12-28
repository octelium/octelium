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
	"time"

	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"go.uber.org/zap"
	"google.golang.org/protobuf/types/known/anypb"
)

type storeSnapshot struct {
	id           uint64
	startedAt    time.Time
	names        map[string]string
	isIncomplete bool
}

func (s *itemStore) isInSnapshot() bool {
	return !s.snapshot.startedAt.IsZero()
}

func (s *itemStore) isInSync() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return !s.isInSnapshot() && !s.snapshot.isIncomplete
}

func (s *itemStore) isReplacement(itm *storeItem) bool {
	if !s.isInSnapshot() {
		return false
	}

	replaced, ok := s.items[s.snapshot.names[itm.name]]

	return ok && replaced.snapshotID != s.snapshot.id
}

func (s *itemStore) startSnapshot() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.init()
	s.doDiscardSnapshot()

	s.snapshot.id++
	s.snapshot.startedAt = time.Now()
	s.snapshot.names = make(map[string]string, len(s.items))

	for uid, itm := range s.items {
		s.snapshot.names[itm.name] = uid
	}
}

func (s *itemStore) discardSnapshot() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.doDiscardSnapshot()
}

func (s *itemStore) doDiscardSnapshot() {
	s.snapshot.isIncomplete = false

	if !s.isInSnapshot() {
		return
	}

	s.snapshot.startedAt = time.Time{}
	s.snapshot.names = nil

	for uid, itm := range s.items {
		if itm.isDeferred {
			delete(s.items, uid)
		}
	}
}

func (s *itemStore) skipSnapshotItems(uids []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, uid := range uids {
		if itm, ok := s.items[uid]; ok {
			itm.snapshotID = s.snapshot.id
		}
	}
}

func (s *itemStore) endSnapshot(isComplete bool) (map[string]*storeItem, map[string]*storeItem) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.isInSnapshot() {
		return nil, nil
	}

	s.snapshot.startedAt = time.Time{}
	s.snapshot.names = nil
	s.snapshot.isIncomplete = !isComplete

	deleted := make(map[string]*storeItem)
	deletedNames := make(map[string]struct{})

	if isComplete {
		now := time.Now()

		for uid, itm := range s.items {
			if itm.snapshotID != s.snapshot.id {
				deleted[uid] = itm
				deletedNames[itm.name] = struct{}{}
				delete(s.items, uid)
				s.tombstones[uid] = now
			}
		}

		s.pruneTombstones(now)
	}

	created := make(map[string]*storeItem)

	for uid, itm := range s.items {
		if _, ok := deletedNames[itm.name]; ok || itm.isDeferred {
			itm.isDeferred = false
			created[uid] = itm
		}
	}

	return deleted, created
}

func (w *Watcher) processInitialState(ctx context.Context, state *rmetav1.WatchEvent_InitialState) {
	switch state.Type {
	case rmetav1.WatchEvent_InitialState_TYPE_START:
		w.store.startSnapshot()
	case rmetav1.WatchEvent_InitialState_TYPE_SKIP:
		w.store.skipSnapshotItems(state.SkippedUIDs)
	case rmetav1.WatchEvent_InitialState_TYPE_END:
		w.endSnapshot(ctx, true)
	}
}

func (w *Watcher) endSnapshot(ctx context.Context, isComplete bool) {
	deleted, created := w.store.endSnapshot(isComplete)

	if len(deleted) > 0 {
		zap.L().Info("Found resources whose deletion was missed",
			zap.String("api", w.api),
			zap.String("kind", w.kind),
			zap.String("version", w.version),
			zap.Int("count", len(deleted)))
	}

	for uid, itm := range deleted {
		if err := w.dispatchMissedDelete(ctx, itm.item); err != nil {
			zap.L().Warn("Could not process a missed delete",
				zap.String("api", w.api),
				zap.String("kind", w.kind),
				zap.String("version", w.version),
				zap.String("uid", uid),
				zap.Error(err))
			w.recordEventFailure(ctx)
		}
	}

	for uid, itm := range created {
		if err := w.dispatchCreate(ctx, itm.item); err != nil {
			zap.L().Warn("Could not process a deferred create",
				zap.String("api", w.api),
				zap.String("kind", w.kind),
				zap.String("version", w.version),
				zap.String("uid", uid),
				zap.Error(err))
			w.recordEventFailure(ctx)
		}
	}
}

func (w *Watcher) dispatchMissedDelete(ctx context.Context, item *anypb.Any) error {
	if w.onDelete == nil || w.opts.SkipMissedDeletes {
		return nil
	}

	obj, err := w.getObject(item)
	if err != nil {
		return err
	}

	w.dispatchDelete(ctx, obj, true)

	return nil
}

func (w *Watcher) dispatchCreate(ctx context.Context, item *anypb.Any) error {
	if w.onCreate == nil {
		return nil
	}

	obj, err := w.getObject(item)
	if err != nil {
		return err
	}

	w.dispatch(ctx, obj.GetMetadata(), func(ctx context.Context) error {
		return w.onCreate(ctx, obj)
	})

	return nil
}
