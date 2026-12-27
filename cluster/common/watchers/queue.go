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
)

type queueItem struct {
	fn         func(ctx context.Context)
	enqueuedAt time.Time
}

type itemQueue struct {
	pending  []queueItem
	oldestAt time.Time
}

type keyedQueue struct {
	mu       sync.Mutex
	queues   map[string]*itemQueue
	barriers map[string]chan struct{}
}

func (q *keyedQueue) enqueue(ctx context.Context, key string, fn func(ctx context.Context)) {
	now := time.Now()

	q.mu.Lock()
	if q.queues == nil {
		q.queues = make(map[string]*itemQueue)
	}

	itm, isRunning := q.queues[key]
	if !isRunning {
		itm = &itemQueue{
			oldestAt: now,
		}
		q.queues[key] = itm
	}
	itm.pending = append(itm.pending, queueItem{
		fn:         fn,
		enqueuedAt: now,
	})
	q.mu.Unlock()

	if !isRunning {
		go q.run(ctx, key)
	}
}

func (q *keyedQueue) getOldestAt() time.Time {
	q.mu.Lock()
	defer q.mu.Unlock()

	var ret time.Time
	for _, itm := range q.queues {
		if ret.IsZero() || itm.oldestAt.Before(ret) {
			ret = itm.oldestAt
		}
	}

	return ret
}

func (q *keyedQueue) hasBarrier(name string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()

	_, ok := q.barriers[name]

	return ok
}

func (q *keyedQueue) enqueueBarrier(ctx context.Context, key, name string) {
	doneCh := make(chan struct{})

	q.mu.Lock()
	if q.barriers == nil {
		q.barriers = make(map[string]chan struct{})
	}
	q.barriers[name] = doneCh
	q.mu.Unlock()

	q.enqueue(ctx, key, func(ctx context.Context) {
		close(doneCh)

		q.mu.Lock()
		defer q.mu.Unlock()

		if q.barriers[name] == doneCh {
			delete(q.barriers, name)
		}
	})
}

func (q *keyedQueue) enqueueWait(ctx context.Context, key, name string) {
	q.mu.Lock()
	doneCh, ok := q.barriers[name]
	q.mu.Unlock()

	if !ok {
		return
	}

	q.enqueue(ctx, key, func(ctx context.Context) {
		select {
		case <-ctx.Done():
		case <-doneCh:
		}
	})
}

func (q *keyedQueue) next(key string) (func(ctx context.Context), bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	itm := q.queues[key]
	if len(itm.pending) == 0 {
		delete(q.queues, key)
		return nil, false
	}

	ret := itm.pending[0]
	itm.pending[0] = queueItem{}
	itm.pending = itm.pending[1:]
	itm.oldestAt = ret.enqueuedAt

	return ret.fn, true
}

func (q *keyedQueue) run(ctx context.Context, key string) {
	for {
		fn, ok := q.next(key)
		if !ok {
			return
		}

		if ctx.Err() == nil {
			fn(ctx)
		}
	}
}
