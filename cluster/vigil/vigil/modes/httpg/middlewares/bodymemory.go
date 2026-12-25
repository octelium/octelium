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

package middlewares

import (
	"bytes"
	"context"
	"math"
	"runtime/debug"
	"sync"
	"time"

	"github.com/pkg/errors"
)

const (
	defaultMaxBodyMemory = 440 * 1024 * 1024
	maxPreAuthBodyMemory = 64 * 1024 * 1024

	bodyMemoryTimeout = 5 * time.Second
)

var (
	ErrBodyMemoryExhausted        = errors.New("The request body memory is exhausted")
	ErrPreAuthBodyMemoryExhausted = errors.New("The pre-authentication request body memory is exhausted")
	ErrBodyMemoryTooLarge         = errors.New("The request body needs too much memory")
)

type memoryLimiter struct {
	mu         sync.Mutex
	limit      int64
	used       int64
	releasedCh chan struct{}
}

func (l *memoryLimiter) tryAcquire(n int64) (<-chan struct{}, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if n <= l.limit-l.used {
		l.used += n
		return nil, true
	}

	if l.releasedCh == nil {
		l.releasedCh = make(chan struct{})
	}

	return l.releasedCh, false
}

func (l *memoryLimiter) acquire(ctx context.Context, n int64) bool {
	releasedCh, ok := l.tryAcquire(n)
	if ok {
		return true
	}

	timer := time.NewTimer(bodyMemoryTimeout)
	defer timer.Stop()

	for !ok {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return false
		case <-releasedCh:
			releasedCh, ok = l.tryAcquire(n)
		}
	}

	return true
}

func (l *memoryLimiter) release(n int64) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.used -= n
	if l.releasedCh != nil {
		close(l.releasedCh)
		l.releasedCh = nil
	}
}

func (l *memoryLimiter) isUnderPressure() bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.used >= l.limit-l.limit/5
}

type BodyMemory struct {
	total   memoryLimiter
	upload  memoryLimiter
	preAuth memoryLimiter
}

func NewBodyMemory() *BodyMemory {
	return newBodyMemory(getMaxBodyMemory(debug.SetMemoryLimit(-1)))
}

func newBodyMemory(limit int64) *BodyMemory {
	return &BodyMemory{
		total:   memoryLimiter{limit: limit},
		upload:  memoryLimiter{limit: limit / 2},
		preAuth: memoryLimiter{limit: min(maxPreAuthBodyMemory, limit)},
	}
}

func getMaxBodyMemory(memoryLimit int64) int64 {
	if memoryLimit <= 0 || memoryLimit == math.MaxInt64 {
		return defaultMaxBodyMemory
	}

	return memoryLimit / 10 * 7
}

func (m *BodyMemory) NewReservation(isPreAuth bool) *BodyReservation {
	return &BodyReservation{
		memory:    m,
		isPreAuth: isPreAuth,
	}
}

type BodyReservation struct {
	memory     *BodyMemory
	size       int64
	uploadSize int64
	isPreAuth  bool
}

func (r *BodyReservation) Grow(ctx context.Context, size int64) error {
	n := size - r.size
	if n <= 0 {
		return nil
	}

	if size > r.memory.total.limit {
		return ErrBodyMemoryTooLarge
	}

	if r.isPreAuth {
		if _, ok := r.memory.preAuth.tryAcquire(n); !ok {
			return ErrPreAuthBodyMemoryExhausted
		}
	}

	if !r.memory.total.acquire(ctx, n) {
		if r.isPreAuth {
			r.memory.preAuth.release(n)
		}
		return ErrBodyMemoryExhausted
	}

	r.size = size

	return nil
}

func (r *BodyReservation) GrowUpload(ctx context.Context, size int64) error {
	n := size - r.uploadSize
	if n <= 0 {
		return nil
	}

	if size > r.memory.upload.limit {
		return ErrBodyMemoryTooLarge
	}

	if !r.memory.upload.acquire(ctx, n) {
		return ErrBodyMemoryExhausted
	}

	r.uploadSize = size

	return r.Grow(ctx, size)
}

func (r *BodyReservation) SetUploaded() {
	r.memory.upload.release(r.uploadSize)
	r.uploadSize = 0
}

func (r *BodyReservation) IsPreAuth() bool {
	return r != nil && r.isPreAuth
}

func (r *BodyReservation) IsUnderPressure() bool {
	return r.memory.total.isUnderPressure() || r.memory.upload.isUnderPressure()
}

func (r *BodyReservation) SetAuthenticated() {
	if !r.IsPreAuth() {
		return
	}

	r.isPreAuth = false
	r.memory.preAuth.release(r.size)
}

func (r *BodyReservation) Shrink(size int64) {
	n := r.size - size
	if n <= 0 {
		return
	}

	if r.isPreAuth {
		r.memory.preAuth.release(n)
	}
	r.memory.total.release(n)
	r.size = size
}

func (r *BodyReservation) Release() {
	r.SetUploaded()
	r.SetAuthenticated()
	r.Shrink(0)
}

type jsonMemoryCost struct {
	object int64
	array  int64
	member int64
	comma  int64
}

var (
	jsonMapMemoryCost    = jsonMemoryCost{object: 336, array: 40, member: 64, comma: 32}
	jsonStructMemoryCost = jsonMemoryCost{object: 344, array: 144, member: 56, comma: 88}
	jsonParseMemoryCost  = jsonMemoryCost{object: 336, array: 40, member: 64, comma: 64}
)

type BodyMemoryCost struct {
	Peak     int64
	Retained int64
}

func GetJSONBodyMemoryCost(body []byte, isParsed bool) BodyMemoryCost {
	size := int64(len(body))

	if trimmed := bytes.TrimLeft(body, " \t\r\n"); len(trimmed) == 0 || trimmed[0] != '{' {
		return BodyMemoryCost{Peak: size, Retained: size}
	}

	var objects, arrays, members, commas int64

	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '"':
			i += getJSONStringLen(body[i+1:])
		case '{':
			objects++
		case '[':
			arrays++
		case ':':
			members++
		case ',':
			commas++
		}
	}

	getCost := func(c jsonMemoryCost) int64 {
		return objects*c.object + arrays*c.array + members*c.member + commas*c.comma
	}

	ret := BodyMemoryCost{
		Retained: 2*size + getCost(jsonMapMemoryCost),
	}
	if size <= MaxReqCtxBodySize {
		ret.Retained += size + getCost(jsonMapMemoryCost) + getCost(jsonStructMemoryCost)
	}

	ret.Peak = ret.Retained
	if isParsed {
		ret.Peak = max(ret.Peak, 5*size+getCost(jsonMapMemoryCost)+getCost(jsonParseMemoryCost))
	}

	return ret
}

func getJSONStringLen(b []byte) int {
	for i := 0; i < len(b); {
		n := bytes.IndexByte(b[i:], '"')
		if n < 0 {
			break
		}

		end := i + n
		escapes := 0
		for j := end - 1; j >= i && b[j] == '\\'; j-- {
			escapes++
		}

		if escapes%2 == 0 {
			return end + 1
		}

		i = end + 1
	}

	return len(b)
}
