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

package user

import (
	"context"
	"slices"
	"sync"
	"time"

	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	setupMaxConcurrent = 128
	setupWaitTimeout   = 10 * time.Second
)

var (
	errSetupReplaced = status.Error(codes.Aborted,
		"The connection was replaced by a newer connection of the same Session")
	errSetupTimeout = status.Error(codes.ResourceExhausted,
		"Too many connections are currently being set up")
)

type setupLimiter struct {
	limit       int
	waitTimeout time.Duration

	mu       sync.Mutex
	active   int
	sessions map[string]*setupSession
	queue    []*setupSession
}

type setupSession struct {
	uid     string
	waiting []chan struct{}
}

func newSetupLimiter(limit int, waitTimeout time.Duration) *setupLimiter {
	return &setupLimiter{
		limit:       limit,
		waitTimeout: waitTimeout,
		sessions:    make(map[string]*setupSession),
	}
}

func (l *setupLimiter) acquire(ctx context.Context, sessUID string) (func(), error) {
	timer := time.NewTimer(l.waitTimeout)
	defer timer.Stop()

	startCh := l.startWaiting(sessUID)

	select {
	case <-startCh:
		return func() {
			l.release(sessUID)
		}, nil
	case <-ctx.Done():
		l.stopWaiting(sessUID, startCh)
		return nil, status.FromContextError(ctx.Err()).Err()
	case <-timer.C:
	}

	if isReplaced := l.stopWaiting(sessUID, startCh); isReplaced {
		zap.L().Debug("The Connection setup was replaced by a newer one of the same Session",
			zap.String("sessUID", sessUID))
		return nil, errSetupReplaced
	}

	zap.L().Warn("Timed out while waiting to set up a Connection", zap.String("sessUID", sessUID))
	return nil, errSetupTimeout
}

func (l *setupLimiter) startWaiting(sessUID string) chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()

	sess, ok := l.sessions[sessUID]
	if !ok {
		sess = &setupSession{
			uid: sessUID,
		}
		l.sessions[sessUID] = sess
		l.queue = append(l.queue, sess)
	}

	startCh := make(chan struct{})
	sess.waiting = append(sess.waiting, startCh)
	l.startNext()

	return startCh
}

func (l *setupLimiter) stopWaiting(sessUID string, startCh chan struct{}) (isReplaced bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	select {
	case <-startCh:
		l.doRelease(sessUID)
		return false
	default:
	}

	sess, ok := l.sessions[sessUID]
	if !ok {
		return true
	}

	idx := slices.Index(sess.waiting, startCh)
	if idx < 0 {
		return true
	}

	isReplaced = idx < len(sess.waiting)-1
	sess.waiting = slices.Delete(sess.waiting, idx, idx+1)

	return isReplaced
}

func (l *setupLimiter) release(sessUID string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.doRelease(sessUID)
}

func (l *setupLimiter) doRelease(sessUID string) {
	l.active--

	if sess := l.sessions[sessUID]; len(sess.waiting) > 0 {
		l.queue = append(l.queue, sess)
	} else {
		delete(l.sessions, sessUID)
	}

	l.startNext()
}

func (l *setupLimiter) startNext() {
	for l.active < l.limit && len(l.queue) > 0 {
		sess := l.queue[0]
		l.queue = l.queue[1:]

		if len(sess.waiting) == 0 {
			delete(l.sessions, sess.uid)
			continue
		}

		close(sess.waiting[len(sess.waiting)-1])
		sess.waiting = nil
		l.active++
	}
}
