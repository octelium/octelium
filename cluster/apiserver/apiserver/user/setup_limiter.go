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
	"time"

	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	setupMaxConcurrent = 128
	setupWaitTimeout   = 10 * time.Second
)

type setupLimiter struct {
	slots       chan struct{}
	waitTimeout time.Duration
}

func newSetupLimiter(limit int, waitTimeout time.Duration) *setupLimiter {
	return &setupLimiter{
		slots:       make(chan struct{}, limit),
		waitTimeout: waitTimeout,
	}
}

func (l *setupLimiter) acquire(ctx context.Context) (func(), error) {
	timer := time.NewTimer(l.waitTimeout)
	defer timer.Stop()

	select {
	case l.slots <- struct{}{}:
		return func() {
			<-l.slots
		}, nil
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	case <-timer.C:
		zap.L().Warn("Timed out while waiting to set up a Connection")
		return nil, status.Errorf(codes.ResourceExhausted,
			"Too many connections are currently being set up")
	}
}
