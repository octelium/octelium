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

package components

import (
	"context"
	"os"
	"slices"
	"sync"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const exitTimeout = 5 * time.Second

type exitFn = func(ctx context.Context) error

var exitCtl struct {
	mu  sync.Mutex
	fns []exitFn
}

func OnExit(fn func(ctx context.Context) error) {
	exitCtl.mu.Lock()
	defer exitCtl.mu.Unlock()

	exitCtl.fns = append(exitCtl.fns, fn)
}

func runExitFns() {
	exitCtl.mu.Lock()
	fns := exitCtl.fns
	exitCtl.fns = nil
	exitCtl.mu.Unlock()

	for _, fn := range slices.Backward(fns) {
		if err := runExitFn(fn); err != nil {
			zap.L().Debug("Could not run exit fn", zap.Error(err))
		}
	}
}

func runExitFn(fn exitFn) error {
	ctx, cancel := context.WithTimeout(context.Background(), exitTimeout)
	defer cancel()

	return fn(ctx)
}

type exitHook struct {
}

func (h *exitHook) OnWrite(*zapcore.CheckedEntry, []zapcore.Field) {
	runExitFns()
	os.Exit(1)
}
