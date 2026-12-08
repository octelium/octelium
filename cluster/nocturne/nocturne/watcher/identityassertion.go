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

package watcher

import (
	"context"
	"time"

	"github.com/octelium/octelium/cluster/common/identityassertion"
	"go.uber.org/zap"
)

const (
	identityAssertionKeysInterval      = 10 * time.Minute
	identityAssertionKeysRetryInterval = 5 * time.Second
)

func (w *Watcher) runIdentityAssertionKeys(ctx context.Context) {
	zap.L().Debug("starting watching identity assertion keys")

	var interval time.Duration

	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
			if ctx.Err() != nil {
				return
			}

			if err := identityassertion.Rotate(ctx, w.octeliumC, time.Now()); err != nil {
				zap.L().Warn("Could not rotate the identity assertion keys", zap.Error(err))
				interval = identityAssertionKeysRetryInterval
			} else {
				interval = identityAssertionKeysInterval
			}
		}
	}
}
