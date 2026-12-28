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

package envoy

import (
	"context"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/pkg/errors"
)

func (s *Server) observeMetrics() {
	metrics.IngressSnapshotAge.Observe(func(observe metrics.ObserveFn[float64]) {
		if lastSnapshotAt := s.lastSnapshotAt.Load(); lastSnapshotAt != nil {
			observe(time.Since(*lastSnapshotAt).Seconds())
		}
	})

	metrics.CertificateValidityRemaining.Observe(func(observe metrics.ObserveFn[float64]) {
		if state := s.certState.Load(); state != nil {
			for _, item := range state.expirations {
				observe(time.Until(item.expiresAt).Seconds(), metrics.AttrCertificateName.String(item.name))
			}
		}
	})

	metrics.CertificateUnusableCount.Observe(func(observe metrics.ObserveFn[int64]) {
		if state := s.certState.Load(); state != nil {
			observe(int64(state.unusable))
		}
	})
}

func recordSnapshot(ctx context.Context, startedAt time.Time, err error) {
	metrics.IngressSnapshotDuration.RecordSince(ctx, startedAt)
	metrics.IngressSnapshotUpdates.Add(ctx, 1, metrics.AttrOutcome.String(getSnapshotOutcome(ctx, err)))
}

func getSnapshotOutcome(ctx context.Context, err error) string {
	switch {
	case err == nil:
		return metrics.OutcomeSuccess
	case errors.Is(ctx.Err(), context.Canceled):
		return metrics.OutcomeCancelled
	default:
		return metrics.OutcomeFailure
	}
}
