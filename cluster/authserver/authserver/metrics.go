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

package authserver

import (
	"context"
	"net/http"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/pkg/errors"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *server) observeFailingProviders() {
	metrics.AuthenticationProviderFailingCount.Observe(func(observe metrics.ObserveFn[int64]) {
		observe(s.failingProviders.Load())
	})
}

func addRegistration(ctx context.Context, typ string, err error) {
	if status.Code(err) == codes.AlreadyExists {
		return
	}

	metrics.AuthenticationRegistrations.Add(ctx, 1,
		metrics.AttrAuthenticationRegistrationType.String(typ),
		metrics.AttrOutcome.String(getRegistrationOutcome(ctx, err)))
}

func addRegistrationErr(ctx context.Context, typ string, err error) {
	if err != nil {
		addRegistration(ctx, typ, err)
	}
}

func getRegistrationOutcome(ctx context.Context, err error) string {
	if err == nil {
		return metrics.OutcomeSuccess
	}

	switch status.Code(err) {
	case codes.Canceled:
		return metrics.OutcomeCancelled
	case codes.Internal, codes.Unknown, codes.Unavailable, codes.DeadlineExceeded:
		if errors.Is(ctx.Err(), context.Canceled) {
			return metrics.OutcomeCancelled
		}
		return metrics.OutcomeFailure
	default:
		return metrics.OutcomeRejected
	}
}

func countPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			err := recover()
			if err == nil {
				return
			}

			if err != http.ErrAbortHandler {
				metrics.PanicRecoveries.Add(context.Background(), 1)
			}
			panic(err)
		}()

		next.ServeHTTP(w, r)
	})
}
