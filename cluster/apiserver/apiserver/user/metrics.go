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

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/pkg/errors"
	"go.opentelemetry.io/otel/attribute"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var errSendState = errors.New("Could not send the initial state of the Connection")

type activeConnectionKey struct {
	connType corev1.Session_Status_Connection_Type
	userType corev1.User_Spec_Type
}

func (s *connServer) observeActiveConnections() {
	metrics.ClientConnectionActive.Observe(func(observe metrics.ObserveFn[int64]) {
		counts := s.countActiveConnections()

		for _, connType := range []corev1.Session_Status_Connection_Type{
			corev1.Session_Status_Connection_WIREGUARD,
			corev1.Session_Status_Connection_QUICV0,
		} {
			for _, userType := range []corev1.User_Spec_Type{
				corev1.User_Spec_HUMAN,
				corev1.User_Spec_WORKLOAD,
			} {
				observe(counts[activeConnectionKey{
					connType: connType,
					userType: userType,
				}],
					metrics.AttrTunnelType.String(connType.String()),
					metrics.AttrUserType.String(userType.String()))
			}
		}
	})
}

func (s *connServer) countActiveConnections() map[activeConnectionKey]int64 {
	s.RLock()
	defer s.RUnlock()

	ret := make(map[activeConnectionKey]int64)
	for _, cs := range s.connectedSessMap {
		ret[activeConnectionKey{
			connType: cs.conn.GetType(),
			userType: cs.userType,
		}]++
	}

	return ret
}

func (s *connServer) recordConnectionClosure(cs *connectedSession) {
	reason := metrics.ClientConnectionClosureReasonClient
	if closeReason := cs.closeReason.Load(); closeReason != nil {
		reason = *closeReason
	} else if cs.isReplacing.Load() {
		reason = metrics.ClientConnectionClosureReasonDisplaced
	} else if s.isShuttingDown.Load() {
		reason = metrics.ClientConnectionClosureReasonShutdown
	}

	metrics.ClientConnectionClosures.Add(context.Background(), 1, metrics.AttrReason.String(reason))
}

func recordConnectionSetup(ctx context.Context, connType corev1.Session_Status_Connection_Type,
	startedAt time.Time, err error) {
	outcome, reason := getConnectionSetupResult(ctx, err)
	outcomeAttr := metrics.AttrOutcome.String(outcome)

	metrics.ClientConnectionSetupDuration.RecordSince(ctx, startedAt, outcomeAttr)

	attrs := append(make([]attribute.KeyValue, 0, 3),
		metrics.AttrTunnelType.String(connType.String()), outcomeAttr)
	if reason != "" {
		attrs = append(attrs, metrics.AttrReason.String(reason))
	}

	metrics.ClientConnectionSetups.Add(ctx, 1, attrs...)
}

func getConnectionSetupResult(ctx context.Context, err error) (string, string) {
	switch {
	case err == nil:
		return metrics.OutcomeSuccess, ""
	case errors.Is(err, errSetupReplaced):
		return metrics.OutcomeCancelled, metrics.ClientConnectionSetupReasonReplaced
	case ctx.Err() != nil:
		return metrics.OutcomeCancelled, ""
	case errors.Is(err, errSetupTimeout):
		return metrics.OutcomeFailure, metrics.ClientConnectionSetupReasonQueueTimeout
	case errors.Is(err, errSendState):
		return metrics.OutcomeFailure, metrics.ClientConnectionSetupReasonSend
	}

	switch status.Code(err) {
	case codes.InvalidArgument,
		codes.NotFound,
		codes.PermissionDenied,
		codes.Unauthenticated,
		codes.FailedPrecondition:
		return metrics.OutcomeRejected, metrics.ClientConnectionSetupReasonInvalidRequest
	default:
		return metrics.OutcomeFailure, metrics.ClientConnectionSetupReasonInternal
	}
}
