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

package octovigil

import (
	"context"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/pkg/errors"
)

func recordDecision(ctx context.Context, startedAt time.Time, isAuthorized, isDecided bool) {
	decision := metrics.DecisionDenied
	if isAuthorized {
		decision = metrics.DecisionAllowed
	}

	outcome := metrics.OutcomeSuccess
	if !isDecided {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		outcome = metrics.OutcomeFailure
	}

	metrics.AuthorizationDecisionDuration.RecordSince(ctx, startedAt,
		metrics.AttrDecision.String(decision), metrics.AttrOutcome.String(outcome))
}

func isAuthenticatedOnly(req *coctovigilv1.AuthenticateAndAuthorizeRequest,
	resp *coctovigilv1.AuthenticateAndAuthorizeResponse) bool {
	return req.GetAuthenticateOnly() && resp.GetRequestContext() != nil
}

func addSessionValidationFailure(ctx context.Context, reason string) {
	metrics.AuthorizationSessionValidationFailures.Add(ctx, 1, metrics.AttrReason.String(reason))
}

type evaluationTestKey struct{}

func withEvaluationTest(ctx context.Context) context.Context {
	return context.WithValue(ctx, evaluationTestKey{}, true)
}

func addEvaluationFailure(ctx context.Context, stage string, err error) {
	if isTest, _ := ctx.Value(evaluationTestKey{}).(bool); isTest {
		return
	}

	reason := metrics.EvaluationFailureReasonError
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		reason = metrics.EvaluationFailureReasonTimeout
	case errors.Is(err, errBodyOmitted):
		reason = metrics.EvaluationFailureReasonBodyOmitted
	}

	metrics.AuthorizationEvaluationFailures.Add(ctx, 1,
		metrics.AttrEvaluationStage.String(stage), metrics.AttrReason.String(reason))
}
