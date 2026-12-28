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
	"github.com/octelium/octelium/cluster/octovigil/octovigil/acache"
	"github.com/pkg/errors"
)

func recordDecision(ctx context.Context, startedAt time.Time, decision string) {
	if decision == "" ||
		(decision == metrics.DecisionError && errors.Is(ctx.Err(), context.Canceled)) {
		return
	}

	metrics.AuthzDecisionDuration.RecordSince(ctx, startedAt, metrics.AttrDecision.String(decision))
}

func getAuthenticateAndAuthorizeDecision(req *coctovigilv1.AuthenticateAndAuthorizeRequest,
	resp *coctovigilv1.AuthenticateAndAuthorizeResponse) string {
	switch {
	case resp == nil:
		return metrics.DecisionError
	case resp.IsAuthorized:
		return metrics.DecisionAllowed
	case !resp.IsAuthenticated && resp.RequestContext == nil:
		return metrics.DecisionUnauthenticated
	case req.AuthenticateOnly:
		return ""
	default:
		return metrics.DecisionDenied
	}
}

func getAuthorizeDecision(resp *coctovigilv1.AuthorizeResponse, err error) string {
	switch {
	case errors.Is(err, acache.SessionNotFound):
		return metrics.DecisionUnauthenticated
	case resp == nil:
		return metrics.DecisionError
	case resp.IsAuthorized:
		return metrics.DecisionAllowed
	default:
		return metrics.DecisionDenied
	}
}

func addAuthenticationFailure(ctx context.Context, reason string) {
	metrics.AuthzAuthenticationFailures.Add(ctx, 1, metrics.AttrReason.String(reason))
}

type evaluationTestKey struct{}

func withEvaluationTest(ctx context.Context) context.Context {
	return context.WithValue(ctx, evaluationTestKey{}, true)
}

func addEvaluationFailure(ctx context.Context, reason string, err error) {
	if isTest, _ := ctx.Value(evaluationTestKey{}).(bool); isTest {
		return
	}

	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		reason = metrics.EvaluationFailureReasonTimeout
	case errors.Is(err, errBodyOmitted):
		reason = metrics.EvaluationFailureReasonBodyOmitted
	}

	metrics.AuthzEvaluationFailures.Add(ctx, 1, metrics.AttrReason.String(reason))
}
