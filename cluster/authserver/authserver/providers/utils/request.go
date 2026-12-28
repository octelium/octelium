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

package utils

import (
	"context"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/authevents"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/pkg/errors"
	"golang.org/x/oauth2"
)

const fetchKeysErrPrefix = "failed to verify signature: fetching keys"

func DoRequest[T any](ctx context.Context, idp *corev1.IdentityProvider,
	operation string, fn func() (T, error)) (T, error) {
	startedAt := time.Now()
	ret, err := fn()
	addRequestResult(ctx, idp, startedAt, operation, getRequestOutcome(ctx, err))

	return ret, err
}

func VerifyIDToken(ctx context.Context, idp *corev1.IdentityProvider,
	verifier *oidc.IDTokenVerifier, rawIDToken string) (*oidc.IDToken, error) {
	startedAt := time.Now()
	ret, err := verifier.Verify(ctx, rawIDToken)
	addRequestResult(ctx, idp, startedAt,
		metrics.AuthenticationProviderOperationVerification, getVerifyOutcome(ctx, err))

	return ret, err
}

func addRequestResult(ctx context.Context, idp *corev1.IdentityProvider,
	startedAt time.Time, operation, outcome string) {
	metrics.AuthenticationProviderOperationDuration.RecordSince(ctx, startedAt,
		metrics.AttrAuthenticationProviderType.String(idp.GetStatus().GetType().String()),
		metrics.AttrOperation.String(operation),
		metrics.AttrOutcome.String(outcome))

	switch outcome {
	case metrics.OutcomeFailure, metrics.OutcomeCancelled:
		authevents.GetAttempt(ctx).SetReason(authevents.ReasonIdentityProviderError)
	}
}

func getRequestOutcome(ctx context.Context, err error) string {
	switch {
	case err == nil:
		return metrics.OutcomeSuccess
	case isInvalidGrant(err):
		return metrics.OutcomeRejected
	case errors.Is(ctx.Err(), context.Canceled):
		return metrics.OutcomeCancelled
	default:
		return metrics.OutcomeFailure
	}
}

func getVerifyOutcome(ctx context.Context, err error) string {
	if err != nil && !strings.HasPrefix(err.Error(), fetchKeysErrPrefix) {
		return metrics.OutcomeRejected
	}

	return getRequestOutcome(ctx, err)
}

func isInvalidGrant(err error) bool {
	var retrieveErr *oauth2.RetrieveError
	if !errors.As(err, &retrieveErr) {
		return false
	}

	switch retrieveErr.ErrorCode {
	case "invalid_grant", "bad_verification_code", "unverified_user_email":
		return true
	default:
		return false
	}
}
