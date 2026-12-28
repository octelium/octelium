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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/authevents"
	"github.com/octelium/octelium/cluster/common/grpcutils"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"golang.org/x/oauth2"
)

func newRequestTestIDP() *corev1.IdentityProvider {
	return &corev1.IdentityProvider{
		Status: &corev1.IdentityProvider_Status{
			Type: corev1.IdentityProvider_Status_OIDC,
		},
	}
}

func getAttemptResult(reader *metricstest.Reader, outcome string, reason authevents.Reason) int {
	return int(reader.GetValue(metrics.AuthenticationAttempts.Definition,
		metrics.AttrOutcome.String(outcome), metrics.AttrReason.String(string(reason))))
}

func TestDoRequest(t *testing.T) {
	timeoutCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-1*time.Second))
	defer cancel()
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	for _, tc := range []struct {
		name    string
		ctx     context.Context
		err     error
		outcome string
		reason  authevents.Reason
	}{
		{name: "success", outcome: metrics.OutcomeSuccess, reason: authevents.ReasonInvalidCredential},
		{
			name:    "network error",
			err:     errors.New("connection refused"),
			outcome: metrics.OutcomeFailure,
			reason:  authevents.ReasonIdentityProviderError,
		},
		{
			name:    "timeout",
			ctx:     timeoutCtx,
			err:     context.DeadlineExceeded,
			outcome: metrics.OutcomeFailure,
			reason:  authevents.ReasonIdentityProviderError,
		},
		{
			name:    "invalid client",
			err:     &oauth2.RetrieveError{ErrorCode: "invalid_client"},
			outcome: metrics.OutcomeFailure,
			reason:  authevents.ReasonIdentityProviderError,
		},
		{
			name:    "invalid grant",
			err:     errors.Wrap(&oauth2.RetrieveError{ErrorCode: "invalid_grant"}, "wrapped"),
			outcome: metrics.OutcomeRejected,
			reason:  authevents.ReasonInvalidCredential,
		},
		{
			name:    "invalid grant of a canceled request",
			ctx:     canceledCtx,
			err:     &oauth2.RetrieveError{ErrorCode: "bad_verification_code"},
			outcome: metrics.OutcomeRejected,
			reason:  authevents.ReasonInvalidCredential,
		},
		{
			name:    "canceled",
			ctx:     canceledCtx,
			err:     context.Canceled,
			outcome: metrics.OutcomeCancelled,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)

			ctx := tc.ctx
			if ctx == nil {
				ctx = context.Background()
			}

			ctx, attempt := authevents.NewAttempt(ctx, corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER, nil)

			ret, err := DoRequest(ctx, newRequestTestIDP(), metrics.AuthenticationProviderOperationDiscovery, func() (int, error) {
				return 42, tc.err
			})
			assert.Equal(t, 42, ret)
			assert.Equal(t, tc.err, err)

			points := reader.ListPoints(metrics.AuthenticationProviderOperationDuration.Definition)
			if assert.Len(t, points, 1) {
				assert.Equal(t, uint64(1), points[0].Count)
			}
			assert.Equal(t, 1, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
				metrics.AttrAuthenticationProviderType.String("OIDC"),
				metrics.AttrOperation.String(metrics.AuthenticationProviderOperationDiscovery),
				metrics.AttrOutcome.String(tc.outcome)))

			attempt.SetReason(authevents.ReasonInvalidCredential)

			var publisher *authevents.Publisher
			publisher.Finish(ctx, attempt, grpcutils.Unauthenticated(""))

			switch tc.outcome {
			case metrics.OutcomeFailure:
				assert.Equal(t, 1, getAttemptResult(reader, metrics.OutcomeFailure, tc.reason))
			case metrics.OutcomeCancelled:
				assert.Equal(t, float64(1), reader.GetValue(metrics.AuthenticationAttempts.Definition,
					metrics.AttrOutcome.String(metrics.OutcomeCancelled)))
			default:
				assert.Equal(t, 1, getAttemptResult(reader, metrics.OutcomeRejected, tc.reason))
			}
		})
	}
}

func TestVerifyIDTokenOutcome(t *testing.T) {
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/failing" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"keys":[]}`))
	}))
	defer jwksSrv.Close()

	unreachable := httptest.NewServer(http.NotFoundHandler())
	unreachable.Close()

	issuer := "https://idp.example.com"
	tkn := newTestAssertion(t, issuer)

	for _, tc := range []struct {
		name    string
		url     string
		tkn     string
		outcome string
	}{
		{name: "unknown key", url: jwksSrv.URL, tkn: tkn, outcome: metrics.OutcomeRejected},
		{name: "malformed", url: jwksSrv.URL, tkn: "invalid", outcome: metrics.OutcomeRejected},
		{name: "server error", url: jwksSrv.URL + "/failing", tkn: tkn, outcome: metrics.OutcomeFailure},
		{name: "unreachable", url: unreachable.URL, tkn: tkn, outcome: metrics.OutcomeFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			ctx := context.Background()

			verifier := oidc.NewVerifier(issuer, oidc.NewRemoteKeySet(ctx, tc.url), &oidc.Config{
				SkipClientIDCheck:    true,
				SupportedSigningAlgs: []string{"RS256", "ES256", "EdDSA", "HS256"},
			})

			_, err := VerifyIDToken(ctx, newRequestTestIDP(), verifier, tc.tkn)
			assert.NotNil(t, err)
			assert.Equal(t, 1, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition))
			assert.Equal(t, 1, reader.GetCount(metrics.AuthenticationProviderOperationDuration.Definition,
				metrics.AttrOperation.String(metrics.AuthenticationProviderOperationVerification),
				metrics.AttrOutcome.String(tc.outcome)), "%+v", err)
		})
	}
}
