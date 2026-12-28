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

package authevents

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rpubsubv1"
	"github.com/octelium/octelium/cluster/common/grpcutils"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/time/rate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAttemptMetrics(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	setCredential := func(a *Attempt) {
		a.SetCredential(&corev1.Session_Status_Authentication_Info_Credential{
			CredentialRef: newObjRef("Credential"),
			Type:          corev1.Credential_Spec_AUTH_TOKEN,
		})
	}

	setIdentityProvider := func(a *Attempt) {
		a.SetIdentityProvider(&corev1.Session_Status_Authentication_Info_IdentityProvider{
			IdentityProviderRef: newObjRef("IdentityProvider"),
			Type:                corev1.IdentityProvider_Status_SAML,
			Identifier:          "john@example.com",
		})
	}

	for _, tc := range []struct {
		name    string
		ctx     context.Context
		typ     corev1.Session_Status_Authentication_Info_Type
		set     func(a *Attempt)
		err     error
		method  string
		outcome string
		reason  string
	}{
		{
			name:    "success",
			typ:     corev1.Session_Status_Authentication_Info_CREDENTIAL,
			set:     setCredential,
			method:  "AUTH_TOKEN",
			outcome: metrics.OutcomeSuccess,
		},
		{
			name: "success with a reason",
			typ:  corev1.Session_Status_Authentication_Info_REFRESH_TOKEN,
			set: func(a *Attempt) {
				a.SetReason(ReasonIdentityProviderError)
				a.Commit()
			},
			outcome: metrics.OutcomeSuccess,
		},
		{
			name:    "not eligible",
			typ:     corev1.Session_Status_Authentication_Info_REFRESH_TOKEN,
			err:     grpcutils.Unauthenticated(""),
			outcome: metrics.OutcomeRejected,
			reason:  "INVALID_CREDENTIAL",
		},
		{
			name:    "invalid request",
			typ:     corev1.Session_Status_Authentication_Info_REFRESH_TOKEN,
			err:     grpcutils.InvalidArg(""),
			outcome: metrics.OutcomeRejected,
			reason:  "INVALID_REQUEST",
		},
		{
			name:    "rejected without a known reason",
			typ:     corev1.Session_Status_Authentication_Info_AUTHENTICATOR,
			err:     grpcutils.PermissionDenied(""),
			outcome: metrics.OutcomeRejected,
		},
		{
			name: "definite reason",
			typ:  corev1.Session_Status_Authentication_Info_AUTHENTICATOR,
			set: func(a *Attempt) {
				a.SetAuthenticator(&corev1.Session_Status_Authentication_Info_Authenticator{
					Type: corev1.Authenticator_Status_TOTP,
					Mode: corev1.Session_Status_Authentication_Info_Authenticator_MFA,
				})
				a.SetReason(ReasonUserLocked)
			},
			err:     grpcutils.Internal(""),
			method:  "TOTP",
			outcome: metrics.OutcomeRejected,
			reason:  "USER_LOCKED",
		},
		{
			name: "passkey",
			typ:  corev1.Session_Status_Authentication_Info_AUTHENTICATOR,
			set: func(a *Attempt) {
				a.SetAuthenticator(&corev1.Session_Status_Authentication_Info_Authenticator{
					Type: corev1.Authenticator_Status_FIDO,
					Mode: corev1.Session_Status_Authentication_Info_Authenticator_PASSKEY,
				})
			},
			method:  "PASSKEY",
			outcome: metrics.OutcomeSuccess,
		},
		{
			name:    "internal error",
			typ:     corev1.Session_Status_Authentication_Info_CREDENTIAL,
			set:     setCredential,
			err:     errors.New("plain error"),
			method:  "AUTH_TOKEN",
			outcome: metrics.OutcomeFailure,
			reason:  "INTERNAL_ERROR",
		},
		{
			name: "error after the commit",
			typ:  corev1.Session_Status_Authentication_Info_CREDENTIAL,
			set: func(a *Attempt) {
				setCredential(a)
				a.Commit()
			},
			err:     grpcutils.InvalidArg(""),
			method:  "AUTH_TOKEN",
			outcome: metrics.OutcomeFailure,
			reason:  "INTERNAL_ERROR",
		},
		{
			name: "identity provider failure",
			typ:  corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER,
			set: func(a *Attempt) {
				setIdentityProvider(a)
				a.SetReason(ReasonIdentityProviderError)
			},
			err:     errors.New("connection refused"),
			method:  "SAML",
			outcome: metrics.OutcomeFailure,
			reason:  "IDENTITY_PROVIDER_ERROR",
		},
		{
			name: "identity provider rejection",
			typ:  corev1.Session_Status_Authentication_Info_IDENTITY_PROVIDER,
			set: func(a *Attempt) {
				setIdentityProvider(a)
				a.SetReason(ReasonIdentityProviderError)
				a.SetRejected()
			},
			err:     errors.New("access denied"),
			method:  "SAML",
			outcome: metrics.OutcomeRejected,
			reason:  "IDENTITY_PROVIDER_ERROR",
		},
		{
			name:    "canceled error",
			typ:     corev1.Session_Status_Authentication_Info_REFRESH_TOKEN,
			err:     errors.Wrap(status.Error(codes.Canceled, ""), "wrapped"),
			outcome: metrics.OutcomeCancelled,
		},
		{
			name:    "internal error of a canceled request",
			ctx:     canceledCtx,
			typ:     corev1.Session_Status_Authentication_Info_REFRESH_TOKEN,
			err:     grpcutils.Internal(""),
			outcome: metrics.OutcomeCancelled,
		},
		{
			name: "definite reason of a canceled request",
			ctx:  canceledCtx,
			typ:  corev1.Session_Status_Authentication_Info_REFRESH_TOKEN,
			set: func(a *Attempt) {
				a.SetReason(ReasonInvalidCredential)
			},
			err:     status.Error(codes.Canceled, ""),
			outcome: metrics.OutcomeRejected,
			reason:  "INVALID_CREDENTIAL",
		},
		{
			name:    "rejection of a canceled request",
			ctx:     canceledCtx,
			typ:     corev1.Session_Status_Authentication_Info_REFRESH_TOKEN,
			err:     grpcutils.Unauthenticated(""),
			outcome: metrics.OutcomeRejected,
			reason:  "INVALID_CREDENTIAL",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)

			reqCtx := ctx
			if tc.ctx != nil {
				reqCtx = tc.ctx
			}

			reqCtx, attempt := NewAttempt(reqCtx, tc.typ, nil)
			if tc.set != nil {
				tc.set(attempt)
			}

			var p *Publisher
			assert.False(t, p.Finish(reqCtx, attempt, tc.err))

			attrs := []attribute.KeyValue{
				metrics.AttrAuthenticationType.String(tc.typ.String()),
				metrics.AttrOutcome.String(tc.outcome),
			}
			if tc.method != "" {
				attrs = append(attrs, metrics.AttrAuthenticationMethod.String(tc.method))
			}
			if tc.reason != "" {
				attrs = append(attrs, metrics.AttrReason.String(tc.reason))
			}

			points := reader.ListPoints(metrics.AuthenticationAttempts.Definition)
			if assert.Len(t, points, 1) {
				assert.Equal(t, float64(1), points[0].Value)
				assert.Equal(t, attribute.NewSet(attrs...), points[0].Attributes)
			}
		})
	}

	{
		reader := metricstest.New(t)

		var p *Publisher
		assert.False(t, p.Finish(ctx, nil, grpcutils.Internal("")))
		assert.Empty(t, reader.ListPoints(metrics.AuthenticationAttempts.Definition))
	}
}

func getEventDrops(reader *metricstest.Reader, reason string) int {
	return int(reader.GetValue(metrics.AuthenticationEventDrops.Definition, metrics.AttrReason.String(reason)))
}

func TestPublisherMetrics(t *testing.T) {
	newPublisher := func(pubSubC rpubsubv1.MainServiceClient) *Publisher {
		return NewPublisher(&PublisherOpts{
			OcteliumC: &fakeOcteliumC{
				pubSubC: pubSubC,
			},
		})
	}

	finish := func(p *Publisher, count int) {
		for range count {
			_, attempt := newVerifiedAttempt(context.Background())
			p.Finish(context.Background(), attempt, grpcutils.Unauthenticated(""))
		}
	}

	t.Run("published", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			reader := metricstest.New(t)
			p := newPublisher(&fakePubSub{})
			p.Run(t.Context())

			finish(p, 10)
			synctest.Wait()

			assert.Equal(t, float64(10), reader.GetValue(metrics.AuthenticationAttempts.Definition))
			assert.Empty(t, reader.ListPoints(metrics.AuthenticationEventDrops.Definition))
		})
	})

	t.Run("not eligible", func(t *testing.T) {
		reader := metricstest.New(t)
		p := newPublisher(&fakePubSub{})

		_, attempt := NewAttempt(t.Context(), corev1.Session_Status_Authentication_Info_REFRESH_TOKEN, nil)
		assert.False(t, p.Finish(t.Context(), attempt, grpcutils.Unauthenticated("")))

		assert.Equal(t, float64(1), reader.GetValue(metrics.AuthenticationAttempts.Definition))
		assert.Empty(t, reader.ListPoints(metrics.AuthenticationEventDrops.Definition))
	})

	t.Run("rate limited", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			reader := metricstest.New(t)
			p := newPublisher(&fakePubSub{})

			_, attempt := newVerifiedAttempt(t.Context())
			for range keyLimit + 3 {
				p.Finish(t.Context(), attempt, grpcutils.Unauthenticated(""))
			}
			assert.Equal(t, 3, getEventDrops(reader, metrics.AuthenticationEventDropReasonRateLimited))

			p.verifiedLimiter = rate.NewLimiter(0, 0)
			finish(p, 5)
			assert.Equal(t, 8, getEventDrops(reader, metrics.AuthenticationEventDropReasonRateLimited))
			assert.Equal(t, float64(8), reader.GetValue(metrics.AuthenticationEventDrops.Definition))
			assert.Equal(t, float64(keyLimit+8), reader.GetValue(metrics.AuthenticationAttempts.Definition))
		})
	})

	t.Run("queue full", func(t *testing.T) {
		reader := metricstest.New(t)
		p := newPublisher(&fakePubSub{})
		p.verifiedLimiter = rate.NewLimiter(rate.Inf, 0)

		finish(p, publisherQueueSize+7)
		assert.Equal(t, 7, getEventDrops(reader, metrics.AuthenticationEventDropReasonQueueFull))
		assert.Equal(t, float64(7), reader.GetValue(metrics.AuthenticationEventDrops.Definition))
	})

	for _, tc := range []struct {
		name    string
		pubSubC *fakePubSub
		reason  string
		paused  bool
	}{
		{
			name:    "no subscriber",
			pubSubC: &fakePubSub{noIDs: true},
			reason:  metrics.AuthenticationEventDropReasonNoSubscriber,
			paused:  true,
		},
		{
			name:    "unimplemented",
			pubSubC: &fakePubSub{err: status.Error(codes.Unimplemented, "")},
			reason:  metrics.AuthenticationEventDropReasonNoSubscriber,
			paused:  true,
		},
		{
			name:    "publish failed",
			pubSubC: &fakePubSub{err: status.Error(codes.Unavailable, "")},
			reason:  metrics.AuthenticationEventDropReasonUnconfirmed,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				reader := metricstest.New(t)
				p := newPublisher(tc.pubSubC)
				p.Run(t.Context())

				finish(p, 4)
				synctest.Wait()
				assert.Equal(t, 4, getEventDrops(reader, tc.reason))

				finish(p, 3)
				synctest.Wait()
				assert.Equal(t, 7, getEventDrops(reader, tc.reason))
				assert.Equal(t, float64(7), reader.GetValue(metrics.AuthenticationEventDrops.Definition))

				published := 0
				for _, req := range tc.pubSubC.getReqs() {
					published += len(req.Messages)
				}
				if tc.paused {
					assert.Equal(t, 4, published)
				} else {
					assert.Equal(t, 7, published)
				}
			})
		})
	}
}

func TestPublisherPartialMetrics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reader := metricstest.New(t)
		pubSubC := &fakePubSub{maxID: 3}
		p := NewPublisher(&PublisherOpts{OcteliumC: &fakeOcteliumC{pubSubC: pubSubC}})
		newFailures := func(count int) []*Failure {
			var ret []*Failure
			for range count {
				ret = append(ret, &Failure{Info: &corev1.Session_Status_Authentication_Info{}})
			}
			return ret
		}

		p.publish(t.Context(), newFailures(5))
		assert.Equal(t, 2, getEventDrops(reader, metrics.AuthenticationEventDropReasonNoSubscriber))
		assert.Zero(t, p.pausedUntil.Load(), "a part of the events was stored")

		p.publish(t.Context(), newFailures(3))
		assert.Equal(t, float64(2), reader.GetValue(metrics.AuthenticationEventDrops.Definition))

		p.publish(t.Context(), []*Failure{{Reason: "\xff"}})
		assert.Equal(t, 1, getEventDrops(reader, metrics.AuthenticationEventDropReasonInvalid))
		assert.Len(t, pubSubC.getReqs(), 2)
	})
}

type blockingPubSub struct {
	rpubsubv1.MainServiceClient
	count int
}

func (c *blockingPubSub) Publish(ctx context.Context,
	req *rpubsubv1.PublishRequest, opts ...grpc.CallOption) (*rpubsubv1.PublishResponse, error) {
	c.count += len(req.Messages)
	<-ctx.Done()
	return nil, status.FromContextError(ctx.Err()).Err()
}

func TestPublisherShutdown(t *testing.T) {
	t.Run("queued", func(t *testing.T) {
		reader := metricstest.New(t)
		pubSubC := &fakePubSub{}
		p := NewPublisher(&PublisherOpts{
			OcteliumC: &fakeOcteliumC{
				pubSubC: pubSubC,
			},
		})
		p.verifiedLimiter = rate.NewLimiter(rate.Inf, 0)

		count := publisherMaxBatch*2 + 5
		for range count {
			_, attempt := newVerifiedAttempt(t.Context())
			assert.True(t, p.Finish(t.Context(), attempt, grpcutils.Unauthenticated("")))
		}

		p.Run(t.Context())
		p.Shutdown(t.Context())
		p.Shutdown(t.Context())

		published := 0
		for _, req := range pubSubC.getReqs() {
			published += len(req.Messages)
		}
		assert.Equal(t, count, published)
		assert.Empty(t, reader.ListPoints(metrics.AuthenticationEventDrops.Definition))
	})

	t.Run("not running", func(t *testing.T) {
		p := NewPublisher(&PublisherOpts{
			OcteliumC: &fakeOcteliumC{
				pubSubC: &fakePubSub{},
			},
		})
		p.Shutdown(t.Context())
	})

	t.Run("hanging", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			reader := metricstest.New(t)
			pubSubC := &blockingPubSub{}
			p := NewPublisher(&PublisherOpts{
				OcteliumC: &fakeOcteliumC{
					pubSubC: pubSubC,
				},
			})
			p.verifiedLimiter = rate.NewLimiter(rate.Inf, 0)
			p.Run(t.Context())

			finish := func(count int) {
				for range count {
					_, attempt := newVerifiedAttempt(t.Context())
					assert.True(t, p.Finish(t.Context(), attempt, grpcutils.Unauthenticated("")))
				}
			}

			finish(1)
			synctest.Wait()
			finish(publisherQueueSize)

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			startedAt := time.Now()
			p.Shutdown(ctx)
			assert.Equal(t, 5*time.Second, time.Since(startedAt))
			assert.Equal(t, publisherQueueSize+1, pubSubC.count)
			assert.Equal(t, publisherQueueSize+1, getEventDrops(reader, metrics.AuthenticationEventDropReasonUnconfirmed))
		})
	})
}
