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
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/jwkctl"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/octovigil/octovigil/acache"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

func newTstDownstreamRequest(address string, httpC *corev1.RequestContext_Request_HTTP) *coctovigilv1.DownstreamRequest {
	return &coctovigilv1.DownstreamRequest{
		Source: &coctovigilv1.DownstreamRequest_Source{
			Address: address,
		},
		Request: &corev1.RequestContext_Request{
			Type: &corev1.RequestContext_Request_Http{
				Http: httpC,
			},
		},
	}
}

func newTstMatchCondition(arg string) *corev1.Condition {
	return &corev1.Condition{
		Type: &corev1.Condition_Match{
			Match: arg,
		},
	}
}

func requireTstDecision(t *testing.T, r *metricstest.Reader, decision string) {
	t.Helper()

	if decision == "" {
		require.Empty(t, r.ListPoints(metrics.AuthzDecisionDuration.Definition))
		return
	}

	require.Equal(t, 1, r.GetCount(metrics.AuthzDecisionDuration.Definition))
	require.Equal(t, 1, r.GetCount(metrics.AuthzDecisionDuration.Definition,
		metrics.AttrDecision.String(decision)))
}

func requireTstFailure(t *testing.T, r *metricstest.Reader, counter *metrics.Counter, reason string) {
	t.Helper()

	if reason == "" {
		require.Empty(t, r.ListPoints(counter.Definition))
		return
	}

	require.Equal(t, float64(1), r.GetValue(counter.Definition))
	require.Equal(t, float64(1), r.GetValue(counter.Definition, metrics.AttrReason.String(reason)))
}

func TestDecisionMetrics(t *testing.T) {
	tcs := []struct {
		name             string
		authenticateOnly bool
		decision         string
		decisionOnly     string
		set              func(srv *internalService, coreC *authorizationCoreC)
	}{
		{
			name:     "Allowed",
			decision: metrics.DecisionAllowed,
		},
		{
			name:     "Denied",
			decision: metrics.DecisionDenied,
			set: func(srv *internalService, coreC *authorizationCoreC) {
				coreC.service.Spec.Authorization = nil
			},
		},
		{
			name:     "Error",
			decision: metrics.DecisionError,
			set: func(srv *internalService, coreC *authorizationCoreC) {
				coreC.service.Spec.Authorization.Policies = []string{"invalid..name"}
			},
		},
		{
			name:         "ServiceNotFound",
			decision:     metrics.DecisionError,
			decisionOnly: metrics.DecisionError,
			set: func(srv *internalService, coreC *authorizationCoreC) {
				assert.Nil(t, srv.s.cache.DeleteService(coreC.service))
				coreC.errs["service"] = status.Error(codes.Unavailable, "service unavailable")
			},
		},
		{
			name:         "SessionNotFound",
			decision:     metrics.DecisionUnauthenticated,
			decisionOnly: metrics.DecisionUnauthenticated,
			set: func(srv *internalService, coreC *authorizationCoreC) {
				downstream := coreC.ResourceServiceClient.(*downstreamCoreC)
				assert.Nil(t, srv.s.cache.DeleteSession(downstream.session))
				downstream.errs["session"] = status.Error(codes.NotFound, "Session not found")
			},
		},
		{
			name:     "AnonymousAllowed",
			decision: metrics.DecisionAllowed,
			set: func(srv *internalService, coreC *authorizationCoreC) {
				coreC.service.Spec.IsAnonymous = true
				coreC.service.Spec.Authorization.EnableAnonymous = true
			},
		},
		{
			name:     "AnonymousDenied",
			decision: metrics.DecisionDenied,
			set: func(srv *internalService, coreC *authorizationCoreC) {
				coreC.service.Spec.IsAnonymous = true
				coreC.service.Spec.Authorization = &corev1.Service_Spec_Authorization{
					EnableAnonymous: true,
				}
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			do := func(fn func(srv *internalService, sessUID string)) *metricstest.Reader {
				t.Helper()

				r := metricstest.New(t)
				srv, coreC := newAuthorizationService(t)
				if tc.set != nil {
					tc.set(srv, coreC)
				}
				fn(srv, coreC.ResourceServiceClient.(*downstreamCoreC).session.Metadata.Uid)
				requireTstFailure(t, r, metrics.AuthzEvaluationFailures, "")
				return r
			}

			for _, authenticateOnly := range []bool{false, true} {
				r := do(func(srv *internalService, sessUID string) {
					resp, err := srv.AuthenticateAndAuthorize(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeRequest{
						ServiceUID:       "service",
						Request:          newTstDownstreamRequest("100.64.0.2", &corev1.RequestContext_Request_HTTP{}),
						OmitRequest:      true,
						AuthenticateOnly: authenticateOnly,
					})
					assert.Equal(t, err != nil, resp == nil)
				})
				if authenticateOnly {
					requireTstDecision(t, r, tc.decisionOnly)
				} else {
					requireTstDecision(t, r, tc.decision)
				}
			}

			r := do(func(srv *internalService, sessUID string) {
				resp, err := srv.Authorize(t.Context(), &coctovigilv1.AuthorizeRequest{
					ServiceUID: "service",
					SessionUID: sessUID,
				})
				assert.Equal(t, err != nil, resp == nil)
			})
			requireTstDecision(t, r, tc.decision)
		})
	}
}

func TestDecisionMetricsCanceled(t *testing.T) {
	r := metricstest.New(t)
	srv, coreC := newAuthorizationService(t)
	assert.Nil(t, srv.s.cache.DeleteService(coreC.service))
	coreC.errs["service"] = status.Error(codes.Canceled, "canceled")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := srv.AuthenticateAndAuthorize(ctx, &coctovigilv1.AuthenticateAndAuthorizeRequest{
		ServiceUID: "service",
		Request:    newTstDownstreamRequest("100.64.0.2", &corev1.RequestContext_Request_HTTP{}),
	})
	assert.NotNil(t, err)
	_, err = srv.Authorize(ctx, &coctovigilv1.AuthorizeRequest{
		ServiceUID: "service",
		SessionUID: "session",
	})
	assert.NotNil(t, err)
	requireTstDecision(t, r, "")
}

func TestAuthenticationFailureMetrics(t *testing.T) {
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	jwkCtl, err := jwkctl.NewJWKController(t.Context(), tst.C.OcteliumC, nil)
	require.Nil(t, err)

	tcs := []struct {
		name    string
		address string
		reason  string
		set     func(t *testing.T, srv *internalService, sess *corev1.Session) string
	}{
		{
			name: "Valid",
		},
		{
			name:   "MissingToken",
			reason: metrics.AuthenticationFailureReasonAccessTokenMissing,
			set: func(t *testing.T, srv *internalService, sess *corev1.Session) string {
				return ""
			},
		},
		{
			name:   "InvalidToken",
			reason: metrics.AuthenticationFailureReasonAccessTokenInvalid,
			set: func(t *testing.T, srv *internalService, sess *corev1.Session) string {
				return "invalid"
			},
		},
		{
			name:   "RefreshToken",
			reason: metrics.AuthenticationFailureReasonAccessTokenInvalid,
			set: func(t *testing.T, srv *internalService, sess *corev1.Session) string {
				tkn, err := jwkCtl.CreateRefreshToken(sess)
				require.Nil(t, err)
				return tkn
			},
		},
		{
			name:   "ExpiredToken",
			reason: metrics.AuthenticationFailureReasonAccessTokenExpired,
			set: func(t *testing.T, srv *internalService, sess *corev1.Session) string {
				sess = pbutils.Clone(sess).(*corev1.Session)
				sess.Status.Authentication.AccessTokenDuration = &metav1.Duration{
					Type: &metav1.Duration_Seconds{
						Seconds: 1,
					},
				}
				tkn, err := jwkCtl.CreateAccessToken(sess)
				require.Nil(t, err)
				time.Sleep(1100 * time.Millisecond)
				return tkn
			},
		},
		{
			name:   "ReplacedToken",
			reason: metrics.AuthenticationFailureReasonAccessTokenReplaced,
			set: func(t *testing.T, srv *internalService, sess *corev1.Session) string {
				sess = pbutils.Clone(sess).(*corev1.Session)
				sess.Status.Authentication.TokenID = vutils.UUIDv4()
				tkn, err := jwkCtl.CreateAccessToken(sess)
				require.Nil(t, err)
				return tkn
			},
		},
		{
			name:   "DeletedSession",
			reason: metrics.AuthenticationFailureReasonSessionNotFound,
			set: func(t *testing.T, srv *internalService, sess *corev1.Session) string {
				sess = pbutils.Clone(sess).(*corev1.Session)
				sess.Metadata.Uid = vutils.UUIDv4()
				srv.s.octeliumC.CoreC().(*authorizationCoreC).ResourceServiceClient.(*downstreamCoreC).
					errs["session"] = status.Error(codes.NotFound, "Session not found")
				tkn, err := jwkCtl.CreateAccessToken(sess)
				require.Nil(t, err)
				return tkn
			},
		},
		{
			name:    "UnknownClientAddress",
			address: "100.64.0.99",
			reason:  metrics.AuthenticationFailureReasonSessionNotFound,
		},
		{
			name:   "ExpiredSession",
			reason: metrics.AuthenticationFailureReasonSessionExpired,
			set: func(t *testing.T, srv *internalService, sess *corev1.Session) string {
				sess.Spec.ExpiresAt = pbutils.Timestamp(time.Now().Add(-time.Minute))
				require.Nil(t, srv.s.cache.SetSession(sess))
				tkn, err := jwkCtl.CreateAccessToken(sess)
				require.Nil(t, err)
				return tkn
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)
			srv, coreC := newAuthorizationService(t)
			srv.s.jwkCtl = jwkCtl
			coreC.service.Spec.IsPublic = true

			sess := coreC.ResourceServiceClient.(*downstreamCoreC).session
			sess.Status.Authentication = &corev1.Session_Status_Authentication{
				TokenID: vutils.UUIDv4(),
				SetAt:   pbutils.Now(),
				AccessTokenDuration: &metav1.Duration{
					Type: &metav1.Duration_Hours{
						Hours: 1,
					},
				},
				RefreshTokenDuration: &metav1.Duration{
					Type: &metav1.Duration_Hours{
						Hours: 2,
					},
				},
			}
			require.Nil(t, srv.s.cache.SetSession(sess))

			tkn, err := jwkCtl.CreateAccessToken(sess)
			require.Nil(t, err)
			if tc.set != nil {
				tkn = tc.set(t, srv, sess)
			}

			address := "192.0.2.1"
			if tc.address != "" {
				address = tc.address
			}

			resp, err := srv.AuthenticateAndAuthorize(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeRequest{
				ServiceUID: "service",
				Request: newTstDownstreamRequest(address, &corev1.RequestContext_Request_HTTP{
					Headers: map[string]string{
						"x-octelium-auth": tkn,
					},
				}),
			})
			require.Nil(t, err)
			assert.Equal(t, tc.reason == "", resp.IsAuthenticated)
			requireTstFailure(t, r, metrics.AuthzAuthenticationFailures, tc.reason)
			if tc.reason == "" {
				requireTstDecision(t, r, metrics.DecisionAllowed)
			} else {
				requireTstDecision(t, r, metrics.DecisionUnauthenticated)
			}
		})
	}
}

func TestAuthorizeSessionNotFoundMetrics(t *testing.T) {
	r := metricstest.New(t)
	srv, _ := newAuthorizationService(t)

	_, err := srv.Authorize(t.Context(), &coctovigilv1.AuthorizeRequest{
		ServiceUID: "service",
		SessionUID: "missing",
	})
	assert.ErrorIs(t, err, acache.SessionNotFound)
	requireTstDecision(t, r, metrics.DecisionUnauthenticated)
	requireTstFailure(t, r, metrics.AuthzAuthenticationFailures,
		metrics.AuthenticationFailureReasonSessionNotFound)
}

func TestEvaluationFailureMetrics(t *testing.T) {
	const (
		conditionInvalid = `ctx.service.metadata.name > 5`
		conditionBody    = `ctx.request.http.bodyMap.model == "gpt"`
		conditionSlow    = `[0,1,2,3,4,5,6,7,8,9].all(a, [0,1,2,3,4,5,6,7,8,9].all(b, ` +
			`[0,1,2,3,4,5,6,7,8,9].all(c, a + b + c >= 0)))`
	)

	setEnforcementRule := func(effect corev1.Policy_Spec_EnforcementRule_Effect, condition string) func(s *Server, svc *corev1.Service) {
		return func(s *Server, svc *corev1.Service) {
			svc.Spec.Authorization.InlinePolicies[0].Spec.EnforcementRules = []*corev1.Policy_Spec_EnforcementRule{
				{
					Effect:    effect,
					Condition: newTstMatchCondition(condition),
				},
			}
		}
	}
	setRule := func(condition string) func(s *Server, svc *corev1.Service) {
		return func(s *Server, svc *corev1.Service) {
			svc.Spec.Authorization.InlinePolicies[0].Spec.Rules[0].Condition = newTstMatchCondition(condition)
		}
	}
	setPolicyTrigger := func(condition string) func(s *Server, svc *corev1.Service) {
		return func(s *Server, svc *corev1.Service) {
			assert.Nil(t, s.policyTriggerCtl.SetPolicyTrigger(&corev1.PolicyTrigger{
				Metadata: &metav1.Metadata{Uid: "trigger", Name: "trigger"},
				Spec:     &corev1.PolicyTrigger_Spec{},
				Status: &corev1.PolicyTrigger_Status{
					PreCondition: &corev1.PolicyTrigger_Status_PreCondition{
						Type: &corev1.PolicyTrigger_Status_PreCondition_Condition{
							Condition: newTstMatchCondition(condition),
						},
					},
				},
			}))
		}
	}
	setDynamicConfig := func(condition string) func(s *Server, svc *corev1.Service) {
		return func(s *Server, svc *corev1.Service) {
			svc.Spec.DynamicConfig = &corev1.Service_Spec_DynamicConfig{
				Rules: []*corev1.Service_Spec_DynamicConfig_Rule{
					{
						Condition: newTstMatchCondition(condition),
						Type: &corev1.Service_Spec_DynamicConfig_Rule_ConfigName{
							ConfigName: "named",
						},
					},
				},
			}
		}
	}

	tcs := []struct {
		name     string
		reason   string
		decision string
		set      func(s *Server, svc *corev1.Service)
	}{
		{
			name:     "None",
			decision: metrics.DecisionAllowed,
			set:      setRule(`ctx.service.metadata.name != ""`),
		},
		{
			name:     "MissingKey",
			decision: metrics.DecisionDenied,
			set:      setRule(`ctx.missing == true`),
		},
		{
			name:     "BodyRule",
			decision: metrics.DecisionDenied,
			set:      setRule(conditionBody),
		},
		{
			name:     "Rule",
			reason:   metrics.EvaluationFailureReasonRule,
			decision: metrics.DecisionError,
			set:      setRule(conditionInvalid),
		},
		{
			name:     "EnforcementRuleEnforce",
			reason:   metrics.EvaluationFailureReasonEnforcementRule,
			decision: metrics.DecisionAllowed,
			set:      setEnforcementRule(corev1.Policy_Spec_EnforcementRule_ENFORCE, conditionInvalid),
		},
		{
			name:     "EnforcementRuleIgnore",
			reason:   metrics.EvaluationFailureReasonEnforcementRule,
			decision: metrics.DecisionAllowed,
			set:      setEnforcementRule(corev1.Policy_Spec_EnforcementRule_IGNORE, conditionInvalid),
		},
		{
			name:     "EnforcementRuleBody",
			reason:   metrics.EvaluationFailureReasonBodyOmitted,
			decision: metrics.DecisionError,
			set:      setEnforcementRule(corev1.Policy_Spec_EnforcementRule_ENFORCE, conditionBody),
		},
		{
			name:     "PolicyTrigger",
			reason:   metrics.EvaluationFailureReasonPolicyTrigger,
			decision: metrics.DecisionAllowed,
			set:      setPolicyTrigger(conditionInvalid),
		},
		{
			name:     "PolicyTriggerBody",
			reason:   metrics.EvaluationFailureReasonBodyOmitted,
			decision: metrics.DecisionError,
			set:      setPolicyTrigger(conditionBody),
		},
		{
			name:     "DynamicConfig",
			reason:   metrics.EvaluationFailureReasonDynamicConfig,
			decision: metrics.DecisionError,
			set:      setDynamicConfig(conditionInvalid),
		},
		{
			name:     "DynamicConfigBody",
			reason:   metrics.EvaluationFailureReasonBodyOmitted,
			decision: metrics.DecisionError,
			set:      setDynamicConfig(conditionBody),
		},
	}

	req := &coctovigilv1.AuthenticateAndAuthorizeRequest{
		ServiceUID: "service",
		Request: newTstDownstreamRequest("100.64.0.2", &corev1.RequestContext_Request_HTTP{
			IsBodyOmitted: true,
		}),
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)
			srv, coreC := newAuthorizationService(t)
			tc.set(srv.s, coreC.service)

			{
				di, err := srv.s.GetDownstreamInfo(t.Context(), "100.64.0.2")
				require.Nil(t, err)
				srv.s.DoAuthorize(t.Context(), srv.s.getReqCtx(di, req.Request.Request, coreC.service), nil)
				requireTstFailure(t, r, metrics.AuthzEvaluationFailures, "")
				requireTstDecision(t, r, "")
			}

			srv.AuthenticateAndAuthorize(t.Context(), req)
			requireTstFailure(t, r, metrics.AuthzEvaluationFailures, tc.reason)
			requireTstDecision(t, r, tc.decision)
		})
	}

	t.Run("Timeout", func(t *testing.T) {
		r := metricstest.New(t)
		srv, coreC := newAuthorizationService(t)
		setRule(conditionSlow)(srv.s, coreC.service)

		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()

		_, err := srv.AuthenticateAndAuthorize(ctx, req)
		assert.NotNil(t, err)
		requireTstFailure(t, r, metrics.AuthzEvaluationFailures, metrics.EvaluationFailureReasonTimeout)
		requireTstDecision(t, r, metrics.DecisionError)
	})

	t.Run("Canceled", func(t *testing.T) {
		r := metricstest.New(t)
		srv, coreC := newAuthorizationService(t)
		setRule(conditionSlow)(srv.s, coreC.service)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := srv.AuthenticateAndAuthorize(ctx, req)
		assert.NotNil(t, err)
		requireTstFailure(t, r, metrics.AuthzEvaluationFailures, "")
		requireTstDecision(t, r, "")
	})

	t.Run("Evaluate", func(t *testing.T) {
		r := metricstest.New(t)
		srv, _ := newAuthorizationService(t)

		policy := newTstInlinePolicy("allow", corev1.Policy_Spec_Rule_ALLOW)
		policy.Spec.Rules[0].Condition = newTstMatchCondition(`ctx.user > 5`)
		input, err := structpb.NewStruct(map[string]any{
			"user": "alice",
		})
		require.Nil(t, err)

		_, err = srv.Evaluate(t.Context(), &coctovigilv1.EvaluateRequest{
			Ctx: input,
			InlinePolicies: []*coctovigilv1.EvaluateRequest_InlinePolicy{
				{
					Policy: policy,
				},
			},
		})
		assert.NotNil(t, err)
		requireTstFailure(t, r, metrics.AuthzEvaluationFailures, "")
	})
}

type blockingCoreC struct {
	*authorizationCoreC
	startedCh chan struct{}
	releaseCh chan struct{}
}

func (c *blockingCoreC) GetService(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Service, error) {
	c.startedCh <- struct{}{}
	<-c.releaseCh
	return c.authorizationCoreC.GetService(ctx, in, opts...)
}

func TestShutdown(t *testing.T) {
	newRequest := func() *coctovigilv1.AuthenticateAndAuthorizeRequest {
		return &coctovigilv1.AuthenticateAndAuthorizeRequest{
			ServiceUID: "service",
			Request:    newTstDownstreamRequest("100.64.0.2", &corev1.RequestContext_Request_HTTP{}),
		}
	}

	for _, isTimeout := range []bool{false, true} {
		srv, coreC := newAuthorizationService(t)
		assert.Nil(t, srv.s.cache.DeleteService(coreC.service))
		blockingC := &blockingCoreC{
			authorizationCoreC: coreC,
			startedCh:          make(chan struct{}, 1),
			releaseCh:          make(chan struct{}),
		}
		srv.s.octeliumC = &authorizationOcteliumC{coreC: blockingC}
		client := newIdentityRPCClient(t, srv)

		errCh := make(chan error, 1)
		go func() {
			resp, err := client.AuthenticateAndAuthorize(t.Context(), newRequest())
			if err == nil {
				assert.True(t, resp.IsAuthorized)
			}
			errCh <- err
		}()
		<-blockingC.startedCh

		timeout := 10 * time.Second
		if isTimeout {
			timeout = 50 * time.Millisecond
		}

		doneCh := make(chan struct{})
		go func() {
			srv.s.shutdown(timeout)
			close(doneCh)
		}()

		if isTimeout {
			<-doneCh
			close(blockingC.releaseCh)
			assert.Nil(t, <-errCh)
			continue
		}

		assert.Eventually(t, func() bool {
			_, err := client.GetDownstreamFromSessionUID(t.Context(), &coctovigilv1.GetDownstreamFromSessionUIDRequest{
				SessionUID: "missing",
			})
			return status.Code(err) == codes.Unavailable
		}, 5*time.Second, 5*time.Millisecond)
		select {
		case <-doneCh:
			assert.Fail(t, "the shutdown did not wait for the request")
		default:
		}

		close(blockingC.releaseCh)
		assert.Nil(t, <-errCh)
		<-doneCh
	}
}
