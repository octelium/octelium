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

package metricutils

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/net/http2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func newTestSvc(mode corev1.Service_Spec_Mode) *corev1.Service {
	return &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: "svc1.ns1",
		},
		Spec: &corev1.Service_Spec{
			Mode: mode,
		},
		Status: &corev1.Service_Status{
			NamespaceRef: &metav1.ObjectReference{Name: "ns1"},
			RegionRef:    &metav1.ObjectReference{Name: "region1"},
		},
	}
}

func newTestMetrics(mode corev1.Service_Spec_Mode) *ServiceMetrics {
	svc := newTestSvc(mode)

	return NewServiceMetrics(func() *corev1.Service {
		return svc
	})
}

func getAttributes(point *metricstest.Point) map[string]string {
	ret := make(map[string]string)
	for _, attr := range point.Attributes.ToSlice() {
		ret[string(attr.Key)] = attr.Value.Emit()
	}

	return ret
}

func TestBoundedCardinalityConcurrent(t *testing.T) {
	b := NewBoundedValues(8)
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			for range 16 {
				got := b.Get(fmt.Sprintf("route-%d", i), false)
				assert.True(t, got == ValueOther || got == fmt.Sprintf("route-%d", i))
			}
		})
	}
	wg.Wait()
	assert.Len(t, b.vals, 8)
	for value := range b.vals {
		assert.Equal(t, value, b.Get(value, false))
	}
	for _, max := range []int{0, -1} {
		bounded := NewBoundedValues(max)
		assert.Equal(t, "first", bounded.Get("first", false))
		assert.Equal(t, ValueOther, bounded.Get("second", false))
	}
	assert.Equal(t, "allowed", BoundedSlice("allowed", []string{"allowed"}))
	assert.Equal(t, ValueOther, BoundedSlice("unknown", nil))
	assert.Equal(t, ValueUnset, BoundedSlice("", nil))
}

func TestBoundedValues(t *testing.T) {
	b := NewBoundedValues(2)

	assert.Equal(t, ValueUnset, b.Get("", false))
	assert.Equal(t, ValueOther, b.Get("a", true))
	assert.Empty(t, b.vals)
	assert.Equal(t, "a", b.Get("a", false))
	assert.Equal(t, "a", b.Get("a", true))
	assert.Equal(t, "b", b.Get("b", false))
	assert.Equal(t, "a", b.Get("a", false))
	assert.Equal(t, ValueOther, b.Get("c", false))

	assert.Equal(t, ValueOther,
		NewBoundedValues(8).Get(strings.Repeat("x", maxBoundedValueLen+1), false))
}

func TestServiceMetricsAttributes(t *testing.T) {
	reader := metricstest.New(t)
	m := newTestMetrics(corev1.Service_Spec_TCP)

	startedAt := time.Now().Add(-90 * time.Second)
	m.AtRequestStart()
	m.AtSessionStart()
	m.AddRejection(metrics.AccessRejectionReasonHandshake)
	m.AddUpstreamFailover("default", "STATUS_CODE")
	m.AddPluginResult("LUA", metrics.PluginLegRequest, metrics.PluginResultPassed)

	assert.Equal(t, 1.0, reader.GetValue(metrics.AccessRequestActive.Definition))
	assert.Equal(t, 1.0, reader.GetValue(metrics.AccessSessionActive.Definition))

	m.AtRequestEnd()
	m.AtSessionEnd(startedAt)

	svcAttrs := map[string]string{
		"octelium.service.name":   "svc1.ns1",
		"octelium.namespace.name": "ns1",
		"octelium.service.mode":   "TCP",
	}

	for _, tc := range []struct {
		def   *metrics.Definition
		val   float64
		attrs map[string]string
	}{
		{def: metrics.AccessRequestActive.Definition},
		{def: metrics.AccessSessionActive.Definition},
		{def: metrics.AccessSessionDuration.Definition, val: 90},
		{
			def: metrics.AccessRejections.Definition,
			val: 1,
			attrs: map[string]string{
				"octelium.reason": "HANDSHAKE",
			},
		},
		{
			def: metrics.UpstreamFailovers.Definition,
			val: 1,
			attrs: map[string]string{
				"octelium.service.config": "default",
				"octelium.reason":         "STATUS_CODE",
			},
		},
		{
			def: metrics.PluginResults.Definition,
			val: 1,
			attrs: map[string]string{
				"octelium.plugin.type":   "LUA",
				"octelium.plugin.leg":    "REQUEST",
				"octelium.plugin.result": "PASSED",
			},
		},
	} {
		points := reader.ListPoints(tc.def)
		if !assert.Len(t, points, 1, tc.def.Name) {
			continue
		}

		expected := make(map[string]string)
		for _, attrs := range []map[string]string{svcAttrs, tc.attrs} {
			for k, v := range attrs {
				expected[k] = v
			}
		}
		assert.Equal(t, expected, getAttributes(points[0]), tc.def.Name)
		assert.InDelta(t, tc.val, points[0].Value, 1, tc.def.Name)
	}
}

func TestServiceMetricsTransferred(t *testing.T) {
	transmitAttr := metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionTransmit)
	receiveAttr := metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionReceive)

	t.Run("TCP", func(t *testing.T) {
		reader := metricstest.New(t)
		m := newTestMetrics(corev1.Service_Spec_TCP)

		n, err := BytesWriter(m.AddSentBytes).Write(make([]byte, 100))
		assert.Nil(t, err)
		assert.Equal(t, 100, n)
		m.AddReceivedBytes(42)
		m.AddSentBytes(0)
		m.AddSentBytes(-1)
		m.AddReceivedBytes(-1)

		assert.Equal(t, 100.0, reader.GetValue(metrics.AccessIO.Definition, transmitAttr))
		assert.Equal(t, 42.0, reader.GetValue(metrics.AccessIO.Definition, receiveAttr))
		assert.Empty(t, reader.ListPoints(metrics.AccessPackets.Definition))
	})

	t.Run("UDP", func(t *testing.T) {
		reader := metricstest.New(t)
		m := newTestMetrics(corev1.Service_Spec_UDP)

		m.AddSentPacket(100)
		m.AddSentPacket(0)
		m.AddReceivedPacket(42)

		assert.Equal(t, 100.0, reader.GetValue(metrics.AccessIO.Definition, transmitAttr))
		assert.Equal(t, 42.0, reader.GetValue(metrics.AccessIO.Definition, receiveAttr))
		assert.Equal(t, 2.0, reader.GetValue(metrics.AccessPackets.Definition, transmitAttr))
		assert.Equal(t, 1.0, reader.GetValue(metrics.AccessPackets.Definition, receiveAttr))
	})

	t.Run("Reload", func(t *testing.T) {
		reader := metricstest.New(t)
		newTestMetrics(corev1.Service_Spec_TCP).AddSentBytes(100)
		newTestMetrics(corev1.Service_Spec_TCP).AddSentBytes(20)

		assert.Equal(t, 120.0, reader.GetValue(metrics.AccessIO.Definition, transmitAttr))
		assert.Len(t, reader.ListPoints(metrics.AccessIO.Definition, transmitAttr), 1)
	})

	t.Run("ReloadMode", func(t *testing.T) {
		reader := metricstest.New(t)
		newTestMetrics(corev1.Service_Spec_TCP).AddSentBytes(100)
		newTestMetrics(corev1.Service_Spec_HTTP).AddSentBytes(20)

		for mode, val := range map[corev1.Service_Spec_Mode]float64{
			corev1.Service_Spec_TCP:  100,
			corev1.Service_Spec_HTTP: 20,
		} {
			assert.Equal(t, val, reader.GetValue(metrics.AccessIO.Definition, transmitAttr,
				metrics.AttrServiceMode.String(mode.String())), mode.String())
		}
	})
}

func TestServiceMetricsActive(t *testing.T) {
	for _, tc := range []struct {
		mode     corev1.Service_Spec_Mode
		requests int
		sessions int
	}{
		{corev1.Service_Spec_HTTP, 1, 1},
		{corev1.Service_Spec_LLM, 1, 1},
		{corev1.Service_Spec_RDP_WEB, 1, 1},
		{corev1.Service_Spec_DNS, 1, 0},
		{corev1.Service_Spec_TCP, 0, 1},
		{corev1.Service_Spec_SSH, 0, 1},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			reader := metricstest.New(t)
			newTestMetrics(tc.mode)

			assert.Len(t, reader.ListPoints(metrics.AccessRequestActive.Definition), tc.requests)
			assert.Len(t, reader.ListPoints(metrics.AccessSessionActive.Definition), tc.sessions)
			assert.Zero(t, reader.GetValue(metrics.AccessRequestActive.Definition))
			assert.Zero(t, reader.GetValue(metrics.AccessSessionActive.Definition))
		})
	}
}

func TestServiceMetricsNil(t *testing.T) {
	reader := metricstest.New(t)

	var m *ServiceMetrics
	m.AddSentBytes(1)
	m.AddReceivedBytes(1)
	m.AddSentPacket(1)
	m.AddReceivedPacket(1)
	m.AddRejection(metrics.AccessRejectionReasonHandshake)
	m.AddUpstreamFailover("default", "STATUS_CODE")
	m.AddPluginResult("LUA", metrics.PluginLegRequest, metrics.PluginResultPassed)
	m.AddDecision(metrics.AccessStageRequest, nil, nil)
	m.AddCommandDecision(true, nil, nil)
	m.AddPostAuthorizeDecision(metrics.AccessStageRequest, "", nil)
	m.AddUpstreamResult(time.Now(), nil)

	assert.Empty(t, reader.ListPoints(metrics.AccessDecisions.Definition))
	assert.Empty(t, reader.ListPoints(metrics.UpstreamOperations.Definition))
}

func TestAddDecision(t *testing.T) {
	policyMatch := func(match *corev1.AccessLog_Entry_Common_Reason_Details_PolicyMatch) *corev1.AccessLog_Entry_Common_Reason {
		return &corev1.AccessLog_Entry_Common_Reason{
			Type: corev1.AccessLog_Entry_Common_Reason_POLICY_MATCH,
			Details: &corev1.AccessLog_Entry_Common_Reason_Details{
				Type: &corev1.AccessLog_Entry_Common_Reason_Details_PolicyMatch_{
					PolicyMatch: match,
				},
			},
		}
	}
	inlinePolicyMatch := func(ref *metav1.ObjectReference) *corev1.AccessLog_Entry_Common_Reason {
		return policyMatch(&corev1.AccessLog_Entry_Common_Reason_Details_PolicyMatch{
			Type: &corev1.AccessLog_Entry_Common_Reason_Details_PolicyMatch_InlinePolicy_{
				InlinePolicy: &corev1.AccessLog_Entry_Common_Reason_Details_PolicyMatch_InlinePolicy{
					ResourceRef: ref,
				},
			},
		})
	}

	withType := func(reason *corev1.AccessLog_Entry_Common_Reason,
		typ corev1.AccessLog_Entry_Common_Reason_Type) *corev1.AccessLog_Entry_Common_Reason {
		reason.Type = typ
		return reason
	}

	for _, tc := range []struct {
		name     string
		resp     *coctovigilv1.AuthenticateAndAuthorizeResponse
		err      error
		decision string
		reason   string
		source   string
	}{
		{
			name:     "Error",
			err:      errors.New("error"),
			decision: metrics.DecisionDenied,
			reason:   metrics.DecisionReasonAuthorizationError,
		},
		{
			name:     "Unavailable",
			err:      status.Error(codes.Unavailable, "unavailable"),
			decision: metrics.DecisionDenied,
			reason:   metrics.DecisionReasonAuthorizationUnavailable,
		},
		{
			name:     "DeadlineExceeded",
			err:      errors.Wrap(context.DeadlineExceeded, "timeout"),
			decision: metrics.DecisionDenied,
			reason:   metrics.DecisionReasonAuthorizationUnavailable,
		},
		{
			name: "Allowed",
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{
				IsAuthenticated:             true,
				IsAuthorized:                true,
				AuthorizationDecisionReason: policyMatch(nil),
			},
			decision: metrics.DecisionAllowed,
			reason:   "POLICY_MATCH",
		},
		{
			name: "AllowedInlinePolicyOfRiskResponse",
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{
				IsAuthenticated: true,
				IsAuthorized:    true,
				AuthorizationDecisionReason: inlinePolicyMatch(&metav1.ObjectReference{
					ApiVersion: riskAPIVersion, Kind: riskKindResponseAction,
				}),
			},
			decision: metrics.DecisionAllowed,
			reason:   "POLICY_MATCH",
		},
		{
			name: "AllowedWithoutReason",
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{
				IsAuthorized: true,
			},
			decision: metrics.DecisionAllowed,
		},
		{
			name:     "Unauthenticated",
			resp:     &coctovigilv1.AuthenticateAndAuthorizeResponse{},
			decision: metrics.DecisionDenied,
			reason:   metrics.DecisionReasonUnauthenticated,
		},
		{
			name:     "UnauthenticatedError",
			err:      status.Error(codes.Unauthenticated, "Session UID not Found"),
			decision: metrics.DecisionDenied,
			reason:   metrics.DecisionReasonUnauthenticated,
		},
		{
			name: "SessionNotUsable",
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{
				RequestContext: &corev1.RequestContext{},
				AuthorizationDecisionReason: &corev1.AccessLog_Entry_Common_Reason{
					Type: corev1.AccessLog_Entry_Common_Reason_SESSION_EXPIRED,
				},
			},
			decision: metrics.DecisionDenied,
			reason:   "SESSION_EXPIRED",
		},
		{
			name: "NoPolicyMatch",
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{
				IsAuthenticated: true,
				AuthorizationDecisionReason: &corev1.AccessLog_Entry_Common_Reason{
					Type: corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH,
				},
			},
			decision: metrics.DecisionDenied,
			reason:   "NO_POLICY_MATCH",
		},
		{
			name: "PolicyMatch",
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{
				IsAuthenticated: true,
				AuthorizationDecisionReason: inlinePolicyMatch(&metav1.ObjectReference{
					ApiVersion: "core/v1", Kind: "User",
				}),
			},
			decision: metrics.DecisionDenied,
			reason:   "POLICY_MATCH",
		},
		{
			name: "StepUp",
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{
				IsAuthenticated: true,
				AuthorizationDecisionReason: &corev1.AccessLog_Entry_Common_Reason{
					Type: corev1.AccessLog_Entry_Common_Reason_STEP_UP_REQUIRED,
				},
			},
			decision: metrics.DecisionDenied,
			reason:   "STEP_UP_REQUIRED",
		},
		{
			name: "RiskResponse",
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{
				IsAuthenticated: true,
				AuthorizationDecisionReason: inlinePolicyMatch(&metav1.ObjectReference{
					ApiVersion: riskAPIVersion, Kind: riskKindResponseAction,
				}),
			},
			decision: metrics.DecisionDenied,
			reason:   "POLICY_MATCH",
			source:   metrics.DecisionSourceRiskResponse,
		},
		{
			name: "RiskResponseStepUp",
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{
				IsAuthenticated: true,
				AuthorizationDecisionReason: withType(inlinePolicyMatch(&metav1.ObjectReference{
					ApiVersion: riskAPIVersion, Kind: riskKindResponseAction,
				}), corev1.AccessLog_Entry_Common_Reason_STEP_UP_REQUIRED),
			},
			decision: metrics.DecisionDenied,
			reason:   "STEP_UP_REQUIRED",
			source:   metrics.DecisionSourceRiskResponse,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			m := newTestMetrics(corev1.Service_Spec_HTTP)
			m.AddDecision(metrics.AccessStageRequest, tc.resp, tc.err)
			assertDecision(t, reader, metrics.AccessStageRequest, tc.decision, tc.reason)

			source, _ := reader.ListPoints(metrics.AccessDecisions.Definition)[0].Attributes.Value(
				metrics.AttrDecisionSource)
			assert.Equal(t, tc.source, source.AsString())
		})
	}
}

func TestAddDecisionAnonymous(t *testing.T) {
	reader := metricstest.New(t)
	svc := newTestSvc(corev1.Service_Spec_HTTP)
	m := NewServiceMetrics(func() *corev1.Service { return svc })
	resp := &coctovigilv1.AuthenticateAndAuthorizeResponse{IsAuthorized: true}

	m.AddDecision(metrics.AccessStageRequest, resp, nil)
	svc = newTestSvc(corev1.Service_Spec_HTTP)
	svc.Spec.IsAnonymous = true
	for range 2 {
		m.AddDecision(metrics.AccessStageRequest, resp, nil)
	}

	assert.Equal(t, 1.0, reader.GetValue(metrics.AccessDecisions.Definition, metrics.AttrServiceAnonymous.Bool(false)))
	assert.Equal(t, 2.0, reader.GetValue(metrics.AccessDecisions.Definition, metrics.AttrServiceAnonymous.Bool(true)))
}

func TestAddDecisionCanceled(t *testing.T) {
	reader := metricstest.New(t)
	m := newTestMetrics(corev1.Service_Spec_HTTP)
	for _, err := range []error{
		context.Canceled,
		errors.Wrap(context.Canceled, "wrapped"),
		status.Error(codes.Canceled, "canceled"),
	} {
		m.AddDecision(metrics.AccessStageConnection, nil, err)
		m.AddCommandDecision(false, nil, err)
	}
	assert.Empty(t, reader.ListPoints(metrics.AccessDecisions.Definition))
}

func assertDecision(t *testing.T, reader *metricstest.Reader, stage, decision, reason string) {
	t.Helper()

	points := reader.ListPoints(metrics.AccessDecisions.Definition)
	if !assert.Len(t, points, 1) {
		return
	}

	attrs := getAttributes(points[0])
	assert.Equal(t, 1.0, points[0].Value)
	assert.Equal(t, stage, attrs[string(metrics.AttrAccessStage)])
	assert.Equal(t, decision, attrs[string(metrics.AttrDecision)])

	val, ok := attrs[string(metrics.AttrReason)]
	assert.Equal(t, reason != "", ok)
	assert.Equal(t, reason, val)
}

func TestAddCommandDecision(t *testing.T) {
	noPolicyMatch := &corev1.AccessLog_Entry_Common_Reason{
		Type: corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH,
	}

	for _, tc := range []struct {
		name         string
		isAuthorized bool
		reason       *corev1.AccessLog_Entry_Common_Reason
		err          error
		decision     string
		outReason    string
	}{
		{name: "Allowed", isAuthorized: true, decision: metrics.DecisionAllowed},
		{name: "Denied", reason: noPolicyMatch, decision: metrics.DecisionDenied, outReason: "NO_POLICY_MATCH"},
		{
			name: "Unavailable", err: status.Error(codes.Unavailable, "error"),
			decision: metrics.DecisionDenied, outReason: metrics.DecisionReasonAuthorizationUnavailable,
		},
		{
			name: "Error", err: errors.New("error"),
			decision: metrics.DecisionDenied, outReason: metrics.DecisionReasonAuthorizationError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			m := newTestMetrics(corev1.Service_Spec_POSTGRES)
			m.AddCommandDecision(tc.isAuthorized, tc.reason, tc.err)
			assertDecision(t, reader, metrics.AccessStageCommand, tc.decision, tc.outReason)
		})
	}
}

func TestAddPostAuthorizeDecision(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reason    string
		err       error
		decision  string
		outReason string
	}{
		{name: "Default", decision: metrics.DecisionDenied, outReason: metrics.DecisionReasonPostAuthorize},
		{name: "Reason", reason: "SANDBOX_NOT_READY", decision: metrics.DecisionDenied, outReason: "SANDBOX_NOT_READY"},
		{
			name: "Unavailable", err: status.Error(codes.Unavailable, "error"),
			decision: metrics.DecisionDenied, outReason: metrics.DecisionReasonAuthorizationUnavailable,
		},
		{
			name: "Error", err: errors.New("error"),
			decision: metrics.DecisionDenied, outReason: metrics.DecisionReasonAuthorizationError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)
			m := newTestMetrics(corev1.Service_Spec_SSH)
			m.AddPostAuthorizeDecision(metrics.AccessStageConnection, tc.reason, tc.err)
			assertDecision(t, reader, metrics.AccessStageConnection, tc.decision, tc.outReason)
		})
	}
}

func TestAddUpstreamResult(t *testing.T) {
	reader := metricstest.New(t)
	m := newTestMetrics(corev1.Service_Spec_HTTP)

	m.AddUpstreamResultDuration(2*time.Second, nil)
	m.AddUpstreamResultDuration(time.Second, errors.Wrap(context.Canceled, "canceled"))
	m.AddUpstreamResultDuration(3*time.Second, errors.Wrap(io.EOF, "eof"))

	for _, tc := range []struct {
		outcome string
		sum     float64
		reason  string
	}{
		{outcome: metrics.OutcomeSuccess, sum: 2},
		{outcome: metrics.OutcomeCancelled, sum: 1},
		{outcome: metrics.OutcomeFailure, sum: 3, reason: metrics.UpstreamReasonReset},
	} {
		outcomeAttr := metrics.AttrOutcome.String(tc.outcome)

		points := reader.ListPoints(metrics.UpstreamOperations.Definition, outcomeAttr)
		if assert.Len(t, points, 1, tc.outcome) {
			assert.Equal(t, 1.0, points[0].Value)
			assert.Equal(t, tc.reason, getAttributes(points[0])[string(metrics.AttrReason)])
		}

		points = reader.ListPoints(metrics.UpstreamOperationDuration.Definition, outcomeAttr)
		if assert.Len(t, points, 1, tc.outcome) {
			assert.Equal(t, tc.sum, points[0].Value)
			assert.False(t, points[0].Attributes.HasValue(attribute.Key("octelium.reason")))
		}
	}
}

type testTimeoutError struct {
	error
}

func (e *testTimeoutError) Timeout() bool   { return true }
func (e *testTimeoutError) Temporary() bool { return true }

func TestGetUpstreamErrorReason(t *testing.T) {
	assert.Nil(t, NewUpstreamError(nil, metrics.UpstreamReasonCredential))

	for _, tc := range []struct {
		err    error
		reason string
	}{
		{NewUpstreamError(io.EOF, metrics.UpstreamReasonCredential), metrics.UpstreamReasonCredential},
		{errors.Wrap(NewUpstreamError(context.DeadlineExceeded, metrics.UpstreamReasonTLS), "wrapped"), metrics.UpstreamReasonTLS},
		{loadbalancer.ErrSessionNotConnected, metrics.UpstreamReasonSessionNotConnected},
		{errors.Wrap(loadbalancer.ErrSessionNotConnected, "wrapped"), metrics.UpstreamReasonSessionNotConnected},
		{loadbalancer.ErrNoUpstream, metrics.UpstreamReasonNoEndpoint},
		{loadbalancer.ErrNoHealthyUpstream, metrics.UpstreamReasonNoEndpoint},
		{context.DeadlineExceeded, metrics.UpstreamReasonTimeout},
		{&net.OpError{Op: "dial", Err: &testTimeoutError{errors.New("i/o timeout")}}, metrics.UpstreamReasonTimeout},
		{tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, metrics.UpstreamReasonTLS},
		{&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, metrics.UpstreamReasonTLS},
		{errors.New("remote error: tls: handshake failure"), metrics.UpstreamReasonTLS},
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, metrics.UpstreamReasonDial},
		{&net.DNSError{Name: "example.com", IsNotFound: true}, metrics.UpstreamReasonDial},
		{&net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}, metrics.UpstreamReasonDial},
		{&net.OpError{Op: "read", Err: syscall.ECONNRESET}, metrics.UpstreamReasonReset},
		{&net.OpError{Op: "write", Err: syscall.EPIPE}, metrics.UpstreamReasonReset},
		{io.ErrUnexpectedEOF, metrics.UpstreamReasonReset},
		{net.ErrClosed, metrics.UpstreamReasonReset},
		{http2.StreamError{Code: http2.ErrCodeInternal}, metrics.UpstreamReasonReset},
		{http2.GoAwayError{ErrCode: http2.ErrCodeNo}, metrics.UpstreamReasonReset},
		{errors.New("something"), metrics.UpstreamReasonOther},
	} {
		assert.Equal(t, tc.reason, GetUpstreamErrorReason(tc.err), "%+v", tc.err)
	}
}
