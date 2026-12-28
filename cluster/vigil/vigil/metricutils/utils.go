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
	"slices"
	"sync/atomic"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/pkg/errors"
	"go.opentelemetry.io/otel/attribute"
)

func GetServiceAttributes(svc *corev1.Service) []attribute.KeyValue {
	return []attribute.KeyValue{
		metrics.AttrServiceName.String(svc.Metadata.Name),
		metrics.AttrNamespaceName.String(svc.Status.NamespaceRef.Name),
		metrics.AttrServiceMode.String(ucorev1.ToService(svc).GetMode().String()),
	}
}

type ServiceMetrics struct {
	getService func() *corev1.Service

	attrs []attribute.KeyValue
	set   attribute.Set

	sentBytes       atomic.Int64
	receivedBytes   atomic.Int64
	sentPackets     atomic.Int64
	receivedPackets atomic.Int64
}

func NewServiceMetrics(getService func() *corev1.Service) *ServiceMetrics {
	svc := getService()
	attrs := GetServiceAttributes(svc)

	ret := &ServiceMetrics{
		getService: getService,
		attrs:      attrs,
		set:        attribute.NewSet(attrs...),
	}

	ret.observeTransferred(metrics.AccessIO, &ret.sentBytes, &ret.receivedBytes)
	if ucorev1.ToService(svc).GetMode() == corev1.Service_Spec_UDP {
		ret.observeTransferred(metrics.AccessPackets, &ret.sentPackets, &ret.receivedPackets)
	}

	ret.setActive(ucorev1.ToService(svc).GetMode())

	return ret
}

func (m *ServiceMetrics) setActive(mode corev1.Service_Spec_Mode) {
	ctx := context.Background()

	switch mode {
	case corev1.Service_Spec_DNS:
		metrics.AccessRequestActive.AddSet(ctx, 0, m.set)
	case corev1.Service_Spec_HTTP, corev1.Service_Spec_WEB, corev1.Service_Spec_GRPC,
		corev1.Service_Spec_KUBERNETES, corev1.Service_Spec_MCP, corev1.Service_Spec_LLM,
		corev1.Service_Spec_RDP_WEB:
		metrics.AccessRequestActive.AddSet(ctx, 0, m.set)
		metrics.AccessSessionActive.AddSet(ctx, 0, m.set)
	default:
		metrics.AccessSessionActive.AddSet(ctx, 0, m.set)
	}
}

func (m *ServiceMetrics) observeTransferred(o *metrics.Observable[int64], sent, received *atomic.Int64) {
	sentAttrs := m.withAttributes(metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionTransmit))
	receivedAttrs := m.withAttributes(metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionReceive))

	o.Observe(func(observe metrics.ObserveFn[int64]) {
		observe(sent.Load(), sentAttrs...)
		observe(received.Load(), receivedAttrs...)
	})
}

func (m *ServiceMetrics) withAttributes(attrs ...attribute.KeyValue) []attribute.KeyValue {
	return slices.Concat(m.attrs, attrs)
}

func (m *ServiceMetrics) Add(counter *metrics.Counter, val int64, attrs ...attribute.KeyValue) {
	if m == nil {
		return
	}

	counter.Add(context.Background(), val, m.withAttributes(attrs...)...)
}

func (m *ServiceMetrics) Record(histogram *metrics.Histogram, val time.Duration, attrs ...attribute.KeyValue) {
	if m == nil {
		return
	}

	histogram.Record(context.Background(), val.Seconds(), m.withAttributes(attrs...)...)
}

func (m *ServiceMetrics) AddSentBytes(n int64) {
	if m != nil && n > 0 {
		m.sentBytes.Add(n)
	}
}

func (m *ServiceMetrics) AddReceivedBytes(n int64) {
	if m != nil && n > 0 {
		m.receivedBytes.Add(n)
	}
}

type BytesWriter func(n int64)

func (w BytesWriter) Write(p []byte) (int, error) {
	w(int64(len(p)))
	return len(p), nil
}

func (m *ServiceMetrics) AddSentPacket(n int) {
	if m == nil {
		return
	}

	m.AddSentBytes(int64(n))
	m.sentPackets.Add(1)
}

func (m *ServiceMetrics) AddReceivedPacket(n int) {
	if m == nil {
		return
	}

	m.AddReceivedBytes(int64(n))
	m.receivedPackets.Add(1)
}

func (m *ServiceMetrics) AtRequestStart() {
	metrics.AccessRequestActive.AddSet(context.Background(), 1, m.set)
}

func (m *ServiceMetrics) AtRequestEnd() {
	metrics.AccessRequestActive.AddSet(context.Background(), -1, m.set)
}

func (m *ServiceMetrics) AtSessionStart() {
	metrics.AccessSessionActive.AddSet(context.Background(), 1, m.set)
}

func (m *ServiceMetrics) AtSessionEnd(startedAt time.Time) {
	ctx := context.Background()
	metrics.AccessSessionActive.AddSet(ctx, -1, m.set)
	metrics.AccessSessionDuration.RecordSet(ctx, time.Since(startedAt).Seconds(), m.set)
}

func (m *ServiceMetrics) AddRejection(reason string) {
	m.Add(metrics.AccessRejections, 1, metrics.AttrReason.String(reason))
}

func (m *ServiceMetrics) AddUpstreamFailover(config, reason string) {
	m.Add(metrics.UpstreamFailovers, 1,
		metrics.AttrServiceConfig.String(config), metrics.AttrReason.String(reason))
}

func (m *ServiceMetrics) AddPluginResult(pluginType, leg, result string) {
	m.Add(metrics.PluginResults, 1,
		metrics.AttrPluginType.String(pluginType),
		metrics.AttrPluginLeg.String(leg),
		metrics.AttrPluginResult.String(result))
}

func (m *ServiceMetrics) AddDecision(stage string,
	resp *coctovigilv1.AuthenticateAndAuthorizeResponse, err error) {
	switch {
	case errors.Is(err, context.Canceled), grpcerr.IsCanceled(err):
	case err != nil:
		m.addDecision(stage, metrics.DecisionDenied, getErrorReason(err))
	case resp.GetIsAuthorized():
		m.addDecision(stage, metrics.DecisionAllowed, getReason(resp.AuthorizationDecisionReason))
	case !resp.GetIsAuthenticated() && resp.GetRequestContext() == nil:
		m.addDecision(stage, metrics.DecisionDenied, metrics.DecisionReasonUnauthenticated)
	case isRiskResponse(resp.AuthorizationDecisionReason):
		m.addDecision(stage, metrics.DecisionDenied, getReason(resp.AuthorizationDecisionReason),
			metrics.AttrDecisionSource.String(metrics.DecisionSourceRiskResponse))
	default:
		m.addDecision(stage, metrics.DecisionDenied, getReason(resp.AuthorizationDecisionReason))
	}
}

func (m *ServiceMetrics) AddCommandDecision(isAuthorized bool,
	reason *corev1.AccessLog_Entry_Common_Reason, err error) {
	m.AddDecision(metrics.AccessStageCommand, &coctovigilv1.AuthenticateAndAuthorizeResponse{
		IsAuthenticated:             true,
		IsAuthorized:                isAuthorized,
		AuthorizationDecisionReason: reason,
	}, err)
}

func (m *ServiceMetrics) AddPostAuthorizeDecision(stage, reason string, err error) {
	switch {
	case err != nil:
		m.addDecision(stage, metrics.DecisionDenied, getErrorReason(err))
	case reason == "":
		m.addDecision(stage, metrics.DecisionDenied, metrics.DecisionReasonPostAuthorize)
	default:
		m.addDecision(stage, metrics.DecisionDenied, reason)
	}
}

func getErrorReason(err error) string {
	switch {
	case grpcerr.IsUnauthenticated(err):
		return metrics.DecisionReasonUnauthenticated
	case grpcerr.IsUnavailable(err), grpcerr.IsDeadlineExceeded(err), errors.Is(err, context.DeadlineExceeded):
		return metrics.DecisionReasonAuthorizationUnavailable
	default:
		return metrics.DecisionReasonAuthorizationError
	}
}

func (m *ServiceMetrics) addDecision(stage, decision, reason string, attrs ...attribute.KeyValue) {
	if m == nil {
		return
	}

	attrs = append(attrs,
		metrics.AttrServiceAnonymous.Bool(m.getService().GetSpec().GetIsAnonymous()),
		metrics.AttrAccessStage.String(stage),
		metrics.AttrDecision.String(decision))
	if reason != "" {
		attrs = append(attrs, metrics.AttrReason.String(reason))
	}

	m.Add(metrics.AccessDecisions, 1, attrs...)
}

const (
	riskAPIVersion         = "risk/v1"
	riskKindResponseAction = "ResponseAction"
)

func getReason(reason *corev1.AccessLog_Entry_Common_Reason) string {
	if typ := reason.GetType(); typ != corev1.AccessLog_Entry_Common_Reason_TYPE_UNKNOWN_REASON {
		return typ.String()
	}

	return ""
}

func isRiskResponse(reason *corev1.AccessLog_Entry_Common_Reason) bool {
	ref := reason.GetDetails().GetPolicyMatch().GetInlinePolicy().GetResourceRef()

	return ref.GetApiVersion() == riskAPIVersion && ref.GetKind() == riskKindResponseAction
}
