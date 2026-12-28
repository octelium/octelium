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

package metrics

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/pkg/errors"
	"go.opentelemetry.io/otel/attribute"
	"google.golang.org/genproto/googleapis/rpc/code"
)

const (
	maxMCPToolValues    = 128
	maxGRPCMethodValues = 256
	maxLLMModelValues   = 64

	maxLLMTokens = 1 << 40

	statusClientClosedRequest = 499
)

type middleware struct {
	next        http.Handler
	metrics     *metricutils.ServiceMetrics
	mcpTools    *metricutils.BoundedValues
	grpcMethods *metricutils.BoundedValues
	llmModels   *metricutils.BoundedValues
}

func New(ctx context.Context, next http.Handler,
	serviceMetrics *metricutils.ServiceMetrics) (http.Handler, error) {

	return &middleware{
		next:        next,
		metrics:     serviceMetrics,
		mcpTools:    metricutils.NewBoundedValues(maxMCPToolValues),
		grpcMethods: metricutils.NewBoundedValues(maxGRPCMethodValues),
		llmModels:   metricutils.NewBoundedValues(maxLLMModelValues),
	}, nil
}

func (m *middleware) ServeHTTP(w http.ResponseWriter, req *http.Request) {

	reqCtx := middlewares.GetCtxRequestContext(req.Context())
	reqCtx.Metrics = m.metrics

	r := &recorder{
		middleware:         m,
		reqCtx:             reqCtx,
		method:             getMethod(req),
		scheme:             getScheme(req, reqCtx),
		isKubernetesStream: isKubernetesStream(req, reqCtx),
	}

	crw := &responseWriter{
		ResponseWriter: w,
		metrics:        m.metrics,
		onStart:        r.atResponseStart,
	}

	if req.Body != nil {
		req.Body = &requestBody{
			ReadCloser: req.Body,
			metrics:    m.metrics,
		}
	}

	m.metrics.AtRequestStart()

	defer func() {
		err := recover()

		r.isAborted = err != nil && req.Context().Err() == nil
		crw.start(getUnsentStatusCode(req, err), false)
		r.atRequestEnd(crw.Header())

		if err != nil {
			if err != http.ErrAbortHandler {
				metrics.PanicRecoveries.Add(context.Background(), 1)
			}
			panic(err)
		}
	}()

	m.next.ServeHTTP(crw, req)
}

func getUnsentStatusCode(req *http.Request, err any) int {
	switch {
	case req.Context().Err() != nil:
		return statusClientClosedRequest
	case err != nil:
		return http.StatusInternalServerError
	default:
		return http.StatusOK
	}
}

type recorder struct {
	*middleware
	reqCtx *middlewares.RequestContext

	method             string
	scheme             string
	isKubernetesStream bool

	statusCode int
	isStream   bool
	isAborted  bool
}

func (r *recorder) atResponseStart(statusCode int, hdr http.Header, isHijacked bool) {
	r.statusCode = statusCode
	r.recordUpstream()

	isSuccess := statusCode >= 200 && statusCode < 300
	if !isHijacked && (!isSuccess || (!r.isKubernetesStream && !isEventStream(hdr))) {
		return
	}

	r.isStream = true
	r.recordRequest()
	r.metrics.AtRequestEnd()
	r.metrics.AtSessionStart()
}

func (r *recorder) atRequestEnd(hdr http.Header) {
	if r.isStream {
		r.metrics.AtSessionEnd(r.reqCtx.CreatedAt)
	} else {
		r.recordRequest()
		r.metrics.AtRequestEnd()
	}

	if r.reqCtx.Service == nil || !r.reqCtx.IsAuthorized {
		return
	}

	svc := ucorev1.ToService(r.reqCtx.Service)

	switch {
	case svc.IsGRPC():
		r.recordGRPC(hdr)
	case svc.IsMCP():
		r.recordMCP()
	case svc.IsLLM():
		r.recordLLM()
	}
}

func (r *recorder) recordUpstream() {
	outcome := &r.reqCtx.UpstreamOutcome
	if outcome.Kind == middlewares.UpstreamOutcomeUnset {
		return
	}

	r.metrics.AddUpstreamResultDuration(outcome.EndedAt.Sub(r.reqCtx.UpstreamStartedAt), outcome.Err)
}

func (r *recorder) recordRequest() {
	attrs := []attribute.KeyValue{
		metrics.AttrHTTPRequestMethod.String(r.method),
		metrics.AttrHTTPResponseStatusCode.Int(r.statusCode),
		metrics.AttrURLScheme.String(r.scheme),
	}
	switch {
	case r.statusCode >= 500:
		attrs = append(attrs, metrics.AttrErrorType.String(strconv.Itoa(r.statusCode)))
	case r.isAborted:
		attrs = append(attrs, metrics.AttrErrorType.String(metrics.HTTPErrorTypeAborted))
	}

	r.metrics.Record(metrics.HTTPServerRequestDuration, time.Since(r.reqCtx.CreatedAt), attrs...)

	if r.reqCtx.Service != nil && r.reqCtx.IsAuthorized &&
		ucorev1.ToService(r.reqCtx.Service).IsKubernetes() {
		r.recordKubernetes()
	}
}

func (r *recorder) recordGRPC(hdr http.Header) {
	statusCode := getGRPCStatusCode(hdr, r.statusCode)

	r.metrics.Add(metrics.GRPCCalls, 1,
		metrics.AttrRPCMethod.String(r.getGRPCMethod(statusCode)),
		metrics.AttrRPCResponseStatusCode.String(getGRPCStatusName(statusCode)))
}

func (r *recorder) getGRPCMethod(statusCode code.Code) string {
	grpcI := r.reqCtx.DownstreamInfo.GetRequest().GetGrpc()
	if grpcI.GetServiceFullName() == "" || grpcI.GetMethod() == "" {
		return metricutils.ValueUnset
	}

	return r.grpcMethods.Get(grpcI.GetServiceFullName()+"/"+grpcI.GetMethod(),
		statusCode == code.Code_UNIMPLEMENTED)
}

func getGRPCStatusCode(hdr http.Header, httpStatusCode int) code.Code {
	raw := hdr.Get("Grpc-Status")
	if raw == "" {
		raw = hdr.Get(http.TrailerPrefix + "Grpc-Status")
	}

	if ret, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 32); err == nil {
		return code.Code(ret)
	}

	switch httpStatusCode {
	case http.StatusBadRequest:
		return code.Code_INTERNAL
	case http.StatusUnauthorized:
		return code.Code_UNAUTHENTICATED
	case http.StatusForbidden:
		return code.Code_PERMISSION_DENIED
	case http.StatusNotFound:
		return code.Code_UNIMPLEMENTED
	case http.StatusTooManyRequests, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return code.Code_UNAVAILABLE
	case statusClientClosedRequest:
		return code.Code_CANCELLED
	default:
		return code.Code_UNKNOWN
	}
}

func getGRPCStatusName(arg code.Code) string {
	if ret, ok := code.Code_name[int32(arg)]; ok {
		return ret
	}

	return code.Code_UNKNOWN.String()
}

func (r *recorder) recordKubernetes() {
	k8sI := r.reqCtx.DownstreamInfo.GetRequest().GetKubernetes()

	attrs := []attribute.KeyValue{
		metrics.AttrKubernetesVerb.String(metricutils.BoundedSlice(k8sI.GetVerb(), k8sVerbs)),
	}
	if resource := k8sI.GetResource(); resource != "" {
		attrs = append(attrs, metrics.AttrKubernetesResource.String(
			metricutils.BoundedSlice(resource, k8sResources)))
	}
	if subresource := k8sI.GetSubresource(); subresource != "" {
		attrs = append(attrs, metrics.AttrKubernetesSubresource.String(
			metricutils.BoundedSlice(subresource, k8sSubresources)))
	}

	r.metrics.Add(metrics.KubernetesRequests, 1, attrs...)
}

var k8sVerbs = []string{
	"get", "list", "watch", "create", "update", "patch",
	"delete", "deletecollection", "proxy",
}

var k8sSubresources = []string{
	"exec", "attach", "portforward", "log", "status", "scale",
	"proxy", "binding", "eviction", "token", "finalize", "approval",
}

var k8sResources = []string{
	"pods", "services", "endpoints", "nodes", "namespaces", "events",
	"secrets", "configmaps", "serviceaccounts", "persistentvolumes",
	"persistentvolumeclaims", "replicationcontrollers", "resourcequotas",
	"limitranges", "deployments", "replicasets", "statefulsets", "daemonsets",
	"jobs", "cronjobs", "ingresses", "networkpolicies", "roles", "rolebindings",
	"clusterroles", "clusterrolebindings", "customresourcedefinitions",
	"horizontalpodautoscalers", "poddisruptionbudgets", "storageclasses",
	"volumeattachments", "leases", "endpointslices", "apiservices",
	"validatingwebhookconfigurations", "mutatingwebhookconfigurations",
	"controllerrevisions", "csidrivers", "csinodes", "priorityclasses",
}

const mcpMethodToolsCall = "tools/call"

func (r *recorder) recordMCP() {
	method := r.reqCtx.MCP.GetMethod()
	if method == "" {
		return
	}

	mcpError := r.getMCPError()

	attrs := []attribute.KeyValue{
		metrics.AttrMCPMethod.String(getMCPMethod(method)),
		metrics.AttrMCPError.String(mcpError),
	}
	if method == mcpMethodToolsCall {
		isKnownOnly := mcpError == metrics.MCPErrorProtocol || mcpError == metrics.MCPErrorHTTP
		attrs = append(attrs, metrics.AttrMCPTool.String(
			r.mcpTools.Get(r.reqCtx.MCP.GetName(), isKnownOnly)))
	}

	r.metrics.Add(metrics.MCPOperations, 1, attrs...)
}

func (r *recorder) getMCPError() string {
	resp := r.reqCtx.MCPResponse
	switch {
	case resp != nil && resp.IsProtocolError:
		return metrics.MCPErrorProtocol
	case resp != nil && resp.IsToolError:
		return metrics.MCPErrorTool
	case r.statusCode >= http.StatusBadRequest:
		return metrics.MCPErrorHTTP
	default:
		return metrics.MCPErrorNone
	}
}

func getMCPMethod(method string) string {
	if httputils.IsMCPMethodKnown(method) {
		return method
	}

	return metricutils.ValueOther
}

func (r *recorder) recordLLM() {
	reqCtx := r.reqCtx

	operationAttr := metrics.AttrLLMOperation.String(reqCtx.LLM.GetOperation().String())
	modelAttr := metrics.AttrLLMModel.String(r.getLLMModel())

	r.metrics.Add(metrics.LLMRequests, 1,
		metrics.AttrLLMProtocol.String(reqCtx.LLM.GetProtocol().String()),
		operationAttr,
		modelAttr,
		metrics.AttrLLMFinishReason.String(metricutils.BoundedSlice(
			reqCtx.LLMResponse.GetFinishReason(), llmFinishReasons)))

	if reqCtx.LLMResponse == nil ||
		reqCtx.LLMResponse.UsageSource == middlewares.LLMUsageSourceCached {
		return
	}

	usage := &reqCtx.LLMResponse.Usage

	for _, itm := range []struct {
		counter *metrics.Counter
		val     uint64
	}{
		{metrics.LLMUsageInputTokens, usage.InputTokens},
		{metrics.LLMUsageOutputTokens, usage.OutputTokens},
		{metrics.LLMUsageCacheReadInputTokens, usage.CacheReadInputTokens},
		{metrics.LLMUsageCacheWriteInputTokens, usage.CacheCreationInputTokens},
		{metrics.LLMUsageReasoningOutputTokens, usage.ReasoningTokens},
	} {
		if itm.val > 0 && itm.val <= maxLLMTokens {
			r.metrics.Add(itm.counter, int64(itm.val), modelAttr, operationAttr)
		}
	}

	if val := reqCtx.LLMResponse.TimeToFirstToken; val > 0 {
		r.metrics.Record(metrics.LLMTimeToFirstToken, val, modelAttr)
	}
}

func (r *recorder) getLLMModel() string {
	model := r.reqCtx.LLMResponse.GetModel()
	if model == "" {
		model = r.reqCtx.LLM.GetModel()
	}

	return r.llmModels.Get(model, r.statusCode >= http.StatusBadRequest)
}

var llmFinishReasons = []string{
	"stop", "length", "tool_calls", "content_filter", "function_call",
	"end_turn", "max_tokens", "stop_sequence", "tool_use", "pause_turn",
	"refusal", "completed", "incomplete", "failed", "cancelled",
}

func isKubernetesStream(req *http.Request, reqCtx *middlewares.RequestContext) bool {
	if reqCtx.Service == nil || !ucorev1.ToService(reqCtx.Service).IsKubernetes() {
		return false
	}

	q := req.URL.Query()

	return isTrueQueryValue(q.Get("watch")) || isTrueQueryValue(q.Get("follow"))
}

func isTrueQueryValue(arg string) bool {
	switch arg {
	case "true", "1":
		return true
	default:
		return false
	}
}

func isEventStream(hdr http.Header) bool {
	mediaType, _, _ := strings.Cut(hdr.Get("Content-Type"), ";")
	mediaType = strings.TrimSpace(mediaType)

	return strings.EqualFold(mediaType, "text/event-stream") ||
		strings.EqualFold(mediaType, httputils.LLMEventStreamMediaType)
}

func getMethod(req *http.Request) string {
	switch req.Method {
	case "GET", "POST", "DELETE", "PUT", "OPTIONS", "CONNECT", "TRACE", "PATCH", "HEAD":
		return req.Method
	default:
		return "_OTHER"
	}
}

func getScheme(req *http.Request, reqCtx *middlewares.RequestContext) string {
	if req.TLS != nil || reqCtx.Service.GetSpec().GetIsPublic() {
		return "https"
	}

	return "http"
}

type requestBody struct {
	io.ReadCloser
	metrics *metricutils.ServiceMetrics
}

func (r *requestBody) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.metrics.AddReceivedBytes(int64(n))
	return n, err
}

type responseWriter struct {
	http.ResponseWriter
	metrics   *metricutils.ServiceMetrics
	onStart   func(statusCode int, hdr http.Header, isHijacked bool)
	startOnce sync.Once
}

func (r *responseWriter) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (r *responseWriter) start(statusCode int, isHijacked bool) {
	r.startOnce.Do(func() {
		r.onStart(statusCode, r.Header(), isHijacked)
	})
}

func (r *responseWriter) WriteHeader(statusCode int) {
	if statusCode >= 200 || statusCode == http.StatusSwitchingProtocols {
		r.start(statusCode, false)
	}
	r.ResponseWriter.WriteHeader(statusCode)
}

func (r *responseWriter) Write(p []byte) (int, error) {
	r.start(http.StatusOK, false)
	n, err := r.ResponseWriter.Write(p)
	r.metrics.AddSentBytes(int64(n))
	return n, err
}

func (r *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.Errorf("ResponseWriter is not a Hijacker")
	}

	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, nil, err
	}

	r.start(http.StatusSwitchingProtocols, true)

	return &hijackedConn{
		Conn:    conn,
		metrics: r.metrics,
	}, brw, nil
}

func (r *responseWriter) Flush() {
	f, ok := r.ResponseWriter.(http.Flusher)
	if !ok {
		return
	}

	r.start(http.StatusOK, false)
	f.Flush()
}

func (p *responseWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := p.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

type hijackedConn struct {
	net.Conn
	metrics *metricutils.ServiceMetrics
}

func (c *hijackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.metrics.AddReceivedBytes(int64(n))
	return n, err
}

func (c *hijackedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.metrics.AddSentBytes(int64(n))
	return n, err
}

func (c *hijackedConn) CloseWrite() error {
	cw, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.Errorf("%T does not support CloseWrite", c.Conn)
	}

	return cw.CloseWrite()
}
