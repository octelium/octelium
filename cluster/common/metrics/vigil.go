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
	"slices"

	"github.com/octelium/octelium/apis/main/corev1"
	"go.opentelemetry.io/otel/attribute"
)

func withServiceAttributes(keys ...attribute.Key) []attribute.Key {
	return slices.Concat([]attribute.Key{AttrServiceName, AttrNamespaceName, AttrServiceMode}, keys)
}

var AccessDecisions = NewCounter(&Opts{
	Name: "octelium.access.decisions",
	Unit: "{decision}",
	Description: "Number of access decisions for requests, connections and commands. " +
		"Access is denied when the decision fails.",
	Components: []string{componentVigil},
	Attributes: withServiceAttributes(AttrServiceAnonymous, AttrDecision,
		AttrDecisionSource, AttrReason, AttrAccessStage),
	Values: Values{
		AttrReason: append(EnumValues(corev1.AccessLog_Entry_Common_Reason_TYPE_UNKNOWN_REASON),
			DecisionReasonUnauthenticated, DecisionReasonPostAuthorize,
			DecisionReasonAuthorizationUnavailable, DecisionReasonAuthorizationError),
	},
})

const (
	DecisionAllowed = "ALLOWED"
	DecisionDenied  = "DENIED"
)

const DecisionSourceRiskResponse = "RISK_RESPONSE"

const (
	DecisionReasonUnauthenticated          = "UNAUTHENTICATED"
	DecisionReasonPostAuthorize            = "POST_AUTHORIZE"
	DecisionReasonAuthorizationUnavailable = "AUTHORIZATION_UNAVAILABLE"
	DecisionReasonAuthorizationError       = "AUTHORIZATION_ERROR"
)

const (
	AccessStageRequest    = "REQUEST"
	AccessStageConnection = "CONNECTION"
	AccessStageCommand    = "COMMAND"
)

var AccessSessionActive = NewUpDownCounter(&Opts{
	Name:        "octelium.access.session.active",
	Unit:        "{session}",
	Description: "Number of currently open connections and long-lived HTTP streams.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(),
})

var AccessSessionDuration = NewHistogram(&Opts{
	Name:        "octelium.access.session.duration",
	Unit:        "s",
	Description: "Duration of connections and long-lived HTTP streams.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(),
	Buckets:     BucketsSession,
})

var AccessRequestActive = NewUpDownCounter(&Opts{
	Name:        "octelium.access.request.active",
	Unit:        "{request}",
	Description: "Number of requests that are currently being served, without long-lived streams.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(),
})

var AccessIO = NewObservableCounter[int64](&Opts{
	Name: "octelium.access.io",
	Unit: "By",
	Description: "Payload bytes exchanged with the clients of a Service. " +
		"The direction transmit is towards the client.",
	Components: []string{componentVigil},
	Attributes: withServiceAttributes(AttrNetworkIODirection),
})

var AccessPackets = NewObservableCounter[int64](&Opts{
	Name: "octelium.access.packets",
	Unit: "{packet}",
	Description: "UDP packets exchanged with the clients of a Service. " +
		"The direction transmit is towards the client.",
	Components: []string{componentVigil},
	Attributes: withServiceAttributes(AttrNetworkIODirection),
})

const (
	NetworkIODirectionReceive  = "receive"
	NetworkIODirectionTransmit = "transmit"
)

var AccessRejections = NewCounter(&Opts{
	Name: "octelium.access.rejections",
	Unit: "{rejection}",
	Description: "Number of client connections and requests rejected because of " +
		"a failed handshake or the memory limits.",
	Components: []string{componentVigil},
	Attributes: withServiceAttributes(AttrReason),
	Values: Values{
		AttrReason: {AccessRejectionReasonHandshake, AccessRejectionReasonBodyBudget},
	},
})

const (
	AccessRejectionReasonHandshake  = "HANDSHAKE"
	AccessRejectionReasonBodyBudget = "BODY_BUDGET"
)

var HTTPServerRequestDuration = NewHistogram(&Opts{
	Name: "http.server.request.duration",
	Unit: "s",
	Description: "Duration of HTTP server requests. Long-lived streams are measured until they start. " +
		"There is no status code when no response was sent.",
	Components: []string{componentVigil},
	Attributes: withServiceAttributes(AttrHTTPRequestMethod,
		AttrHTTPResponseStatusCode, AttrURLScheme, AttrErrorType),
	Buckets: BucketsHTTP,
})

const (
	HTTPErrorTypeAborted  = "aborted"
	HTTPErrorTypeCanceled = "canceled"
)

var UpstreamOperations = NewCounter(&Opts{
	Name:        "octelium.upstream.operations",
	Unit:        "{operation}",
	Description: "Number of requests and connections to the upstreams by their final result.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrOutcome, AttrReason),
	Values: Values{
		AttrOutcome: {OutcomeSuccess, OutcomeFailure, OutcomeCancelled},
		AttrReason: {UpstreamReasonDial, UpstreamReasonTLS, UpstreamReasonTimeout, UpstreamReasonReset,
			UpstreamReasonCredential, UpstreamReasonNoEndpoint, UpstreamReasonSessionNotConnected,
			UpstreamReasonOther},
	},
})

var UpstreamOperationDuration = NewHistogram(&Opts{
	Name: "octelium.upstream.operation.duration",
	Unit: "s",
	Description: "Time until the upstream sent its response headers or was ready to be used, " +
		"including retries and failovers.",
	Components: []string{componentVigil},
	Attributes: withServiceAttributes(AttrOutcome),
	Values: Values{
		AttrOutcome: {OutcomeSuccess, OutcomeFailure, OutcomeCancelled},
	},
})

const (
	UpstreamReasonDial                = "DIAL"
	UpstreamReasonTLS                 = "TLS"
	UpstreamReasonTimeout             = "TIMEOUT"
	UpstreamReasonReset               = "RESET"
	UpstreamReasonCredential          = "CREDENTIAL"
	UpstreamReasonNoEndpoint          = "NO_ENDPOINT"
	UpstreamReasonSessionNotConnected = "SESSION_NOT_CONNECTED"
	UpstreamReasonOther               = "OTHER"
)

var UpstreamFailovers = NewCounter(&Opts{
	Name:        "octelium.upstream.failovers",
	Unit:        "{failover}",
	Description: "Number of upstream attempts that failed over to another Service Config, by the Config that failed.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrServiceConfig, AttrReason),
	Values: Values{
		AttrReason: EnumValues(corev1.AccessLog_Entry_Common_Upstream_Attempt_RESULT_UNSET),
	},
})

var UpstreamHealthChecks = NewCounter(&Opts{
	Name:        "octelium.upstream.health_checks",
	Unit:        "{check}",
	Description: "Number of active health checks of the upstream endpoints.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrServiceConfig, AttrOutcome),
	Values: Values{
		AttrOutcome: {OutcomeSuccess, OutcomeFailure},
	},
})

var UpstreamEndpointUnhealthyCount = NewObservableGauge[int64](&Opts{
	Name:        "octelium.upstream.endpoint.unhealthy.count",
	Unit:        "{endpoint}",
	Description: "Number of upstream endpoints that fail their active health checks.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(),
})

var PluginResults = NewCounter(&Opts{
	Name:        "octelium.plugin.results",
	Unit:        "{result}",
	Description: "Number of enforced HTTP, LLM and MCP Plugins by their result.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrPluginType, AttrPluginLeg, AttrPluginResult),
})

const (
	PluginLegRequest  = "REQUEST"
	PluginLegResponse = "RESPONSE"
)

const (
	PluginResultPassed       = "PASSED"
	PluginResultModified     = "MODIFIED"
	PluginResultResponded    = "RESPONDED"
	PluginResultDenied       = "DENIED"
	PluginResultErrorAllowed = "ERROR_ALLOWED"
	PluginResultErrorDenied  = "ERROR_DENIED"
)

var GRPCCalls = NewCounter(&Opts{
	Name:        "octelium.grpc.calls",
	Unit:        "{call}",
	Description: "Number of gRPC calls to Services in the GRPC mode.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrRPCMethod, AttrRPCStatusCode),
})

var KubernetesRequests = NewCounter(&Opts{
	Name:        "octelium.kubernetes.requests",
	Unit:        "{request}",
	Description: "Number of Kubernetes API requests to Services in the KUBERNETES mode.",
	Components:  []string{componentVigil},
	Attributes: withServiceAttributes(AttrKubernetesVerb,
		AttrKubernetesResource, AttrKubernetesSubresource),
})

var MCPOperations = NewCounter(&Opts{
	Name:        "octelium.mcp.operations",
	Unit:        "{operation}",
	Description: "Number of MCP operations to Services in the MCP mode.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrMCPMethod, AttrMCPTool, AttrMCPError),
})

const (
	MCPErrorNone     = "NONE"
	MCPErrorProtocol = "PROTOCOL"
	MCPErrorTool     = "TOOL"
	MCPErrorHTTP     = "HTTP"
	MCPErrorUnknown  = "UNKNOWN"
)

var LLMRequests = NewCounter(&Opts{
	Name:        "octelium.llm.requests",
	Unit:        "{request}",
	Description: "Number of requests to Services in the LLM mode.",
	Components:  []string{componentVigil},
	Attributes: withServiceAttributes(AttrLLMProtocol,
		AttrLLMOperation, AttrLLMModel, AttrLLMFinishReason),
})

var LLMUsageInputTokens = NewCounter(&Opts{
	Name:        "octelium.llm.usage.input_tokens",
	Unit:        "{token}",
	Description: "Number of input tokens.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrLLMModel, AttrLLMOperation),
})

var LLMUsageOutputTokens = NewCounter(&Opts{
	Name:        "octelium.llm.usage.output_tokens",
	Unit:        "{token}",
	Description: "Number of output tokens.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrLLMModel, AttrLLMOperation),
})

var LLMUsageCacheReadInputTokens = NewCounter(&Opts{
	Name:        "octelium.llm.usage.cache_read.input_tokens",
	Unit:        "{token}",
	Description: "Number of input tokens that were read from the cache of the provider.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrLLMModel, AttrLLMOperation),
})

var LLMUsageCacheWriteInputTokens = NewCounter(&Opts{
	Name:        "octelium.llm.usage.cache_write.input_tokens",
	Unit:        "{token}",
	Description: "Number of input tokens that were written to the cache of the provider.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrLLMModel, AttrLLMOperation),
})

var LLMUsageReasoningOutputTokens = NewCounter(&Opts{
	Name:        "octelium.llm.usage.reasoning.output_tokens",
	Unit:        "{token}",
	Description: "Number of output tokens that were used for reasoning.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrLLMModel, AttrLLMOperation),
})

var LLMTimeToFirstToken = NewHistogram(&Opts{
	Name:        "octelium.llm.time_to_first_token",
	Unit:        "s",
	Description: "Time until the first content of a streamed LLM response.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrLLMModel),
})

var SSHChannels = NewCounter(&Opts{
	Name:        "octelium.ssh.channels",
	Unit:        "{channel}",
	Description: "Number of SSH channels by their type.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrSSHChannelType, AttrOutcome),
	Values: Values{
		AttrOutcome: {OutcomeSuccess, OutcomeRejected, OutcomeFailure},
	},
})

var SSHChannelRequests = NewCounter(&Opts{
	Name:        "octelium.ssh.channel.requests",
	Unit:        "{request}",
	Description: "Number of SSH channel requests by their type.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrSSHRequestType, AttrOutcome),
	Values: Values{
		AttrOutcome: {OutcomeSuccess, OutcomeRejected, OutcomeFailure},
	},
})

var DBCommands = NewCounter(&Opts{
	Name:        "octelium.db.commands",
	Unit:        "{command}",
	Description: "Number of database commands by their type.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrDBCommand, AttrDecision),
})

var DNSQueries = NewCounter(&Opts{
	Name:        "octelium.dns.queries",
	Unit:        "{query}",
	Description: "Number of DNS queries to Services in the DNS mode.",
	Components:  []string{componentVigil},
	Attributes:  withServiceAttributes(AttrDNSQuestionType, AttrDNSResponseCode, AttrOutcome),
	Values: Values{
		AttrOutcome: {OutcomeSuccess, OutcomeRejected, OutcomeFailure},
	},
})
