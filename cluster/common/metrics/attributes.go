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
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"google.golang.org/genproto/googleapis/rpc/code"
)

const (
	AttrOutcome            = attribute.Key("octelium.outcome")
	AttrReason             = attribute.Key("octelium.reason")
	AttrOperation          = attribute.Key("octelium.operation")
	AttrResourceAPIVersion = attribute.Key("octelium.resource.api_version")
	AttrResourceKind       = attribute.Key("octelium.resource.kind")
	AttrUserType           = attribute.Key("octelium.user.type")
	AttrTunnelType         = attribute.Key("octelium.tunnel.type")
	AttrLogType            = attribute.Key("octelium.log.type")

	AttrServiceName      = attribute.Key("octelium.service.name")
	AttrServiceMode      = attribute.Key("octelium.service.mode")
	AttrServiceConfig    = attribute.Key("octelium.service.config")
	AttrServiceAnonymous = attribute.Key("octelium.service.anonymous")
	AttrNamespaceName    = attribute.Key("octelium.namespace.name")
	AttrDecision         = attribute.Key("octelium.decision")
	AttrDecisionSource   = attribute.Key("octelium.decision.source")
	AttrAccessStage      = attribute.Key("octelium.access.stage")
	AttrEvaluationStage  = attribute.Key("octelium.evaluation.stage")

	AttrPluginType   = attribute.Key("octelium.plugin.type")
	AttrPluginLeg    = attribute.Key("octelium.plugin.leg")
	AttrPluginResult = attribute.Key("octelium.plugin.result")

	AttrKubernetesVerb        = attribute.Key("octelium.kubernetes.verb")
	AttrKubernetesResource    = attribute.Key("octelium.kubernetes.resource")
	AttrKubernetesSubresource = attribute.Key("octelium.kubernetes.subresource")

	AttrMCPMethod = attribute.Key("octelium.mcp.method")
	AttrMCPTool   = attribute.Key("octelium.mcp.tool")
	AttrMCPError  = attribute.Key("octelium.mcp.error")

	AttrLLMProtocol     = attribute.Key("octelium.llm.protocol")
	AttrLLMOperation    = attribute.Key("octelium.llm.operation")
	AttrLLMModel        = attribute.Key("octelium.llm.model")
	AttrLLMFinishReason = attribute.Key("octelium.llm.finish_reason")

	AttrSSHChannelType = attribute.Key("octelium.ssh.channel.type")
	AttrSSHRequestType = attribute.Key("octelium.ssh.request.type")

	AttrDBCommand = attribute.Key("octelium.db.command")

	AttrDNSQuestionType = attribute.Key("octelium.dns.question.type")
	AttrDNSResponseCode = attribute.Key("octelium.dns.response_code")

	AttrResolverSource = attribute.Key("octelium.resolver.source")

	AttrIngressXDSType  = attribute.Key("octelium.ingress.xds.type")
	AttrCertificateName = attribute.Key("octelium.certificate.name")

	AttrSweepType      = attribute.Key("octelium.sweep.type")
	AttrSessionType    = attribute.Key("octelium.session.type")
	AttrSessionState   = attribute.Key("octelium.session.state")
	AttrDeviceState    = attribute.Key("octelium.device.state")
	AttrSigningKeyType = attribute.Key("octelium.signing_key.type")

	AttrAuthenticationType             = attribute.Key("octelium.authentication.type")
	AttrAuthenticationMethod           = attribute.Key("octelium.authentication.method")
	AttrAuthenticationProviderType     = attribute.Key("octelium.authentication.provider.type")
	AttrAuthenticationRegistrationType = attribute.Key("octelium.authentication.registration.type")

	AttrTunnelPeerState = attribute.Key("octelium.tunnel.peer.state")

	AttrCPUMode                = semconv.CPUModeKey
	AttrGoMemoryType           = semconv.GoMemoryTypeKey
	AttrErrorType              = semconv.ErrorTypeKey
	AttrDBSystemName           = semconv.DBSystemNameKey
	AttrDBOperationName        = semconv.DBOperationNameKey
	AttrDBResponseStatusCode   = semconv.DBResponseStatusCodeKey
	AttrRPCSystemName          = semconv.RPCSystemNameKey
	AttrRPCMethod              = semconv.RPCMethodKey
	AttrRPCStatusCode          = attribute.Key("rpc.status_code")
	AttrHTTPRequestMethod      = semconv.HTTPRequestMethodKey
	AttrHTTPResponseStatusCode = semconv.HTTPResponseStatusCodeKey
	AttrURLScheme              = semconv.URLSchemeKey
	AttrNetworkIODirection     = semconv.NetworkIODirectionKey
)

const (
	OutcomeSuccess   = "SUCCESS"
	OutcomeRejected  = "REJECTED"
	OutcomeFailure   = "FAILURE"
	OutcomeCancelled = "CANCELLED"
)

const (
	LogTypeAccess    = "ACCESS"
	LogTypeComponent = "COMPONENT"
)

const (
	valueOther = "OTHER"
	valueUnset = "UNSET"
)

func init() {
	DefineAttributes(
		&AttributeDefinition{
			Key: AttrOutcome,
			Description: "The result. REJECTED means that the request itself was refused, for example because it was " +
				"invalid or not allowed. FAILURE means that something did not work. " +
				"CANCELLED means that it ended early, for example because the client left.",
			Values: []string{OutcomeSuccess, OutcomeRejected, OutcomeFailure, OutcomeCancelled},
		},
		&AttributeDefinition{
			Key: AttrReason,
			Description: "Why it happened. It is left out when there is nothing to explain, " +
				"for example after a SUCCESS.",
		},
		&AttributeDefinition{
			Key:         AttrOperation,
			Description: "The type of the operation.",
		},
		&AttributeDefinition{
			Key:         AttrResourceAPIVersion,
			Description: "The API version of the resource.",
			Examples:    []string{"core/v1"},
		},
		&AttributeDefinition{
			Key:         AttrResourceKind,
			Description: "The kind of the resource.",
			Examples:    []string{"Service", "Session"},
		},
		&AttributeDefinition{
			Key:         AttrUserType,
			Description: "The type of the User.",
			Values:      EnumValues(corev1.User_Spec_TYPE_UNKNOWN),
		},
		&AttributeDefinition{
			Key:         AttrTunnelType,
			Description: "The tunnel protocol of the client.",
			Values:      EnumValues(corev1.Session_Status_Connection_TYPE_UNKNOWN),
		},
		&AttributeDefinition{
			Key:         AttrLogType,
			Description: "The type of the log.",
		},

		&AttributeDefinition{
			Key:         AttrServiceName,
			Description: "The name of the Service, including its Namespace.",
			Examples:    []string{"my-api.production"},
		},
		&AttributeDefinition{
			Key:         AttrNamespaceName,
			Description: "The name of the Namespace of the Service.",
			Examples:    []string{"production"},
		},
		&AttributeDefinition{
			Key:         AttrServiceMode,
			Description: "The mode of the Service.",
			Values:      EnumValues(corev1.Service_Spec_MODE_UNSET),
		},
		&AttributeDefinition{
			Key:         AttrServiceConfig,
			Description: "The name of the Config of the Service.",
			Examples:    []string{"default", "backup"},
		},
		&AttributeDefinition{
			Key:         AttrServiceAnonymous,
			Description: "Whether the Service allows anonymous access.",
			Values:      []string{"true", "false"},
		},
		&AttributeDefinition{
			Key:         AttrDecision,
			Description: "Whether access was allowed.",
			Values:      []string{DecisionAllowed, DecisionDenied},
		},
		&AttributeDefinition{
			Key: AttrDecisionSource,
			Description: "Only set when access was denied by a ResponseAction of the risk engine " +
				"and not by a Policy.",
			Values: []string{DecisionSourceRiskResponse},
		},
		&AttributeDefinition{
			Key: AttrAccessStage,
			Description: "What the decision was made for: an HTTP request or a DNS query, a connection, " +
				"or a command inside of a connection.",
			Values: []string{AccessStageRequest, AccessStageConnection, AccessStageCommand},
		},
		&AttributeDefinition{
			Key:         AttrEvaluationStage,
			Description: "What could not be evaluated.",
			Values: []string{EvaluationStageRule, EvaluationStageEnforcementRule,
				EvaluationStagePolicyTrigger, EvaluationStageDynamicConfig},
		},

		&AttributeDefinition{
			Key:         AttrPluginType,
			Description: "The type of the Plugin.",
			Values: []string{"EXT_PROC", "LUA", "DIRECT", "RATE_LIMIT", "CACHE", "JSON_SCHEMA", "PATH",
				"GUARDRAIL", "PROMPT", "TOOLS", "MODEL", "REASONING", "TOKEN_RATE_LIMIT",
				"SEMANTIC_CACHE", "SEMANTIC_ROUTER", valueOther},
		},
		&AttributeDefinition{
			Key:         AttrPluginLeg,
			Description: "Whether the Plugin processed the request or the response.",
			Values:      []string{PluginLegRequest, PluginLegResponse},
		},
		&AttributeDefinition{
			Key: AttrPluginResult,
			Description: "What the Plugin did. ERROR_ALLOWED and ERROR_DENIED mean that the Plugin itself failed, " +
				"and whether the request was let through.",
			Values: []string{PluginResultPassed, PluginResultModified, PluginResultResponded,
				PluginResultDenied, PluginResultErrorAllowed, PluginResultErrorDenied},
		},

		&AttributeDefinition{
			Key:         AttrKubernetesVerb,
			Description: "The verb of the Kubernetes API request.",
			Examples:    []string{"get", "list", "delete"},
		},
		&AttributeDefinition{
			Key:         AttrKubernetesResource,
			Description: "The built-in Kubernetes resource. All others are reported as OTHER.",
			Examples:    []string{"pods", "secrets", valueOther},
		},
		&AttributeDefinition{
			Key:         AttrKubernetesSubresource,
			Description: "The built-in Kubernetes subresource. All others are reported as OTHER.",
			Examples:    []string{"exec", "portforward", valueOther},
		},

		&AttributeDefinition{
			Key:         AttrMCPMethod,
			Description: "The MCP method. Unknown methods are reported as OTHER.",
			Examples:    []string{"tools/call", "tools/list", valueOther},
		},
		&AttributeDefinition{
			Key: AttrMCPTool,
			Description: "The name of the called tool. " +
				"New names are reported as OTHER after a limit, so that clients cannot create any number of series.",
			Examples: []string{"search_issues", valueOther},
		},
		&AttributeDefinition{
			Key:         AttrMCPError,
			Description: "Where the operation failed.",
			Values:      []string{MCPErrorNone, MCPErrorProtocol, MCPErrorTool, MCPErrorHTTP, MCPErrorUnknown},
		},

		&AttributeDefinition{
			Key:         AttrLLMProtocol,
			Description: "The API protocol of the request.",
			Values: append(EnumValues(corev1.Service_Spec_Config_LLM_PROTOCOL_UNSET),
				corev1.Service_Spec_Config_LLM_PROTOCOL_UNSET.String()),
		},
		&AttributeDefinition{
			Key:         AttrLLMOperation,
			Description: "The operation of the request.",
			Values: append(EnumValues(corev1.Service_Spec_Config_LLM_OPERATION_UNSET),
				corev1.Service_Spec_Config_LLM_OPERATION_UNSET.String()),
		},
		&AttributeDefinition{
			Key: AttrLLMModel,
			Description: "The name of the model. " +
				"New names are reported as OTHER after a limit, so that clients cannot create any number of series.",
			Examples: []string{"gpt-5", "claude-sonnet-5", valueOther},
		},
		&AttributeDefinition{
			Key:         AttrLLMFinishReason,
			Description: "The finish reason as the provider sent it.",
			Examples:    []string{"stop", "tool_use", "max_tokens", valueUnset},
		},

		&AttributeDefinition{
			Key:         AttrSSHChannelType,
			Description: "The type of the SSH channel.",
			Values:      []string{"session", "direct-tcpip", valueOther},
		},
		&AttributeDefinition{
			Key:         AttrSSHRequestType,
			Description: "The type of the request inside of an SSH session.",
			Values: []string{"pty-req", "shell", "exec", "window-change", "signal", "env",
				"subsystem", valueOther},
		},

		&AttributeDefinition{
			Key:         AttrDBCommand,
			Description: "The type of the command in the protocol of the database.",
			Examples:    []string{"QUERY", "PARSE", "EXECUTE", "PREPARE_STATEMENT"},
		},

		&AttributeDefinition{
			Key:         AttrDNSQuestionType,
			Description: "The requested DNS record type.",
			Values:      []string{"A", "AAAA", "CNAME", "MX", "TXT", valueOther, valueUnset},
		},
		&AttributeDefinition{
			Key:         AttrDNSResponseCode,
			Description: "The DNS response code. It is UNSET when nothing was answered.",
			Values: []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "NOTAUTH",
				valueOther, valueUnset},
		},
		&AttributeDefinition{
			Key: AttrResolverSource,
			Description: "Who answered: the Services of the Cluster, " +
				"a cached answer of another DNS server, or another DNS server.",
			Values: []string{ResolverSourceCluster, ResolverSourceCache, ResolverSourceUpstream},
		},

		&AttributeDefinition{
			Key:         AttrIngressXDSType,
			Description: "The type of the Envoy resources.",
			Values:      []string{"Cluster", "Listener", "RouteConfiguration", "Secret"},
		},
		&AttributeDefinition{
			Key:         AttrCertificateName,
			Description: "The name of the Secret of the certificate.",
			Examples:    []string{"crt-ns-default"},
		},

		&AttributeDefinition{
			Key:         AttrSweepType,
			Description: "What the sweep cleans up.",
			Values:      []string{SweepTypeExpiredSession, SweepTypeExpiredCredential, SweepTypeStaleConnection},
		},
		&AttributeDefinition{
			Key:         AttrSessionType,
			Description: "The type of the Session.",
			Values:      EnumValues(corev1.Session_Status_TYPE_UNKNOWN),
		},
		&AttributeDefinition{
			Key:         AttrSessionState,
			Description: "The state of the Session.",
			Values:      EnumValues(corev1.Session_Spec_STATE_UNKNOWN),
		},
		&AttributeDefinition{
			Key:         AttrDeviceState,
			Description: "The state of the Device.",
			Values:      EnumValues(corev1.Device_Spec_STATE_UNKNOWN),
		},
		&AttributeDefinition{
			Key:         AttrSigningKeyType,
			Description: "What the key signs.",
			Values:      []string{SigningKeyTypeAccessToken, SigningKeyTypeIdentityAssertion},
		},

		&AttributeDefinition{
			Key:         AttrAuthenticationType,
			Description: "The way of the authentication.",
			Values:      EnumValues(corev1.Session_Status_Authentication_Info_TYPE_UNSET),
		},
		&AttributeDefinition{
			Key: AttrAuthenticationMethod,
			Description: "The type of the Credential, the IdentityProvider or the Authenticator. " +
				"It is left out while it is not known.",
			Values: slices.Concat(
				EnumValues(corev1.Credential_Spec_TYPE_UNKNOWN),
				EnumValues(corev1.IdentityProvider_Status_TYPE_UNKNOWN),
				[]string{corev1.Session_Status_Authentication_Info_Authenticator_PASSKEY.String()},
				EnumValues(corev1.Authenticator_Status_TYPE_UNKNOWN)),
		},
		&AttributeDefinition{
			Key:         AttrAuthenticationProviderType,
			Description: "The type of the IdentityProvider.",
			Values:      EnumValues(corev1.IdentityProvider_Status_TYPE_UNKNOWN),
		},
		&AttributeDefinition{
			Key:         AttrAuthenticationRegistrationType,
			Description: "What was registered: a Device or the type of the Authenticator.",
			Values: append([]string{AuthenticationRegistrationTypeDevice},
				EnumValues(corev1.Authenticator_Status_TYPE_UNKNOWN)...),
		},

		&AttributeDefinition{
			Key:         AttrTunnelPeerState,
			Description: "Whether the tunnel of the client to this Gateway works.",
			Values:      []string{TunnelPeerStateActive, TunnelPeerStateInactive},
		},

		&AttributeDefinition{
			Key:         AttrCPUMode,
			Description: "The mode of the CPU.",
			Values:      []string{"user", "system"},
		},
		&AttributeDefinition{
			Key:         AttrGoMemoryType,
			Description: "The type of the memory.",
			Values:      []string{"stack", "other"},
		},
		&AttributeDefinition{
			Key:         AttrErrorType,
			Description: "Why it failed: a status code or the type of the error. It is only set after a failure.",
			Examples:    []string{"500", "UNAVAILABLE", "timeout"},
		},
		&AttributeDefinition{
			Key:         AttrDBSystemName,
			Description: "The database system.",
			Values:      []string{"postgresql", "redis"},
		},
		&AttributeDefinition{
			Key:         AttrDBOperationName,
			Description: "The name of the operation or command.",
			Examples:    []string{"SELECT", "INSERT", "publish"},
		},
		&AttributeDefinition{
			Key:         AttrDBResponseStatusCode,
			Description: "The error code of the database. It is only set when the database sent one.",
			Examples:    []string{"40001", "READONLY"},
		},
		&AttributeDefinition{
			Key:         AttrRPCSystemName,
			Description: "The RPC system.",
			Values:      []string{"grpc"},
		},
		&AttributeDefinition{
			Key:         AttrRPCMethod,
			Description: "The full name of the gRPC method.",
			Examples:    []string{"octelium.api.main.core.v1.MainService/ListService"},
		},
		&AttributeDefinition{
			Key:         AttrRPCStatusCode,
			Description: "The gRPC status code.",
			Values:      append([]string{code.Code_OK.String()}, EnumValues(code.Code_OK)...),
		},
		&AttributeDefinition{
			Key:         AttrHTTPRequestMethod,
			Description: "The HTTP request method. Unknown methods are reported as _OTHER.",
			Examples:    []string{"GET", "POST", "_OTHER"},
		},
		&AttributeDefinition{
			Key:         AttrHTTPResponseStatusCode,
			Description: "The HTTP response status code.",
			Examples:    []string{"200", "403"},
		},
		&AttributeDefinition{
			Key:         AttrURLScheme,
			Description: "The scheme of the request.",
			Values:      []string{"http", "https"},
		},
		&AttributeDefinition{
			Key:         AttrNetworkIODirection,
			Description: "The direction.",
			Values:      []string{NetworkIODirectionReceive, NetworkIODirectionTransmit},
		},
	)
}
