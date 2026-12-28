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
	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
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
