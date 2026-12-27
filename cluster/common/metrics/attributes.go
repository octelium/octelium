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

import "go.opentelemetry.io/otel/attribute"

const (
	AttrOutcome            = attribute.Key("octelium.outcome")
	AttrReason             = attribute.Key("octelium.reason")
	AttrResourceAPIVersion = attribute.Key("octelium.resource.api_version")
	AttrResourceKind       = attribute.Key("octelium.resource.kind")
	AttrUserType           = attribute.Key("octelium.user.type")
	AttrTunnelType         = attribute.Key("octelium.tunnel.type")
	AttrLogType            = attribute.Key("octelium.log.type")

	AttrServiceName   = attribute.Key("octelium.service.name")
	AttrServiceMode   = attribute.Key("octelium.service.mode")
	AttrServiceConfig = attribute.Key("octelium.service.config")
	AttrNamespaceName = attribute.Key("octelium.namespace.name")
	AttrDecision      = attribute.Key("octelium.decision")
	AttrAccessStage   = attribute.Key("octelium.access.stage")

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

	AttrCPUMode       = attribute.Key("cpu.mode")
	AttrGoMemoryType  = attribute.Key("go.memory.type")
	AttrErrorType     = attribute.Key("error.type")
	AttrRPCSystemName = attribute.Key("rpc.system.name")
	AttrRPCMethod     = attribute.Key("rpc.method")
	AttrRPCStatusCode = attribute.Key("rpc.status_code")

	AttrHTTPRequestMethod      = attribute.Key("http.request.method")
	AttrHTTPResponseStatusCode = attribute.Key("http.response.status_code")
	AttrURLScheme              = attribute.Key("url.scheme")
	AttrNetworkIODirection     = attribute.Key("network.io.direction")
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
