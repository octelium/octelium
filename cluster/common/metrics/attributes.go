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

	AttrCPUMode       = attribute.Key("cpu.mode")
	AttrGoMemoryType  = attribute.Key("go.memory.type")
	AttrErrorType     = attribute.Key("error.type")
	AttrRPCSystemName = attribute.Key("rpc.system.name")
	AttrRPCMethod     = attribute.Key("rpc.method")
	AttrRPCStatusCode = attribute.Key("rpc.status_code")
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
