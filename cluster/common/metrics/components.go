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
	"github.com/octelium/octelium/cluster/common/components"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	componentAPIServer  = components.ComponentNamespaceOctelium + "/" + components.APIServer
	componentAuthServer = components.ComponentNamespaceOctelium + "/" + components.AuthServer
	componentDNSServer  = components.ComponentNamespaceOctelium + "/" + components.DNSServer
	componentGWAgent    = components.ComponentNamespaceOctelium + "/" + components.GWAgent
	componentIngress    = components.ComponentNamespaceOctelium + "/" + components.Ingress
	componentNocturne   = components.ComponentNamespaceOctelium + "/" + components.Nocturne
	componentOctovigil  = components.ComponentNamespaceOctelium + "/" + components.Octovigil
	componentRscServer  = components.ComponentNamespaceOctelium + "/" + components.RscServer
	componentVigil      = components.ComponentNamespaceOctelium + "/" + components.Vigil
)

func EnumValues(enum protoreflect.Enum) []string {
	values := enum.Descriptor().Values()

	ret := make([]string, 0, values.Len())
	for i := range values.Len() {
		if value := values.Get(i); value.Number() != 0 {
			ret = append(ret, string(value.Name()))
		}
	}

	return ret
}
