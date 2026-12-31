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

var ResolverQueries = NewCounter(&Opts{
	Name: "octelium.resolver.queries",
	Unit: "{query}",
	Description: "Number of queries to the private DNS server by their answer. " +
		"There is no source when a query is refused because it is invalid.",
	Components: []string{componentDNSServer},
	Attributes: []attribute.Key{AttrResolverSource, AttrDNSResponseCode},
})

const (
	ResolverSourceCluster  = "CLUSTER"
	ResolverSourceCache    = "CACHE"
	ResolverSourceUpstream = "UPSTREAM"
)

var ResolverUpstreamDuration = NewHistogram(&Opts{
	Name: "octelium.resolver.upstream.duration",
	Unit: "s",
	Description: "Time until a query was answered by the DNS servers of its zone, " +
		"including the attempts that failed.",
	Components: []string{componentDNSServer},
	Attributes: []attribute.Key{AttrOutcome},
	Values: Values{
		AttrOutcome: {OutcomeSuccess, OutcomeFailure},
	},
})

var ResolverUpstreamFailures = NewCounter(&Opts{
	Name: "octelium.resolver.upstream.failures",
	Unit: "{failure}",
	Description: "Number of failed attempts to get an answer from a DNS server of a zone. " +
		"The next server of the zone is tried after a failure.",
	Components: []string{componentDNSServer},
	Attributes: []attribute.Key{AttrReason},
	Values: Values{
		AttrReason: {ResolverUpstreamFailureReasonTimeout, ResolverUpstreamFailureReasonTLS,
			ResolverUpstreamFailureReasonConnection, ResolverUpstreamFailureReasonServFail,
			ResolverUpstreamFailureReasonTruncated, ResolverUpstreamFailureReasonOther},
	},
})

const (
	ResolverUpstreamFailureReasonTimeout    = "TIMEOUT"
	ResolverUpstreamFailureReasonTLS        = "TLS"
	ResolverUpstreamFailureReasonConnection = "CONNECTION"
	ResolverUpstreamFailureReasonServFail   = "SERVFAIL"
	ResolverUpstreamFailureReasonTruncated  = "TRUNCATED"
	ResolverUpstreamFailureReasonOther      = "OTHER"
)

func GetDNSResponseCode(rcode int) string {
	switch rcode {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	case 9:
		return "NOTAUTH"
	default:
		return valueOther
	}
}
