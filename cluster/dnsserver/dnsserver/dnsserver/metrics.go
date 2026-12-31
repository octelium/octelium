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

package dnsserver

import (
	"context"
	"io"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/pkg/errors"
	"go.opentelemetry.io/otel/attribute"
)

var (
	errTruncated     = errors.New("Truncated DNS upstream response")
	errServerFailure = errors.New("DNS upstream server failure")
)

func addQuery(source string, rcode int) {
	attrs := []attribute.KeyValue{
		metrics.AttrDNSResponseCode.String(metrics.GetDNSResponseCode(rcode)),
	}
	if source != "" {
		attrs = append(attrs, metrics.AttrResolverSource.String(source))
	}

	metrics.ResolverQueries.Add(context.Background(), 1, attrs...)
}

func addUpstreamQuery(startedAt time.Time, resp *dns.Msg, err error) {
	rcode := dns.RcodeServerFailure
	if err == nil {
		rcode = resp.Rcode
	}

	outcome := metrics.OutcomeSuccess
	if rcode == dns.RcodeServerFailure {
		outcome = metrics.OutcomeFailure
	}

	addQuery(metrics.ResolverSourceUpstream, rcode)
	metrics.ResolverUpstreamDuration.RecordSince(context.Background(), startedAt,
		metrics.AttrOutcome.String(outcome))
}

func addUpstreamFailure(err error) {
	metrics.ResolverUpstreamFailures.Add(context.Background(), 1,
		metrics.AttrReason.String(getUpstreamFailureReason(err)))
}

func getUpstreamFailureReason(err error) string {
	var netErr net.Error
	var opErr *net.OpError

	switch {
	case errors.Is(err, errTruncated):
		return metrics.ResolverUpstreamFailureReasonTruncated
	case errors.Is(err, errServerFailure):
		return metrics.ResolverUpstreamFailureReasonServFail
	case errors.Is(err, context.DeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return metrics.ResolverUpstreamFailureReasonTimeout
	case strings.Contains(err.Error(), "tls: "):
		return metrics.ResolverUpstreamFailureReasonTLS
	case errors.As(err, &opErr), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return metrics.ResolverUpstreamFailureReasonConnection
	default:
		return metrics.ResolverUpstreamFailureReasonOther
	}
}
