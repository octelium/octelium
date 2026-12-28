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
	"crypto/tls"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/pkg/errors"
	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/net/http2"
)

type upstreamError struct {
	error
	reason string
}

func (e *upstreamError) Unwrap() error {
	return e.error
}

func NewUpstreamError(err error, reason string) error {
	if err == nil {
		return nil
	}

	return &upstreamError{
		error:  err,
		reason: reason,
	}
}

func (m *ServiceMetrics) AddUpstreamResult(startedAt time.Time, err error) {
	m.AddUpstreamResultDuration(time.Since(startedAt), err)
}

func (m *ServiceMetrics) AddUpstreamResultDuration(duration time.Duration, err error) {
	outcome := metrics.OutcomeSuccess
	var reason string

	switch {
	case err == nil:
	case errors.Is(err, context.Canceled):
		outcome = metrics.OutcomeCancelled
	default:
		outcome = metrics.OutcomeFailure
		reason = GetUpstreamErrorReason(err)
	}

	outcomeAttr := metrics.AttrOutcome.String(outcome)
	attrs := []attribute.KeyValue{outcomeAttr}
	if reason != "" {
		attrs = append(attrs, metrics.AttrReason.String(reason))
	}

	m.Add(metrics.UpstreamOperations, 1, attrs...)
	m.Record(metrics.UpstreamOperationDuration, duration, outcomeAttr)
}

func GetUpstreamErrorReason(err error) string {
	var (
		upstreamErr *upstreamError
		netErr      net.Error
		recordErr   tls.RecordHeaderError
		certErr     *tls.CertificateVerificationError
		dnsErr      *net.DNSError
		opErr       *net.OpError
		streamErr   http2.StreamError
		goAwayErr   http2.GoAwayError
	)

	switch {
	case errors.As(err, &upstreamErr):
		return upstreamErr.reason
	case errors.Is(err, loadbalancer.ErrSessionNotConnected):
		return metrics.UpstreamReasonSessionNotConnected
	case errors.Is(err, loadbalancer.ErrNoUpstream), errors.Is(err, loadbalancer.ErrNoHealthyUpstream):
		return metrics.UpstreamReasonNoEndpoint
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return metrics.UpstreamReasonTimeout
	case errors.As(err, &recordErr), errors.As(err, &certErr), strings.Contains(err.Error(), "tls: "):
		return metrics.UpstreamReasonTLS
	case errors.As(err, &dnsErr), errors.As(err, &opErr) && opErr.Op == "dial",
		errors.Is(err, syscall.ECONNREFUSED):
		return metrics.UpstreamReasonDial
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE),
		errors.Is(err, net.ErrClosed),
		errors.As(err, &streamErr), errors.As(err, &goAwayErr):
		return metrics.UpstreamReasonReset
	default:
		return metrics.UpstreamReasonOther
	}
}
