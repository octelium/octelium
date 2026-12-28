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

package quicv0

import (
	"context"
	"net"
	"os"
	"sync/atomic"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/jwkctl"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/pkg/errors"
	"github.com/quic-go/quic-go"
	"go.opentelemetry.io/otel/attribute"
)

var tunnelTypeAttr = metrics.AttrTunnelType.String(corev1.Session_Status_Connection_QUICV0.String())

type dropReason int

const (
	dropReasonNone dropReason = iota
	dropReasonInvalidSource
	dropReasonInvalidDestination
	dropReasonMalformed
	dropReasonNoRoute
	dropReasonQueueFull
	dropReasonTooLarge
	dropReasonSend
)

var dropReasons = map[dropReason]string{
	dropReasonInvalidSource:      metrics.TunnelPacketDropReasonInvalidSource,
	dropReasonInvalidDestination: metrics.TunnelPacketDropReasonInvalidDestination,
	dropReasonMalformed:          metrics.TunnelPacketDropReasonMalformed,
	dropReasonNoRoute:            metrics.TunnelPacketDropReasonNoRoute,
	dropReasonQueueFull:          metrics.TunnelPacketDropReasonQueueFull,
	dropReasonTooLarge:           metrics.TunnelPacketDropReasonTooLarge,
	dropReasonSend:               metrics.TunnelPacketDropReasonSend,
}

type packetStats struct {
	received directionStats
	sent     directionStats
}

type directionStats struct {
	bytes   atomic.Int64
	packets atomic.Int64
	drops   [dropReasonSend + 1]atomic.Int64
}

func (s *directionStats) add(size int) {
	s.bytes.Add(int64(size))
	s.packets.Add(1)
}

func (s *directionStats) addDrop(reason dropReason) {
	s.drops[reason].Add(1)
}

func getSendDropReason(err error) dropReason {
	var tooLargeErr *quic.DatagramTooLargeError
	if errors.As(err, &tooLargeErr) {
		return dropReasonTooLarge
	}

	return dropReasonSend
}

func (c *QUICController) observeMetrics() {
	directions := []struct {
		attr  attribute.KeyValue
		stats *directionStats
	}{
		{
			attr:  metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionReceive),
			stats: &c.stats.received,
		},
		{
			attr:  metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionTransmit),
			stats: &c.stats.sent,
		},
	}

	metrics.TunnelRunning.Observe(func(observe metrics.ObserveFn[int64]) {
		var ret int64
		if c.isRunning.Load() {
			ret = 1
		}

		observe(ret, tunnelTypeAttr)
	})

	metrics.TunnelPeerCount.Observe(func(observe metrics.ObserveFn[int64]) {
		c.dctxMap.RLock()
		defer c.dctxMap.RUnlock()

		observe(int64(len(c.dctxMap.dctxMap)), tunnelTypeAttr,
			metrics.AttrTunnelPeerState.String(metrics.TunnelPeerStateActive))
	})

	metrics.TunnelIO.Observe(func(observe metrics.ObserveFn[int64]) {
		for _, direction := range directions {
			observe(direction.stats.bytes.Load(), tunnelTypeAttr, direction.attr)
		}
	})

	metrics.TunnelPackets.Observe(func(observe metrics.ObserveFn[int64]) {
		for _, direction := range directions {
			observe(direction.stats.packets.Load(), tunnelTypeAttr, direction.attr)
		}
	})

	metrics.TunnelPacketDrops.Observe(func(observe metrics.ObserveFn[int64]) {
		for _, direction := range directions {
			for reason, name := range dropReasons {
				if val := direction.stats.drops[reason].Load(); val > 0 {
					observe(val, tunnelTypeAttr, direction.attr, metrics.AttrReason.String(name))
				}
			}
		}
	})
}

type setupError struct {
	reason string
	err    error
}

func newSetupError(reason string, err error) error {
	return &setupError{
		reason: reason,
		err:    err,
	}
}

func (e *setupError) Error() string {
	return e.err.Error()
}

func (e *setupError) Unwrap() error {
	return e.err
}

func recordSetup(ctx context.Context, err error) {
	outcome, reason := getSetupResult(ctx, err)

	attrs := append(make([]attribute.KeyValue, 0, 3),
		tunnelTypeAttr, metrics.AttrOutcome.String(outcome))
	if reason != "" {
		attrs = append(attrs, metrics.AttrReason.String(reason))
	}

	metrics.TunnelSetups.Add(ctx, 1, attrs...)
}

func getSetupResult(ctx context.Context, err error) (string, string) {
	var setupErr *setupError

	switch {
	case err == nil:
		return metrics.OutcomeSuccess, ""
	case ctx.Err() != nil, errors.Is(err, net.ErrClosed):
		return metrics.OutcomeCancelled, ""
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return metrics.OutcomeRejected, metrics.TunnelSetupReasonTimeout
	case !errors.As(err, &setupErr):
		return metrics.OutcomeRejected, metrics.TunnelSetupReasonInvalidRequest
	}

	switch setupErr.reason {
	case metrics.TunnelSetupReasonInternal, metrics.TunnelSetupReasonCertificateMissing:
		return metrics.OutcomeFailure, setupErr.reason
	default:
		return metrics.OutcomeRejected, setupErr.reason
	}
}

func getAccessTokenReason(err error) string {
	if errors.Is(err, jwkctl.ErrTokenExpired) {
		return metrics.TunnelSetupReasonAccessTokenExpired
	}

	return metrics.TunnelSetupReasonAccessTokenInvalid
}

func getSessionLookupReason(err error) string {
	if grpcerr.IsNotFound(err) {
		return metrics.TunnelSetupReasonSessionNotFound
	}

	return metrics.TunnelSetupReasonInternal
}

func getInvalidSessionReason(sess *corev1.Session) string {
	switch {
	case sess.Spec.State != corev1.Session_Spec_ACTIVE:
		return metrics.TunnelSetupReasonSessionNotActive
	case ucorev1.ToSession(sess).IsExpired():
		return metrics.TunnelSetupReasonSessionExpired
	default:
		return metrics.TunnelSetupReasonAccessTokenExpired
	}
}

func recordRestoreFirewall(ctx context.Context, outcome string) {
	metrics.TunnelOperations.Add(ctx, 1, tunnelTypeAttr,
		metrics.AttrOperation.String(metrics.TunnelOperationRestoreFirewall),
		metrics.AttrOutcome.String(outcome))
}
