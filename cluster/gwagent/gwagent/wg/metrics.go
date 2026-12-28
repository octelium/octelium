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

package wg

import (
	"context"
	"net"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/pkg/errors"
	"github.com/vishvananda/netlink"
	"go.opentelemetry.io/otel/attribute"
	"go.uber.org/zap"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const peerActiveTimeout = 3 * time.Minute

var (
	tunnelTypeAttr = metrics.AttrTunnelType.String(corev1.Session_Status_Connection_WIREGUARD.String())
	receiveAttr    = metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionReceive)
	transmitAttr   = metrics.AttrNetworkIODirection.String(metrics.NetworkIODirectionTransmit)
)

func (wg *Wg) observeMetrics() {
	metrics.TunnelRunning.Observe(func(observe metrics.ObserveFn[int64]) {
		l, err := netlink.LinkByName(devName)
		if err != nil && !errors.As(err, &netlink.LinkNotFoundError{}) {
			zap.L().Debug("Could not get the wg dev", zap.Error(err))
			return
		}

		var ret int64
		if err == nil && l.Attrs().Flags&net.FlagUp != 0 {
			ret = 1
		}

		observe(ret, tunnelTypeAttr)
	})

	metrics.TunnelPeerCount.Observe(func(observe metrics.ObserveFn[int64]) {
		dev, err := wg.client.Device(devName)
		if err != nil {
			zap.L().Debug("Could not get the wg dev", zap.Error(err))
			return
		}

		active := countActivePeers(dev.Peers, time.Now())
		observe(active, tunnelTypeAttr, metrics.AttrTunnelPeerState.String(metrics.TunnelPeerStateActive))
		observe(int64(len(dev.Peers))-active, tunnelTypeAttr,
			metrics.AttrTunnelPeerState.String(metrics.TunnelPeerStateInactive))
	})

	metrics.TunnelIO.Observe(func(observe metrics.ObserveFn[int64]) {
		if stats := getDevStatistics(); stats != nil {
			observe(int64(stats.RxBytes), tunnelTypeAttr, receiveAttr)
			observe(int64(stats.TxBytes), tunnelTypeAttr, transmitAttr)
		}
	})

	metrics.TunnelPackets.Observe(func(observe metrics.ObserveFn[int64]) {
		if stats := getDevStatistics(); stats != nil {
			observe(int64(stats.RxPackets), tunnelTypeAttr, receiveAttr)
			observe(int64(stats.TxPackets), tunnelTypeAttr, transmitAttr)
		}
	})

	metrics.TunnelPacketDrops.Observe(func(observe metrics.ObserveFn[int64]) {
		observeDrops := func(val uint64, directionAttr attribute.KeyValue, reason string) {
			observe(int64(val), tunnelTypeAttr, directionAttr, metrics.AttrReason.String(reason))
		}

		if stats := getDevStatistics(); stats != nil {
			observeDrops(stats.RxFrameErrors, receiveAttr, metrics.TunnelPacketDropReasonInvalidSource)
			observeDrops(stats.RxLengthErrors, receiveAttr, metrics.TunnelPacketDropReasonMalformed)
			observeDrops(stats.TxErrors, transmitAttr, metrics.TunnelPacketDropReasonNoRoute)
			observeDrops(stats.TxDropped, transmitAttr, metrics.TunnelPacketDropReasonQueueFull)
		}

		if wg.fwDrops.isSet.Load() {
			observeDrops(wg.fwDrops.total.Load(), receiveAttr, metrics.TunnelPacketDropReasonInvalidDestination)
		}
	})

	metrics.TunnelKeyAge.Observe(func(observe metrics.ObserveFn[float64]) {
		if keyRotatedAt := wg.keyRotatedAt.Load(); keyRotatedAt != nil {
			observe(time.Since(*keyRotatedAt).Seconds())
		}
	})
}

func getDevStatistics() *netlink.LinkStatistics {
	l, err := netlink.LinkByName(devName)
	if err != nil {
		zap.L().Debug("Could not get the wg dev statistics", zap.Error(err))
		return nil
	}

	return l.Attrs().Statistics
}

func countActivePeers(peers []wgtypes.Peer, now time.Time) int64 {
	var ret int64
	for _, peer := range peers {
		if now.Sub(peer.LastHandshakeTime) < peerActiveTimeout {
			ret++
		}
	}

	return ret
}

func recordOperation(ctx context.Context, operation string, err error) {
	metrics.TunnelOperations.Add(ctx, 1, tunnelTypeAttr,
		metrics.AttrOperation.String(operation),
		metrics.AttrOutcome.String(getOperationOutcome(ctx, err)))
}

func getOperationOutcome(ctx context.Context, err error) string {
	switch {
	case err == nil:
		return metrics.OutcomeSuccess
	case ctx.Err() != nil:
		return metrics.OutcomeCancelled
	default:
		return metrics.OutcomeFailure
	}
}

func (t opType) getOperation() string {
	switch t {
	case opTypeAdd:
		return metrics.TunnelOperationAdd
	case opTypeUpdate:
		return metrics.TunnelOperationUpdate
	default:
		return metrics.TunnelOperationRemove
	}
}
