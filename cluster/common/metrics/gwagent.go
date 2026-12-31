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

var TunnelRunning = NewObservableGauge[int64](&Opts{
	Name: "octelium.tunnel.running",
	Unit: "1",
	Description: "Whether the Gateway can serve a tunnel type that is enabled in the Cluster. " +
		"It is 0 when its device or its listener could not be started or has stopped.",
	Components: []string{componentGWAgent},
	Attributes: []attribute.Key{AttrTunnelType},
})

var TunnelPeerCount = NewObservableGauge[int64](&Opts{
	Name: "octelium.tunnel.peer.count",
	Unit: "{peer}",
	Description: "Number of clients that this Gateway knows. " +
		"A client is active when its tunnel to this Gateway works.",
	Components: []string{componentGWAgent},
	Attributes: []attribute.Key{AttrTunnelType, AttrTunnelPeerState},
})

const (
	TunnelPeerStateActive   = "ACTIVE"
	TunnelPeerStateInactive = "INACTIVE"
)

var TunnelIO = NewObservableCounter[int64](&Opts{
	Name: "octelium.tunnel.io",
	Unit: "By",
	Description: "Bytes exchanged with the clients through their tunnels. " +
		"The direction transmit is towards the client.",
	Components: []string{componentGWAgent},
	Attributes: []attribute.Key{AttrTunnelType, AttrNetworkIODirection},
})

var TunnelPackets = NewObservableCounter[int64](&Opts{
	Name: "octelium.tunnel.packets",
	Unit: "{packet}",
	Description: "Packets exchanged with the clients through their tunnels. " +
		"The direction transmit is towards the client.",
	Components: []string{componentGWAgent},
	Attributes: []attribute.Key{AttrTunnelType, AttrNetworkIODirection},
})

var TunnelPacketDrops = NewObservableCounter[int64](&Opts{
	Name: "octelium.tunnel.packet.drops",
	Unit: "{packet}",
	Description: "Packets from and to the clients that the Gateway refused or could not deliver. " +
		"The direction transmit is towards the client. The reason is NO_ROUTE when no client has the address " +
		"or when the client has not connected to this Gateway yet.",
	Components: []string{componentGWAgent},
	Attributes: []attribute.Key{AttrTunnelType, AttrNetworkIODirection, AttrReason},
	Values: Values{
		AttrReason: {TunnelPacketDropReasonInvalidSource, TunnelPacketDropReasonInvalidDestination,
			TunnelPacketDropReasonMalformed, TunnelPacketDropReasonNoRoute,
			TunnelPacketDropReasonQueueFull, TunnelPacketDropReasonTooLarge, TunnelPacketDropReasonSend},
	},
})

const (
	TunnelPacketDropReasonInvalidSource      = "INVALID_SOURCE"
	TunnelPacketDropReasonInvalidDestination = "INVALID_DESTINATION"
	TunnelPacketDropReasonMalformed          = "MALFORMED"
	TunnelPacketDropReasonNoRoute            = "NO_ROUTE"
	TunnelPacketDropReasonQueueFull          = "QUEUE_FULL"
	TunnelPacketDropReasonTooLarge           = "TOO_LARGE"
	TunnelPacketDropReasonSend               = "SEND"
)

var TunnelSetups = NewCounter(&Opts{
	Name:        "octelium.tunnel.setups",
	Unit:        "{setup}",
	Description: "Number of times a client tried to open a tunnel to this Gateway by the result.",
	Components:  []string{componentGWAgent},
	Attributes:  []attribute.Key{AttrTunnelType, AttrOutcome, AttrReason},
	Values: Values{
		AttrReason: {TunnelSetupReasonInvalidRequest, TunnelSetupReasonTimeout,
			TunnelSetupReasonAccessTokenInvalid, TunnelSetupReasonAccessTokenExpired,
			TunnelSetupReasonAccessTokenReplaced, TunnelSetupReasonSessionNotFound,
			TunnelSetupReasonSessionNotActive, TunnelSetupReasonSessionExpired,
			TunnelSetupReasonSessionLocked, TunnelSetupReasonSessionNotConnected,
			TunnelSetupReasonAlreadyConnected, TunnelSetupReasonCertificateMissing,
			TunnelSetupReasonInternal},
	},
})

const (
	TunnelSetupReasonInvalidRequest      = "INVALID_REQUEST"
	TunnelSetupReasonTimeout             = "TIMEOUT"
	TunnelSetupReasonAccessTokenInvalid  = "ACCESS_TOKEN_INVALID"
	TunnelSetupReasonAccessTokenExpired  = "ACCESS_TOKEN_EXPIRED"
	TunnelSetupReasonAccessTokenReplaced = "ACCESS_TOKEN_REPLACED"
	TunnelSetupReasonSessionNotFound     = "SESSION_NOT_FOUND"
	TunnelSetupReasonSessionNotActive    = "SESSION_NOT_ACTIVE"
	TunnelSetupReasonSessionExpired      = "SESSION_EXPIRED"
	TunnelSetupReasonSessionLocked       = "SESSION_LOCKED"
	TunnelSetupReasonSessionNotConnected = "SESSION_NOT_CONNECTED"
	TunnelSetupReasonAlreadyConnected    = "ALREADY_CONNECTED"
	TunnelSetupReasonCertificateMissing  = "CERTIFICATE_MISSING"
	TunnelSetupReasonInternal            = "INTERNAL"
)

var TunnelOperations = NewCounter(&Opts{
	Name: "octelium.tunnel.operations",
	Unit: "{operation}",
	Description: "Number of changes to the clients, the key and the firewall rules of a tunnel device " +
		"by the result. A check of the firewall rules is only counted when it fails.",
	Components: []string{componentGWAgent},
	Attributes: []attribute.Key{AttrTunnelType, AttrOperation, AttrOutcome},
	Values: Values{
		AttrOperation: {TunnelOperationAdd, TunnelOperationUpdate, TunnelOperationRemove,
			TunnelOperationRotateKey, TunnelOperationCheckFirewall, TunnelOperationRestoreFirewall},
		AttrOutcome: {OutcomeSuccess, OutcomeFailure, OutcomeCancelled},
	},
})

const (
	TunnelOperationAdd             = "ADD"
	TunnelOperationUpdate          = "UPDATE"
	TunnelOperationRemove          = "REMOVE"
	TunnelOperationRotateKey       = "ROTATE_KEY"
	TunnelOperationCheckFirewall   = "CHECK_FIREWALL"
	TunnelOperationRestoreFirewall = "RESTORE_FIREWALL"
)

var TunnelKeyAge = NewObservableGauge[float64](&Opts{
	Name: "octelium.tunnel.key.age",
	Unit: "s",
	Description: "Time since the WireGuard key of this Gateway was last changed. " +
		"It is changed every 12 hours unless the ClusterConfig sets another duration.",
	Components: []string{componentGWAgent},
})
