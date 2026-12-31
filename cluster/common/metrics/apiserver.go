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

var ClientConnectionActive = NewObservableUpDownCounter[int64](&Opts{
	Name:        "octelium.client.connection.active",
	Unit:        "{connection}",
	Description: "Number of currently connected clients.",
	Components:  []string{componentAPIServer},
	Attributes:  []attribute.Key{AttrTunnelType, AttrUserType},
})

var ClientConnectionSetups = NewCounter(&Opts{
	Name:        "octelium.client.connection.setups",
	Unit:        "{setup}",
	Description: "Number of client connection setups by their result.",
	Components:  []string{componentAPIServer},
	Attributes:  []attribute.Key{AttrTunnelType, AttrOutcome, AttrReason},
	Values: Values{
		AttrReason: {ClientConnectionSetupReasonInvalidRequest, ClientConnectionSetupReasonReplaced,
			ClientConnectionSetupReasonQueueTimeout, ClientConnectionSetupReasonSend,
			ClientConnectionSetupReasonInternal},
	},
})

var ClientConnectionSetupDuration = NewHistogram(&Opts{
	Name:        "octelium.client.connection.setup.duration",
	Unit:        "s",
	Description: "Time from the connection request of a client until its initial state is sent.",
	Components:  []string{componentAPIServer},
	Attributes:  []attribute.Key{AttrOutcome},
})

const (
	ClientConnectionSetupReasonInvalidRequest = "INVALID_REQUEST"
	ClientConnectionSetupReasonReplaced       = "REPLACED"
	ClientConnectionSetupReasonQueueTimeout   = "QUEUE_TIMEOUT"
	ClientConnectionSetupReasonSend           = "SEND"
	ClientConnectionSetupReasonInternal       = "INTERNAL"
)

var ClientConnectionClosures = NewCounter(&Opts{
	Name: "octelium.client.connection.closures",
	Unit: "{connection}",
	Description: "Number of client connections that ended by reason. " +
		"The reason is CLIENT when the client disconnected or its network connection was lost.",
	Components: []string{componentAPIServer},
	Attributes: []attribute.Key{AttrReason},
	Values: Values{
		AttrReason: {ClientConnectionClosureReasonClient, ClientConnectionClosureReasonDisplaced,
			ClientConnectionClosureReasonDisconnected, ClientConnectionClosureReasonUnresponsive,
			ClientConnectionClosureReasonSend, ClientConnectionClosureReasonShutdown},
	},
})

const (
	ClientConnectionClosureReasonClient       = "CLIENT"
	ClientConnectionClosureReasonDisplaced    = "DISPLACED"
	ClientConnectionClosureReasonDisconnected = "DISCONNECTED"
	ClientConnectionClosureReasonUnresponsive = "UNRESPONSIVE"
	ClientConnectionClosureReasonSend         = "SEND"
	ClientConnectionClosureReasonShutdown     = "SHUTDOWN"
)

var ClientConnectionCleanupFailures = NewCounter(&Opts{
	Name:        "octelium.client.connection.cleanup.failures",
	Unit:        "{failure}",
	Description: "Number of ended client connections whose Session could not be set as disconnected.",
	Components:  []string{componentAPIServer},
})
