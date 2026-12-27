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

var ConnectionActive = NewObservableUpDownCounter[int64](&Opts{
	Name:        "octelium.connection.active",
	Unit:        "{connection}",
	Description: "Number of currently connected clients.",
	Attributes:  []attribute.Key{AttrTunnelType, AttrUserType},
})

var ConnectionSetups = NewCounter(&Opts{
	Name:        "octelium.connection.setups",
	Unit:        "{setup}",
	Description: "Number of client connection setups by their result.",
	Attributes:  []attribute.Key{AttrTunnelType, AttrOutcome, AttrReason},
})

var ConnectionSetupDuration = NewHistogram(&Opts{
	Name:        "octelium.connection.setup.duration",
	Unit:        "s",
	Description: "Time from the connection request of a client until its initial state is sent.",
	Attributes:  []attribute.Key{AttrOutcome},
})

const (
	ConnectionSetupReasonInvalidRequest = "INVALID_REQUEST"
	ConnectionSetupReasonReplaced       = "REPLACED"
	ConnectionSetupReasonQueueTimeout   = "QUEUE_TIMEOUT"
	ConnectionSetupReasonSend           = "SEND"
	ConnectionSetupReasonInternal       = "INTERNAL"
)

var ConnectionClosures = NewCounter(&Opts{
	Name:        "octelium.connection.closures",
	Unit:        "{connection}",
	Description: "Number of client connections that ended by reason.",
	Attributes:  []attribute.Key{AttrReason},
})

const (
	ConnectionClosureReasonClient       = "CLIENT"
	ConnectionClosureReasonDisplaced    = "DISPLACED"
	ConnectionClosureReasonDisconnected = "DISCONNECTED"
	ConnectionClosureReasonUnresponsive = "UNRESPONSIVE"
	ConnectionClosureReasonShutdown     = "SHUTDOWN"
)

var ConnectionCleanupFailures = NewCounter(&Opts{
	Name:        "octelium.connection.cleanup.failures",
	Unit:        "{failure}",
	Description: "Number of ended client connections whose Session could not be set as disconnected.",
})
