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

var ResourceOperations = NewCounter(&Opts{
	Name:        "octelium.resource.operations",
	Unit:        "{operation}",
	Description: "Number of operations on the resources of the Cluster by their result.",
	Attributes:  []attribute.Key{AttrResourceAPIVersion, AttrResourceKind, AttrOperation, AttrOutcome},
})

var ResourceOperationDuration = NewHistogram(&Opts{
	Name:        "octelium.resource.operation.duration",
	Unit:        "s",
	Description: "Time to serve an operation on the resources of the Cluster.",
	Attributes:  []attribute.Key{AttrOperation},
})

var StorageConnectionActive = NewObservableUpDownCounter[int64](&Opts{
	Name: "octelium.storage.connection.active",
	Unit: "{connection}",
	Description: "Number of Postgres connections in use. " +
		"It is above the limit when connections are held for too long.",
})

var StorageConnectionLimit = NewObservableUpDownCounter[int64](&Opts{
	Name: "octelium.storage.connection.limit",
	Unit: "{connection}",
	Description: "Number of Postgres connections that can be used at the same time. " +
		"Lists and writes can each use only half of them, updates of Secrets and new watches a quarter.",
})

var StorageConnectionWaitDuration = NewHistogram(&Opts{
	Name:        "octelium.storage.connection.wait.duration",
	Unit:        "s",
	Description: "Time that an operation waits until it can use a Postgres connection.",
	Attributes:  []attribute.Key{AttrOperation},
})

var StorageConnectionTimeouts = NewCounter(&Opts{
	Name:        "octelium.storage.connection.timeouts",
	Unit:        "{timeout}",
	Description: "Number of operations that failed because no Postgres connection became available in time.",
	Attributes:  []attribute.Key{AttrOperation},
})

var ResourceEventPublishFailures = NewCounter(&Opts{
	Name:        "octelium.resource.event.publish.failures",
	Unit:        "{event}",
	Description: "Number of stored resource changes that could not be published to the watchers.",
	Attributes:  []attribute.Key{AttrResourceAPIVersion, AttrResourceKind},
})

var ResourceEventSubscriberActive = NewObservableUpDownCounter[int64](&Opts{
	Name:        "octelium.resource.event.subscriber.active",
	Unit:        "{subscriber}",
	Description: "Number of open resource watch streams.",
})

var ResourceEventSubscriberClosures = NewCounter(&Opts{
	Name: "octelium.resource.event.subscriber.closures",
	Unit: "{subscriber}",
	Description: "Number of resource watch streams that were closed because changes were or could be missing, " +
		"so that the watcher receives the whole state again.",
	Attributes: []attribute.Key{AttrResourceAPIVersion, AttrResourceKind, AttrReason},
})

const (
	ResourceEventSubscriberClosureReasonQueueFull      = "QUEUE_FULL"
	ResourceEventSubscriberClosureReasonGap            = "GAP"
	ResourceEventSubscriberClosureReasonPublishFailure = "PUBLISH_FAILURE"
	ResourceEventSubscriberClosureReasonOther          = "OTHER"
)

var SecretManagerEnabled = NewObservableGauge[int64](&Opts{
	Name: "octelium.secret_manager.enabled",
	Unit: "1",
	Description: "It is 1 when the configured secret manager is used and 0 when it is not used because " +
		"the ClusterConfig could not be read. It is not reported when no secret manager is configured. " +
		"It does not show whether the secret manager can be reached.",
})
