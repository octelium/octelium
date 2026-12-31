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

var ReconcileOperations = NewCounter(&Opts{
	Name: "octelium.reconcile.operations",
	Unit: "{operation}",
	Description: "Number of attempts to bring a resource into its desired state. " +
		"A failed attempt is repeated later, except for certificates.",
	Components: []string{componentNocturne},
	Attributes: []attribute.Key{AttrResourceAPIVersion, AttrResourceKind, AttrOutcome},
})

var ReconcileDuration = NewHistogram(&Opts{
	Name:        "octelium.reconcile.duration",
	Unit:        "s",
	Description: "Time of an attempt to bring a resource into its desired state.",
	Components:  []string{componentNocturne},
	Attributes:  []attribute.Key{AttrResourceAPIVersion, AttrResourceKind},
})

var ReconcileQueueSize = NewObservableGauge[int64](&Opts{
	Name: "octelium.reconcile.queue.size",
	Unit: "{item}",
	Description: "Number of resources that wait for a free worker. " +
		"Those that wait for another attempt after a failure are not included.",
	Components: []string{componentNocturne},
	Attributes: []attribute.Key{AttrResourceAPIVersion, AttrResourceKind},
})

var ReconcileFailingCount = NewObservableGauge[int64](&Opts{
	Name:        "octelium.reconcile.failing.count",
	Unit:        "{item}",
	Description: "Number of resources whose last attempt failed and that are not in their desired state yet.",
	Components:  []string{componentNocturne},
	Attributes:  []attribute.Key{AttrResourceAPIVersion, AttrResourceKind},
})

var SweepItems = NewCounter(&Opts{
	Name:        "octelium.sweep.items",
	Unit:        "{item}",
	Description: "Number of expired or stale items that the periodic sweeps tried to clean up.",
	Components:  []string{componentNocturne},
	Attributes:  []attribute.Key{AttrSweepType, AttrOutcome},
})

const (
	SweepTypeExpiredSession    = "EXPIRED_SESSION"
	SweepTypeExpiredCredential = "EXPIRED_CREDENTIAL"
	SweepTypeStaleConnection   = "STALE_CONNECTION"
)

var SweepAge = NewObservableGauge[float64](&Opts{
	Name: "octelium.sweep.age",
	Unit: "s",
	Description: "Time since a periodic sweep last checked all of its items. " +
		"It starts at 0 when the process starts.",
	Components: []string{componentNocturne},
	Attributes: []attribute.Key{AttrSweepType},
})

var UserCount = NewObservableGauge[int64](&Opts{
	Name:        "octelium.user.count",
	Unit:        "{user}",
	Description: "Number of Users of the Cluster.",
	Components:  []string{componentNocturne},
	Attributes:  []attribute.Key{AttrUserType},
})

var SessionCount = NewObservableGauge[int64](&Opts{
	Name:        "octelium.session.count",
	Unit:        "{session}",
	Description: "Number of Sessions of the Cluster, connected or not.",
	Components:  []string{componentNocturne},
	Attributes:  []attribute.Key{AttrSessionType, AttrSessionState},
})

var DeviceCount = NewObservableGauge[int64](&Opts{
	Name:        "octelium.device.count",
	Unit:        "{device}",
	Description: "Number of Devices of the Cluster.",
	Components:  []string{componentNocturne},
	Attributes:  []attribute.Key{AttrDeviceState},
})

var SigningKeyAge = NewObservableGauge[float64](&Opts{
	Name: "octelium.signing_key.age",
	Unit: "s",
	Description: "Time since the newest signing key was created. " +
		"A new key is created every 30 days.",
	Components: []string{componentNocturne},
	Attributes: []attribute.Key{AttrSigningKeyType},
})

const (
	SigningKeyTypeAccessToken       = "ACCESS_TOKEN"
	SigningKeyTypeIdentityAssertion = "IDENTITY_ASSERTION"
)
