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

var IngressSnapshotUpdates = NewCounter(&Opts{
	Name:        "octelium.ingress.snapshot.updates",
	Unit:        "{update}",
	Description: "Number of times the Envoy configuration was built from the resources of the Cluster.",
	Components:  []string{componentIngress},
	Attributes:  []attribute.Key{AttrOutcome},
	Values: Values{
		AttrOutcome: {OutcomeSuccess, OutcomeFailure, OutcomeCancelled},
	},
})

var IngressSnapshotDuration = NewHistogram(&Opts{
	Name:        "octelium.ingress.snapshot.duration",
	Unit:        "s",
	Description: "Time to build the Envoy configuration from the resources of the Cluster.",
	Components:  []string{componentIngress},
})

var IngressSnapshotAge = NewObservableGauge[float64](&Opts{
	Name: "octelium.ingress.snapshot.age",
	Unit: "s",
	Description: "Time since the last Envoy configuration was built successfully. " +
		"It is built again every few minutes even when nothing has changed.",
	Components: []string{componentIngress},
})

var IngressXDSStreamActive = NewObservableUpDownCounter[int64](&Opts{
	Name:        "octelium.ingress.xds.stream.active",
	Unit:        "{stream}",
	Description: "Number of open xDS streams from Envoy.",
	Components:  []string{componentIngress},
	Attributes:  []attribute.Key{AttrIngressXDSType},
})

var IngressXDSResponses = NewCounter(&Opts{
	Name:        "octelium.ingress.xds.responses",
	Unit:        "{response}",
	Description: "Number of xDS responses that Envoy accepted or rejected.",
	Components:  []string{componentIngress},
	Attributes:  []attribute.Key{AttrIngressXDSType, AttrOutcome},
	Values: Values{
		AttrOutcome: {OutcomeSuccess, OutcomeRejected},
	},
})

var CertificateValidityRemaining = NewObservableGauge[float64](&Opts{
	Name: "octelium.certificate.validity.remaining",
	Unit: "s",
	Description: "Time until a TLS certificate used by the ingress expires. " +
		"It is negative after the expiry. Only the certificates that expire first are reported.",
	Components: []string{componentIngress},
	Attributes: []attribute.Key{AttrCertificateName},
})

var CertificateUnusableCount = NewObservableGauge[int64](&Opts{
	Name: "octelium.certificate.unusable.count",
	Unit: "{certificate}",
	Description: "Number of TLS certificates that Envoy cannot use, " +
		"including those whose previous version is still used.",
	Components: []string{componentIngress},
})
