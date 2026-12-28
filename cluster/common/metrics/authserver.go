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

var AuthnAttempts = NewCounter(&Opts{
	Name: "octelium.authn.attempts",
	Unit: "{attempt}",
	Description: "Number of times a User, a workload or an existing Session tried to authenticate, by the result. " +
		"This includes attempts with an unusable token, which are not in the authentication logs.",
	Attributes: []attribute.Key{AttrAuthnType, AttrAuthnMethod, AttrOutcome, AttrReason},
})

var AuthnEventDrops = NewCounter(&Opts{
	Name:        "octelium.authn.event.drops",
	Unit:        "{event}",
	Description: "Number of failed authentications that were not published for the authentication logs.",
	Attributes:  []attribute.Key{AttrReason},
})

const (
	AuthnEventDropReasonRateLimited   = "RATE_LIMITED"
	AuthnEventDropReasonQueueFull     = "QUEUE_FULL"
	AuthnEventDropReasonNoSubscriber  = "NO_SUBSCRIBER"
	AuthnEventDropReasonPublishFailed = "PUBLISH_FAILED"
)

var AuthnProviderRequestDuration = NewHistogram(&Opts{
	Name:        "octelium.authn.provider.request.duration",
	Unit:        "s",
	Description: "Time of a request to an IdentityProvider that a sign-in or the setup of the IdentityProvider needs.",
	Attributes:  []attribute.Key{AttrAuthnProviderType, AttrOutcome},
})

var AuthnProviderFailingCount = NewObservableGauge[int64](&Opts{
	Name:        "octelium.authn.provider.failing.count",
	Unit:        "{provider}",
	Description: "Number of enabled IdentityProviders that could not be set up, so nobody can sign in with them.",
})

var AuthnRegistrations = NewCounter(&Opts{
	Name:        "octelium.authn.registrations",
	Unit:        "{registration}",
	Description: "Number of Device and Authenticator registrations by the result.",
	Attributes:  []attribute.Key{AttrAuthnRegistrationType, AttrOutcome},
})

const (
	AuthnRegistrationTypeDevice = "DEVICE"
)
