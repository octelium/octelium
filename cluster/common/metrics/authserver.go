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

var AuthenticationAttempts = NewCounter(&Opts{
	Name: "octelium.authentication.attempts",
	Unit: "{attempt}",
	Description: "Number of times a User, a workload or an existing Session tried to authenticate, by the result. " +
		"This includes attempts with an unusable token, which are not in the authentication logs.",
	Attributes: []attribute.Key{AttrAuthenticationType, AttrAuthenticationMethod, AttrOutcome, AttrReason},
})

var AuthenticationEventDrops = NewCounter(&Opts{
	Name: "octelium.authentication.event.drops",
	Unit: "{event}",
	Description: "Number of failed authentications that were not published for the authentication logs, " +
		"or whose publication was not confirmed.",
	Attributes: []attribute.Key{AttrReason},
})

const (
	AuthenticationEventDropReasonRateLimited  = "RATE_LIMITED"
	AuthenticationEventDropReasonQueueFull    = "QUEUE_FULL"
	AuthenticationEventDropReasonNoSubscriber = "NO_SUBSCRIBER"
	AuthenticationEventDropReasonInvalid      = "INVALID"
	AuthenticationEventDropReasonUnconfirmed  = "UNCONFIRMED"
)

var AuthenticationProviderOperationDuration = NewHistogram(&Opts{
	Name: "octelium.authentication.provider.operation.duration",
	Unit: "s",
	Description: "Time of an operation with an IdentityProvider that a sign-in or its setup needs. " +
		"Most of the verifications use cached keys and do not send a request.",
	Attributes: []attribute.Key{AttrAuthenticationProviderType, AttrOperation, AttrOutcome},
})

const (
	AuthenticationProviderOperationDiscovery    = "DISCOVERY"
	AuthenticationProviderOperationMetadata     = "METADATA"
	AuthenticationProviderOperationCodeExchange = "CODE_EXCHANGE"
	AuthenticationProviderOperationVerification = "VERIFICATION"
	AuthenticationProviderOperationUserInfo     = "USER_INFO"
)

var AuthenticationProviderFailingCount = NewObservableGauge[int64](&Opts{
	Name:        "octelium.authentication.provider.failing.count",
	Unit:        "{provider}",
	Description: "Number of enabled IdentityProviders that could not be set up, so nobody can sign in with them.",
})

var AuthenticationRegistrations = NewCounter(&Opts{
	Name:        "octelium.authentication.registrations",
	Unit:        "{registration}",
	Description: "Number of Device and Authenticator registrations by the result.",
	Attributes:  []attribute.Key{AttrAuthenticationRegistrationType, AttrOutcome},
})

const (
	AuthenticationRegistrationTypeDevice = "DEVICE"
)
