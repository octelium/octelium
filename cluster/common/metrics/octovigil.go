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

var AuthzDecisionDuration = NewHistogram(&Opts{
	Name: "octelium.authz.decision.duration",
	Unit: "s",
	Description: "Time to authenticate a request, evaluate its policies and select its Service Config, " +
		"by the resulting decision.",
	Attributes: []attribute.Key{AttrDecision},
})

var AuthzAuthenticationFailures = NewCounter(&Opts{
	Name:        "octelium.authz.authentication.failures",
	Unit:        "{failure}",
	Description: "Number of requests to Services that could not be matched to a valid Session.",
	Attributes:  []attribute.Key{AttrReason},
})

const (
	AuthenticationFailureReasonAccessTokenMissing  = "ACCESS_TOKEN_MISSING"
	AuthenticationFailureReasonAccessTokenInvalid  = "ACCESS_TOKEN_INVALID"
	AuthenticationFailureReasonAccessTokenExpired  = "ACCESS_TOKEN_EXPIRED"
	AuthenticationFailureReasonAccessTokenReplaced = "ACCESS_TOKEN_REPLACED"
	AuthenticationFailureReasonSessionNotFound     = "SESSION_NOT_FOUND"
	AuthenticationFailureReasonSessionExpired      = "SESSION_EXPIRED"
)

var AuthzEvaluationFailures = NewCounter(&Opts{
	Name: "octelium.authz.evaluation.failures",
	Unit: "{failure}",
	Description: "Number of policy rules, enforcement rules, PolicyTriggers and dynamic Service Configs " +
		"that could not be evaluated.",
	Attributes: []attribute.Key{AttrReason},
})

const (
	EvaluationFailureReasonRule            = "RULE"
	EvaluationFailureReasonEnforcementRule = "ENFORCEMENT_RULE"
	EvaluationFailureReasonPolicyTrigger   = "POLICY_TRIGGER"
	EvaluationFailureReasonDynamicConfig   = "DYNAMIC_CONFIG"
	EvaluationFailureReasonBodyOmitted     = "BODY_OMITTED"
	EvaluationFailureReasonTimeout         = "TIMEOUT"
)
