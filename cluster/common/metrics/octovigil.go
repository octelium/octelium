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

var AuthorizationDecisionDuration = NewHistogram(&Opts{
	Name: "octelium.authorization.decision.duration",
	Unit: "s",
	Description: "Time to authenticate a request, evaluate its policies and select its Service Config, " +
		"by the resulting decision. Access is denied when the decision fails.",
	Components: []string{componentOctovigil},
	Attributes: []attribute.Key{AttrDecision, AttrOutcome},
	Values: Values{
		AttrOutcome: {OutcomeSuccess, OutcomeFailure},
	},
})

var AuthorizationSessionValidationFailures = NewCounter(&Opts{
	Name:        "octelium.authorization.session_validation.failures",
	Unit:        "{failure}",
	Description: "Number of requests to Services that could not be matched to a valid Session.",
	Components:  []string{componentOctovigil},
	Attributes:  []attribute.Key{AttrReason},
	Values: Values{
		AttrReason: {SessionValidationFailureReasonAccessTokenMissing,
			SessionValidationFailureReasonAccessTokenInvalid,
			SessionValidationFailureReasonAccessTokenExpired,
			SessionValidationFailureReasonAccessTokenReplaced,
			SessionValidationFailureReasonSessionNotFound, SessionValidationFailureReasonSessionExpired},
	},
})

const (
	SessionValidationFailureReasonAccessTokenMissing  = "ACCESS_TOKEN_MISSING"
	SessionValidationFailureReasonAccessTokenInvalid  = "ACCESS_TOKEN_INVALID"
	SessionValidationFailureReasonAccessTokenExpired  = "ACCESS_TOKEN_EXPIRED"
	SessionValidationFailureReasonAccessTokenReplaced = "ACCESS_TOKEN_REPLACED"
	SessionValidationFailureReasonSessionNotFound     = "SESSION_NOT_FOUND"
	SessionValidationFailureReasonSessionExpired      = "SESSION_EXPIRED"
)

var AuthorizationEvaluationFailures = NewCounter(&Opts{
	Name: "octelium.authorization.evaluation.failures",
	Unit: "{failure}",
	Description: "Number of policy rules, enforcement rules, PolicyTriggers and dynamic Service Configs " +
		"that could not be evaluated.",
	Components: []string{componentOctovigil},
	Attributes: []attribute.Key{AttrEvaluationStage, AttrReason},
	Values: Values{
		AttrReason: {EvaluationFailureReasonError, EvaluationFailureReasonBodyOmitted,
			EvaluationFailureReasonTimeout},
	},
})

const (
	EvaluationStageRule            = "RULE"
	EvaluationStageEnforcementRule = "ENFORCEMENT_RULE"
	EvaluationStagePolicyTrigger   = "POLICY_TRIGGER"
	EvaluationStageDynamicConfig   = "DYNAMIC_CONFIG"
)

const (
	EvaluationFailureReasonError       = "ERROR"
	EvaluationFailureReasonBodyOmitted = "BODY_OMITTED"
	EvaluationFailureReasonTimeout     = "TIMEOUT"
)
