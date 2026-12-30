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

package octovigil

import (
	"slices"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
)

const defaultStepUpMaxAgeHours = 1

type stepUpState struct {
	usableTypes []corev1.Authenticator_Status_Type
	sess        *corev1.Session
	now         time.Time

	satisfied      []*corev1.Policy_Spec_Rule_Requirement_StepUp
	authentication *corev1.Session_Status_Authentication

	unmet         []*corev1.Policy_Spec_Rule_Requirement_StepUp
	reason        *corev1.AccessLog_Entry_Common_Reason
	isUnsupported bool
}

func newStepUpState(i *corev1.RequestContext) *stepUpState {
	return &stepUpState{
		usableTypes: getUsableAuthenticatorTypes(i),
		sess:        i.GetSession(),
		now:         time.Now(),
	}
}

func (s *stepUpState) add(arg *corev1.Policy_Spec_Rule_Requirement_StepUp, reason *corev1.AccessLog_Entry_Common_Reason) {
	stepUp := getEffectiveStepUp(arg)
	isUnsupported := len(intersectAuthenticatorTypes(stepUp.AuthenticatorTypes, s.usableTypes)) == 0

	if authentication := getStepUpAuthentication(s.sess, stepUp, s.now); authentication != nil && !isUnsupported {
		s.satisfied = append(s.satisfied, stepUp)
		if s.authentication == nil ||
			authentication.SetAt.AsTime().After(s.authentication.SetAt.AsTime()) {
			s.authentication = authentication
		}
		return
	}

	if s.reason == nil || (isUnsupported && !s.isUnsupported) {
		s.reason = reason
		s.isUnsupported = isUnsupported
		s.unmet = slices.Insert(s.unmet, 0, stepUp)
		return
	}

	s.unmet = append(s.unmet, stepUp)
}

func (s *stepUpState) getDeniedReason() *corev1.AccessLog_Entry_Common_Reason {
	if len(s.unmet) == 0 {
		return nil
	}

	s.reason.Type = corev1.AccessLog_Entry_Common_Reason_STEP_UP_REQUIRED
	if s.isUnsupported {
		s.reason.Type = corev1.AccessLog_Entry_Common_Reason_STEP_UP_UNSUPPORTED
	}
	s.reason.Details.StepUp = &corev1.AccessLog_Entry_Common_Reason_Details_StepUp{
		Requirement: combineStepUps(s.unmet),
	}

	return s.reason
}

func (s *stepUpState) getSatisfiedDetails() *corev1.AccessLog_Entry_Common_Reason_Details_StepUp {
	if len(s.satisfied) == 0 {
		return nil
	}

	authn := s.authentication.Info.GetAuthenticator()

	return &corev1.AccessLog_Entry_Common_Reason_Details_StepUp{
		Requirement:       combineStepUps(s.satisfied),
		AuthenticatorRef:  authn.AuthenticatorRef,
		AuthenticatorType: authn.Type,
		AuthenticatedAt:   s.authentication.SetAt,
	}
}

func getEffectiveStepUp(arg *corev1.Policy_Spec_Rule_Requirement_StepUp) *corev1.Policy_Spec_Rule_Requirement_StepUp {
	ret := &corev1.Policy_Spec_Rule_Requirement_StepUp{
		AuthenticatorTypes:      []corev1.Authenticator_Status_Type{corev1.Authenticator_Status_FIDO},
		MaxAge:                  arg.MaxAge,
		RequireUserVerification: arg.RequireUserVerification,
		NotBefore:               arg.NotBefore,
	}

	if !arg.RequireUserVerification {
		ret.AuthenticatorTypes = append(ret.AuthenticatorTypes, corev1.Authenticator_Status_TOTP)
	}
	if len(arg.AuthenticatorTypes) > 0 {
		ret.AuthenticatorTypes = intersectAuthenticatorTypes(ret.AuthenticatorTypes, arg.AuthenticatorTypes)
	}

	if ret.MaxAge == nil && ret.NotBefore == nil {
		ret.MaxAge = &metav1.Duration{Type: &metav1.Duration_Hours{Hours: defaultStepUpMaxAgeHours}}
	}

	return ret
}

func combineStepUps(stepUps []*corev1.Policy_Spec_Rule_Requirement_StepUp) *corev1.Policy_Spec_Rule_Requirement_StepUp {
	ret := stepUps[0]

	for _, stepUp := range stepUps[1:] {
		types := intersectAuthenticatorTypes(ret.AuthenticatorTypes, stepUp.AuthenticatorTypes)
		if len(types) == 0 {
			return stepUps[0]
		}

		combined := &corev1.Policy_Spec_Rule_Requirement_StepUp{
			AuthenticatorTypes:      types,
			MaxAge:                  ret.MaxAge,
			RequireUserVerification: ret.RequireUserVerification || stepUp.RequireUserVerification,
			NotBefore:               ret.NotBefore,
		}
		if combined.MaxAge == nil || (stepUp.MaxAge != nil &&
			umetav1.ToDuration(stepUp.MaxAge).ToGo() < umetav1.ToDuration(combined.MaxAge).ToGo()) {
			combined.MaxAge = stepUp.MaxAge
		}
		if combined.NotBefore == nil || (stepUp.NotBefore != nil &&
			stepUp.NotBefore.AsTime().After(combined.NotBefore.AsTime())) {
			combined.NotBefore = stepUp.NotBefore
		}

		ret = combined
	}

	return ret
}

func intersectAuthenticatorTypes(a, b []corev1.Authenticator_Status_Type) []corev1.Authenticator_Status_Type {
	var ret []corev1.Authenticator_Status_Type
	for _, typ := range a {
		if slices.Contains(b, typ) {
			ret = append(ret, typ)
		}
	}
	return ret
}

func getStepUpAuthentication(sess *corev1.Session,
	stepUp *corev1.Policy_Spec_Rule_Requirement_StepUp, now time.Time) *corev1.Session_Status_Authentication {
	var ret *corev1.Session_Status_Authentication

	check := func(itm *corev1.Session_Status_Authentication) {
		if isStepUpAuthentication(itm, stepUp, now) &&
			(ret == nil || itm.SetAt.AsTime().After(ret.SetAt.AsTime())) {
			ret = itm
		}
	}

	check(sess.GetStatus().GetAuthentication())
	check(sess.GetStatus().GetInitialAuthentication())
	for _, itm := range sess.GetStatus().GetLastAuthentications() {
		check(itm)
	}

	return ret
}

func isStepUpAuthentication(itm *corev1.Session_Status_Authentication, stepUp *corev1.Policy_Spec_Rule_Requirement_StepUp, now time.Time) bool {
	authn := itm.GetInfo().GetAuthenticator()

	switch {
	case authn == nil, !itm.SetAt.IsValid(),
		!slices.Contains(stepUp.AuthenticatorTypes, authn.Type):
		return false
	case stepUp.RequireUserVerification && !authn.GetInfo().GetFido().GetUserVerified():
		return false
	case stepUp.NotBefore != nil && !itm.SetAt.AsTime().After(stepUp.NotBefore.AsTime()):
		return false
	case stepUp.MaxAge != nil &&
		!now.Before(itm.SetAt.AsTime().Add(umetav1.ToDuration(stepUp.MaxAge).ToGo())):
		return false
	default:
		return true
	}
}

func getUsableAuthenticatorTypes(i *corev1.RequestContext) []corev1.Authenticator_Status_Type {
	status := i.GetSession().GetStatus()

	switch {
	case i.GetUser().GetSpec().GetType() != corev1.User_Spec_HUMAN,
		status.GetInitialAuthentication().GetInfo().GetType() == corev1.Session_Status_Authentication_Info_INTERNAL:
		return nil
	case status.GetIsBrowser():
		return []corev1.Authenticator_Status_Type{corev1.Authenticator_Status_FIDO, corev1.Authenticator_Status_TOTP}
	case status.GetType() == corev1.Session_Status_CLIENT:
		return []corev1.Authenticator_Status_Type{corev1.Authenticator_Status_TOTP}
	default:
		return nil
	}
}
