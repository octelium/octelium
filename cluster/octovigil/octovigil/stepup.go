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
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
)

func getStepUp(rule *corev1.Policy_Spec_Rule) *corev1.Policy_Spec_Rule_Action_StepUp {
	if rule.Effect != corev1.Policy_Spec_Rule_DENY {
		return nil
	}

	return rule.Action.GetStepUp()
}

func getUserType(reqCtxMap map[string]any) corev1.User_Spec_Type {
	usr, _ := reqCtxMap["user"].(map[string]any)
	spec, _ := usr["spec"].(map[string]any)
	typ, _ := spec["type"].(string)

	return corev1.User_Spec_Type(corev1.User_Spec_Type_value[typ])
}

func isStepUpIgnored(stepUp *corev1.Policy_Spec_Rule_Action_StepUp, userType corev1.User_Spec_Type) bool {
	switch {
	case userType == corev1.User_Spec_TYPE_UNKNOWN:
		return false
	case len(stepUp.UserTypes) == 0:
		return userType != corev1.User_Spec_HUMAN
	default:
		return !slices.Contains(stepUp.UserTypes, userType)
	}
}

func isStepUpSatisfied(sess *corev1.Session, stepUp *corev1.Policy_Spec_Rule_Action_StepUp, now time.Time) bool {
	isSatisfied := func(itm *corev1.Session_Status_Authentication) bool {
		authn := itm.GetInfo().GetAuthenticator()
		if authn == nil || !slices.Contains(stepUp.AuthenticatorTypes, authn.Type) || !itm.SetAt.IsValid() {
			return false
		}

		return stepUp.MaxAge == nil ||
			now.Before(itm.SetAt.AsTime().Add(umetav1.ToDuration(stepUp.MaxAge).ToGo()))
	}

	return isSatisfied(sess.GetStatus().GetAuthentication()) ||
		isSatisfied(sess.GetStatus().GetInitialAuthentication()) ||
		slices.ContainsFunc(sess.GetStatus().GetLastAuthentications(), isSatisfied)
}

func canStepUp(sess *corev1.Session, stepUp *corev1.Policy_Spec_Rule_Action_StepUp) bool {
	return slices.ContainsFunc(getUsableAuthenticatorTypes(sess), func(typ corev1.Authenticator_Status_Type) bool {
		return slices.Contains(stepUp.AuthenticatorTypes, typ)
	})
}

func getUsableAuthenticatorTypes(sess *corev1.Session) []corev1.Authenticator_Status_Type {
	initialInfo := sess.GetStatus().GetInitialAuthentication().GetInfo()
	if initialInfo.GetType() == corev1.Session_Status_Authentication_Info_INTERNAL {
		return nil
	}

	isBound := sess.GetStatus().GetRequiredAuthenticatorRef() != nil ||
		initialInfo.GetAuthenticator().GetType() == corev1.Authenticator_Status_FIDO

	switch {
	case sess.GetStatus().GetType() == corev1.Session_Status_CLIENT && isBound:
		return []corev1.Authenticator_Status_Type{corev1.Authenticator_Status_TPM}
	case sess.GetStatus().GetType() == corev1.Session_Status_CLIENT:
		return []corev1.Authenticator_Status_Type{corev1.Authenticator_Status_TPM, corev1.Authenticator_Status_TOTP}
	case sess.GetStatus().GetIsBrowser() && isBound:
		return []corev1.Authenticator_Status_Type{corev1.Authenticator_Status_FIDO}
	case sess.GetStatus().GetIsBrowser():
		return []corev1.Authenticator_Status_Type{corev1.Authenticator_Status_FIDO, corev1.Authenticator_Status_TOTP}
	default:
		return nil
	}
}
