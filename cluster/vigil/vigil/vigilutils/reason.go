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

package vigilutils

import "github.com/octelium/octelium/apis/main/corev1"

func GetAuthenticatorMessage(reason *corev1.AccessLog_Entry_Common_Reason) string {
	switch reason.GetType() {
	case corev1.AccessLog_Entry_Common_Reason_AUTHENTICATOR_REGISTRATION_REQUIRED:
		return "Octelium: Authenticator registration is required"
	case corev1.AccessLog_Entry_Common_Reason_AUTHENTICATOR_AUTHENTICATION_REQUIRED:
		return "Octelium: Authenticator authentication is required"
	case corev1.AccessLog_Entry_Common_Reason_STEP_UP_REQUIRED:
		return "Octelium: Authenticator authentication is required. Run `octelium auth authenticator`"
	case corev1.AccessLog_Entry_Common_Reason_STEP_UP_UNSUPPORTED:
		return "Octelium: Authenticator authentication is required but this Session does not support it"
	default:
		return ""
	}
}

func GetUnauthorizedMessage(reason *corev1.AccessLog_Entry_Common_Reason) string {
	if ret := GetAuthenticatorMessage(reason); ret != "" {
		return ret
	}

	return "Octelium: Unauthorized"
}
