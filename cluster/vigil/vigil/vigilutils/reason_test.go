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

import (
	"strings"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/stretchr/testify/assert"
)

func TestGetAuthenticatorMessage(t *testing.T) {
	const unauthorized = "Octelium: Unauthorized"

	assert.Empty(t, GetAuthenticatorMessage(nil))
	assert.Equal(t, unauthorized, GetUnauthorizedMessage(nil))

	for typ := range corev1.AccessLog_Entry_Common_Reason_Type_name {
		reason := &corev1.AccessLog_Entry_Common_Reason{
			Type: corev1.AccessLog_Entry_Common_Reason_Type(typ),
		}
		message := GetAuthenticatorMessage(reason)

		switch reason.Type {
		case corev1.AccessLog_Entry_Common_Reason_AUTHENTICATOR_REGISTRATION_REQUIRED,
			corev1.AccessLog_Entry_Common_Reason_AUTHENTICATOR_AUTHENTICATION_REQUIRED,
			corev1.AccessLog_Entry_Common_Reason_STEP_UP_REQUIRED,
			corev1.AccessLog_Entry_Common_Reason_STEP_UP_UNSUPPORTED:
			assert.Contains(t, message, "Octelium: Authenticator", reason.Type.String())
			assert.Equal(t, message, GetUnauthorizedMessage(reason))
			assert.Equal(t, reason.Type == corev1.AccessLog_Entry_Common_Reason_STEP_UP_REQUIRED,
				strings.Contains(message, "octelium auth authenticator"))
		default:
			assert.Empty(t, message, reason.Type.String())
			assert.Equal(t, unauthorized, GetUnauthorizedMessage(reason))
		}
	}
}
