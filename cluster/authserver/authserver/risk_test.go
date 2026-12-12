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

package authserver

import (
	"context"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestDoAuthenticatorEnforcementRuleRisk(t *testing.T) {
	ctx := context.Background()

	celEngine, err := celengine.New(ctx, &celengine.Opts{})
	assert.Nil(t, err)

	srv := &server{
		celEngine: celEngine,
	}

	rules := []*corev1.ClusterConfig_Spec_Authenticator_EnforcementRule{
		{
			Condition: &corev1.Condition{
				Type: &corev1.Condition_Match{
					Match: `has(ctx.user.status.risk) && ctx.user.status.risk.level in ["HIGH", "CRITICAL"]`,
				},
			},
			Effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
		},
		{
			Condition: &corev1.Condition{
				Type: &corev1.Condition_Match{
					Match: `has(ctx.session.status.risk)`,
				},
			},
			Effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_RECOMMEND,
		},
	}

	getUser := func(expiresAt time.Time) *corev1.User {
		return &corev1.User{
			Status: &corev1.User_Status{
				Risk: &corev1.RiskState{
					Level:     corev1.RiskState_HIGH,
					ExpiresAt: timestamppb.New(expiresAt),
				},
			},
		}
	}

	getSession := func(expiresAt time.Time) *corev1.Session {
		return &corev1.Session{
			Status: &corev1.Session_Status{
				Risk: &corev1.RiskState{
					Level:     corev1.RiskState_LOW,
					ExpiresAt: timestamppb.New(expiresAt),
				},
			},
		}
	}

	for _, tc := range []struct {
		name   string
		usr    *corev1.User
		sess   *corev1.Session
		effect corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_Effect
	}{
		{
			name:   "none",
			usr:    &corev1.User{},
			sess:   &corev1.Session{},
			effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_EFFECT_UNKNOWN,
		},
		{
			name:   "user",
			usr:    getUser(time.Now().Add(time.Hour)),
			sess:   &corev1.Session{},
			effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_ENFORCE,
		},
		{
			name:   "expired user",
			usr:    getUser(time.Now().Add(-time.Second)),
			sess:   &corev1.Session{},
			effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_EFFECT_UNKNOWN,
		},
		{
			name:   "session",
			usr:    getUser(time.Now().Add(-time.Second)),
			sess:   getSession(time.Now().Add(time.Hour)),
			effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_RECOMMEND,
		},
		{
			name:   "expired session",
			usr:    &corev1.User{},
			sess:   getSession(time.Now().Add(-time.Second)),
			effect: corev1.ClusterConfig_Spec_Authenticator_EnforcementRule_EFFECT_UNKNOWN,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ret, err := srv.doAuthenticatorEnforcementRule(ctx, rules, nil, tc.usr, tc.sess, &corev1.AuthenticatorList{})
			assert.Nil(t, err)
			assert.Equal(t, tc.effect, ret)
		})
	}
}
