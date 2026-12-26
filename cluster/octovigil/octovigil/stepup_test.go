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
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/structpb"
)

func newTstAuthentication(typ corev1.Authenticator_Status_Type, age time.Duration) *corev1.Session_Status_Authentication {
	return &corev1.Session_Status_Authentication{
		SetAt: pbutils.Timestamp(time.Now().Add(-age)),
		Info: &corev1.Session_Status_Authentication_Info{
			Type: corev1.Session_Status_Authentication_Info_AUTHENTICATOR,
			Details: &corev1.Session_Status_Authentication_Info_Authenticator_{
				Authenticator: &corev1.Session_Status_Authentication_Info_Authenticator{
					Type: typ,
				},
			},
		},
	}
}

func newTstStepUpRule(name string, priority int32, maxAge *metav1.Duration,
	types ...corev1.Authenticator_Status_Type) *corev1.Policy_Spec_Rule {
	return &corev1.Policy_Spec_Rule{
		Name:     name,
		Priority: priority,
		Effect:   corev1.Policy_Spec_Rule_DENY,
		Condition: &corev1.Condition{
			Type: &corev1.Condition_MatchAny{MatchAny: true},
		},
		Action: &corev1.Policy_Spec_Rule_Action{
			Type: &corev1.Policy_Spec_Rule_Action_StepUp_{
				StepUp: &corev1.Policy_Spec_Rule_Action_StepUp{
					AuthenticatorTypes: types,
					MaxAge:             maxAge,
				},
			},
		},
	}
}

func newTstRule(name string, priority int32, effect corev1.Policy_Spec_Rule_Effect) *corev1.Policy_Spec_Rule {
	return &corev1.Policy_Spec_Rule{
		Name:     name,
		Priority: priority,
		Effect:   effect,
		Condition: &corev1.Condition{
			Type: &corev1.Condition_MatchAny{MatchAny: true},
		},
	}
}

func TestIsStepUpSatisfied(t *testing.T) {
	const fido = corev1.Authenticator_Status_FIDO
	const totp = corev1.Authenticator_Status_TOTP
	const tpm = corev1.Authenticator_Status_TPM

	refresh := &corev1.Session_Status_Authentication{
		SetAt: pbutils.Now(),
		Info: &corev1.Session_Status_Authentication_Info{
			Type: corev1.Session_Status_Authentication_Info_REFRESH_TOKEN,
		},
	}
	minutes := func(arg uint32) *metav1.Duration {
		return &metav1.Duration{Type: &metav1.Duration_Minutes{Minutes: arg}}
	}

	for _, tc := range []struct {
		name        string
		status      *corev1.Session_Status
		types       []corev1.Authenticator_Status_Type
		maxAge      *metav1.Duration
		isSatisfied bool
	}{
		{"no status", nil, []corev1.Authenticator_Status_Type{fido}, nil, false},
		{"no Authenticator", &corev1.Session_Status{Authentication: refresh},
			[]corev1.Authenticator_Status_Type{fido, totp, tpm}, nil, false},
		{"current", &corev1.Session_Status{Authentication: newTstAuthentication(fido, time.Minute)},
			[]corev1.Authenticator_Status_Type{fido}, minutes(15), true},
		{"future", &corev1.Session_Status{Authentication: newTstAuthentication(fido, -time.Second)},
			[]corev1.Authenticator_Status_Type{fido}, minutes(15), true},
		{"old", &corev1.Session_Status{Authentication: newTstAuthentication(fido, 16*time.Minute)},
			[]corev1.Authenticator_Status_Type{fido}, minutes(15), false},
		{"old without a maxAge", &corev1.Session_Status{Authentication: newTstAuthentication(fido, 48*time.Hour)},
			[]corev1.Authenticator_Status_Type{fido}, nil, true},
		{"empty maxAge", &corev1.Session_Status{Authentication: newTstAuthentication(fido, time.Second)},
			[]corev1.Authenticator_Status_Type{fido}, &metav1.Duration{}, false},
		{"other type", &corev1.Session_Status{Authentication: newTstAuthentication(tpm, time.Second)},
			[]corev1.Authenticator_Status_Type{fido, totp}, nil, false},
		{"no types", &corev1.Session_Status{Authentication: newTstAuthentication(fido, time.Second)},
			nil, nil, false},
		{"initial", &corev1.Session_Status{
			Authentication:        refresh,
			InitialAuthentication: newTstAuthentication(fido, time.Minute),
		}, []corev1.Authenticator_Status_Type{fido}, minutes(15), true},
		{"last", &corev1.Session_Status{
			Authentication: refresh,
			LastAuthentications: []*corev1.Session_Status_Authentication{
				refresh, nil, newTstAuthentication(tpm, time.Minute), newTstAuthentication(totp, 14*time.Minute),
			},
		}, []corev1.Authenticator_Status_Type{totp}, minutes(15), true},
		{"no timestamp", &corev1.Session_Status{
			Authentication: &corev1.Session_Status_Authentication{
				Info: newTstAuthentication(fido, 0).Info,
			},
		}, []corev1.Authenticator_Status_Type{fido}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.isSatisfied, isStepUpSatisfied(&corev1.Session{Status: tc.status},
				&corev1.Policy_Spec_Rule_Action_StepUp{
					AuthenticatorTypes: tc.types,
					MaxAge:             tc.maxAge,
				}, time.Now()))
		})
	}

	assert.False(t, isStepUpSatisfied(nil, &corev1.Policy_Spec_Rule_Action_StepUp{
		AuthenticatorTypes: []corev1.Authenticator_Status_Type{fido},
	}, time.Now()))
}

func TestCanStepUp(t *testing.T) {
	const fido = corev1.Authenticator_Status_FIDO
	const totp = corev1.Authenticator_Status_TOTP
	const tpm = corev1.Authenticator_Status_TPM

	ref := &metav1.ObjectReference{Uid: "authenticator"}

	for _, tc := range []struct {
		name   string
		status *corev1.Session_Status
		types  []corev1.Authenticator_Status_Type
	}{
		{"browser", &corev1.Session_Status{Type: corev1.Session_Status_CLIENTLESS, IsBrowser: true},
			[]corev1.Authenticator_Status_Type{fido, totp}},
		{"bound browser", &corev1.Session_Status{Type: corev1.Session_Status_CLIENTLESS, IsBrowser: true,
			RequiredAuthenticatorRef: ref}, []corev1.Authenticator_Status_Type{fido}},
		{"passkey browser", &corev1.Session_Status{Type: corev1.Session_Status_CLIENTLESS, IsBrowser: true,
			InitialAuthentication: newTstAuthentication(fido, time.Hour)}, []corev1.Authenticator_Status_Type{fido}},
		{"client", &corev1.Session_Status{Type: corev1.Session_Status_CLIENT},
			[]corev1.Authenticator_Status_Type{totp, tpm}},
		{"bound client", &corev1.Session_Status{Type: corev1.Session_Status_CLIENT,
			RequiredAuthenticatorRef: ref}, []corev1.Authenticator_Status_Type{tpm}},
		{"clientless", &corev1.Session_Status{Type: corev1.Session_Status_CLIENTLESS}, nil},
		{"internal client", &corev1.Session_Status{Type: corev1.Session_Status_CLIENT,
			InitialAuthentication: &corev1.Session_Status_Authentication{
				Info: &corev1.Session_Status_Authentication_Info{
					Type: corev1.Session_Status_Authentication_Info_INTERNAL,
				},
			}}, nil},
		{"no status", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var types []corev1.Authenticator_Status_Type
			for _, typ := range []corev1.Authenticator_Status_Type{fido, totp, tpm} {
				if canStepUp(&corev1.Session{Status: tc.status}, &corev1.Policy_Spec_Rule_Action_StepUp{
					AuthenticatorTypes: []corev1.Authenticator_Status_Type{typ},
				}) {
					types = append(types, typ)
				}
			}
			assert.Equal(t, tc.types, types)
		})
	}

	assert.False(t, canStepUp(nil, &corev1.Policy_Spec_Rule_Action_StepUp{
		AuthenticatorTypes: []corev1.Authenticator_Status_Type{fido, totp, tpm},
	}))
}

func TestStepUpDecision(t *testing.T) {
	srv, _ := newAuthorizationService(t)

	const fido = corev1.Authenticator_Status_FIDO
	const allow = corev1.Policy_Spec_Rule_ALLOW
	const deny = corev1.Policy_Spec_Rule_DENY

	maxAge := &metav1.Duration{Type: &metav1.Duration_Minutes{Minutes: 15}}

	browser := func(auth *corev1.Session_Status_Authentication) *corev1.Session {
		return &corev1.Session{Status: &corev1.Session_Status{
			Type:           corev1.Session_Status_CLIENTLESS,
			IsBrowser:      true,
			Authentication: auth,
		}}
	}
	pending := browser(nil)
	satisfied := browser(newTstAuthentication(fido, time.Minute))
	clientless := &corev1.Session{Status: &corev1.Session_Status{Type: corev1.Session_Status_CLIENTLESS}}

	stepUp := newTstStepUpRule("step-up", 0, maxAge, fido)
	noMatch := newTstStepUpRule("step-up", 0, maxAge, fido)
	noMatch.Condition = &corev1.Condition{Type: &corev1.Condition_Match{Match: "false"}}
	allowStepUp := newTstStepUpRule("allow", 0, maxAge, fido)
	allowStepUp.Effect = allow

	for _, tc := range []struct {
		name     string
		sess     *corev1.Session
		rules    []*corev1.Policy_Spec_Rule
		effect   corev1.Policy_Spec_Rule_Effect
		ruleName string
		isStepUp bool
	}{
		{"required", pending, []*corev1.Policy_Spec_Rule{newTstRule("allow", 0, allow), stepUp}, deny, "step-up", true},
		{"satisfied", satisfied, []*corev1.Policy_Spec_Rule{newTstRule("allow", 0, allow), stepUp}, allow, "allow", false},
		{"satisfied without an ALLOW", satisfied, []*corev1.Policy_Spec_Rule{stepUp}, deny, "", false},
		{"no match", pending, []*corev1.Policy_Spec_Rule{newTstRule("allow", 0, allow), noMatch}, allow, "allow", false},
		{"higher priority ALLOW", pending, []*corev1.Policy_Spec_Rule{newTstRule("allow", -1, allow), stepUp}, allow, "allow", false},
		{"without an ALLOW", pending, []*corev1.Policy_Spec_Rule{stepUp}, deny, "step-up", false},
		{"DENY of the same priority", pending, []*corev1.Policy_Spec_Rule{
			stepUp, newTstRule("allow", 0, allow), newTstRule("deny", 0, deny)}, deny, "deny", false},
		{"DENY of the same priority once satisfied", satisfied, []*corev1.Policy_Spec_Rule{
			stepUp, newTstRule("allow", 0, allow), newTstRule("deny", 0, deny)}, deny, "deny", false},
		{"DENY of a lower priority", pending, []*corev1.Policy_Spec_Rule{
			stepUp, newTstRule("allow", 2, allow), newTstRule("deny", 1, deny)}, deny, "step-up", false},
		{"ALLOW before a DENY of a lower priority", pending, []*corev1.Policy_Spec_Rule{
			stepUp, newTstRule("allow", 1, allow), newTstRule("deny", 2, deny)}, deny, "step-up", true},
		{"many", pending, []*corev1.Policy_Spec_Rule{
			newTstRule("allow", 1, allow), newTstStepUpRule("other", 1, maxAge, corev1.Authenticator_Status_TOTP), stepUp},
			deny, "step-up", true},
		{"many with one satisfied", satisfied, []*corev1.Policy_Spec_Rule{
			newTstRule("allow", 1, allow), newTstStepUpRule("other", 1, maxAge, corev1.Authenticator_Status_TOTP), stepUp},
			deny, "other", true},
		{"unsupported Session", clientless, []*corev1.Policy_Spec_Rule{newTstRule("allow", 0, allow), stepUp}, deny, "step-up", false},
		{"unsupported type", pending, []*corev1.Policy_Spec_Rule{newTstRule("allow", 0, allow),
			newTstStepUpRule("step-up", 0, maxAge, corev1.Authenticator_Status_TPM)}, deny, "step-up", false},
		{"no Session", nil, []*corev1.Policy_Spec_Rule{newTstRule("allow", 0, allow), stepUp}, deny, "step-up", false},
		{"unknown action", satisfied, []*corev1.Policy_Spec_Rule{newTstRule("allow", 0, allow), {
			Name: "deny", Effect: deny, Condition: stepUp.Condition, Action: &corev1.Policy_Spec_Rule_Action{},
		}}, deny, "deny", false},
		{"ALLOW with a stepUp", pending, []*corev1.Policy_Spec_Rule{allowStepUp}, allow, "allow", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rules []*policyRule
			for _, rule := range tc.rules {
				rules = append(rules, &policyRule{rule: rule})
			}

			resp, err := srv.s.doGetDecision(t.Context(), nil, rules, tc.sess, false)
			assert.Nil(t, err)
			assert.Equal(t, tc.effect, resp.effect)

			policyMatch := resp.reason.GetDetails().GetPolicyMatch()
			assert.Equal(t, tc.ruleName, policyMatch.GetRuleName())
			assert.Equal(t, tc.isStepUp, policyMatch.GetStepUp() != nil)
		})
	}
}

func TestAuthorizationStepUp(t *testing.T) {
	srv, coreC := newAuthorizationService(t)
	di, err := srv.s.GetDownstreamInfo(t.Context(), "100.64.0.2")
	assert.Nil(t, err)

	additional := &coctovigilv1.Authorization{InlinePolicies: []*corev1.InlinePolicy{{
		Name: "step-up", Spec: &corev1.Policy_Spec{Rules: []*corev1.Policy_Spec_Rule{
			newTstStepUpRule("step-up", -1, &metav1.Duration{
				Type: &metav1.Duration_Minutes{Minutes: 15},
			}, corev1.Authenticator_Status_TOTP),
		}},
	}}}

	authorize := func(auth *corev1.Session_Status_Authentication) *coctovigilv1.AuthorizeResponse {
		sess := pbutils.Clone(di.Session).(*corev1.Session)
		if auth != nil {
			sess.Status.LastAuthentications = append(sess.Status.LastAuthentications, auth)
		}
		assert.Nil(t, srv.s.cache.SetSession(sess))

		resp, err := srv.Authorize(t.Context(), &coctovigilv1.AuthorizeRequest{
			ServiceUID: coreC.service.Metadata.Uid,
			SessionUID: sess.Metadata.Uid,
			Additional: additional,
		})
		assert.Nil(t, err)
		return resp
	}

	for _, auth := range []*corev1.Session_Status_Authentication{
		nil,
		newTstAuthentication(corev1.Authenticator_Status_TOTP, 16*time.Minute),
		newTstAuthentication(corev1.Authenticator_Status_TPM, time.Minute),
	} {
		resp := authorize(auth)
		assert.False(t, resp.IsAuthorized)
		assert.Equal(t, corev1.AccessLog_Entry_Common_Reason_POLICY_MATCH, resp.Reason.Type)
		assert.Equal(t, "step-up", resp.Reason.Details.GetPolicyMatch().RuleName)
		assert.True(t, pbutils.IsEqual(additional.InlinePolicies[0].Spec.Rules[0].Action.GetStepUp(),
			resp.Reason.Details.GetPolicyMatch().StepUp))
	}

	resp := authorize(newTstAuthentication(corev1.Authenticator_Status_TOTP, time.Minute))
	assert.True(t, resp.IsAuthorized)
	assert.Equal(t, "allow", resp.Reason.Details.GetPolicyMatch().RuleName)
	assert.Nil(t, resp.Reason.Details.GetPolicyMatch().StepUp)
}

func newTstUserTypesRule(userTypes []corev1.User_Spec_Type,
	types ...corev1.Authenticator_Status_Type) *corev1.Policy_Spec_Rule {
	ret := newTstStepUpRule("step-up", 0, &metav1.Duration{
		Type: &metav1.Duration_Minutes{Minutes: 15},
	}, types...)
	ret.Action.GetStepUp().UserTypes = userTypes
	return ret
}

func TestStepUpUserTypes(t *testing.T) {
	srv, _ := newAuthorizationService(t)

	const (
		fido     = corev1.Authenticator_Status_FIDO
		totp     = corev1.Authenticator_Status_TOTP
		tpm      = corev1.Authenticator_Status_TPM
		allow    = corev1.Policy_Spec_Rule_ALLOW
		deny     = corev1.Policy_Spec_Rule_DENY
		unknown  = corev1.User_Spec_TYPE_UNKNOWN
		human    = corev1.User_Spec_HUMAN
		workload = corev1.User_Spec_WORKLOAD
	)

	client := &corev1.Session{Status: &corev1.Session_Status{Type: corev1.Session_Status_CLIENT}}
	clientTPM := &corev1.Session{Status: &corev1.Session_Status{
		Type:           corev1.Session_Status_CLIENT,
		Authentication: newTstAuthentication(tpm, time.Minute),
	}}
	clientless := &corev1.Session{Status: &corev1.Session_Status{Type: corev1.Session_Status_CLIENTLESS}}

	allowRule := newTstRule("allow", 1, allow)
	humans := []corev1.User_Spec_Type{human}
	workloads := []corev1.User_Spec_Type{workload}
	both := []corev1.User_Spec_Type{human, workload}

	for _, tc := range []struct {
		name     string
		userType corev1.User_Spec_Type
		sess     *corev1.Session
		rules    []*corev1.Policy_Spec_Rule
		effect   corev1.Policy_Spec_Rule_Effect
		ruleName string
		isStepUp bool
	}{
		{"HUMAN with nil", human, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(nil, fido, totp), allowRule}, deny, "step-up", true},
		{"HUMAN with an empty list", human, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule([]corev1.User_Spec_Type{}, fido, totp), allowRule}, deny, "step-up", true},
		{"HUMAN with HUMAN", human, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(humans, fido, totp), allowRule}, deny, "step-up", true},
		{"HUMAN with WORKLOAD", human, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(workloads, fido, totp), allowRule}, allow, "allow", false},
		{"HUMAN with both", human, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(both, fido, totp), allowRule}, deny, "step-up", true},
		{"HUMAN with an unsupported Session", human, clientless, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(nil, fido, totp), allowRule}, deny, "step-up", false},
		{"unknown User type with nil", unknown, clientless, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(nil, fido, totp), allowRule}, deny, "step-up", false},
		{"unknown User type with HUMAN", unknown, clientless, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(humans, fido, totp), allowRule}, deny, "step-up", false},
		{"unknown User type with WORKLOAD", unknown, clientless, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(workloads, fido, totp), allowRule}, deny, "step-up", false},
		{"WORKLOAD with nil", workload, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(nil, fido, totp), allowRule}, allow, "allow", false},
		{"WORKLOAD with an empty list", workload, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule([]corev1.User_Spec_Type{}, fido, totp), allowRule}, allow, "allow", false},
		{"WORKLOAD with HUMAN", workload, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(humans, fido, totp), allowRule}, allow, "allow", false},
		{"clientless WORKLOAD with nil", workload, clientless, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(nil, fido, totp), allowRule}, allow, "allow", false},
		{"WORKLOAD without an ALLOW", workload, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(nil, fido, totp)}, deny, "", false},
		{"WORKLOAD with a DENY", workload, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(nil, fido, totp), newTstRule("deny", 0, deny), allowRule}, deny, "deny", false},
		{"WORKLOAD with WORKLOAD", workload, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(workloads, fido, totp), allowRule}, deny, "step-up", false},
		{"WORKLOAD with both", workload, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(both, fido, totp), allowRule}, deny, "step-up", false},
		{"WORKLOAD with WORKLOAD and a TPM", workload, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(workloads, tpm), allowRule}, deny, "step-up", true},
		{"WORKLOAD with both and a TPM", workload, client, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(both, fido, tpm), allowRule}, deny, "step-up", true},
		{"WORKLOAD with both and a satisfied TPM", workload, clientTPM, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(both, fido, tpm), allowRule}, allow, "allow", false},
		{"clientless WORKLOAD with both and a TPM", workload, clientless, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(both, fido, tpm), allowRule}, deny, "step-up", false},
		{"HUMAN with a rule per User type", human, clientTPM, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(humans, totp), newTstUserTypesRule(workloads, tpm), allowRule}, deny, "step-up", true},
		{"WORKLOAD with a rule per User type", workload, clientTPM, []*corev1.Policy_Spec_Rule{
			newTstUserTypesRule(humans, totp), newTstUserTypesRule(workloads, tpm), allowRule}, allow, "allow", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rules []*policyRule
			for _, rule := range tc.rules {
				rules = append(rules, &policyRule{rule: rule})
			}

			reqCtxMap := pbutils.MustConvertToMap(&corev1.RequestContext{
				User: &corev1.User{Spec: &corev1.User_Spec{Type: tc.userType}},
			})

			resp, err := srv.s.doGetDecision(t.Context(), reqCtxMap, rules, tc.sess, false)
			assert.Nil(t, err)
			assert.Equal(t, tc.effect, resp.effect)

			policyMatch := resp.reason.GetDetails().GetPolicyMatch()
			assert.Equal(t, tc.ruleName, policyMatch.GetRuleName())
			assert.Equal(t, tc.isStepUp, policyMatch.GetStepUp() != nil)
		})
	}
}

func TestGetUserType(t *testing.T) {
	for _, reqCtxMap := range []map[string]any{
		nil,
		{},
		{"user": "alice"},
		{"user": map[string]any{}},
		{"user": map[string]any{"spec": "WORKLOAD"}},
		{"user": map[string]any{"spec": map[string]any{}}},
		{"user": map[string]any{"spec": map[string]any{"type": "UNSUPPORTED"}}},
		{"user": map[string]any{"spec": map[string]any{"type": []any{"WORKLOAD"}}}},
	} {
		assert.Equal(t, corev1.User_Spec_TYPE_UNKNOWN, getUserType(reqCtxMap), "%+v", reqCtxMap)
	}

	for _, userType := range []corev1.User_Spec_Type{
		corev1.User_Spec_HUMAN,
		corev1.User_Spec_WORKLOAD,
	} {
		assert.Equal(t, userType, getUserType(map[string]any{
			"user": map[string]any{"spec": map[string]any{"type": userType.String()}},
		}))
	}
}

func TestAuthorizationStepUpUserTypes(t *testing.T) {
	srv, coreC := newAuthorizationService(t)
	di, err := srv.s.GetDownstreamInfo(t.Context(), "100.64.0.2")
	assert.Nil(t, err)

	const (
		totp     = corev1.Authenticator_Status_TOTP
		human    = corev1.User_Spec_HUMAN
		workload = corev1.User_Spec_WORKLOAD
	)

	for _, tc := range []struct {
		name         string
		userType     corev1.User_Spec_Type
		userTypes    []corev1.User_Spec_Type
		isAuthorized bool
		isStepUp     bool
	}{
		{"HUMAN with nil", human, nil, false, true},
		{"HUMAN with WORKLOAD", human, []corev1.User_Spec_Type{workload}, true, false},
		{"WORKLOAD with nil", workload, nil, true, false},
		{"WORKLOAD with WORKLOAD", workload, []corev1.User_Spec_Type{workload}, false, false},
		{"WORKLOAD with both", workload, []corev1.User_Spec_Type{human, workload}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			usr := pbutils.Clone(di.User).(*corev1.User)
			usr.Spec.Type = tc.userType
			assert.Nil(t, srv.s.cache.SetUser(usr))

			inlinePolicy := &corev1.InlinePolicy{Name: "step-up", Spec: &corev1.Policy_Spec{
				Rules: []*corev1.Policy_Spec_Rule{newTstUserTypesRule(tc.userTypes, totp)},
			}}

			resp, err := srv.Authorize(t.Context(), &coctovigilv1.AuthorizeRequest{
				ServiceUID: coreC.service.Metadata.Uid,
				SessionUID: di.Session.Metadata.Uid,
				Additional: &coctovigilv1.Authorization{InlinePolicies: []*corev1.InlinePolicy{inlinePolicy}},
			})
			assert.Nil(t, err)
			assert.Equal(t, tc.isAuthorized, resp.IsAuthorized)
			assert.Equal(t, tc.isStepUp, resp.Reason.Details.GetPolicyMatch().StepUp != nil)

			evalCtx, err := structpb.NewStruct(map[string]any{
				"user": map[string]any{"spec": map[string]any{"type": tc.userType.String()}},
			})
			assert.Nil(t, err)

			evaluation, err := srv.Evaluate(t.Context(), &coctovigilv1.EvaluateRequest{
				Ctx: evalCtx,
				InlinePolicies: []*coctovigilv1.EvaluateRequest_InlinePolicy{
					{Policy: inlinePolicy},
					{Policy: coreC.service.Spec.Authorization.InlinePolicies[0]},
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, tc.isAuthorized, evaluation.Effect == corev1.Policy_Spec_Rule_ALLOW)
		})
	}
}
