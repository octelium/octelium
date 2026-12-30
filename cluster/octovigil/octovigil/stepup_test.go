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
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
)

const (
	tstFIDO = corev1.Authenticator_Status_FIDO
	tstTOTP = corev1.Authenticator_Status_TOTP
	tstTPM  = corev1.Authenticator_Status_TPM

	tstAllow   = corev1.Policy_Spec_Rule_ALLOW
	tstDeny    = corev1.Policy_Spec_Rule_DENY
	tstRequire = corev1.Policy_Spec_Rule_REQUIRE

	tstPolicyMatch       = corev1.AccessLog_Entry_Common_Reason_POLICY_MATCH
	tstStepUpRequired    = corev1.AccessLog_Entry_Common_Reason_STEP_UP_REQUIRED
	tstStepUpUnsupported = corev1.AccessLog_Entry_Common_Reason_STEP_UP_UNSUPPORTED
)

func newTstAuthentication(typ corev1.Authenticator_Status_Type, age time.Duration) *corev1.Session_Status_Authentication {
	return &corev1.Session_Status_Authentication{
		SetAt: pbutils.Timestamp(time.Now().Add(-age)),
		Info: &corev1.Session_Status_Authentication_Info{
			Type: corev1.Session_Status_Authentication_Info_AUTHENTICATOR,
			Details: &corev1.Session_Status_Authentication_Info_Authenticator_{
				Authenticator: &corev1.Session_Status_Authentication_Info_Authenticator{
					AuthenticatorRef: &metav1.ObjectReference{Name: typ.String()},
					Type:             typ,
				},
			},
		},
	}
}

func newTstVerifiedAuthentication(age time.Duration) *corev1.Session_Status_Authentication {
	ret := newTstAuthentication(tstFIDO, age)
	ret.Info.GetAuthenticator().Info = &corev1.Session_Status_Authentication_Info_Authenticator_Info{
		Type: &corev1.Session_Status_Authentication_Info_Authenticator_Info_Fido{
			Fido: &corev1.Session_Status_Authentication_Info_Authenticator_Info_FIDO{
				UserPresent:  true,
				UserVerified: true,
			},
		},
	}
	return ret
}

func newTstMinutes(arg uint32) *metav1.Duration {
	return &metav1.Duration{Type: &metav1.Duration_Minutes{Minutes: arg}}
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

func newTstStepUpRule(name string, priority int32,
	stepUp *corev1.Policy_Spec_Rule_Requirement_StepUp) *corev1.Policy_Spec_Rule {
	ret := newTstRule(name, priority, tstRequire)
	ret.Requirement = &corev1.Policy_Spec_Rule_Requirement{
		Type: &corev1.Policy_Spec_Rule_Requirement_StepUp_{StepUp: stepUp},
	}
	return ret
}

func newTstStepUpCtx(userType corev1.User_Spec_Type, status *corev1.Session_Status) *corev1.RequestContext {
	return &corev1.RequestContext{
		User:    &corev1.User{Spec: &corev1.User_Spec{Type: userType}},
		Session: &corev1.Session{Status: status},
	}
}

func newTstPolicyRules(rules ...*corev1.Policy_Spec_Rule) []*policyRule {
	var ret []*policyRule
	for _, rule := range rules {
		ret = append(ret, &policyRule{rule: rule})
	}
	return ret
}

func TestGetStepUpAuthentication(t *testing.T) {
	refresh := &corev1.Session_Status_Authentication{
		SetAt: pbutils.Now(),
		Info: &corev1.Session_Status_Authentication_Info{
			Type: corev1.Session_Status_Authentication_Info_REFRESH_TOKEN,
			Aal:  corev1.Session_Status_Authentication_Info_AAL3,
		},
	}
	since := func(age time.Duration) *corev1.Policy_Spec_Rule_Requirement_StepUp {
		return &corev1.Policy_Spec_Rule_Requirement_StepUp{NotBefore: pbutils.Timestamp(time.Now().Add(-age))}
	}
	types := func(types ...corev1.Authenticator_Status_Type) *corev1.Policy_Spec_Rule_Requirement_StepUp {
		return &corev1.Policy_Spec_Rule_Requirement_StepUp{AuthenticatorTypes: types}
	}
	verified := &corev1.Policy_Spec_Rule_Requirement_StepUp{RequireUserVerification: true}
	current := func(arg *corev1.Session_Status_Authentication) *corev1.Session_Status {
		return &corev1.Session_Status{Authentication: arg}
	}

	for _, tc := range []struct {
		name        string
		status      *corev1.Session_Status
		stepUp      *corev1.Policy_Spec_Rule_Requirement_StepUp
		isSatisfied bool
	}{
		{"no status", nil, types(), false},
		{"refresh token", current(refresh), types(), false},
		{"FIDO", current(newTstAuthentication(tstFIDO, time.Minute)), types(), true},
		{"TOTP", current(newTstAuthentication(tstTOTP, time.Minute)), types(), true},
		{"TPM", current(newTstAuthentication(tstTPM, time.Minute)), types(), false},
		{"explicit TPM", current(newTstAuthentication(tstTPM, time.Minute)), types(tstTPM), false},
		{"FIDO with an explicit TPM", current(newTstAuthentication(tstFIDO, time.Minute)), types(tstTPM), false},
		{"unknown type", current(newTstAuthentication(corev1.Authenticator_Status_TYPE_UNKNOWN, time.Minute)), types(), false},
		{"other type", current(newTstAuthentication(tstTOTP, time.Minute)), types(tstFIDO), false},
		{"default maxAge", current(newTstAuthentication(tstFIDO, 59*time.Minute)), types(), true},
		{"beyond the default maxAge", current(newTstAuthentication(tstFIDO, 61*time.Minute)), types(), false},
		{"maxAge", current(newTstAuthentication(tstFIDO, 14*time.Minute)),
			&corev1.Policy_Spec_Rule_Requirement_StepUp{MaxAge: newTstMinutes(15)}, true},
		{"beyond the maxAge", current(newTstAuthentication(tstFIDO, 16*time.Minute)),
			&corev1.Policy_Spec_Rule_Requirement_StepUp{MaxAge: newTstMinutes(15)}, false},
		{"empty maxAge", current(newTstAuthentication(tstFIDO, time.Second)),
			&corev1.Policy_Spec_Rule_Requirement_StepUp{MaxAge: &metav1.Duration{}}, false},
		{"future", current(newTstAuthentication(tstFIDO, -time.Second)), types(), true},
		{"after notBefore", current(newTstAuthentication(tstFIDO, 5*time.Hour)), since(6 * time.Hour), true},
		{"before notBefore", current(newTstAuthentication(tstFIDO, time.Minute)), since(30 * time.Second), false},
		{"after notBefore and beyond the maxAge", current(newTstAuthentication(tstFIDO, 5*time.Hour)),
			&corev1.Policy_Spec_Rule_Requirement_StepUp{NotBefore: since(6 * time.Hour).NotBefore, MaxAge: newTstMinutes(15)}, false},
		{"user verification", current(newTstVerifiedAuthentication(time.Minute)), verified, true},
		{"no user verification", current(newTstAuthentication(tstFIDO, time.Minute)), verified, false},
		{"TOTP with user verification", current(newTstAuthentication(tstTOTP, time.Minute)), verified, false},
		{"explicit TOTP with user verification", current(newTstAuthentication(tstTOTP, time.Minute)),
			&corev1.Policy_Spec_Rule_Requirement_StepUp{
				RequireUserVerification: true, AuthenticatorTypes: types(tstTOTP).AuthenticatorTypes}, false},
		{"initial", &corev1.Session_Status{Authentication: refresh,
			InitialAuthentication: newTstAuthentication(tstFIDO, time.Minute)}, types(), true},
		{"last", &corev1.Session_Status{Authentication: refresh, LastAuthentications: []*corev1.Session_Status_Authentication{
			refresh, nil, newTstAuthentication(tstTPM, time.Minute), newTstAuthentication(tstTOTP, 14*time.Minute),
		}}, types(tstTOTP), true},
		{"no timestamp", current(&corev1.Session_Status_Authentication{
			Info: newTstAuthentication(tstFIDO, 0).Info,
		}), types(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.isSatisfied, getStepUpAuthentication(&corev1.Session{Status: tc.status},
				getEffectiveStepUp(tc.stepUp), time.Now()) != nil)
		})
	}

	assert.Nil(t, getStepUpAuthentication(nil, getEffectiveStepUp(types()), time.Now()))

	newest := newTstAuthentication(tstTOTP, time.Minute)
	assert.Same(t, newest, getStepUpAuthentication(&corev1.Session{Status: &corev1.Session_Status{
		Authentication:        newTstAuthentication(tstFIDO, 3*time.Minute),
		InitialAuthentication: newTstAuthentication(tstFIDO, 2*time.Minute),
		LastAuthentications: []*corev1.Session_Status_Authentication{
			newest, newTstAuthentication(tstFIDO, 4*time.Minute),
		},
	}}, getEffectiveStepUp(types()), time.Now()))
}

func TestGetUsableAuthenticatorTypes(t *testing.T) {
	const human = corev1.User_Spec_HUMAN
	const client = corev1.Session_Status_CLIENT
	const clientless = corev1.Session_Status_CLIENTLESS

	ref := &metav1.ObjectReference{Uid: "authenticator"}
	both := []corev1.Authenticator_Status_Type{tstFIDO, tstTOTP}
	totp := []corev1.Authenticator_Status_Type{tstTOTP}
	internal := &corev1.Session_Status_Authentication{
		Info: &corev1.Session_Status_Authentication_Info{
			Type: corev1.Session_Status_Authentication_Info_INTERNAL,
		},
	}

	for _, tc := range []struct {
		name string
		i    *corev1.RequestContext
		res  []corev1.Authenticator_Status_Type
	}{
		{"browser", newTstStepUpCtx(human, &corev1.Session_Status{Type: clientless, IsBrowser: true}), both},
		{"bound browser", newTstStepUpCtx(human, &corev1.Session_Status{Type: clientless, IsBrowser: true,
			RequiredAuthenticatorRef: ref}), both},
		{"passkey browser", newTstStepUpCtx(human, &corev1.Session_Status{Type: clientless, IsBrowser: true,
			InitialAuthentication: newTstAuthentication(tstFIDO, time.Hour)}), both},
		{"client", newTstStepUpCtx(human, &corev1.Session_Status{Type: client}), totp},
		{"bound client", newTstStepUpCtx(human, &corev1.Session_Status{Type: client,
			RequiredAuthenticatorRef: ref}), totp},
		{"clientless", newTstStepUpCtx(human, &corev1.Session_Status{Type: clientless}), nil},
		{"internal client", newTstStepUpCtx(human, &corev1.Session_Status{Type: client,
			InitialAuthentication: internal}), nil},
		{"WORKLOAD client", newTstStepUpCtx(corev1.User_Spec_WORKLOAD, &corev1.Session_Status{Type: client}), nil},
		{"WORKLOAD clientless", newTstStepUpCtx(corev1.User_Spec_WORKLOAD, &corev1.Session_Status{Type: clientless}), nil},
		{"WORKLOAD browser", newTstStepUpCtx(corev1.User_Spec_WORKLOAD,
			&corev1.Session_Status{Type: clientless, IsBrowser: true}), nil},
		{"unknown User type", newTstStepUpCtx(corev1.User_Spec_TYPE_UNKNOWN,
			&corev1.Session_Status{Type: clientless, IsBrowser: true}), nil},
		{"no Session", &corev1.RequestContext{User: &corev1.User{Spec: &corev1.User_Spec{Type: human}}}, nil},
		{"anonymous", &corev1.RequestContext{}, nil},
		{"nil", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.res, getUsableAuthenticatorTypes(tc.i))
		})
	}
}

func TestCombineStepUps(t *testing.T) {
	now := time.Now()
	stepUp := func(isVerified bool, maxAge *metav1.Duration, notBefore time.Duration,
		types ...corev1.Authenticator_Status_Type) *corev1.Policy_Spec_Rule_Requirement_StepUp {
		ret := &corev1.Policy_Spec_Rule_Requirement_StepUp{
			AuthenticatorTypes: types, MaxAge: maxAge, RequireUserVerification: isVerified,
		}
		if notBefore > 0 {
			ret.NotBefore = pbutils.Timestamp(now.Add(-notBefore))
		}
		return ret
	}

	for _, tc := range []struct {
		name    string
		stepUps []*corev1.Policy_Spec_Rule_Requirement_StepUp
		res     *corev1.Policy_Spec_Rule_Requirement_StepUp
	}{
		{"one", []*corev1.Policy_Spec_Rule_Requirement_StepUp{
			stepUp(false, newTstMinutes(15), 0, tstTOTP),
		}, stepUp(false, newTstMinutes(15), 0, tstTOTP)},
		{"maxAge", []*corev1.Policy_Spec_Rule_Requirement_StepUp{
			stepUp(false, newTstMinutes(15), 0, tstFIDO, tstTOTP),
			stepUp(false, newTstMinutes(5), 0, tstFIDO, tstTOTP),
			stepUp(false, nil, time.Hour, tstFIDO, tstTOTP),
		}, stepUp(false, newTstMinutes(5), time.Hour, tstFIDO, tstTOTP)},
		{"notBefore", []*corev1.Policy_Spec_Rule_Requirement_StepUp{
			stepUp(false, nil, 2*time.Hour, tstFIDO, tstTOTP),
			stepUp(false, nil, time.Hour, tstFIDO, tstTOTP),
			stepUp(false, nil, 3*time.Hour, tstFIDO, tstTOTP),
		}, stepUp(false, nil, time.Hour, tstFIDO, tstTOTP)},
		{"types", []*corev1.Policy_Spec_Rule_Requirement_StepUp{
			stepUp(false, newTstMinutes(5), 0, tstFIDO, tstTOTP),
			stepUp(false, newTstMinutes(15), 0, tstTOTP),
		}, stepUp(false, newTstMinutes(5), 0, tstTOTP)},
		{"user verification", []*corev1.Policy_Spec_Rule_Requirement_StepUp{
			stepUp(false, newTstMinutes(5), 0, tstFIDO, tstTOTP),
			stepUp(true, newTstMinutes(15), 0, tstFIDO),
		}, stepUp(true, newTstMinutes(5), 0, tstFIDO)},
		{"no common type", []*corev1.Policy_Spec_Rule_Requirement_StepUp{
			stepUp(false, newTstMinutes(15), 0, tstTOTP),
			stepUp(true, newTstMinutes(5), 0, tstFIDO),
		}, stepUp(false, newTstMinutes(15), 0, tstTOTP)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stepUps []*corev1.Policy_Spec_Rule_Requirement_StepUp
			for _, itm := range tc.stepUps {
				stepUps = append(stepUps, pbutils.Clone(itm).(*corev1.Policy_Spec_Rule_Requirement_StepUp))
			}
			assert.True(t, pbutils.IsEqual(tc.res, combineStepUps(stepUps)))
			for i, itm := range tc.stepUps {
				assert.True(t, pbutils.IsEqual(itm, stepUps[i]))
			}
		})
	}
}

func TestStepUpDecision(t *testing.T) {
	srv, _ := newAuthorizationService(t)

	const human = corev1.User_Spec_HUMAN

	browser := func(auth *corev1.Session_Status_Authentication) *corev1.RequestContext {
		return newTstStepUpCtx(human, &corev1.Session_Status{
			Type:           corev1.Session_Status_CLIENTLESS,
			IsBrowser:      true,
			Authentication: auth,
		})
	}
	pending := browser(nil)
	satisfied := browser(newTstAuthentication(tstFIDO, time.Minute))
	client := newTstStepUpCtx(human, &corev1.Session_Status{Type: corev1.Session_Status_CLIENT})
	clientless := newTstStepUpCtx(human, &corev1.Session_Status{Type: corev1.Session_Status_CLIENTLESS})
	workload := newTstStepUpCtx(corev1.User_Spec_WORKLOAD, &corev1.Session_Status{Type: corev1.Session_Status_CLIENT})
	totp := newTstAuthentication(tstTOTP, time.Minute)
	clientlessTOTP := newTstStepUpCtx(human, &corev1.Session_Status{
		Type: corev1.Session_Status_CLIENTLESS, Authentication: totp})
	workloadTOTP := newTstStepUpCtx(corev1.User_Spec_WORKLOAD, &corev1.Session_Status{
		Type: corev1.Session_Status_CLIENT, InitialAuthentication: totp, Authentication: totp,
		LastAuthentications: []*corev1.Session_Status_Authentication{totp}})

	getStepUpRule := func(name string, priority int32, types ...corev1.Authenticator_Status_Type) *corev1.Policy_Spec_Rule {
		return newTstStepUpRule(name, priority, &corev1.Policy_Spec_Rule_Requirement_StepUp{
			AuthenticatorTypes: types, MaxAge: newTstMinutes(15),
		})
	}

	stepUp := getStepUpRule("step-up", 0, tstFIDO)
	noMatch := getStepUpRule("step-up", 0, tstFIDO)
	noMatch.Condition = &corev1.Condition{Type: &corev1.Condition_Match{Match: "false"}}
	noRequirement := newTstRule("step-up", 0, tstRequire)
	unknownRequirement := newTstRule("step-up", 0, tstRequire)
	unknownRequirement.Requirement = &corev1.Policy_Spec_Rule_Requirement{}
	allow := newTstRule("allow", 0, tstAllow)
	deny := newTstRule("deny", 0, tstDeny)

	for _, tc := range []struct {
		name       string
		i          *corev1.RequestContext
		rules      []*corev1.Policy_Spec_Rule
		effect     corev1.Policy_Spec_Rule_Effect
		ruleName   string
		reasonType corev1.AccessLog_Entry_Common_Reason_Type
	}{
		{"required", pending, []*corev1.Policy_Spec_Rule{allow, stepUp}, tstDeny, "step-up", tstStepUpRequired},
		{"satisfied", satisfied, []*corev1.Policy_Spec_Rule{allow, stepUp}, tstAllow, "allow", tstPolicyMatch},
		{"no match", pending, []*corev1.Policy_Spec_Rule{allow, noMatch}, tstAllow, "allow", tstPolicyMatch},
		{"without an ALLOW", pending, []*corev1.Policy_Spec_Rule{stepUp}, tstDeny, "", 0},
		{"satisfied without an ALLOW", satisfied, []*corev1.Policy_Spec_Rule{stepUp}, tstDeny, "", 0},
		{"higher priority ALLOW", pending, []*corev1.Policy_Spec_Rule{newTstRule("allow", -1, tstAllow), stepUp},
			tstAllow, "allow", tstPolicyMatch},
		{"DENY of the same priority", pending, []*corev1.Policy_Spec_Rule{stepUp, allow, deny}, tstDeny, "deny", tstPolicyMatch},
		{"DENY of the same priority once satisfied", satisfied, []*corev1.Policy_Spec_Rule{stepUp, allow, deny},
			tstDeny, "deny", tstPolicyMatch},
		{"DENY of a lower priority", pending, []*corev1.Policy_Spec_Rule{
			stepUp, newTstRule("allow", 2, tstAllow), newTstRule("deny", 1, tstDeny)}, tstDeny, "deny", tstPolicyMatch},
		{"ALLOW before a DENY of a lower priority", pending, []*corev1.Policy_Spec_Rule{
			stepUp, newTstRule("allow", 1, tstAllow), newTstRule("deny", 2, tstDeny)}, tstDeny, "step-up", tstStepUpRequired},
		{"many", pending, []*corev1.Policy_Spec_Rule{
			newTstRule("allow", 1, tstAllow), getStepUpRule("other", 1, tstTOTP), stepUp}, tstDeny, "step-up", tstStepUpRequired},
		{"many with one satisfied", satisfied, []*corev1.Policy_Spec_Rule{
			newTstRule("allow", 1, tstAllow), getStepUpRule("other", 1, tstTOTP), stepUp}, tstDeny, "other", tstStepUpRequired},
		{"many with one after the ALLOW", satisfied, []*corev1.Policy_Spec_Rule{
			allow, getStepUpRule("other", 1, tstTOTP), stepUp}, tstAllow, "allow", tstPolicyMatch},
		{"client", client, []*corev1.Policy_Spec_Rule{allow, getStepUpRule("step-up", 0)}, tstDeny, "step-up", tstStepUpRequired},
		{"client with FIDO", client, []*corev1.Policy_Spec_Rule{allow, stepUp}, tstDeny, "step-up", tstStepUpUnsupported},
		{"client with one unsupported", client, []*corev1.Policy_Spec_Rule{newTstRule("allow", 1, tstAllow),
			getStepUpRule("other", 0), getStepUpRule("step-up", 1, tstFIDO)}, tstDeny, "step-up", tstStepUpUnsupported},
		{"client with TOTP and FIDO", client, []*corev1.Policy_Spec_Rule{newTstRule("allow", 1, tstAllow),
			getStepUpRule("other", 0, tstTOTP), stepUp}, tstDeny, "step-up", tstStepUpUnsupported},
		{"clientless", clientless, []*corev1.Policy_Spec_Rule{allow, stepUp}, tstDeny, "step-up", tstStepUpUnsupported},
		{"clientless with a TOTP authentication", clientlessTOTP, []*corev1.Policy_Spec_Rule{allow, getStepUpRule("step-up", 0)},
			tstDeny, "step-up", tstStepUpUnsupported},
		{"WORKLOAD", workload, []*corev1.Policy_Spec_Rule{allow, getStepUpRule("step-up", 0)}, tstDeny, "step-up", tstStepUpUnsupported},
		{"WORKLOAD with a TOTP authentication", workloadTOTP, []*corev1.Policy_Spec_Rule{allow, getStepUpRule("step-up", 0)},
			tstDeny, "step-up", tstStepUpUnsupported},
		{"WORKLOAD with a DENY", workload, []*corev1.Policy_Spec_Rule{allow, stepUp, deny}, tstDeny, "deny", tstPolicyMatch},
		{"WORKLOAD without an ALLOW", workload, []*corev1.Policy_Spec_Rule{stepUp}, tstDeny, "", 0},
		{"no Session", &corev1.RequestContext{}, []*corev1.Policy_Spec_Rule{allow, stepUp}, tstDeny, "step-up", tstStepUpUnsupported},
		{"nil", nil, []*corev1.Policy_Spec_Rule{allow, stepUp}, tstDeny, "step-up", tstStepUpUnsupported},
		{"no requirement", satisfied, []*corev1.Policy_Spec_Rule{allow, noRequirement}, tstDeny, "step-up", tstPolicyMatch},
		{"unknown requirement", satisfied, []*corev1.Policy_Spec_Rule{allow, unknownRequirement}, tstDeny, "step-up", tstPolicyMatch},
		{"unknown effect", satisfied, []*corev1.Policy_Spec_Rule{allow, newTstRule("unknown", 0, 1000)}, tstDeny, "unknown", tstPolicyMatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := srv.s.doGetDecision(t.Context(), nil, newTstPolicyRules(tc.rules...), tc.i)
			assert.Nil(t, err)
			assert.Equal(t, tc.effect, resp.effect)
			assert.Equal(t, tc.reasonType, resp.reason.GetType())
			assert.Equal(t, tc.ruleName, resp.reason.GetDetails().GetPolicyMatch().GetRuleName())
			if tc.reasonType != tstPolicyMatch && tc.reasonType != 0 {
				assert.NotNil(t, resp.reason.Details.StepUp.Requirement)
				assert.Equal(t, tc.reasonType == tstStepUpUnsupported,
					len(intersectAuthenticatorTypes(resp.reason.Details.StepUp.Requirement.AuthenticatorTypes,
						getUsableAuthenticatorTypes(tc.i))) == 0)
				assert.Nil(t, resp.reason.Details.StepUp.AuthenticatorRef)
			} else if resp.effect == tstDeny {
				assert.Nil(t, resp.reason.GetDetails().GetStepUp())
			}
		})
	}
}

func TestStepUpDecisionPriorities(t *testing.T) {
	srv, _ := newAuthorizationService(t)

	i := newTstStepUpCtx(corev1.User_Spec_HUMAN, &corev1.Session_Status{
		Type:           corev1.Session_Status_CLIENTLESS,
		IsBrowser:      true,
		Authentication: newTstAuthentication(tstFIDO, time.Minute),
	})

	newRules := func(priority int32) []*corev1.Policy_Spec_Rule {
		return []*corev1.Policy_Spec_Rule{
			newTstRule("allow", priority, tstAllow),
			newTstStepUpRule("unmet", priority, &corev1.Policy_Spec_Rule_Requirement_StepUp{
				AuthenticatorTypes: []corev1.Authenticator_Status_Type{tstTOTP},
			}),
			newTstStepUpRule("satisfied", priority, &corev1.Policy_Spec_Rule_Requirement_StepUp{}),
			newTstRule("deny", priority, tstDeny),
		}
	}
	all := append(newRules(-1), append(newRules(0), newRules(1)...)...)

	for mask := range 1 << len(all) {
		var rules []*corev1.Policy_Spec_Rule
		for i, rule := range all {
			if mask&(1<<i) != 0 {
				rules = append(rules, rule)
			}
		}

		effect, reasonType, isSatisfied := tstDeny, corev1.AccessLog_Entry_Common_Reason_Type(0), false
		for priority := int32(-1); priority <= 1; priority++ {
			has := func(name string) bool {
				return slices.ContainsFunc(rules, func(rule *corev1.Policy_Spec_Rule) bool {
					return rule.Name == name && (rule.Priority == priority ||
						(rule.Priority < priority && rule.Effect == tstRequire))
				})
			}
			if has("deny") {
				reasonType = tstPolicyMatch
				break
			}
			if has("allow") {
				if has("unmet") {
					reasonType = tstStepUpRequired
				} else {
					effect, reasonType, isSatisfied = tstAllow, tstPolicyMatch, has("satisfied")
				}
				break
			}
		}

		resp, err := srv.s.doGetDecision(t.Context(), nil, newTstPolicyRules(rules...), i)
		if !assert.Nil(t, err) || !assert.Equal(t, effect, resp.effect, "%b", mask) ||
			!assert.Equal(t, reasonType, resp.reason.GetType(), "%b", mask) ||
			!assert.Equal(t, isSatisfied, resp.reason.GetDetails().GetStepUp().GetAuthenticatorRef() != nil, "%b", mask) {
			return
		}
	}
}

func TestStepUpDecisionDetails(t *testing.T) {
	srv, _ := newAuthorizationService(t)

	allow := newTstRule("allow", 0, tstAllow)
	fido := newTstAuthentication(tstFIDO, 30*time.Minute)
	totp := newTstAuthentication(tstTOTP, 10*time.Minute)

	getDecision := func(authentications []*corev1.Session_Status_Authentication,
		stepUps ...*corev1.Policy_Spec_Rule_Requirement_StepUp) *getDecisionResp {
		rules := []*corev1.Policy_Spec_Rule{allow}
		for i, stepUp := range stepUps {
			rules = append(rules, newTstStepUpRule(fmt.Sprintf("step-up-%d", i), 0, stepUp))
		}
		resp, err := srv.s.doGetDecision(t.Context(), nil, newTstPolicyRules(rules...),
			newTstStepUpCtx(corev1.User_Spec_HUMAN, &corev1.Session_Status{
				Type:                corev1.Session_Status_CLIENTLESS,
				IsBrowser:           true,
				LastAuthentications: authentications,
			}))
		assert.Nil(t, err)
		return resp
	}
	hour := &metav1.Duration{Type: &metav1.Duration_Hours{Hours: 1}}

	{
		resp := getDecision(nil, &corev1.Policy_Spec_Rule_Requirement_StepUp{})
		assert.True(t, pbutils.IsEqual(&corev1.AccessLog_Entry_Common_Reason_Details_StepUp{
			Requirement: &corev1.Policy_Spec_Rule_Requirement_StepUp{
				AuthenticatorTypes: []corev1.Authenticator_Status_Type{tstFIDO, tstTOTP},
				MaxAge:             hour,
			},
		}, resp.reason.Details.StepUp))
	}
	{
		resp := getDecision([]*corev1.Session_Status_Authentication{totp},
			&corev1.Policy_Spec_Rule_Requirement_StepUp{MaxAge: newTstMinutes(5)},
			&corev1.Policy_Spec_Rule_Requirement_StepUp{},
			&corev1.Policy_Spec_Rule_Requirement_StepUp{RequireUserVerification: true, MaxAge: newTstMinutes(30)})
		assert.Equal(t, tstStepUpRequired, resp.reason.Type)
		assert.Equal(t, "step-up-0", resp.reason.Details.GetPolicyMatch().RuleName)
		assert.True(t, pbutils.IsEqual(&corev1.AccessLog_Entry_Common_Reason_Details_StepUp{
			Requirement: &corev1.Policy_Spec_Rule_Requirement_StepUp{
				AuthenticatorTypes:      []corev1.Authenticator_Status_Type{tstFIDO},
				MaxAge:                  newTstMinutes(5),
				RequireUserVerification: true,
			},
		}, resp.reason.Details.StepUp))
	}
	{
		resp := getDecision([]*corev1.Session_Status_Authentication{fido, totp},
			&corev1.Policy_Spec_Rule_Requirement_StepUp{AuthenticatorTypes: []corev1.Authenticator_Status_Type{tstFIDO}},
			&corev1.Policy_Spec_Rule_Requirement_StepUp{MaxAge: newTstMinutes(15)})
		assert.Equal(t, tstAllow, resp.effect)
		assert.Equal(t, "allow", resp.reason.Details.GetPolicyMatch().RuleName)
		assert.True(t, pbutils.IsEqual(&corev1.AccessLog_Entry_Common_Reason_Details_StepUp{
			Requirement: &corev1.Policy_Spec_Rule_Requirement_StepUp{
				AuthenticatorTypes: []corev1.Authenticator_Status_Type{tstFIDO},
				MaxAge:             newTstMinutes(15),
			},
			AuthenticatorRef:  totp.Info.GetAuthenticator().AuthenticatorRef,
			AuthenticatorType: tstTOTP,
			AuthenticatedAt:   totp.SetAt,
		}, resp.reason.Details.StepUp))
	}
	{
		resp := getDecision([]*corev1.Session_Status_Authentication{fido})
		assert.Equal(t, tstAllow, resp.effect)
		assert.Nil(t, resp.reason.Details.StepUp)
	}
}

func TestStepUpBodyOmitted(t *testing.T) {
	srv, _ := newAuthorizationService(t)

	stepUp := newTstStepUpRule("step-up", 0, &corev1.Policy_Spec_Rule_Requirement_StepUp{})
	stepUp.Condition = &corev1.Condition{Type: &corev1.Condition_Match{Match: `ctx.request.http.bodyMap.amount > 100`}}

	for _, tc := range []struct {
		name           string
		authentication *corev1.Session_Status_Authentication
		reqCtxMap      map[string]any
		isBodyOmitted  bool
		effect         corev1.Policy_Spec_Rule_Effect
	}{
		{"not matched", nil, map[string]any{"bodyMap": map[string]any{"amount": int64(5)}}, false, tstAllow},
		{"matched", nil, map[string]any{"bodyMap": map[string]any{"amount": int64(500)}}, false, tstDeny},
		{"omitted", nil, map[string]any{"isBodyOmitted": true}, true, tstDeny},
		{"omitted and satisfied", newTstAuthentication(tstTOTP, time.Minute),
			map[string]any{"isBodyOmitted": true}, true, tstAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := newTstStepUpCtx(corev1.User_Spec_HUMAN, &corev1.Session_Status{
				Type: corev1.Session_Status_CLIENT, Authentication: tc.authentication,
			})
			i.Request = &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{
				Http: &corev1.RequestContext_Request_HTTP{IsBodyOmitted: tc.isBodyOmitted},
			}}

			resp, err := srv.s.doGetDecision(t.Context(), map[string]any{"request": map[string]any{"http": tc.reqCtxMap}},
				newTstPolicyRules(newTstRule("allow", 1, tstAllow), stepUp), i)
			assert.Nil(t, err)
			assert.Equal(t, tc.effect, resp.effect)
			if tc.effect == tstDeny {
				assert.Equal(t, tstStepUpRequired, resp.reason.Type)
			}
		})
	}
}

func TestAuthorizationStepUp(t *testing.T) {
	srv, coreC := newAuthorizationService(t)
	di, err := srv.s.GetDownstreamInfo(t.Context(), "100.64.0.2")
	assert.Nil(t, err)

	additional := &coctovigilv1.Authorization{InlinePolicies: []*corev1.InlinePolicy{{
		Name: "step-up", Spec: &corev1.Policy_Spec{Rules: []*corev1.Policy_Spec_Rule{
			newTstStepUpRule("step-up", -1, &corev1.Policy_Spec_Rule_Requirement_StepUp{
				MaxAge: newTstMinutes(15),
			}),
		}},
	}}}

	authorize := func(userType corev1.User_Spec_Type, auth *corev1.Session_Status_Authentication) *coctovigilv1.AuthorizeResponse {
		usr := pbutils.Clone(di.User).(*corev1.User)
		usr.Spec.Type = userType
		assert.Nil(t, srv.s.cache.SetUser(usr))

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
		newTstAuthentication(tstTOTP, 16*time.Minute),
		newTstAuthentication(tstTPM, time.Minute),
	} {
		resp := authorize(corev1.User_Spec_HUMAN, auth)
		assert.False(t, resp.IsAuthorized)
		assert.Equal(t, tstStepUpRequired, resp.Reason.Type)
		assert.Equal(t, "step-up", resp.Reason.Details.GetPolicyMatch().RuleName)
		assert.True(t, pbutils.IsEqual(&corev1.Policy_Spec_Rule_Requirement_StepUp{
			AuthenticatorTypes: []corev1.Authenticator_Status_Type{tstFIDO, tstTOTP},
			MaxAge:             newTstMinutes(15),
		}, resp.Reason.Details.StepUp.Requirement))
	}

	auth := newTstAuthentication(tstTOTP, time.Minute)
	resp := authorize(corev1.User_Spec_HUMAN, auth)
	assert.True(t, resp.IsAuthorized)
	assert.Equal(t, tstPolicyMatch, resp.Reason.Type)
	assert.Equal(t, "allow", resp.Reason.Details.GetPolicyMatch().RuleName)
	assert.Equal(t, tstTOTP, resp.Reason.Details.StepUp.AuthenticatorType)
	assert.True(t, pbutils.IsEqual(auth.SetAt, resp.Reason.Details.StepUp.AuthenticatedAt))

	for _, auth := range []*corev1.Session_Status_Authentication{nil, auth} {
		resp := authorize(corev1.User_Spec_WORKLOAD, auth)
		assert.False(t, resp.IsAuthorized)
		assert.Equal(t, tstStepUpUnsupported, resp.Reason.Type)
	}
}
