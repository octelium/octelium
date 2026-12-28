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
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"reflect"
	"sync"
	"testing"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/octovigil/octovigil/acache"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestGetDecision(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(tst.C.OcteliumC)

	genSvcWithNS := func(ns string, auth *corev1.Service_Spec_Authorization) *corev1.Service {
		svc, err := adminSrv.CreateService(ctx, &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: fmt.Sprintf("%s.%s", utilrand.GetRandomStringCanonical(8), ns),
			},
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{
							Url: "https://example.com",
						},
					},
				},
				Authorization: auth,
			},
		})
		assert.Nil(t, err)
		return svc
	}

	genSvc := func(auth *corev1.Service_Spec_Authorization) *corev1.Service {
		return genSvcWithNS("default", auth)
	}

	genGroup := func(auth *corev1.Group_Spec_Authorization) *corev1.Group {
		ret, err := adminSrv.CreateGroup(ctx, &corev1.Group{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Group_Spec{

				Authorization: auth,
			},
		})
		assert.Nil(t, err)
		return ret
	}

	genPolicy := func(spec *corev1.Policy_Spec) *corev1.Policy {
		ret, err := adminSrv.CreatePolicy(ctx, &corev1.Policy{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: spec,
		})
		assert.Nil(t, err)
		return ret
	}

	genPolicyWithParent := func(spec *corev1.Policy_Spec, parent *corev1.Policy) *corev1.Policy {
		ret, err := adminSrv.CreatePolicy(ctx, &corev1.Policy{
			Metadata: &metav1.Metadata{
				Name: fmt.Sprintf("%s.%s", utilrand.GetRandomStringCanonical(8), parent.Metadata.Name),
			},
			Spec: spec,
		})
		assert.Nil(t, err)
		return ret
	}

	genNamespace := func(auth *corev1.Namespace_Spec_Authorization) *corev1.Namespace {
		ret, err := adminSrv.CreateNamespace(ctx, &corev1.Namespace{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Namespace_Spec{

				Authorization: auth,
			},
		})
		assert.Nil(t, err)
		return ret
	}

	t.Run("no policies", func(t *testing.T) {
		svc, err := adminSrv.CreateService(ctx, tests.GenService(""))
		assert.Nil(t, err)
		svcV, err := fakeC.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
		assert.Nil(t, err)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svcV)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
	})

	t.Run("svc allow", func(t *testing.T) {
		svc := genSvc(&corev1.Service_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,

								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `1 == 1`,
									},
								},
							},
						},
					},
				},
			},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)

		{
			svc.Spec.Authorization.InlinePolicies[0].Spec.IsDisabled = true
			srv.cache.SetService(svc)

			resp, err := srv.getDecision(ctx, &getDecisionReq{
				i: &corev1.RequestContext{
					Service: svc,
					Session: usr.Session,
					User:    usr.Usr,
					Device:  usr.Device,
					Groups:  usr.MustGetGroups(ctx),
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
		}

		{
			svc.Spec.Authorization.InlinePolicies[0].Spec.IsDisabled = false
			srv.cache.SetService(svc)

			resp, err := srv.getDecision(ctx, &getDecisionReq{
				i: &corev1.RequestContext{
					Service: svc,
					Session: usr.Session,
					User:    usr.Usr,
					Device:  usr.Device,
					Groups:  usr.MustGetGroups(ctx),
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
			assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
		}
	})

	t.Run("svc allow condition", func(t *testing.T) {

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		svc := genSvc(&corev1.Service_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,
								Condition: &corev1.Condition{

									Type: &corev1.Condition_All_{
										All: &corev1.Condition_All{
											Of: []*corev1.Condition{
												{
													Type: &corev1.Condition_Match{
														Match: fmt.Sprintf(`ctx.user.metadata.name == "%s"`, usr.Usr.Metadata.Name),
													},
												},
												{
													Type: &corev1.Condition_Match{
														Match: fmt.Sprintf(`ctx.user.metadata.uid == "%s"`, usr.Usr.Metadata.Uid),
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("svc allow condition with attrs", func(t *testing.T) {

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		attrs, err := structpb.NewStruct(map[string]any{
			"k1": "v1",
			"k2": "v2",
		})
		assert.Nil(t, err)

		svc := genSvc(&corev1.Service_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Attrs: attrs,
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,
								Condition: &corev1.Condition{

									Type: &corev1.Condition_All_{
										All: &corev1.Condition_All{
											Of: []*corev1.Condition{
												{
													Type: &corev1.Condition_Match{
														Match: fmt.Sprintf(`ctx.user.metadata.name == "%s"`, usr.Usr.Metadata.Name),
													},
												},
												{
													Type: &corev1.Condition_Match{
														Match: fmt.Sprintf(`ctx.user.metadata.uid == "%s"`, usr.Usr.Metadata.Uid),
													},
												},
												{
													Type: &corev1.Condition_Match{
														Match: `attrs.k1 == "v1"`,
													},
												},
												{
													Type: &corev1.Condition_Match{
														Match: `attrs.k2 in ["v2", "v3"]`,
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("svc allow and deny", func(t *testing.T) {
		svc := genSvc(&corev1.Service_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `1 == 1`,
									},
								},
							},
							{
								Effect: corev1.Policy_Spec_Rule_DENY,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
	})

	t.Run("svc deny/group allow", func(t *testing.T) {
		svc := genSvc(&corev1.Service_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_DENY,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		grp := genGroup(&corev1.Group_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		})

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, []string{
			grp.Metadata.Name,
		},
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
	})

	t.Run("group allow", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		grp := genGroup(&corev1.Group_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		})

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, []string{
			grp.Metadata.Name,
		},
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("group allow/user deny", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		grp := genGroup(&corev1.Group_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		})

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, []string{
			grp.Metadata.Name,
		},
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		usr.Usr.Spec.Authorization = &corev1.User_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_DENY,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		}
		usr.Usr, err = adminSrv.UpdateUser(ctx, usr.Usr)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
	})

	t.Run("user allow", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		usr.Usr.Spec.Authorization = &corev1.User_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		}
		usr.Usr, err = adminSrv.UpdateUser(ctx, usr.Usr)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("allow namespace", func(t *testing.T) {

		ns := genNamespace(&corev1.Namespace_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		})
		svc := genSvcWithNS(ns.Metadata.Name, nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("deny namespace/allow svc", func(t *testing.T) {

		ns := genNamespace(&corev1.Namespace_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_DENY,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		})
		svc := genSvcWithNS(ns.Metadata.Name, &corev1.Service_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
	})

	t.Run("no inline", func(t *testing.T) {
		p1 := genPolicy(&corev1.Policy_Spec{
			Rules: []*corev1.Policy_Spec_Rule{
				{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})

		svc := genSvc(&corev1.Service_Spec_Authorization{
			Policies: []string{p1.Metadata.Name},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		{
			resp, err := srv.getDecision(ctx, &getDecisionReq{
				i: &corev1.RequestContext{
					Service: svc,
					Session: usr.Session,
					User:    usr.Usr,
					Device:  usr.Device,
					Groups:  usr.MustGetGroups(ctx),
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
			assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
		}

		{
			p1.Spec.IsDisabled = true
			srv.cache.SetPolicy(p1)

			resp, err := srv.getDecision(ctx, &getDecisionReq{
				i: &corev1.RequestContext{
					Service: svc,
					Session: usr.Session,
					User:    usr.Usr,
					Device:  usr.Device,
					Groups:  usr.MustGetGroups(ctx),
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
			assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)

			p1.Spec.IsDisabled = false
			srv.cache.SetPolicy(p1)
		}

		p2 := genPolicy(&corev1.Policy_Spec{
			Rules: []*corev1.Policy_Spec_Rule{
				{
					Effect: corev1.Policy_Spec_Rule_DENY,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})

		svc.Spec.Authorization.Policies = append(svc.Spec.Authorization.Policies, p2.Metadata.Name)

		{
			resp, err := srv.getDecision(ctx, &getDecisionReq{
				i: &corev1.RequestContext{
					Service: svc,
					Session: usr.Session,
					User:    usr.Usr,
					Device:  usr.Device,
					Groups:  usr.MustGetGroups(ctx),
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
			assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
		}

		{
			p2.Spec.IsDisabled = true
			srv.cache.SetPolicy(p2)

			resp, err := srv.getDecision(ctx, &getDecisionReq{
				i: &corev1.RequestContext{
					Service: svc,
					Session: usr.Session,
					User:    usr.Usr,
					Device:  usr.Device,
					Groups:  usr.MustGetGroups(ctx),
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
			assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)

			p2.Spec.IsDisabled = false
			srv.cache.SetPolicy(p2)
		}
	})

	t.Run("inline AND no inline", func(t *testing.T) {
		p1 := genPolicy(&corev1.Policy_Spec{
			Rules: []*corev1.Policy_Spec_Rule{
				{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})

		svc := genSvc(&corev1.Service_Spec_Authorization{
			Policies: []string{p1.Metadata.Name},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		{
			resp, err := srv.getDecision(ctx, &getDecisionReq{
				i: &corev1.RequestContext{
					Service: svc,
					Session: usr.Session,
					User:    usr.Usr,
					Device:  usr.Device,
					Groups:  usr.MustGetGroups(ctx),
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
			assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
		}

		svc.Spec.Authorization.InlinePolicies = []*corev1.InlinePolicy{
			{
				Spec: &corev1.Policy_Spec{
					Rules: []*corev1.Policy_Spec_Rule{
						{
							Effect: corev1.Policy_Spec_Rule_DENY,
							Condition: &corev1.Condition{
								Type: &corev1.Condition_Match{
									Match: `2 > 1`,
								},
							},
						},
					},
				},
			},
		}

		{
			resp, err := srv.getDecision(ctx, &getDecisionReq{
				i: &corev1.RequestContext{
					Service: svc,
					Session: usr.Session,
					User:    usr.Usr,
					Device:  usr.Device,
					Groups:  usr.MustGetGroups(ctx),
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
			assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
		}
	})

	t.Run("session allow", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		usr.Session.Spec.Authorization = &corev1.Session_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		}

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("session allow/svc deny", func(t *testing.T) {
		svc := genSvc(&corev1.Service_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_DENY,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		usr.Session.Spec.Authorization = &corev1.Session_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `2 > 1`,
									},
								},
							},
						},
					},
				},
			},
		}

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
	})

	t.Run("import basic", func(t *testing.T) {

		p1 := genPolicy(&corev1.Policy_Spec{
			Rules: []*corev1.Policy_Spec_Rule{
				{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})

		p2 := genPolicyWithParent(&corev1.Policy_Spec{}, p1)
		svc := genSvc(&corev1.Service_Spec_Authorization{
			Policies: []string{p2.Metadata.Name},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
		assert.Equal(t, p1.Metadata.Uid,
			resp.reason.GetDetails().GetPolicyMatch().GetPolicy().PolicyRef.Uid)
	})

	t.Run("import with attrs", func(t *testing.T) {

		p1Attrs, err := structpb.NewStruct(map[string]any{
			"k1": "v11",
		})
		assert.Nil(t, err)
		p1 := genPolicy(&corev1.Policy_Spec{
			Attrs: p1Attrs,
			Rules: []*corev1.Policy_Spec_Rule{
				{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{

						Type: &corev1.Condition_All_{
							All: &corev1.Condition_All{
								Of: []*corev1.Condition{
									{
										Type: &corev1.Condition_Match{
											Match: `2 > 1`,
										},
									},
									{
										Type: &corev1.Condition_Match{
											Match: `attrs.k1 == "v11"`,
										},
									},
								},
							},
						},
					},
				},
			},
		})

		p2 := genPolicyWithParent(&corev1.Policy_Spec{}, p1)
		svc := genSvc(&corev1.Service_Spec_Authorization{
			Policies: []string{p2.Metadata.Name},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
		assert.Equal(t, p1.Metadata.Uid,
			resp.reason.GetDetails().GetPolicyMatch().GetPolicy().PolicyRef.Uid)
	})

	/*
		t.Run("import in inline", func(t *testing.T) {

			p1 := genPolicy(&corev1.Policy_Spec{
				Rules: []*corev1.Policy_Spec_Rule{
					{
						Effect: corev1.Policy_Spec_Rule_ALLOW,
						Conditions: []*metav1.Condition{
							{
								Type: &metav1.Condition_All_{
									All: &metav1.Condition_All{
										Expressions: []string{
											`2 > 1`,
										},
									},
								},
							},
						},
					},
				},
			})

			svc := genSvc(&corev1.Service_Spec_Authorization{
				InlinePolicies: []*corev1.InlinePolicy{
					{
						Spec: &corev1.Policy_Spec{
							ImportRulesFromPolicies: []string{p1.Metadata.Name},
						},
					},
				},
			})

			srv, err := New(ctx, tst.C.OcteliumC)
			assert.Nil(t, err)
			srv.cache.SetService(svc)

			usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
				corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			assert.Nil(t, err)
			srv.cache.SetUser(usr.Usr)

			resp, err := srv.getDecision(ctx, &getDecisionReq{
				i: &corev1.RequestContext{
					Service: svc,
					Session: usr.Session,
					User:    usr.Usr,
					Device:  usr.Device,
					Groups:  usr.MustGetGroups(ctx),
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
			assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
		})
	*/

	/*
		t.Run("import circular", func(t *testing.T) {

			p1 := genPolicy(&corev1.Policy_Spec{
				Rules: []*corev1.Policy_Spec_Rule{
					{
						Effect: corev1.Policy_Spec_Rule_ALLOW,
						Conditions: []*metav1.Condition{
							{
								Type: &metav1.Condition_All_{
									All: &metav1.Condition_All{
										Expressions: []string{
											`2 > 1`,
										},
									},
								},
							},
						},
					},
				},
			})

			p2 := genPolicy(&corev1.Policy_Spec{
				ImportRulesFromPolicies: []string{p1.Metadata.Name},
			})

			p1.Spec.ImportRulesFromPolicies = []string{
				p2.Metadata.Name,
			}
			p1, err = tst.C.OcteliumC.CoreC().UpdatePolicy(ctx, p1)
			assert.Nil(t, err)

			svc := genSvc(&corev1.Service_Spec_Authorization{
				Policies: []string{p2.Metadata.Name},
			})

			srv, err := New(ctx, tst.C.OcteliumC)
			assert.Nil(t, err)
			srv.cache.SetService(svc)

			usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
				corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			assert.Nil(t, err)
			srv.cache.SetUser(usr.Usr)

			resp, err := srv.getDecision(ctx, &getDecisionReq{
				i: &corev1.RequestContext{
					Service: svc,
					Session: usr.Session,
					User:    usr.Usr,
					Device:  usr.Device,
					Groups:  usr.MustGetGroups(ctx),
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
			assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
			assert.Equal(t, p2.Metadata.Uid,
				resp.reason.GetDetails().GetPolicyMatch().GetPolicy().PolicyRef.Uid)
		})
	*/

	t.Run("enforcement ignore", func(t *testing.T) {

		p1 := genPolicy(&corev1.Policy_Spec{
			EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{
				{
					Effect: corev1.Policy_Spec_EnforcementRule_IGNORE,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
			Rules: []*corev1.Policy_Spec_Rule{
				{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})

		svc := genSvc(&corev1.Service_Spec_Authorization{
			Policies: []string{p1.Metadata.Name},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
	})

	t.Run("enforcement ignore with attrs ", func(t *testing.T) {

		p1Attrs, err := structpb.NewStruct(map[string]any{
			"k1": "v12",
		})
		assert.Nil(t, err)

		p1 := genPolicy(&corev1.Policy_Spec{
			Attrs: p1Attrs,
			EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{
				{
					Effect: corev1.Policy_Spec_EnforcementRule_IGNORE,
					Condition: &corev1.Condition{

						Type: &corev1.Condition_All_{
							All: &corev1.Condition_All{
								Of: []*corev1.Condition{
									{
										Type: &corev1.Condition_Match{
											Match: `2 > 1`,
										},
									},
									{
										Type: &corev1.Condition_Match{
											Match: `attrs.k1 == "v12"`,
										},
									},
								},
							},
						},
					},
				},
			},
			Rules: []*corev1.Policy_Spec_Rule{
				{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})

		svc := genSvc(&corev1.Service_Spec_Authorization{
			Policies: []string{p1.Metadata.Name},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
	})

	t.Run("enforcement ignore AND enforce", func(t *testing.T) {

		p1 := genPolicy(&corev1.Policy_Spec{
			EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{
				{
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
					Effect: corev1.Policy_Spec_EnforcementRule_IGNORE,
				},
				{
					Effect: corev1.Policy_Spec_EnforcementRule_ENFORCE,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
			Rules: []*corev1.Policy_Spec_Rule{
				{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})

		svc := genSvc(&corev1.Service_Spec_Authorization{
			Policies: []string{p1.Metadata.Name},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("import with enforcement in child", func(t *testing.T) {

		p1 := genPolicy(&corev1.Policy_Spec{

			Rules: []*corev1.Policy_Spec_Rule{
				{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})

		p2 := genPolicyWithParent(&corev1.Policy_Spec{
			EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{
				{
					Effect: corev1.Policy_Spec_EnforcementRule_IGNORE,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		}, p1)
		svc := genSvc(&corev1.Service_Spec_Authorization{
			Policies: []string{p2.Metadata.Name},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
		assert.Equal(t, p1.Metadata.Uid,
			resp.reason.GetDetails().GetPolicyMatch().GetPolicy().PolicyRef.Uid)
	})

	t.Run("import with enforcement in both parent and child", func(t *testing.T) {

		p1 := genPolicy(&corev1.Policy_Spec{
			EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{
				{
					Effect: corev1.Policy_Spec_EnforcementRule_IGNORE,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
			Rules: []*corev1.Policy_Spec_Rule{
				{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})

		p2 := genPolicyWithParent(&corev1.Policy_Spec{
			EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{
				{
					Effect: corev1.Policy_Spec_EnforcementRule_IGNORE,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		}, p1)
		svc := genSvc(&corev1.Service_Spec_Authorization{
			Policies: []string{p2.Metadata.Name},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
	})

	t.Run("override", func(t *testing.T) {
		svc := genSvc(&corev1.Service_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,

								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `1 == 1`,
									},
								},
							},
						},
					},
				},
			},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)

		svc.Spec.Authorization.InlinePolicies[0].Spec.Rules = append(
			svc.Spec.Authorization.InlinePolicies[0].Spec.Rules,
			&corev1.Policy_Spec_Rule{
				Effect: corev1.Policy_Spec_Rule_DENY,
				Condition: &corev1.Condition{
					Type: &corev1.Condition_MatchAny{
						MatchAny: true,
					},
				},
			},
		)

		srv.cache.SetService(svc)

		resp, err = srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)

		svc.Spec.Authorization.InlinePolicies[0].Spec.Rules = append(
			svc.Spec.Authorization.InlinePolicies[0].Spec.Rules,
			&corev1.Policy_Spec_Rule{
				Effect:   corev1.Policy_Spec_Rule_ALLOW,
				Priority: -1,
				Condition: &corev1.Condition{
					Type: &corev1.Condition_MatchAny{
						MatchAny: true,
					},
				},
			},
		)

		srv.cache.SetService(svc)

		resp, err = srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)

		svc.Spec.Authorization.InlinePolicies[0].Spec.Rules = append(
			svc.Spec.Authorization.InlinePolicies[0].Spec.Rules,
			&corev1.Policy_Spec_Rule{
				Effect:   corev1.Policy_Spec_Rule_DENY,
				Priority: -1,
				Condition: &corev1.Condition{
					Type: &corev1.Condition_MatchAny{
						MatchAny: true,
					},
				},
			},
		)

		srv.cache.SetService(svc)

		resp, err = srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)

		svc.Spec.Authorization.InlinePolicies[0].Spec.Rules = append(
			svc.Spec.Authorization.InlinePolicies[0].Spec.Rules,
			&corev1.Policy_Spec_Rule{
				Effect:   corev1.Policy_Spec_Rule_ALLOW,
				Priority: 2,
				Condition: &corev1.Condition{
					Type: &corev1.Condition_MatchAny{
						MatchAny: true,
					},
				},
			},
		)

		srv.cache.SetService(svc)

		resp, err = srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)

		svc.Spec.Authorization.InlinePolicies[0].Spec.Rules = append(
			svc.Spec.Authorization.InlinePolicies[0].Spec.Rules,
			&corev1.Policy_Spec_Rule{
				Effect:   corev1.Policy_Spec_Rule_ALLOW,
				Priority: -2,
				Condition: &corev1.Condition{
					Type: &corev1.Condition_MatchAny{
						MatchAny: true,
					},
				},
			},
		)

		srv.cache.SetService(svc)

		resp, err = srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("policyTrigger", func(t *testing.T) {
		svc := genSvc(&corev1.Service_Spec_Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				{
					Spec: &corev1.Policy_Spec{
						Rules: []*corev1.Policy_Spec_Rule{
							{
								Effect: corev1.Policy_Spec_Rule_ALLOW,

								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `1 == 1`,
									},
								},
							},
						},
					},
				},
			},
		})

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		resp, err := srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)

		ownerRef := umetav1.GetObjectReference(usr.Usr)
		err = srv.policyTriggerCtl.SetPolicyTrigger(&corev1.PolicyTrigger{
			Metadata: &metav1.Metadata{
				Uid:  vutils.UUIDv4(),
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.PolicyTrigger_Spec{},
			Status: &corev1.PolicyTrigger_Status{
				OwnerRef: ownerRef,
				PreCondition: &corev1.PolicyTrigger_Status_PreCondition{
					Type: &corev1.PolicyTrigger_Status_PreCondition_MatchAny{
						MatchAny: true,
					},
				},
				InlinePolicies: []*corev1.InlinePolicy{
					{
						Spec: &corev1.Policy_Spec{
							Rules: []*corev1.Policy_Spec_Rule{
								{
									Effect: corev1.Policy_Spec_Rule_DENY,

									Condition: &corev1.Condition{
										Type: &corev1.Condition_MatchAny{
											MatchAny: true,
										},
									},
								},
							},
						},
					},
				},
			},
		})
		assert.Nil(t, err)

		resp, err = srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
		assert.Equal(t, resp.reason.GetDetails().GetPolicyMatch().GetInlinePolicy().ResourceRef.Uid, ownerRef.Uid)

		err = srv.policyTriggerCtl.SetPolicyTrigger(&corev1.PolicyTrigger{
			Metadata: &metav1.Metadata{
				Uid:  vutils.UUIDv4(),
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.PolicyTrigger_Spec{},
			Status: &corev1.PolicyTrigger_Status{
				OwnerRef: ownerRef,
				PreCondition: &corev1.PolicyTrigger_Status_PreCondition{
					Type: &corev1.PolicyTrigger_Status_PreCondition_MatchAny{
						MatchAny: true,
					},
				},
				InlinePolicies: []*corev1.InlinePolicy{
					{
						Spec: &corev1.Policy_Spec{
							Rules: []*corev1.Policy_Spec_Rule{
								{
									Effect:   corev1.Policy_Spec_Rule_ALLOW,
									Priority: -1,
									Condition: &corev1.Condition{
										Type: &corev1.Condition_MatchAny{
											MatchAny: true,
										},
									},
								},
							},
						},
					},
				},
			},
		})
		assert.Nil(t, err)

		resp, err = srv.getDecision(ctx, &getDecisionReq{
			i: &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
		assert.Equal(t, resp.reason.GetDetails().GetPolicyMatch().GetInlinePolicy().ResourceRef.Uid, ownerRef.Uid)
	})
}

func TestGetDecisionRule(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(tst.C.OcteliumC)

	genSvc := func(auth *corev1.Service_Spec_Authorization) *corev1.Service {
		svc, err := adminSrv.CreateService(ctx, &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{
							Url: "https://example.com",
						},
					},
				},
				Authorization: auth,
			},
		})
		assert.Nil(t, err)
		return svc
	}

	/*
		genGroup := func(auth *corev1.Group_Spec_Authorization) *corev1.Group {
			ret, err := adminSrv.CreateGroup(ctx, &corev1.Group{
				Metadata: &metav1.Metadata{
					Name: utilrand.GetRandomStringCanonical(8),
				},
				Spec: &corev1.Group_Spec{

					Authorization: auth,
				},
			})
			assert.Nil(t, err)
			return ret
		}
	*/

	t.Run("empty rule allow", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
	})

	t.Run("empty rule deny", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
	})

	t.Run("matchAny allow", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_MatchAny{
							MatchAny: true,
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("matchAny deny", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_DENY,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_MatchAny{
							MatchAny: true,
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
	})

	t.Run("match allow", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	/*
		t.Run("conflicting conditions", func(t *testing.T) {
			svc := genSvc(nil)

			srv, err := New(ctx, tst.C.OcteliumC)
			assert.Nil(t, err)
			srv.cache.SetService(svc)

			usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
				corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			assert.Nil(t, err)
			srv.cache.SetUser(usr.Usr)

			reqCtx := &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			}

			reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
			assert.Nil(t, err)
			resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
				reqCtxMap: reqCtxMap,
				rule: &policyRule{
					rule: &corev1.Policy_Spec_Rule{
						Effect: corev1.Policy_Spec_Rule_ALLOW,
						Conditions: []*metav1.Condition{
							{
								Type: &metav1.Condition_Match{
									Match: "2 > 1",
								},
							},
							{
								Type: &metav1.Condition_Any_{
									Any: &metav1.Condition_Any{
										Expressions: []string{
											"2 < 1",
										},
									},
								},
							},
						},
					},
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
		})
	*/

	/*
		t.Run("conflicting conditions 2", func(t *testing.T) {
			svc := genSvc(nil)

			srv, err := New(ctx, tst.C.OcteliumC)
			assert.Nil(t, err)
			srv.cache.SetService(svc)

			usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
				corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			assert.Nil(t, err)
			srv.cache.SetUser(usr.Usr)

			reqCtx := &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			}

			reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
			assert.Nil(t, err)
			resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
				reqCtxMap: reqCtxMap,
				rule: &policyRule{
					rule: &corev1.Policy_Spec_Rule{
						Effect: corev1.Policy_Spec_Rule_ALLOW,
						Condition: &corev1.Condition{
							Type: &corev1.Condition_Match{
								Match: `2 > 1`,
							},
						},

					},
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
		})
	*/

	t.Run("conditions basic", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("condition not", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_Not{
							Not: `2 < 1`,
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("condition all", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{

						Type: &corev1.Condition_All_{
							All: &corev1.Condition_All{
								Of: []*corev1.Condition{
									{
										Type: &corev1.Condition_Match{
											Match: `2 > 1`,
										},
									},
									{
										Type: &corev1.Condition_Match{
											Match: `3 > 2`,
										},
									},
								},
							},
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("conditions any", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{

						Type: &corev1.Condition_Any_{
							Any: &corev1.Condition_Any{
								Of: []*corev1.Condition{
									{
										Type: &corev1.Condition_Match{
											Match: `2 > 1`,
										},
									},
									{
										Type: &corev1.Condition_Match{
											Match: `2 > 3`,
										},
									},
								},
							},
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("conditions deny", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_DENY,

					Condition: &corev1.Condition{
						Type: &corev1.Condition_Match{
							Match: `2 > 1`,
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
	})

	/*
		t.Run("conflicting all conditions", func(t *testing.T) {
			svc := genSvc(nil)

			srv, err := New(ctx, tst.C.OcteliumC)
			assert.Nil(t, err)
			srv.cache.SetService(svc)

			usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
				corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			assert.Nil(t, err)
			srv.cache.SetUser(usr.Usr)

			reqCtx := &corev1.RequestContext{
				Service: svc,
				Session: usr.Session,
				User:    usr.Usr,
				Device:  usr.Device,
				Groups:  usr.MustGetGroups(ctx),
			}

			reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
			assert.Nil(t, err)
			resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
				reqCtxMap: reqCtxMap,
				rule: &policyRule{
					rule: &corev1.Policy_Spec_Rule{
						Effect: corev1.Policy_Spec_Rule_ALLOW,
						Conditions: []*metav1.Condition{
							{
								Type: &metav1.Condition_All_{
									All: &metav1.Condition_All{
										Expressions: []string{
											`2 > 1`,
										},
									},
								},
							},
							{
								Type: &metav1.Condition_All_{
									All: &metav1.Condition_All{
										Expressions: []string{
											`2 < 1`,
										},
									},
								},
							},
						},
					},
				},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
		})
	*/

	t.Run("opa allow", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_ALLOW,

					Condition: &corev1.Condition{
						Type: &corev1.Condition_Opa{
							Opa: &corev1.Condition_OPA{
								Type: &corev1.Condition_OPA_Inline{
									Inline: `
package octelium.condition

default match = false
match if {
	2 > 1
}
									`,
								},
							},
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
	})

	t.Run("opa no match", func(t *testing.T) {
		svc := genSvc(nil)

		srv, err := New(ctx, tst.C.OcteliumC)
		assert.Nil(t, err)
		srv.cache.SetService(svc)

		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)
		srv.cache.SetUser(usr.Usr)

		reqCtx := &corev1.RequestContext{
			Service: svc,
			Session: usr.Session,
			User:    usr.Usr,
			Device:  usr.Device,
			Groups:  usr.MustGetGroups(ctx),
		}

		reqCtxMap, err := pbutils.ConvertToMap(reqCtx)
		assert.Nil(t, err)
		resp, err := srv.getDecisionRule(ctx, &getDecisionRuleReq{
			reqCtxMap: reqCtxMap,
			rule: &policyRule{
				rule: &corev1.Policy_Spec_Rule{
					Effect: corev1.Policy_Spec_Rule_ALLOW,

					Condition: &corev1.Condition{
						Type: &corev1.Condition_Opa{
							Opa: &corev1.Condition_OPA{
								Type: &corev1.Condition_OPA_Inline{
									Inline: `
package octelium.condition

default match = false
match if {
	2 < 1
}
									`,
								},
							},
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, matchDecisionMATCH_NO, resp.decision)
	})

}

func TestEvaluatePolicyCollection(t *testing.T) {
	srv, coreC := newAuthorizationService(t)
	allow := coreC.service.Spec.Authorization.InlinePolicies[0].Spec.Rules[0]
	attrs, err := structpb.NewStruct(map[string]any{"owner": "alice"})
	assert.Nil(t, err)
	invalidAttrs := &structpb.Struct{Fields: map[string]*structpb.Value{"\xff": structpb.NewStringValue("invalid")}}
	ignore := &corev1.Policy_Spec_EnforcementRule{
		Effect:    corev1.Policy_Spec_EnforcementRule_IGNORE,
		Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}},
	}
	coreC.policies = map[string]*corev1.Policy{
		"base":       {Metadata: &metav1.Metadata{Name: "base", Uid: "base-uid"}, Spec: &corev1.Policy_Spec{Attrs: attrs, Rules: []*corev1.Policy_Spec_Rule{allow}}},
		"base.child": {Metadata: &metav1.Metadata{Name: "base.child", Uid: "child-uid"}, Spec: &corev1.Policy_Spec{IsDisabled: true}},
		"ignored":    {Metadata: &metav1.Metadata{Name: "ignored", Uid: "ignored-uid"}, Spec: &corev1.Policy_Spec{EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{ignore}}},
		"invalid":    {Metadata: &metav1.Metadata{Name: "invalid", Uid: "invalid-uid"}, Spec: &corev1.Policy_Spec{Attrs: invalidAttrs}},
	}
	req := &coctovigilv1.EvaluateRequest{
		Policies: []string{"base.child", "base", "base.child", "ignored", "invalid", "missing"},
		InlinePolicies: []*coctovigilv1.EvaluateRequest_InlinePolicy{
			{Policy: &corev1.InlinePolicy{Name: "disabled", Spec: &corev1.Policy_Spec{IsDisabled: true}}},
			{Policy: &corev1.InlinePolicy{Name: "ignored", Spec: &corev1.Policy_Spec{EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{ignore}}}},
			{Policy: &corev1.InlinePolicy{Name: "invalid", Spec: &corev1.Policy_Spec{Attrs: invalidAttrs}}},
			{Policy: &corev1.InlinePolicy{Name: "inline", Spec: &corev1.Policy_Spec{Attrs: attrs, Rules: []*corev1.Policy_Spec_Rule{allow}}},
				ResourceRef: &metav1.ObjectReference{Uid: "owner", Name: "owner"}},
		},
	}
	for range 2 {
		rules, err := srv.s.getEvaluatePolicyRules(t.Context(), req, map[string]any{})
		if !assert.Nil(t, err) || !assert.Len(t, rules, 2) {
			return
		}
		assert.Equal(t, "base-uid", rules[0].policyRef.Uid)
		assert.Equal(t, "alice", rules[0].attrs["owner"])
		assert.Equal(t, "inline", rules[1].inline.name)
		assert.Equal(t, "owner", rules[1].inline.resourceRef.Uid)
		assert.Equal(t, "alice", rules[1].attrs["owner"])
	}
	var calls int
	for _, call := range coreC.calls {
		if call == "policy:base" {
			calls++
		}
	}
	assert.Equal(t, 1, calls)
	_, err = srv.s.getEvaluatePolicyRules(t.Context(), &coctovigilv1.EvaluateRequest{Policies: []string{"invalid..name"}}, nil)
	assert.NotNil(t, err)
	resp, err := srv.Evaluate(t.Context(), &coctovigilv1.EvaluateRequest{Policies: []string{"invalid..name"}})
	assert.Nil(t, resp)
	assert.Equal(t, codes.Internal, status.Code(err))
}

func TestResourcePolicyCollection(t *testing.T) {
	srv, coreC := newAuthorizationService(t)
	allow := coreC.service.Spec.Authorization.InlinePolicies[0].Spec.Rules[0]
	invalidAttrs := &structpb.Struct{Fields: map[string]*structpb.Value{"bad": structpb.NewStringValue("\xff")}}
	coreC.policies["disabled"] = &corev1.Policy{Metadata: &metav1.Metadata{Name: "disabled"}, Spec: &corev1.Policy_Spec{IsDisabled: true}}
	coreC.policies["invalid"] = &corev1.Policy{Metadata: &metav1.Metadata{Name: "invalid"}, Spec: &corev1.Policy_Spec{Attrs: invalidAttrs}}
	ignore := &corev1.Policy_Spec_EnforcementRule{Effect: corev1.Policy_Spec_EnforcementRule_IGNORE,
		Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}}}
	coreC.policies["ignored"] = &corev1.Policy{Metadata: &metav1.Metadata{Name: "ignored"}, Spec: &corev1.Policy_Spec{EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{ignore}}}
	var used []string
	rules, err := srv.s.getResourcePolicyRules(t.Context(), &corev1.RequestContext{}, nil,
		[]string{"disabled", "invalid", "ignored"}, []*corev1.InlinePolicy{
			{Spec: &corev1.Policy_Spec{IsDisabled: true}},
			{Spec: &corev1.Policy_Spec{Attrs: invalidAttrs}},
			{Spec: &corev1.Policy_Spec{EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{ignore}}},
			{Name: "active", Spec: &corev1.Policy_Spec{Rules: []*corev1.Policy_Spec_Rule{allow}}},
		}, &metav1.ObjectReference{Uid: "owner"}, &used)
	if !assert.Nil(t, err) || !assert.Len(t, rules, 1) {
		return
	}
	assert.Equal(t, "active", rules[0].inline.name)
	assert.Equal(t, "owner", rules[0].inline.resourceRef.Uid)
	assert.Empty(t, used)
}

func TestAuthorizationPolicyNameErrors(t *testing.T) {
	for _, resource := range []string{"service", "namespace", "user", "group", "session", "device", "additional"} {
		t.Run(resource, func(t *testing.T) {
			srv, coreC := newAuthorizationService(t)
			di, err := srv.s.GetDownstreamInfo(t.Context(), "100.64.0.2")
			assert.Nil(t, err)
			req := srv.s.getReqCtx(di, nil, coreC.service)
			names := []string{"invalid..name"}
			var additional *coctovigilv1.Authorization
			switch resource {
			case "service":
				req.Service.Spec.Authorization.Policies = names
			case "namespace":
				req.Namespace.Spec.Authorization = &corev1.Namespace_Spec_Authorization{Policies: names}
			case "user":
				req.User.Spec.Authorization = &corev1.User_Spec_Authorization{Policies: names}
			case "group":
				req.Groups[0].Spec.Authorization = &corev1.Group_Spec_Authorization{Policies: names}
			case "session":
				req.Session.Spec.Authorization = &corev1.Session_Spec_Authorization{Policies: names}
			case "device":
				req.Device.Spec.Authorization = &corev1.Device_Spec_Authorization{Policies: names}
			case "additional":
				additional = &coctovigilv1.Authorization{Policies: names}
			}
			resp, err := srv.s.DoAuthorize(t.Context(), req, additional)
			assert.NotNil(t, err)
			assert.Nil(t, resp)
		})
	}
}

func TestEnforcementRuleEdges(t *testing.T) {
	srv, _ := newAuthorizationService(t)
	for _, tc := range []struct {
		name  string
		rules []*corev1.Policy_Spec_EnforcementRule
		want  bool
	}{
		{"NoCondition", []*corev1.Policy_Spec_EnforcementRule{{Effect: corev1.Policy_Spec_EnforcementRule_IGNORE}}, true},
		{"UnknownEffect", []*corev1.Policy_Spec_EnforcementRule{{Effect: 100}}, true},
		{"IgnoreNoMatch", []*corev1.Policy_Spec_EnforcementRule{{Effect: corev1.Policy_Spec_EnforcementRule_IGNORE, Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: false}}}}, true},
		{"IgnoreError", []*corev1.Policy_Spec_EnforcementRule{{Effect: corev1.Policy_Spec_EnforcementRule_IGNORE, Condition: &corev1.Condition{Type: &corev1.Condition_Match{Match: "ctx =="}}}}, true},
		{"EnforceError", []*corev1.Policy_Spec_EnforcementRule{{Effect: corev1.Policy_Spec_EnforcementRule_ENFORCE, Condition: &corev1.Condition{Type: &corev1.Condition_Match{Match: "ctx =="}}}}, true},
		{"EnforceNoMatch", []*corev1.Policy_Spec_EnforcementRule{{Effect: corev1.Policy_Spec_EnforcementRule_ENFORCE, Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: false}}}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isEnforced, err := srv.s.shouldEnforcePolicy(t.Context(), &shouldEnforcePolicyReq{spec: &corev1.Policy_Spec{EnforcementRules: tc.rules}})
			assert.Nil(t, err)
			assert.Equal(t, tc.want, isEnforced)
		})
	}
}

func TestIsBodyPreCondition(t *testing.T) {
	match := func(arg string) *corev1.Condition {
		return &corev1.Condition{Type: &corev1.Condition_Match{Match: arg}}
	}

	bodyPreCondition := &corev1.PolicyTrigger_Status_PreCondition{Type: &corev1.PolicyTrigger_Status_PreCondition_Condition{Condition: match(`ctx.request.http.bodyMap.x == 1`)}}
	pathPreCondition := &corev1.PolicyTrigger_Status_PreCondition{Type: &corev1.PolicyTrigger_Status_PreCondition_Condition{Condition: match(`ctx.request.http.path == "/"`)}}

	assert.True(t, isBodyPreCondition(bodyPreCondition))
	assert.False(t, isBodyPreCondition(pathPreCondition))
	assert.True(t, isBodyPreCondition(&corev1.PolicyTrigger_Status_PreCondition{Type: &corev1.PolicyTrigger_Status_PreCondition_All_{
		All: &corev1.PolicyTrigger_Status_PreCondition_All{Of: []*corev1.PolicyTrigger_Status_PreCondition{pathPreCondition, {
			Type: &corev1.PolicyTrigger_Status_PreCondition_Any_{Any: &corev1.PolicyTrigger_Status_PreCondition_Any{Of: []*corev1.PolicyTrigger_Status_PreCondition{bodyPreCondition}}},
		}}},
	}}))
	assert.False(t, isBodyPreCondition(&corev1.PolicyTrigger_Status_PreCondition{Type: &corev1.PolicyTrigger_Status_PreCondition_MatchAny{MatchAny: true}}))
	assert.False(t, isBodyPreCondition(nil))
}

func TestIsBodyOmitted(t *testing.T) {
	httpC := &corev1.RequestContext_Request_HTTP{IsBodyOmitted: true}

	for _, req := range []*corev1.RequestContext_Request{
		{Type: &corev1.RequestContext_Request_Http{Http: httpC}},
		{Type: &corev1.RequestContext_Request_Mcp{Mcp: &corev1.RequestContext_Request_MCP{Http: httpC}}},
		{Type: &corev1.RequestContext_Request_Llm{Llm: &corev1.RequestContext_Request_LLM{Http: httpC}}},
	} {
		assert.True(t, isBodyOmitted(&corev1.RequestContext{Request: req}))
	}

	assert.False(t, isBodyOmitted(&corev1.RequestContext{Request: &corev1.RequestContext_Request{
		Type: &corev1.RequestContext_Request_Http{Http: &corev1.RequestContext_Request_HTTP{}}}}))
	assert.False(t, isBodyOmitted(&corev1.RequestContext{}))
	assert.False(t, isBodyOmitted(nil))
}

func TestPolicyBodyOmitted(t *testing.T) {
	srv, _ := newAuthorizationService(t)

	rule := func(name string, priority int32, effect corev1.Policy_Spec_Rule_Effect, arg string) *policyRule {
		condition := &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}}
		if arg != "" {
			condition = &corev1.Condition{Type: &corev1.Condition_Match{Match: arg}}
		}
		return &policyRule{rule: &corev1.Policy_Spec_Rule{Name: name, Priority: priority, Effect: effect, Condition: condition}}
	}

	withBody := map[string]any{"request": map[string]any{"http": map[string]any{
		"path": "/", "bodyMap": map[string]any{"amount": int64(5)},
	}}}
	withoutBody := map[string]any{"request": map[string]any{"http": map[string]any{
		"path": "/", "isBodyOmitted": true,
	}}}

	for _, tc := range []struct {
		name          string
		rules         []*policyRule
		reqCtxMap     map[string]any
		isBodyOmitted bool
		effect        corev1.Policy_Spec_Rule_Effect
		ruleName      string
	}{
		{"DenyBodyWithBody",
			[]*policyRule{rule("deny-body", 0, corev1.Policy_Spec_Rule_DENY, `ctx.request.http.bodyMap.amount > 100`), rule("allow-rest", 1, corev1.Policy_Spec_Rule_ALLOW, "")},
			withBody, false, corev1.Policy_Spec_Rule_ALLOW, "allow-rest"},
		{"DenyBodyOmitted",
			[]*policyRule{rule("deny-body", 0, corev1.Policy_Spec_Rule_DENY, `ctx.request.http.bodyMap.amount > 100`), rule("allow-rest", 1, corev1.Policy_Spec_Rule_ALLOW, "")},
			withoutBody, true, corev1.Policy_Spec_Rule_DENY, "deny-body"},
		{"AllowBodyWithBody",
			[]*policyRule{rule("allow-body", 0, corev1.Policy_Spec_Rule_ALLOW, `ctx.request.http.bodyMap.amount < 100`), rule("deny-rest", 1, corev1.Policy_Spec_Rule_DENY, "")},
			withBody, false, corev1.Policy_Spec_Rule_ALLOW, "allow-body"},
		{"AllowBodyOmitted",
			[]*policyRule{rule("allow-body", 0, corev1.Policy_Spec_Rule_ALLOW, `!has(ctx.request.http.bodyMap) || ctx.request.http.bodyMap.amount < 100`), rule("deny-rest", 1, corev1.Policy_Spec_Rule_DENY, "")},
			withoutBody, true, corev1.Policy_Spec_Rule_DENY, "deny-rest"},
		{"NonBodyRuleOmitted",
			[]*policyRule{rule("deny-admin", 0, corev1.Policy_Spec_Rule_DENY, `ctx.request.http.path == "/admin"`), rule("allow-rest", 1, corev1.Policy_Spec_Rule_ALLOW, "")},
			withoutBody, true, corev1.Policy_Spec_Rule_ALLOW, "allow-rest"},
		{"OmittedFlagRule",
			[]*policyRule{rule("deny-omitted", 0, corev1.Policy_Spec_Rule_DENY, `ctx.request.http.isBodyOmitted`), rule("allow-rest", 1, corev1.Policy_Spec_Rule_ALLOW, "")},
			withoutBody, true, corev1.Policy_Spec_Rule_DENY, "deny-omitted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := srv.s.doGetDecision(t.Context(), tc.reqCtxMap, tc.rules, &corev1.RequestContext{
				Request: &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{
					Http: &corev1.RequestContext_Request_HTTP{IsBodyOmitted: tc.isBodyOmitted},
				}},
			})
			assert.Nil(t, err)
			assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
			assert.Equal(t, tc.effect, resp.effect)
			assert.Equal(t, tc.ruleName, resp.reason.Details.GetPolicyMatch().RuleName)
		})
	}

	{
		spec := &corev1.Policy_Spec{EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{{
			Effect:    corev1.Policy_Spec_EnforcementRule_IGNORE,
			Condition: &corev1.Condition{Type: &corev1.Condition_Match{Match: `ctx.request.http.bodyMap.env == "dev"`}},
		}}}

		isEnforced, err := srv.s.shouldEnforcePolicy(t.Context(), &shouldEnforcePolicyReq{spec: spec, reqCtxMap: withBody})
		assert.Nil(t, err)
		assert.True(t, isEnforced)

		_, err = srv.s.shouldEnforcePolicy(t.Context(), &shouldEnforcePolicyReq{spec: spec, reqCtxMap: withoutBody, isBodyOmitted: true})
		assert.NotNil(t, err)
	}

	{
		i := &corev1.RequestContext{Request: &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{
			Http: &corev1.RequestContext_Request_HTTP{Path: "/", IsBodyOmitted: true},
		}}}
		pt := &corev1.PolicyTrigger{Status: &corev1.PolicyTrigger_Status{PreCondition: &corev1.PolicyTrigger_Status_PreCondition{
			Type: &corev1.PolicyTrigger_Status_PreCondition_Condition{Condition: &corev1.Condition{
				Type: &corev1.Condition_Match{Match: `ctx.request.http.bodyMap.env == "prod"`},
			}},
		}}}

		var usedPolicies []string
		rules, err := srv.s.getRulesFromPolicyTrigger(t.Context(), i, withoutBody,
			map[string]any{"ctx": withoutBody}, pt, &usedPolicies)
		assert.NotNil(t, err)
		assert.Nil(t, rules)

		i.Request.GetHttp().IsBodyOmitted = false
		rules, err = srv.s.getRulesFromPolicyTrigger(t.Context(), i, withBody,
			map[string]any{"ctx": withBody}, pt, &usedPolicies)
		assert.Nil(t, err)
		assert.Nil(t, rules)
	}
}

func TestPolicyLookupCache(t *testing.T) {
	srv, coreC := newAuthorizationService(t)
	coreC.policies["policy"] = &corev1.Policy{Metadata: &metav1.Metadata{Name: "policy", Uid: "policy-uid"}, Spec: &corev1.Policy_Spec{}}
	assert.Nil(t, srv.s.cache.DeleteNamespace(coreC.namespace))
	for range 2 {
		policy, err := srv.s.getPolicyFromName(t.Context(), "policy")
		assert.Nil(t, err)
		assert.Same(t, coreC.policies["policy"], policy)
		ns, err := srv.s.getNamespaceFromName(t.Context(), "namespace")
		assert.Nil(t, err)
		assert.Same(t, coreC.namespace, ns)
	}
	assert.Equal(t, []string{"policy:policy", "namespace:namespace"}, coreC.calls)
	assert.Nil(t, srv.s.cache.DeletePolicy(coreC.policies["policy"]))
	assert.Nil(t, srv.s.cache.DeleteNamespace(coreC.namespace))
	coreC.errs["policy:policy"] = status.Error(codes.Unavailable, "lookup failed")
	coreC.errs["namespace"] = status.Error(codes.Unavailable, "lookup failed")
	policy, err := srv.s.getPolicyFromName(t.Context(), "policy")
	assert.Nil(t, policy)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	ns, err := srv.s.getNamespaceFromName(t.Context(), "namespace")
	assert.Nil(t, ns)
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestPolicyPriorityRange(t *testing.T) {
	srv, _ := newAuthorizationService(t)
	for allowPriority := int32(-4); allowPriority <= 4; allowPriority++ {
		for denyPriority := int32(-4); denyPriority <= 4; denyPriority++ {
			for _, reverse := range []bool{false, true} {
				allow := &policyRule{rule: &corev1.Policy_Spec_Rule{Name: "allow", Priority: allowPriority, Effect: corev1.Policy_Spec_Rule_ALLOW,
					Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}}}}
				deny := &policyRule{rule: &corev1.Policy_Spec_Rule{Name: "deny", Priority: denyPriority, Effect: corev1.Policy_Spec_Rule_DENY,
					Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}}}}
				rules := []*policyRule{allow, deny}
				if reverse {
					rules[0], rules[1] = rules[1], rules[0]
				}
				resp, err := srv.s.doGetDecision(t.Context(), nil, rules, nil)
				if !assert.Nil(t, err) {
					return
				}
				assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
				if allowPriority < denyPriority {
					assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.effect)
					assert.Equal(t, "allow", resp.reason.Details.GetPolicyMatch().RuleName)
				} else {
					assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.effect)
					assert.Equal(t, "deny", resp.reason.Details.GetPolicyMatch().RuleName)
				}
			}
		}
	}
}

func TestPolicyOPAConditions(t *testing.T) {
	srv, coreC := newAuthorizationService(t)
	opa := func(body string) *corev1.Condition {
		return &corev1.Condition{Type: &corev1.Condition_Opa{Opa: &corev1.Condition_OPA{
			Type: &corev1.Condition_OPA_Inline{Inline: "package octelium.condition\n" + body},
		}}}
	}
	attrs, err := structpb.NewStruct(map[string]any{"blocked": []any{"/blocked"}, "groups": 2})
	assert.Nil(t, err)

	svc := proto.Clone(coreC.service).(*corev1.Service)
	svc.Spec.Authorization = &corev1.Service_Spec_Authorization{InlinePolicies: []*corev1.InlinePolicy{{
		Name: "opa",
		Spec: &corev1.Policy_Spec{
			Attrs: attrs,
			EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{
				{Effect: corev1.Policy_Spec_EnforcementRule_ENFORCE, Condition: opa(`match if {
	input.ctx.service.metadata.name == "service.namespace"
	not startswith(input.ctx.request.http.path, "/ignored")
}`)},
				{Effect: corev1.Policy_Spec_EnforcementRule_IGNORE, Condition: opa(`match if { startswith(input.ctx.request.http.path, "/ignored") }`)},
			},
			Rules: []*corev1.Policy_Spec_Rule{
				{Name: "deny-blocked", Effect: corev1.Policy_Spec_Rule_DENY, Condition: opa(`match if { input.ctx.request.http.path in input.attrs.blocked }`)},
				{Name: "deny-with", Effect: corev1.Policy_Spec_Rule_DENY, Condition: opa(`match if {
	r := input.ctx.request.http.method with input.ctx.request.http.method as "DELETE"
	r == "DELETE"
	input.ctx.request.http.path == "/with"
}`)},
				{Name: "deny-admin", Effect: corev1.Policy_Spec_Rule_DENY, Priority: 1, Condition: &corev1.Condition{Type: &corev1.Condition_All_{
					All: &corev1.Condition_All{Of: []*corev1.Condition{
						opa(`match if { input.ctx.request.http.method == "POST" }`),
						{Type: &corev1.Condition_Match{Match: `ctx.request.http.path.startsWith("/admin")`}},
					}},
				}}},
				{Name: "allow", Effect: corev1.Policy_Spec_Rule_ALLOW, Priority: 2, Condition: opa(`match if {
	input.ctx.user.metadata.name == "user"
	count(input.ctx.groups) == input.attrs.groups
}`)},
			},
		},
	}}}
	svc.Spec.DynamicConfig = &corev1.Service_Spec_DynamicConfig{Rules: []*corev1.Service_Spec_DynamicConfig_Rule{{
		Condition: opa(`match if { startswith(input.ctx.request.http.path, "/cfg") }`),
		Type: &corev1.Service_Spec_DynamicConfig_Rule_Opa{
			Opa: "package octelium.eval\nresult := {\"upstream\": {\"url\": sprintf(\"http://127.0.0.1:%d\", [9000 + count(input.ctx.groups)])}}",
		},
	}}}
	assert.Nil(t, srv.s.cache.SetService(svc))
	coreC.service = svc

	assert.Nil(t, srv.s.policyTriggerCtl.SetPolicyTrigger(&corev1.PolicyTrigger{
		Metadata: &metav1.Metadata{Uid: "trigger", Name: "trigger"},
		Status: &corev1.PolicyTrigger_Status{
			PreCondition: &corev1.PolicyTrigger_Status_PreCondition{Type: &corev1.PolicyTrigger_Status_PreCondition_Condition{
				Condition: opa(`match if { startswith(input.ctx.request.http.path, "/trigger") }`),
			}},
			InlinePolicies: []*corev1.InlinePolicy{{Name: "trigger", Spec: &corev1.Policy_Spec{Rules: []*corev1.Policy_Spec_Rule{{
				Name: "deny-trigger", Effect: corev1.Policy_Spec_Rule_DENY, Priority: -1,
				Condition: opa(`match if { input.ctx.request.http.path == "/trigger/deny" }`),
			}}}}},
		},
	}))

	for _, tc := range []struct {
		method     string
		path       string
		authorized bool
		upstream   string
	}{
		{"GET", "/", true, ""},
		{"GET", "/blocked", false, ""},
		{"GET", "/with", false, ""},
		{"GET", "/without", true, ""},
		{"POST", "/admin/users", false, ""},
		{"POST", "/users", true, ""},
		{"GET", "/ignored/a", false, ""},
		{"GET", "/trigger/deny", false, ""},
		{"GET", "/trigger/allow", true, ""},
		{"GET", "/cfg/a", true, "http://127.0.0.1:9002"},
	} {
		for range 2 {
			resp, err := srv.AuthenticateAndAuthorize(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeRequest{
				ServiceUID: "service",
				Request: &coctovigilv1.DownstreamRequest{
					Source: &coctovigilv1.DownstreamRequest_Source{Address: "100.64.0.2"},
					Request: &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{
						Http: &corev1.RequestContext_Request_HTTP{Path: tc.path, Method: tc.method},
					}},
				},
			})
			if assert.Nil(t, err, "%s %s", tc.method, tc.path) && assert.NotNil(t, resp) {
				assert.Equal(t, tc.authorized, resp.IsAuthorized, "%s %s", tc.method, tc.path)
				assert.Equal(t, tc.upstream, resp.Config.GetUpstream().GetUrl(), "%s %s", tc.method, tc.path)
			}
		}
	}
}

func TestPolicyOPAInputAllocs(t *testing.T) {
	srv, coreC := newAuthorizationService(t)
	cond := &corev1.Condition{Type: &corev1.Condition_Opa{Opa: &corev1.Condition_OPA{
		Type: &corev1.Condition_OPA_Inline{Inline: "package octelium.condition\nmatch if { input.ctx.request.http.path == \"/never\" }"},
	}}}
	getRules := func(n int) []*corev1.Policy_Spec_Rule {
		ret := []*corev1.Policy_Spec_Rule{{Name: "allow", Effect: corev1.Policy_Spec_Rule_ALLOW, Priority: 1,
			Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}}}}
		for i := range n {
			ret = append(ret, &corev1.Policy_Spec_Rule{Name: fmt.Sprintf("deny-%d", i), Effect: corev1.Policy_Spec_Rule_DENY, Condition: cond})
		}
		return ret
	}
	req := &coctovigilv1.AuthenticateAndAuthorizeRequest{
		ServiceUID: "service",
		Request: &coctovigilv1.DownstreamRequest{
			Source: &coctovigilv1.DownstreamRequest_Source{Address: "100.64.0.2"},
			Request: &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{
				Http: &corev1.RequestContext_Request_HTTP{Path: "/", Method: "GET"},
			}},
		},
	}

	var resp *coctovigilv1.AuthenticateAndAuthorizeResponse
	var err error
	authzAllocs := func(rules, dynamicRules int) float64 {
		svc := proto.Clone(coreC.service).(*corev1.Service)
		svc.Spec.Authorization = &corev1.Service_Spec_Authorization{InlinePolicies: []*corev1.InlinePolicy{{
			Name: "opa", Spec: &corev1.Policy_Spec{Rules: getRules(rules)},
		}}}
		svc.Spec.DynamicConfig = &corev1.Service_Spec_DynamicConfig{}
		for range dynamicRules {
			svc.Spec.DynamicConfig.Rules = append(svc.Spec.DynamicConfig.Rules, &corev1.Service_Spec_DynamicConfig_Rule{
				Condition: cond,
				Type:      &corev1.Service_Spec_DynamicConfig_Rule_ConfigName{ConfigName: "never"},
			})
		}
		assert.Nil(t, srv.s.cache.SetService(svc))
		coreC.service = svc
		return testing.AllocsPerRun(20, func() {
			resp, err = srv.AuthenticateAndAuthorize(t.Context(), req)
		})
	}

	di, err := srv.s.GetDownstreamInfo(t.Context(), "100.64.0.2")
	assert.Nil(t, err)
	reqCtx := srv.s.getReqCtx(di, nil, coreC.service)
	reqCtx.Request = req.Request.Request
	reqCtxMap, err := srv.s.getReqCtxMap(reqCtx)
	assert.Nil(t, err)

	var decision *getDecisionResp
	decisionAllocs := func(n int) float64 {
		var rules []*policyRule
		for _, rule := range getRules(n) {
			rules = append(rules, &policyRule{rule: rule})
		}
		return testing.AllocsPerRun(20, func() {
			decision, err = srv.s.doGetDecision(t.Context(), reqCtxMap, rules, nil)
		})
	}

	evalCtx, err := structpb.NewStruct(reqCtxMap)
	assert.Nil(t, err)
	var evaluation *coctovigilv1.EvaluateResponse
	evaluateAllocs := func(n int) float64 {
		evalReq := &coctovigilv1.EvaluateRequest{
			Ctx: evalCtx,
			InlinePolicies: []*coctovigilv1.EvaluateRequest_InlinePolicy{
				{Policy: &corev1.InlinePolicy{Name: "opa", Spec: &corev1.Policy_Spec{Rules: getRules(n)}}},
			},
		}
		return testing.AllocsPerRun(20, func() {
			evaluation, err = srv.Evaluate(t.Context(), evalReq)
		})
	}

	perRule := (decisionAllocs(17) - decisionAllocs(1)) / 16
	assert.Nil(t, err)
	assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, decision.effect)

	assert.Less(t, (authzAllocs(17, 0)-authzAllocs(1, 0))/16, perRule/3)
	assert.Nil(t, err)
	assert.True(t, resp.IsAuthorized)

	assert.Less(t, (authzAllocs(1, 17)-authzAllocs(1, 1))/16, perRule/3)
	assert.Nil(t, err)
	assert.True(t, resp.IsAuthorized)

	assert.Less(t, (evaluateAllocs(17)-evaluateAllocs(1))/16, perRule/3)
	assert.Nil(t, err)
	assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, evaluation.Effect)
}

func TestPolicyCollectionAcrossResources(t *testing.T) {
	srv, coreC := newAuthorizationService(t)
	inline := coreC.service.Spec.Authorization.InlinePolicies[0]
	coreC.policies["shared"] = &corev1.Policy{Metadata: &metav1.Metadata{Name: "shared", Uid: "shared-policy"}, Spec: inline.Spec}
	di, err := srv.s.GetDownstreamInfo(t.Context(), "100.64.0.2")
	assert.Nil(t, err)
	req := srv.s.getReqCtx(di, nil, coreC.service)
	names := []string{"shared", "shared"}
	policies := []*corev1.InlinePolicy{inline}
	req.Service.Spec.Authorization = &corev1.Service_Spec_Authorization{Policies: names, InlinePolicies: policies}
	req.Namespace.Spec.Authorization = &corev1.Namespace_Spec_Authorization{Policies: names, InlinePolicies: policies}
	req.User.Spec.Authorization = &corev1.User_Spec_Authorization{Policies: names, InlinePolicies: policies}
	for _, group := range req.Groups {
		group.Spec.Authorization = &corev1.Group_Spec_Authorization{Policies: names, InlinePolicies: policies}
	}
	req.Session.Spec.Authorization = &corev1.Session_Spec_Authorization{Policies: names, InlinePolicies: policies}
	req.Device.Spec.Authorization = &corev1.Device_Spec_Authorization{Policies: names, InlinePolicies: policies}
	rules, err := srv.s.getAllRules(t.Context(), &getDecisionReq{
		i: req, additional: &coctovigilv1.Authorization{Policies: names, InlinePolicies: policies},
	}, pbutils.MustConvertToMap(req))
	if !assert.Nil(t, err) || !assert.Len(t, rules, 9) {
		return
	}
	var standalone int
	var owners []string
	for _, rule := range rules {
		if rule.policyRef != nil {
			standalone++
			assert.Equal(t, "shared-policy", rule.policyRef.Uid)
		} else {
			assert.Equal(t, inline.Name, rule.inline.name)
			owners = append(owners, rule.inline.resourceRef.GetUid())
		}
	}
	assert.Equal(t, 1, standalone)
	assert.ElementsMatch(t, []string{"service", "namespace", "user", "group1", "group2", req.Session.Metadata.Uid, "device", ""}, owners)
}

func TestUnavailablePoliciesCannotGrantAccess(t *testing.T) {
	for _, code := range []codes.Code{codes.NotFound, codes.Unavailable, codes.PermissionDenied, codes.DeadlineExceeded} {
		t.Run(code.String(), func(t *testing.T) {
			srv, coreC := newAuthorizationService(t)
			coreC.service.Spec.Authorization = &corev1.Service_Spec_Authorization{Policies: []string{"missing"}}
			coreC.errs["policy:missing"] = status.Error(code, "Policy lookup failed")
			resp, err := srv.AuthenticateAndAuthorize(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeRequest{
				ServiceUID: "service", Request: &coctovigilv1.DownstreamRequest{Source: &coctovigilv1.DownstreamRequest_Source{Address: "100.64.0.2"}},
			})
			if err == nil && assert.NotNil(t, resp) {
				assert.False(t, resp.IsAuthorized)
			}
		})
	}
}

func assertAuthorizationLookupError(t *testing.T, srv *internalService, coreC *authorizationCoreC,
	additional *coctovigilv1.Authorization, lookupErr error) {
	t.Helper()
	downstream := coreC.ResourceServiceClient.(*downstreamCoreC)
	di, err := srv.s.GetDownstreamInfo(t.Context(), downstream.session.Metadata.Uid)
	assert.Nil(t, err)
	req := srv.s.getReqCtx(di, nil, coreC.service)
	resp, err := srv.s.DoAuthorize(t.Context(), req, additional)
	assert.Nil(t, resp)
	assert.ErrorIs(t, err, lookupErr)
	authenticated, err := srv.AuthenticateAndAuthorize(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeRequest{
		ServiceUID: coreC.service.Metadata.Uid, Additional: additional,
		Request: &coctovigilv1.DownstreamRequest{Source: &coctovigilv1.DownstreamRequest_Source{Address: "100.64.0.2"}},
	})
	assert.Nil(t, authenticated)
	assert.Equal(t, codes.Internal, status.Code(err))
	authorized, err := srv.Authorize(t.Context(), &coctovigilv1.AuthorizeRequest{
		ServiceUID: coreC.service.Metadata.Uid, SessionUID: downstream.session.Metadata.Uid, Additional: additional,
	})
	assert.Nil(t, authorized)
	assert.ErrorIs(t, err, lookupErr)
}

func TestPolicyLookupFailuresOverrideAllow(t *testing.T) {
	lookupErrors := []error{context.Canceled, context.DeadlineExceeded, errors.New("Policy lookup failed")}
	for _, code := range []codes.Code{codes.Unavailable, codes.Internal, codes.PermissionDenied, codes.ResourceExhausted, codes.DeadlineExceeded, codes.Canceled} {
		lookupErrors = append(lookupErrors, status.Error(code, "Policy lookup failed"))
	}
	for _, resource := range []string{"service", "namespace", "user", "group", "session", "device", "additional", "trigger", "parent"} {
		for _, anonymous := range []bool{false, true} {
			if anonymous && (resource == "user" || resource == "group" || resource == "session" || resource == "device") {
				continue
			}
			for idx, lookupErr := range lookupErrors {
				t.Run(fmt.Sprintf("%s/Anonymous%t/Error%d", resource, anonymous, idx), func(t *testing.T) {
					srv, coreC := newAuthorizationService(t)
					coreC.service.Spec.IsAnonymous = anonymous
					coreC.service.Spec.Authorization.EnableAnonymous = anonymous
					deny := pbutils.Clone(coreC.service.Spec.Authorization.InlinePolicies[0].Spec).(*corev1.Policy_Spec)
					deny.Rules[0].Effect = corev1.Policy_Spec_Rule_DENY
					coreC.policies["deny"] = &corev1.Policy{Metadata: &metav1.Metadata{Uid: "deny-policy", Name: "deny"}, Spec: deny}
					coreC.errs["policy:deny"] = lookupErr
					downstream := coreC.ResourceServiceClient.(*downstreamCoreC)
					names := []string{"deny"}
					var additional *coctovigilv1.Authorization
					switch resource {
					case "service":
						coreC.service.Spec.Authorization.Policies = names
					case "namespace":
						coreC.namespace.Spec.Authorization = &corev1.Namespace_Spec_Authorization{Policies: names}
					case "user":
						downstream.user.Spec.Authorization = &corev1.User_Spec_Authorization{Policies: names}
					case "group":
						downstream.groups[0].Spec.Authorization = &corev1.Group_Spec_Authorization{Policies: names}
					case "session":
						downstream.session.Spec.Authorization = &corev1.Session_Spec_Authorization{Policies: names}
					case "device":
						downstream.device.Spec.Authorization = &corev1.Device_Spec_Authorization{Policies: names}
					case "additional":
						additional = &coctovigilv1.Authorization{Policies: names}
					case "trigger":
						assert.Nil(t, srv.s.policyTriggerCtl.SetPolicyTrigger(&corev1.PolicyTrigger{
							Metadata: &metav1.Metadata{Uid: "trigger"},
							Status: &corev1.PolicyTrigger_Status{Policies: names,
								PreCondition: &corev1.PolicyTrigger_Status_PreCondition{Type: &corev1.PolicyTrigger_Status_PreCondition_MatchAny{MatchAny: true}},
							},
						}))
					case "parent":
						coreC.service.Spec.Authorization.Policies = []string{"child.deny"}
						coreC.policies["child.deny"] = &corev1.Policy{Metadata: &metav1.Metadata{Name: "child.deny", Uid: "child"}, Spec: &corev1.Policy_Spec{}}
					}
					assertAuthorizationLookupError(t, srv, coreC, additional, lookupErr)
					_, err := srv.s.cache.GetPolicy("deny")
					assert.NotNil(t, err)
					delete(coreC.errs, "policy:deny")
					di, err := srv.s.GetDownstreamInfo(t.Context(), downstream.session.Metadata.Uid)
					assert.Nil(t, err)
					req := srv.s.getReqCtx(di, nil, coreC.service)
					for range 2 {
						resp, err := srv.s.DoAuthorize(t.Context(), req, additional)
						if !assert.Nil(t, err) || !assert.NotNil(t, resp) {
							return
						}
						if assert.False(t, resp.IsAuthorized) {
							assert.Equal(t, "deny-policy", resp.Reason.Details.GetPolicyMatch().GetPolicy().PolicyRef.Uid)
						}
						coreC.errs["policy:deny"] = lookupErr
					}
				})
			}
		}
	}
}

func TestNamespaceLookupFailuresOverrideAllow(t *testing.T) {
	lookupErrors := []error{context.Canceled, context.DeadlineExceeded, errors.New("Namespace lookup failed")}
	for _, code := range []codes.Code{codes.NotFound, codes.Unavailable, codes.Internal, codes.PermissionDenied, codes.DeadlineExceeded, codes.Canceled} {
		lookupErrors = append(lookupErrors, status.Error(code, "Namespace lookup failed"))
	}
	for _, anonymous := range []bool{false, true} {
		for idx, lookupErr := range lookupErrors {
			t.Run(fmt.Sprintf("Anonymous%t/Error%d", anonymous, idx), func(t *testing.T) {
				srv, coreC := newAuthorizationService(t)
				coreC.service.Spec.IsAnonymous = anonymous
				coreC.service.Spec.Authorization.EnableAnonymous = anonymous
				deny := pbutils.Clone(coreC.service.Spec.Authorization.InlinePolicies[0]).(*corev1.InlinePolicy)
				deny.Spec.Rules[0].Effect = corev1.Policy_Spec_Rule_DENY
				coreC.namespace.Spec.Authorization = &corev1.Namespace_Spec_Authorization{InlinePolicies: []*corev1.InlinePolicy{deny}}
				assert.Nil(t, srv.s.cache.DeleteNamespace(coreC.namespace))
				coreC.errs["namespace"] = lookupErr
				assertAuthorizationLookupError(t, srv, coreC, nil, lookupErr)
				_, err := srv.s.cache.GetNamespace(coreC.namespace.Metadata.Name)
				assert.NotNil(t, err)
				delete(coreC.errs, "namespace")
				downstream := coreC.ResourceServiceClient.(*downstreamCoreC)
				di, err := srv.s.GetDownstreamInfo(t.Context(), downstream.session.Metadata.Uid)
				assert.Nil(t, err)
				req := srv.s.getReqCtx(di, nil, coreC.service)
				for range 2 {
					resp, err := srv.s.DoAuthorize(t.Context(), req, nil)
					if !assert.Nil(t, err) || !assert.NotNil(t, resp) {
						return
					}
					assert.False(t, resp.IsAuthorized)
					coreC.errs["namespace"] = lookupErr
				}
			})
		}
	}
}

func TestEvaluatePolicyLookupFailuresOverrideAllow(t *testing.T) {
	for _, parent := range []bool{false, true} {
		for _, lookupErr := range []error{status.Error(codes.Unavailable, "Policy lookup failed"), context.Canceled, errors.New("Policy lookup failed")} {
			t.Run(fmt.Sprintf("Parent%t/%s", parent, lookupErr.Error()), func(t *testing.T) {
				srv, coreC := newAuthorizationService(t)
				allow := coreC.service.Spec.Authorization.InlinePolicies[0]
				deny := pbutils.Clone(allow.Spec).(*corev1.Policy_Spec)
				deny.Rules[0].Effect = corev1.Policy_Spec_Rule_DENY
				coreC.policies["deny"] = &corev1.Policy{Metadata: &metav1.Metadata{Name: "deny", Uid: "deny"}, Spec: deny}
				name := "deny"
				if parent {
					name = "child.deny"
					coreC.policies[name] = &corev1.Policy{Metadata: &metav1.Metadata{Name: name, Uid: "child"}, Spec: &corev1.Policy_Spec{}}
				}
				req := &coctovigilv1.EvaluateRequest{
					Policies: []string{name}, InlinePolicies: []*coctovigilv1.EvaluateRequest_InlinePolicy{{Policy: allow}},
				}
				coreC.errs["policy:deny"] = lookupErr
				rules, err := srv.s.getEvaluatePolicyRules(t.Context(), req, nil)
				assert.Nil(t, rules)
				assert.ErrorIs(t, err, lookupErr)
				resp, err := srv.Evaluate(t.Context(), req)
				assert.Nil(t, resp)
				assert.Equal(t, codes.Internal, status.Code(err))
				delete(coreC.errs, "policy:deny")
				resp, err = srv.Evaluate(t.Context(), req)
				if assert.Nil(t, err) && assert.NotNil(t, resp) {
					assert.Equal(t, corev1.Policy_Spec_Rule_DENY, resp.Effect)
				}
			})
		}
	}
}

func TestMissingPolicyLookupCompatibility(t *testing.T) {
	for _, source := range []string{"service", "trigger", "evaluate"} {
		for _, tc := range []struct {
			name       string
			policyName string
			wrapped    bool
		}{
			{"MissingParent", "child.parent", false},
			{"MissingChild", "parent", false},
			{"MissingBoth", "", false},
			{"WrappedNotFound", "parent", true},
		} {
			t.Run(source+"/"+tc.name, func(t *testing.T) {
				srv, coreC := newAuthorizationService(t)
				allow := coreC.service.Spec.Authorization.InlinePolicies[0]
				if tc.policyName != "" {
					deny := pbutils.Clone(allow.Spec).(*corev1.Policy_Spec)
					deny.Rules[0].Effect = corev1.Policy_Spec_Rule_DENY
					coreC.policies[tc.policyName] = &corev1.Policy{
						Metadata: &metav1.Metadata{Name: tc.policyName, Uid: "deny-policy"}, Spec: deny,
					}
				}
				if tc.wrapped {
					coreC.errs["policy:child.parent"] = fmt.Errorf("Policy lookup failed: %w", status.Error(codes.NotFound, "Policy not found"))
				}
				names := []string{"child.parent"}
				wantAllow := tc.policyName == ""
				switch source {
				case "service":
					coreC.service.Spec.Authorization.Policies = names
				case "trigger":
					assert.Nil(t, srv.s.policyTriggerCtl.SetPolicyTrigger(&corev1.PolicyTrigger{
						Metadata: &metav1.Metadata{Uid: "trigger"},
						Status: &corev1.PolicyTrigger_Status{Policies: names,
							PreCondition: &corev1.PolicyTrigger_Status_PreCondition{Type: &corev1.PolicyTrigger_Status_PreCondition_MatchAny{MatchAny: true}},
						},
					}))
				case "evaluate":
					resp, err := srv.Evaluate(t.Context(), &coctovigilv1.EvaluateRequest{
						Policies: names, InlinePolicies: []*coctovigilv1.EvaluateRequest_InlinePolicy{{Policy: allow}},
					})
					if assert.Nil(t, err) && assert.NotNil(t, resp) {
						want := corev1.Policy_Spec_Rule_DENY
						if wantAllow {
							want = corev1.Policy_Spec_Rule_ALLOW
						}
						assert.Equal(t, want, resp.Effect)
					}
					return
				}
				resp, err := srv.AuthenticateAndAuthorize(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeRequest{
					ServiceUID: "service", Request: &coctovigilv1.DownstreamRequest{Source: &coctovigilv1.DownstreamRequest_Source{Address: "100.64.0.2"}},
				})
				if assert.Nil(t, err) && assert.NotNil(t, resp) {
					assert.Equal(t, wantAllow, resp.IsAuthorized)
				}
			})
		}
	}
}

func isSameMap(a, b any) bool {
	return reflect.ValueOf(a).UnsafePointer() == reflect.ValueOf(b).UnsafePointer()
}

func requireSameReqCtxMap(t testing.TB, srv *Server, i *corev1.RequestContext) (map[string]any, error) {
	t.Helper()
	exp, expErr := pbutils.ConvertToMap(i)
	ret, err := srv.getReqCtxMap(i)
	if expErr != nil {
		assert.Nil(t, ret)
		if assert.NotNil(t, err) {
			assert.Equal(t, expErr.Error(), err.Error())
		}
		return nil, err
	}
	assert.Nil(t, err)
	assert.Equal(t, exp, ret)
	return ret, err
}

type reqCtxRandom struct {
	*rand.Rand
	invalid bool
}

func (r *reqCtxRandom) string() string {
	if r.invalid && r.IntN(48) == 0 {
		return "invalid-\xff"
	}
	runes := []rune("aZ09-_./: \u00e9\u754c\U0001f600")
	ret := make([]rune, r.IntN(6))
	for i := range ret {
		ret[i] = runes[r.IntN(len(runes))]
	}
	return string(ret)
}

func (r *reqCtxRandom) value(fd protoreflect.FieldDescriptor, v protoreflect.Value, depth int) protoreflect.Value {
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(r.IntN(2) == 0)
	case protoreflect.EnumKind:
		values := fd.Enum().Values()
		if r.IntN(8) == 0 {
			return protoreflect.ValueOfEnum(protoreflect.EnumNumber(r.Int32N(2000) - 1000))
		}
		return protoreflect.ValueOfEnum(values.Get(r.IntN(values.Len())).Number())
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		return protoreflect.ValueOfInt32(int32(r.Uint32()))
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return protoreflect.ValueOfInt64(int64(r.Uint64()))
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return protoreflect.ValueOfUint32(r.Uint32())
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return protoreflect.ValueOfUint64(r.Uint64())
	case protoreflect.FloatKind:
		return protoreflect.ValueOfFloat32(float32(r.NormFloat64() * 1000))
	case protoreflect.DoubleKind:
		return protoreflect.ValueOfFloat64(r.NormFloat64() * 1e9)
	case protoreflect.StringKind:
		return protoreflect.ValueOfString(r.string())
	case protoreflect.BytesKind:
		return protoreflect.ValueOfBytes([]byte(r.string()))
	default:
		r.populate(v.Message(), depth-1)
		return v
	}
}

func (r *reqCtxRandom) populate(m protoreflect.Message, depth int) {
	md := m.Descriptor()
	fds := md.Fields()

	switch md.FullName() {
	case "google.protobuf.Timestamp":
		secs := r.Int64N(253402300799)
		if r.invalid && r.IntN(16) == 0 {
			secs = 253402300800
		}
		m.Set(fds.ByNumber(1), protoreflect.ValueOfInt64(secs))
		m.Set(fds.ByNumber(2), protoreflect.ValueOfInt32(r.Int32N(1000000000)))
		return
	case "google.protobuf.Duration":
		secs, nanos := r.Int64N(315576000000), r.Int32N(1000000000)
		if r.IntN(2) == 0 {
			secs, nanos = -secs, -nanos
		}
		m.Set(fds.ByNumber(1), protoreflect.ValueOfInt64(secs))
		m.Set(fds.ByNumber(2), protoreflect.ValueOfInt32(nanos))
		return
	case "google.protobuf.Value":
		kinds := md.Oneofs().ByName("kind").Fields()
		fd := kinds.Get(r.IntN(kinds.Len()))
		switch {
		case fd.Kind() == protoreflect.MessageKind && depth <= 0:
			m.Set(kinds.ByName("string_value"), protoreflect.ValueOfString(r.string()))
		case fd.Kind() == protoreflect.DoubleKind && r.invalid && r.IntN(16) == 0:
			m.Set(fd, protoreflect.ValueOfFloat64(math.NaN()))
		default:
			m.Set(fd, r.value(fd, m.NewField(fd), depth))
		}
		return
	}

	for i := range fds.Len() {
		fd := fds.Get(i)
		if r.IntN(3) == 0 || (fd.Message() != nil && depth <= 0) {
			continue
		}
		if od := fd.ContainingOneof(); od != nil && m.WhichOneof(od) != nil {
			continue
		}

		switch {
		case fd.IsList():
			lst := m.Mutable(fd).List()
			for range r.IntN(3) + 1 {
				lst.Append(r.value(fd, lst.NewElement(), depth))
			}
		case fd.IsMap():
			mp := m.Mutable(fd).Map()
			for range r.IntN(3) + 1 {
				mp.Set(r.value(fd.MapKey(), protoreflect.Value{}, depth).MapKey(),
					r.value(fd.MapValue(), mp.NewValue(), depth))
			}
		default:
			m.Set(fd, r.value(fd, m.NewField(fd), depth))
		}
	}
}

func (r *reqCtxRandom) newReqCtx(depth int) *corev1.RequestContext {
	ret := &corev1.RequestContext{}
	r.populate(ret.ProtoReflect(), depth)
	if ret.Session.GetStatus() != nil {
		ret.Session.Status.Connection = nil
	}
	return ret
}

func (r *reqCtxRandom) setCache(t testing.TB, c *acache.Cache, i *corev1.RequestContext) {
	if i.Session.GetMetadata() != nil && i.Session.Status != nil && r.IntN(4) != 0 {
		assert.Nil(t, c.SetSession(i.Session))
	}
	if i.User.GetMetadata() != nil && r.IntN(4) != 0 {
		assert.Nil(t, c.SetUser(i.User))
	}
	for _, grp := range i.Groups {
		if grp.GetMetadata() != nil && r.IntN(4) != 0 {
			assert.Nil(t, c.SetGroup(grp))
		}
	}
	if i.Device.GetMetadata() != nil && r.IntN(4) != 0 {
		assert.Nil(t, c.SetDevice(i.Device))
	}
	if i.Service.GetMetadata() != nil && r.IntN(4) != 0 {
		assert.Nil(t, c.SetService(i.Service))
	}
	if i.Namespace.GetMetadata() != nil && r.IntN(4) != 0 {
		assert.Nil(t, c.SetNamespace(i.Namespace))
	}
}

func (r *reqCtxRandom) mutateCache(t testing.TB, c *acache.Cache, i *corev1.RequestContext) {
	if i.Session.GetMetadata() != nil && i.Session.Status != nil {
		i.Session.Metadata.DisplayName = r.string()
		assert.Nil(t, c.SetSession(i.Session))
	}
	if i.User.GetMetadata() != nil {
		i.User.Metadata.DisplayName = r.string()
		assert.Nil(t, c.SetUser(i.User))
	}
	for _, grp := range i.Groups {
		if grp.GetMetadata() != nil {
			grp.Metadata.DisplayName = r.string()
			assert.Nil(t, c.SetGroup(grp))
		}
	}
	if i.Device.GetMetadata() != nil {
		i.Device.Metadata.DisplayName = r.string()
		assert.Nil(t, c.SetDevice(i.Device))
	}
	if i.Service.GetMetadata() != nil {
		i.Service.Metadata.DisplayName = r.string()
		assert.Nil(t, c.SetService(i.Service))
	}
	if i.Namespace.GetMetadata() != nil {
		i.Namespace.Metadata.DisplayName = r.string()
		assert.Nil(t, c.SetNamespace(i.Namespace))
	}
}

func TestGetReqCtxMapFields(t *testing.T) {
	fds := (&corev1.RequestContext{}).ProtoReflect().Descriptor().Fields()
	var names []string
	for i := range fds.Len() {
		names = append(names, fds.Get(i).JSONName())
	}
	assert.Equal(t, []string{"request", "session", "user", "groups", "device", "service", "namespace"}, names)
}

func TestGetReqCtxMap(t *testing.T) {
	srv, coreC := newAuthorizationService(t)
	downstream := coreC.ResourceServiceClient.(*downstreamCoreC)
	downstream.user.Spec.Attrs = &structpb.Struct{Fields: map[string]*structpb.Value{
		"number": structpb.NewNumberValue(-0.5),
		"list":   structpb.NewListValue(&structpb.ListValue{Values: []*structpb.Value{structpb.NewNullValue()}}),
	}}
	downstream.session.Metadata.CreatedAt = timestamppb.New(timestamppb.Now().AsTime().Truncate(1000))
	assert.Nil(t, srv.s.cache.SetUser(downstream.user))
	assert.Nil(t, srv.s.cache.SetSession(downstream.session))

	di, err := srv.s.GetDownstreamInfo(t.Context(), "100.64.0.2")
	assert.Nil(t, err)
	request := &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{
		Http: &corev1.RequestContext_Request_HTTP{
			Path: "/path", Method: "POST",
			Headers: map[string]string{"x-custom": "value"},
			Body:    []byte(`{"key":"value"}`),
			BodyMap: &structpb.Struct{Fields: map[string]*structpb.Value{"key": structpb.NewStringValue("value")}},
		},
	}}
	full := srv.s.getReqCtx(di, request, coreC.service)
	assert.NotNil(t, full.Namespace)
	assert.NotSame(t, downstream.device, full.Device)

	cachedDevice := proto.Clone(downstream.device).(*corev1.Device)
	cachedDevice.Status.ProbeAttempt = nil
	cachedDevice.Status.Posture = nil
	assert.Nil(t, srv.s.cache.SetDevice(cachedDevice))
	withCachedDevice := proto.Clone(full).(*corev1.RequestContext)
	withCachedDevice.Session, withCachedDevice.User, withCachedDevice.Groups = full.Session, full.User, full.Groups
	withCachedDevice.Service, withCachedDevice.Namespace = full.Service, full.Namespace
	withCachedDevice.Device = getEffectiveDevice(cachedDevice, full.Session, timestamppb.Now().AsTime())
	assert.Same(t, cachedDevice, withCachedDevice.Device)

	for _, tc := range []struct {
		name   string
		reqCtx *corev1.RequestContext
	}{
		{"Nil", nil},
		{"Empty", &corev1.RequestContext{}},
		{"Request", &corev1.RequestContext{Request: full.Request}},
		{"EmptyRequest", &corev1.RequestContext{Request: &corev1.RequestContext_Request{}}},
		{"Session", &corev1.RequestContext{Session: full.Session}},
		{"User", &corev1.RequestContext{User: full.User}},
		{"Groups", &corev1.RequestContext{Groups: full.Groups}},
		{"EmptyGroups", &corev1.RequestContext{Groups: []*corev1.Group{}}},
		{"NilGroup", &corev1.RequestContext{Groups: []*corev1.Group{nil, full.Groups[0], nil}}},
		{"Device", &corev1.RequestContext{Device: full.Device}},
		{"Service", &corev1.RequestContext{Service: full.Service}},
		{"Namespace", &corev1.RequestContext{Namespace: full.Namespace}},
		{"EmptyResources", &corev1.RequestContext{
			Session: &corev1.Session{}, User: &corev1.User{}, Groups: []*corev1.Group{{}},
			Device: &corev1.Device{}, Service: &corev1.Service{}, Namespace: &corev1.Namespace{},
		}},
		{"Anonymous", &corev1.RequestContext{Service: full.Service, Request: full.Request, Namespace: full.Namespace}},
		{"Full", full},
		{"CachedDevice", withCachedDevice},
		{"Uncached", proto.Clone(full).(*corev1.RequestContext)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 3 {
				requireSameReqCtxMap(t, srv.s, tc.reqCtx)
			}
		})
	}

	first, err := srv.s.getReqCtxMap(full)
	assert.Nil(t, err)
	second, err := srv.s.getReqCtxMap(full)
	assert.Nil(t, err)
	for _, key := range []string{"session", "user", "service", "namespace"} {
		assert.True(t, isSameMap(first[key], second[key]), key)
	}
	for idx := range full.Groups {
		assert.True(t, isSameMap(first["groups"].([]any)[idx], second["groups"].([]any)[idx]))
	}
	assert.False(t, isSameMap(first, second))
	assert.False(t, isSameMap(first["groups"], second["groups"]))
	assert.False(t, isSameMap(first["request"], second["request"]))
	assert.False(t, isSameMap(first["device"], second["device"]))

	first, err = srv.s.getReqCtxMap(withCachedDevice)
	assert.Nil(t, err)
	second, err = srv.s.getReqCtxMap(withCachedDevice)
	assert.Nil(t, err)
	assert.True(t, isSameMap(first["device"], second["device"]))

	uncached := proto.Clone(full).(*corev1.RequestContext)
	first, err = srv.s.getReqCtxMap(uncached)
	assert.Nil(t, err)
	second, err = srv.s.getReqCtxMap(uncached)
	assert.Nil(t, err)
	for _, key := range []string{"session", "user", "device", "service", "namespace"} {
		assert.False(t, isSameMap(first[key], second[key]), key)
	}
}

func TestGetReqCtxMapErrors(t *testing.T) {
	invalid := "invalid-\xff"
	invalidTimestamp := &timestamppb.Timestamp{Seconds: -62135596801}

	for _, cached := range []bool{false, true} {
		for _, tc := range []struct {
			name   string
			mutate func(i *corev1.RequestContext)
		}{
			{"Request", func(i *corev1.RequestContext) {
				i.Request.GetHttp().Headers = map[string]string{"x-invalid": invalid}
			}},
			{"Session", func(i *corev1.RequestContext) {
				i.Session.Metadata.DisplayName = invalid
			}},
			{"SessionTimestamp", func(i *corev1.RequestContext) {
				i.Session.Metadata.CreatedAt = invalidTimestamp
			}},
			{"User", func(i *corev1.RequestContext) {
				i.User.Spec.Attrs = &structpb.Struct{Fields: map[string]*structpb.Value{"nan": structpb.NewNumberValue(math.NaN())}}
			}},
			{"UserValue", func(i *corev1.RequestContext) {
				i.User.Spec.Attrs = &structpb.Struct{Fields: map[string]*structpb.Value{"empty": {}}}
			}},
			{"Group", func(i *corev1.RequestContext) {
				i.Groups[1].Metadata.DisplayName = invalid
			}},
			{"Device", func(i *corev1.RequestContext) {
				i.Device.Metadata.DisplayName = invalid
			}},
			{"Service", func(i *corev1.RequestContext) {
				i.Service.Metadata.CreatedAt = invalidTimestamp
			}},
			{"Namespace", func(i *corev1.RequestContext) {
				i.Namespace.Metadata.DisplayName = invalid
			}},
			{"RequestAndNamespace", func(i *corev1.RequestContext) {
				i.Request.GetHttp().Headers = map[string]string{"x-invalid": invalid}
				i.Namespace.Metadata.DisplayName = invalid
			}},
			{"SessionAndUser", func(i *corev1.RequestContext) {
				i.Session.Metadata.CreatedAt = invalidTimestamp
				i.User.Metadata.DisplayName = invalid
			}},
			{"GroupsAndDevice", func(i *corev1.RequestContext) {
				i.Groups[0].Metadata.CreatedAt = invalidTimestamp
				i.Groups[1].Metadata.DisplayName = invalid
				i.Device.Metadata.DisplayName = invalid
			}},
			{"ServiceAndNamespace", func(i *corev1.RequestContext) {
				i.Service.Metadata.DisplayName = invalid
				i.Namespace.Metadata.CreatedAt = invalidTimestamp
			}},
		} {
			t.Run(fmt.Sprintf("%s/Cached%t", tc.name, cached), func(t *testing.T) {
				srv, coreC := newAuthorizationService(t)
				downstream := coreC.ResourceServiceClient.(*downstreamCoreC)
				downstream.device.Status.ProbeAttempt = nil
				downstream.device.Status.Posture = nil
				di, err := srv.s.GetDownstreamInfo(t.Context(), "100.64.0.2")
				assert.Nil(t, err)
				i := proto.Clone(srv.s.getReqCtx(di, &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{
					Http: &corev1.RequestContext_Request_HTTP{Path: "/", Headers: map[string]string{"x-custom": "value"}},
				}}, coreC.service)).(*corev1.RequestContext)

				if cached {
					assert.Nil(t, srv.s.cache.SetSession(i.Session))
					assert.Nil(t, srv.s.cache.SetUser(i.User))
					assert.Nil(t, srv.s.cache.SetGroup(i.Groups[0]))
					assert.Nil(t, srv.s.cache.SetGroup(i.Groups[1]))
					assert.Nil(t, srv.s.cache.SetDevice(i.Device))
					assert.Nil(t, srv.s.cache.SetService(i.Service))
					assert.Nil(t, srv.s.cache.SetNamespace(i.Namespace))
					_, err := requireSameReqCtxMap(t, srv.s, i)
					assert.Nil(t, err)
				}

				tc.mutate(i)
				if cached {
					assert.Nil(t, srv.s.cache.SetSession(i.Session))
					assert.Nil(t, srv.s.cache.SetUser(i.User))
					assert.Nil(t, srv.s.cache.SetGroup(i.Groups[0]))
					assert.Nil(t, srv.s.cache.SetGroup(i.Groups[1]))
					assert.Nil(t, srv.s.cache.SetDevice(i.Device))
					assert.Nil(t, srv.s.cache.SetService(i.Service))
					assert.Nil(t, srv.s.cache.SetNamespace(i.Namespace))
				}

				for range 2 {
					_, err := requireSameReqCtxMap(t, srv.s, i)
					assert.NotNil(t, err)
				}
			})
		}
	}
}

func TestGetReqCtxMapRandom(t *testing.T) {
	c, err := acache.NewCache()
	assert.Nil(t, err)
	t.Cleanup(func() { c.Close() })
	srv := &Server{cache: c}
	r := &reqCtxRandom{Rand: rand.New(rand.NewPCG(20261124, 2))}

	var nOK, nErr int
	check := func(i *corev1.RequestContext) {
		t.Helper()
		if _, err := requireSameReqCtxMap(t, srv, i); err != nil {
			nErr++
		} else {
			nOK++
		}
	}

	for itr := range 400 {
		r.invalid = itr%4 == 3
		i := r.newReqCtx(4)
		check(i)
		r.setCache(t, c, i)
		check(i)
		check(i)

		next := proto.Clone(i).(*corev1.RequestContext)
		check(next)
		r.setCache(t, c, next)
		check(next)
		check(i)

		r.mutateCache(t, c, next)
		check(next)
		check(next)
	}

	assert.Greater(t, nOK, 2*nErr)
	assert.Greater(t, nErr, 0)
}

func TestGetReqCtxMapConcurrent(t *testing.T) {
	srv, coreC := newAuthorizationService(t)
	downstream := coreC.ResourceServiceClient.(*downstreamCoreC)
	downstream.device.Status.ProbeAttempt = nil
	downstream.device.Status.Posture = nil
	c := srv.s.cache
	request := &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{
		Http: &corev1.RequestContext_Request_HTTP{Path: "/"},
	}}

	ctx, cancel := context.WithCancel(t.Context())
	var writer sync.WaitGroup
	writer.Go(func() {
		for itr := 0; ctx.Err() == nil; itr++ {
			displayName := fmt.Sprintf("writer-%d", itr)
			sess, _ := c.GetSession(downstream.session.Metadata.Uid)
			sess = proto.Clone(sess).(*corev1.Session)
			sess.Metadata.DisplayName = displayName
			assert.Nil(t, c.SetSession(sess))
			usr, _ := c.GetUser("user")
			usr = proto.Clone(usr).(*corev1.User)
			usr.Metadata.DisplayName = displayName
			assert.Nil(t, c.SetUser(usr))
			grp, _ := c.GetGroup("group2")
			grp = proto.Clone(grp).(*corev1.Group)
			grp.Metadata.DisplayName = displayName
			assert.Nil(t, c.SetGroup(grp))
			device, _ := c.GetDevice("device")
			device = proto.Clone(device).(*corev1.Device)
			device.Metadata.DisplayName = displayName
			assert.Nil(t, c.SetDevice(device))
			svc, _ := c.GetService("service")
			svc = proto.Clone(svc).(*corev1.Service)
			svc.Metadata.DisplayName = displayName
			assert.Nil(t, c.SetService(svc))
			ns, _ := c.GetNamespace("namespace")
			ns = proto.Clone(ns).(*corev1.Namespace)
			ns.Metadata.DisplayName = displayName
			assert.Nil(t, c.SetNamespace(ns))
		}
	})

	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			for range 200 {
				di, err := c.GetDownstreamInfoBySessionIdentifier("100.64.0.2")
				if !assert.Nil(t, err) {
					return
				}
				svc, err := c.GetService("service")
				if !assert.Nil(t, err) {
					return
				}
				i := srv.s.getReqCtx(di, request, svc)
				for range 2 {
					requireSameReqCtxMap(t, srv.s, i)
				}
			}
		})
	}
	readers.Wait()
	cancel()
	writer.Wait()
}

func TestPolicyAttributesAreScopedPerPolicy(t *testing.T) {
	for _, engine := range []string{"CEL", "OPA"} {
		t.Run(engine, func(t *testing.T) {
			srv, coreC := newAuthorizationService(t)
			condition := &corev1.Condition{Type: &corev1.Condition_Match{
				Match: `ctx.request.http.headers["x-tenant"] == attrs.tenant`,
			}}
			if engine == "OPA" {
				condition = &corev1.Condition{Type: &corev1.Condition_Opa{Opa: &corev1.Condition_OPA{
					Type: &corev1.Condition_OPA_Inline{
						Inline: "package octelium.condition\nmatch if { input.ctx.request.http.headers[\"x-tenant\"] == input.attrs.tenant }",
					},
				}}}
			}
			var policies []*corev1.Policy
			for _, tenant := range []string{"tenant-a", "tenant-b"} {
				attrs, err := structpb.NewStruct(map[string]any{"tenant": tenant})
				assert.Nil(t, err)
				policy := &corev1.Policy{
					Metadata: &metav1.Metadata{Name: tenant, Uid: tenant + "-uid"},
					Spec: &corev1.Policy_Spec{
						Attrs: attrs,
						EnforcementRules: []*corev1.Policy_Spec_EnforcementRule{
							{Effect: corev1.Policy_Spec_EnforcementRule_ENFORCE, Condition: condition},
							{Effect: corev1.Policy_Spec_EnforcementRule_IGNORE, Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}}},
						},
						Rules: []*corev1.Policy_Spec_Rule{
							{Name: "allow-" + tenant, Effect: corev1.Policy_Spec_Rule_ALLOW, Condition: condition},
						},
					},
				}
				coreC.policies[tenant] = policy
				policies = append(policies, policy)
			}
			coreC.service.Spec.Authorization = &corev1.Service_Spec_Authorization{Policies: []string{"tenant-a", "tenant-b"}}
			before := []*corev1.Policy{proto.Clone(policies[0]).(*corev1.Policy), proto.Clone(policies[1]).(*corev1.Policy)}
			for _, tenant := range []string{"tenant-a", "tenant-b", "unknown", "tenant-b", "tenant-a"} {
				resp, err := srv.AuthenticateAndAuthorize(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeRequest{
					ServiceUID: "service",
					Request: &coctovigilv1.DownstreamRequest{
						Source: &coctovigilv1.DownstreamRequest_Source{Address: "100.64.0.2"},
						Request: &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{
							Http: &corev1.RequestContext_Request_HTTP{Method: "GET", Path: "/", Headers: map[string]string{"x-tenant": tenant}},
						}},
					},
				})
				if !assert.Nil(t, err) || !assert.NotNil(t, resp) {
					return
				}
				assert.True(t, resp.IsAuthenticated)
				assert.Equal(t, tenant != "unknown", resp.IsAuthorized)
				if tenant == "unknown" {
					assert.Equal(t, corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH, resp.AuthorizationDecisionReason.Type)
				} else {
					match := resp.AuthorizationDecisionReason.Details.GetPolicyMatch()
					assert.Equal(t, tenant+"-uid", match.GetPolicy().PolicyRef.Uid)
					assert.Equal(t, "allow-"+tenant, match.RuleName)
				}
			}
			for i, policy := range policies {
				assert.True(t, proto.Equal(before[i], policy))
			}
		})
	}
}

func TestPolicyDecisionReasonIdentifiesRuleOwner(t *testing.T) {
	for _, source := range []string{"service", "namespace", "user", "group", "session", "device", "additional", "trigger", "named"} {
		t.Run(source, func(t *testing.T) {
			srv, coreC := newAuthorizationService(t)
			policy := &corev1.InlinePolicy{
				Name: "access",
				Spec: &corev1.Policy_Spec{Rules: []*corev1.Policy_Spec_Rule{{
					Name: "deny-request", Priority: -2, Effect: corev1.Policy_Spec_Rule_DENY,
					Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}},
				}}},
			}
			di, err := srv.s.GetDownstreamInfo(t.Context(), "100.64.0.2")
			if !assert.Nil(t, err) {
				return
			}
			var owner string
			var additional *coctovigilv1.Authorization
			switch source {
			case "service":
				coreC.service.Spec.Authorization.InlinePolicies = append(coreC.service.Spec.Authorization.InlinePolicies, policy)
				owner = coreC.service.Metadata.Uid
			case "namespace":
				coreC.namespace.Spec.Authorization = &corev1.Namespace_Spec_Authorization{InlinePolicies: []*corev1.InlinePolicy{policy}}
				owner = coreC.namespace.Metadata.Uid
			case "user":
				di.User.Spec.Authorization = &corev1.User_Spec_Authorization{InlinePolicies: []*corev1.InlinePolicy{policy}}
				owner = di.User.Metadata.Uid
			case "group":
				di.Groups[0].Spec.Authorization = &corev1.Group_Spec_Authorization{InlinePolicies: []*corev1.InlinePolicy{policy}}
				owner = di.Groups[0].Metadata.Uid
			case "session":
				di.Session.Spec.Authorization = &corev1.Session_Spec_Authorization{InlinePolicies: []*corev1.InlinePolicy{policy}}
				owner = di.Session.Metadata.Uid
			case "device":
				di.Device.Spec.Authorization = &corev1.Device_Spec_Authorization{InlinePolicies: []*corev1.InlinePolicy{policy}}
				owner = di.Device.Metadata.Uid
			case "additional":
				additional = &coctovigilv1.Authorization{InlinePolicies: []*corev1.InlinePolicy{policy}}
			case "trigger":
				owner = "trigger-owner"
				assert.Nil(t, srv.s.policyTriggerCtl.SetPolicyTrigger(&corev1.PolicyTrigger{
					Metadata: &metav1.Metadata{Uid: "trigger"},
					Status: &corev1.PolicyTrigger_Status{
						OwnerRef:       &metav1.ObjectReference{Uid: owner},
						InlinePolicies: []*corev1.InlinePolicy{policy},
						PreCondition:   &corev1.PolicyTrigger_Status_PreCondition{Type: &corev1.PolicyTrigger_Status_PreCondition_MatchAny{MatchAny: true}},
					},
				}))
			case "named":
				coreC.policies["access"] = &corev1.Policy{Metadata: &metav1.Metadata{Name: "access", Uid: "named-policy"}, Spec: policy.Spec}
				coreC.service.Spec.Authorization.Policies = []string{"access"}
			}
			resp, err := srv.AuthenticateAndAuthorize(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeRequest{
				ServiceUID: "service", Additional: additional,
				Request: &coctovigilv1.DownstreamRequest{Source: &coctovigilv1.DownstreamRequest_Source{Address: "100.64.0.2"}},
			})
			if !assert.Nil(t, err) || !assert.NotNil(t, resp) {
				return
			}
			assert.True(t, resp.IsAuthenticated)
			assert.False(t, resp.IsAuthorized)
			assert.Equal(t, corev1.AccessLog_Entry_Common_Reason_POLICY_MATCH, resp.AuthorizationDecisionReason.Type)
			match := resp.AuthorizationDecisionReason.Details.GetPolicyMatch()
			assert.Equal(t, "deny-request", match.RuleName)
			assert.Equal(t, int32(-2), match.Priority)
			if source == "named" {
				assert.Equal(t, "named-policy", match.GetPolicy().PolicyRef.Uid)
				assert.Nil(t, match.GetInlinePolicy())
			} else {
				assert.Equal(t, "access", match.GetInlinePolicy().Name)
				assert.Equal(t, owner, match.GetInlinePolicy().ResourceRef.GetUid())
				assert.Nil(t, match.GetPolicy())
				if source == "additional" {
					assert.Nil(t, match.GetInlinePolicy().ResourceRef)
				}
			}
		})
	}
}

func TestPolicyDecisionSkipsLowerPriorityConditionErrors(t *testing.T) {
	srv, _ := newAuthorizationService(t)
	reqCtxMap := map[string]any{
		"request": map[string]any{
			"http": map[string]any{"headers": map[string]any{"x-count": "not-a-number"}},
		},
	}
	for _, effect := range []corev1.Policy_Spec_Rule_Effect{corev1.Policy_Spec_Rule_ALLOW, corev1.Policy_Spec_Rule_DENY} {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/Reverse%t", effect, reverse), func(t *testing.T) {
				decisive := &policyRule{rule: &corev1.Policy_Spec_Rule{
					Name: "decisive", Priority: -1, Effect: effect,
					Condition: &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: true}},
				}}
				invalid := &policyRule{rule: &corev1.Policy_Spec_Rule{
					Name: "invalid", Priority: 1, Effect: corev1.Policy_Spec_Rule_DENY,
					Condition: &corev1.Condition{Type: &corev1.Condition_Match{Match: `int(ctx.request.http.headers["x-count"]) > 0`}},
				}}
				rules := []*policyRule{decisive, invalid}
				if reverse {
					rules[0], rules[1] = rules[1], rules[0]
				}
				resp, err := srv.s.doGetDecision(t.Context(), reqCtxMap, rules, nil)
				if !assert.Nil(t, err) || !assert.NotNil(t, resp) {
					return
				}
				assert.Equal(t, matchDecisionMATCH_YES, resp.decision)
				assert.Equal(t, effect, resp.effect)
				assert.Equal(t, "decisive", resp.reason.Details.GetPolicyMatch().RuleName)
				decisive.rule.Condition = &corev1.Condition{Type: &corev1.Condition_MatchAny{MatchAny: false}}
				resp, err = srv.s.doGetDecision(t.Context(), reqCtxMap, rules, nil)
				assert.NotNil(t, err)
				assert.Nil(t, resp)
			})
		}
	}
}

func BenchmarkGetReqCtxMap(b *testing.B) {
	c, err := acache.NewCache()
	assert.Nil(b, err)
	b.Cleanup(func() { c.Close() })
	srv := &Server{cache: c}
	r := &reqCtxRandom{Rand: rand.New(rand.NewPCG(20261124, 3))}

	var i *corev1.RequestContext
	for {
		i = r.newReqCtx(4)
		if i.Request != nil && i.Session.GetMetadata() != nil && i.Session.GetStatus() != nil && i.User.GetMetadata() != nil &&
			len(i.Groups) > 0 && i.Service.GetMetadata() != nil {
			break
		}
	}
	assert.Nil(b, c.SetSession(i.Session))
	assert.Nil(b, c.SetUser(i.User))
	for _, grp := range i.Groups {
		if grp.GetMetadata() != nil {
			assert.Nil(b, c.SetGroup(grp))
		}
	}
	assert.Nil(b, c.SetService(i.Service))
	if i.Namespace.GetMetadata() != nil {
		assert.Nil(b, c.SetNamespace(i.Namespace))
	}
	requireSameReqCtxMap(b, srv, i)

	b.Run("ConvertToMap", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := pbutils.ConvertToMap(i); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("getReqCtxMap", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := srv.getReqCtxMap(i); err != nil {
				b.Fatal(err)
			}
		}
	})
}
