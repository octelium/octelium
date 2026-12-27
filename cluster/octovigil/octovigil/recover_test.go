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
	"net"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/structpb"
)

func requirePanicErr(t *testing.T, err error) {
	t.Helper()
	require.NotNil(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Equal(t, "Internal error", status.Convert(err).Message())
}

func newTstInlinePolicy(name string, effect corev1.Policy_Spec_Rule_Effect) *corev1.InlinePolicy {
	return &corev1.InlinePolicy{
		Name: name,
		Spec: &corev1.Policy_Spec{
			Rules: []*corev1.Policy_Spec_Rule{
				{
					Name:   name,
					Effect: effect,
					Condition: &corev1.Condition{
						Type: &corev1.Condition_MatchAny{
							MatchAny: true,
						},
					},
				},
			},
		},
	}
}

func TestUnaryRecoverInterceptor(t *testing.T) {
	info := &grpc.UnaryServerInfo{
		FullMethod: "/svc/method",
	}
	errTst := errors.New("tst error")

	do := func(fn func() (any, error)) (any, error) {
		return unaryRecoverInterceptor(context.Background(), "req", info,
			func(ctx context.Context, req any) (any, error) {
				assert.Equal(t, "req", req)
				return fn()
			})
	}

	{
		resp, err := do(func() (any, error) { return "resp", nil })
		assert.Nil(t, err)
		assert.Equal(t, "resp", resp)
	}
	{
		resp, err := do(func() (any, error) { return nil, errTst })
		assert.Nil(t, resp)
		assert.Equal(t, errTst, err)
	}

	for _, val := range []any{"secret value", errTst, 1, nil} {
		resp, err := do(func() (any, error) { panic(val) })
		assert.Nil(t, resp)
		requirePanicErr(t, err)
	}

	{
		resp, err := do(func() (any, error) {
			var svc *corev1.Service
			return svc.Spec.IsPublic, nil
		})
		assert.Nil(t, resp)
		requirePanicErr(t, err)
	}
}

type panicCoreC struct {
	rcorev1.ResourceServiceClient
}

func (c *panicCoreC) GetPolicy(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Policy, error) {
	panic("could not get Policy")
}

func TestRequestPanic(t *testing.T) {
	newMatchAny := func() *corev1.PolicyTrigger_Status_PreCondition {
		return &corev1.PolicyTrigger_Status_PreCondition{
			Type: &corev1.PolicyTrigger_Status_PreCondition_MatchAny{
				MatchAny: true,
			},
		}
	}

	tcs := []struct {
		name     string
		noMetric bool
		setup    func(s *Server, coreC *authorizationCoreC, svc *corev1.Service)
	}{
		{
			name: "ServiceInlinePolicy",
			setup: func(s *Server, coreC *authorizationCoreC, svc *corev1.Service) {
				svc.Spec.Authorization.InlinePolicies = append(svc.Spec.Authorization.InlinePolicies,
					&corev1.InlinePolicy{Name: "no-spec"})
			},
		},
		{
			name: "Policy",
			setup: func(s *Server, coreC *authorizationCoreC, svc *corev1.Service) {
				svc.Spec.Authorization.Policies = []string{"no-spec"}
				coreC.policies["no-spec"] = &corev1.Policy{
					Metadata: &metav1.Metadata{Uid: "no-spec", Name: "no-spec"},
				}
			},
		},
		{
			name: "Lookup",
			setup: func(s *Server, coreC *authorizationCoreC, svc *corev1.Service) {
				svc.Spec.Authorization.Policies = []string{"policy"}
				s.octeliumC = &authorizationOcteliumC{coreC: &panicCoreC{ResourceServiceClient: coreC}}
			},
		},
		{
			name: "PolicyTrigger",
			setup: func(s *Server, coreC *authorizationCoreC, svc *corev1.Service) {
				assert.Nil(t, s.policyTriggerCtl.SetPolicyTrigger(&corev1.PolicyTrigger{
					Metadata: &metav1.Metadata{Uid: "trigger", Name: "trigger"},
					Spec:     &corev1.PolicyTrigger_Spec{},
					Status: &corev1.PolicyTrigger_Status{
						PreCondition: newMatchAny(),
						InlinePolicies: []*corev1.InlinePolicy{
							newTstInlinePolicy("deny", corev1.Policy_Spec_Rule_DENY),
							{Name: "no-spec"},
						},
					},
				}))
			},
		},
		{
			name: "PolicyTriggerPreCondition",
			setup: func(s *Server, coreC *authorizationCoreC, svc *corev1.Service) {
				s.celEngine = nil
				assert.Nil(t, s.policyTriggerCtl.SetPolicyTrigger(&corev1.PolicyTrigger{
					Metadata: &metav1.Metadata{Uid: "trigger", Name: "trigger"},
					Spec:     &corev1.PolicyTrigger_Spec{},
					Status: &corev1.PolicyTrigger_Status{
						PreCondition: &corev1.PolicyTrigger_Status_PreCondition{
							Type: &corev1.PolicyTrigger_Status_PreCondition_Condition{
								Condition: &corev1.Condition{
									Type: &corev1.Condition_Match{
										Match: `ctx.service.metadata.name != ""`,
									},
								},
							},
						},
						InlinePolicies: []*corev1.InlinePolicy{
							newTstInlinePolicy("deny", corev1.Policy_Spec_Rule_DENY),
						},
					},
				}))
			},
		},
		{
			name:     "DynamicConfig",
			noMetric: true,
			setup: func(s *Server, coreC *authorizationCoreC, svc *corev1.Service) {
				svc.Spec.DynamicConfig = &corev1.Service_Spec_DynamicConfig{
					Rules: []*corev1.Service_Spec_DynamicConfig_Rule{nil},
				}
			},
		},
	}

	for _, tc := range tcs {
		for _, anonymous := range []bool{false, true} {
			name := tc.name + "/Identity"
			if anonymous {
				name = tc.name + "/Anonymous"
			}
			t.Run(name, func(t *testing.T) {
				reader := setTestMeterProvider(t)
				srv, coreC, downstream := newIdentityService(t)
				s := srv.s

				svc := pbutils.Clone(coreC.service).(*corev1.Service)
				svc.Metadata.Uid = "service-panic"
				svc.Metadata.Name = "service-panic.namespace"
				svc.Spec.IsAnonymous = anonymous
				svc.Spec.Authorization.EnableAnonymous = anonymous
				assert.Nil(t, s.cache.SetService(svc))

				client := newIdentityRPCClient(t, srv)
				downstreamReq := &coctovigilv1.DownstreamRequest{
					Source: &coctovigilv1.DownstreamRequest_Source{
						Address: "100.64.0.2",
					},
				}

				allow := func(svcUID string) {
					t.Helper()
					resp, err := client.AuthenticateAndAuthorize(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeRequest{
						ServiceUID: svcUID,
						Request:    downstreamReq,
					})
					require.Nil(t, err)
					assert.True(t, resp.IsAuthorized)
				}
				allow(svc.Metadata.Uid)

				octeliumC, celEngine := s.octeliumC, s.celEngine
				tc.setup(s, coreC, svc)

				const count = 3
				for range count {
					resp, err := client.AuthenticateAndAuthorize(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeRequest{
						ServiceUID: svc.Metadata.Uid,
						Request:    downstreamReq,
					})
					assert.Nil(t, resp)
					requirePanicErr(t, err)
				}

				if !tc.noMetric && !anonymous {
					for range count {
						resp, err := client.Authorize(t.Context(), &coctovigilv1.AuthorizeRequest{
							ServiceUID: svc.Metadata.Uid,
							SessionUID: downstream.session.Metadata.Uid,
						})
						assert.Nil(t, resp)
						requirePanicErr(t, err)
					}
				}

				var metrics metricdata.ResourceMetrics
				assert.Nil(t, reader.Collect(t.Context(), &metrics))
				assert.Equal(t, int64(0), findSumDataPoint(t, &metrics, "authorization.req.active").Value)

				countErr := int64(0)
				for _, sm := range metrics.ScopeMetrics {
					for _, m := range sm.Metrics {
						if m.Name != "authorization.req.total" {
							continue
						}
						for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
							if val, ok := dp.Attributes.Value("req.error"); ok && val.AsBool() {
								countErr += dp.Value
								val, ok = dp.Attributes.Value("req.authorized")
								assert.True(t, ok)
								assert.False(t, val.AsBool())
							}
						}
					}
				}
				switch {
				case tc.noMetric:
					assert.Equal(t, int64(0), countErr)
				case anonymous:
					assert.Equal(t, int64(count), countErr)
				default:
					assert.Equal(t, int64(2*count), countErr)
				}

				s.octeliumC, s.celEngine = octeliumC, celEngine
				assert.Nil(t, s.policyTriggerCtl.DeletePolicyTrigger(&corev1.PolicyTrigger{
					Metadata: &metav1.Metadata{Uid: "trigger"},
				}))
				allow(coreC.service.Metadata.Uid)
			})
		}
	}
}

func TestIdentityPanic(t *testing.T) {
	srv, coreC, downstream := newIdentityService(t)
	client := newIdentityRPCClient(t, srv)

	{
		resp, err := client.GetDownstreamFromSessionUID(t.Context(), &coctovigilv1.GetDownstreamFromSessionUIDRequest{
			SessionUID: downstream.session.Metadata.Uid,
		})
		require.Nil(t, err)
		assert.Equal(t, downstream.session.Metadata.Uid, resp.Session.Metadata.Uid)
	}

	assert.Panics(t, func() {
		srv.s.cache.SetSession(&corev1.Session{
			Metadata: downstream.session.Metadata,
		})
	})
	sess := downstream.session
	downstream.session = &corev1.Session{
		Metadata: sess.Metadata,
	}

	{
		resp, err := client.GetDownstreamFromSessionUID(t.Context(), &coctovigilv1.GetDownstreamFromSessionUIDRequest{
			SessionUID: sess.Metadata.Uid,
		})
		assert.Nil(t, resp)
		requirePanicErr(t, err)
	}
	{
		resp, err := client.Authorize(t.Context(), &coctovigilv1.AuthorizeRequest{
			ServiceUID: coreC.service.Metadata.Uid,
			SessionUID: sess.Metadata.Uid,
		})
		assert.Nil(t, resp)
		requirePanicErr(t, err)
	}
	{
		resp, err := client.AuthenticateAndAuthorize(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeRequest{
			ServiceUID: coreC.service.Metadata.Uid,
			Request: &coctovigilv1.DownstreamRequest{
				Source: &coctovigilv1.DownstreamRequest_Source{
					Address: "100.64.0.2",
				},
			},
		})
		assert.Nil(t, err)
		assert.False(t, resp.IsAuthenticated)
		assert.False(t, resp.IsAuthorized)
	}

	downstream.session = sess
	{
		resp, err := client.Authorize(t.Context(), &coctovigilv1.AuthorizeRequest{
			ServiceUID: coreC.service.Metadata.Uid,
			SessionUID: sess.Metadata.Uid,
		})
		require.Nil(t, err)
		assert.True(t, resp.IsAuthorized)
	}
}

func TestEvaluatePanic(t *testing.T) {
	srv, coreC, _ := newIdentityService(t)
	client := newIdentityRPCClient(t, srv)
	coreC.policies["no-spec"] = &corev1.Policy{
		Metadata: &metav1.Metadata{Uid: "no-spec", Name: "no-spec"},
	}

	req := &coctovigilv1.EvaluateRequest{
		Ctx: &structpb.Struct{},
		InlinePolicies: []*coctovigilv1.EvaluateRequest_InlinePolicy{
			{
				Policy: newTstInlinePolicy("allow", corev1.Policy_Spec_Rule_ALLOW),
			},
		},
	}

	for range 2 {
		req.Policies = []string{"no-spec"}
		resp, err := client.Evaluate(t.Context(), req)
		assert.Nil(t, resp)
		requirePanicErr(t, err)

		req.Policies = nil
		resp, err = client.Evaluate(t.Context(), req)
		require.Nil(t, err)
		assert.Equal(t, corev1.Policy_Spec_Rule_ALLOW, resp.Effect)
	}
}

func TestDoAuthorizePanic(t *testing.T) {
	srv, coreC, downstream := newIdentityService(t)
	s := srv.s

	di, err := s.getDownstreamInfo(t.Context(), downstream.session.Metadata.Uid)
	assert.Nil(t, err)
	reqCtx := s.getReqCtx(di, nil, coreC.service)

	allow := func() {
		t.Helper()
		resp, err := s.DoAuthorize(t.Context(), reqCtx, nil)
		require.Nil(t, err)
		assert.True(t, resp.IsAuthorized)
	}
	allow()

	for _, invalid := range []*corev1.InlinePolicy{nil, {}, {Name: "no-spec"}} {
		resp, err := s.DoAuthorize(t.Context(), reqCtx, &coctovigilv1.Authorization{
			InlinePolicies: []*corev1.InlinePolicy{
				newTstInlinePolicy("allow", corev1.Policy_Spec_Rule_ALLOW), invalid,
			},
		})
		assert.Nil(t, resp)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
	}

	for _, invalid := range []*corev1.RequestContext{
		{Service: &corev1.Service{}},
		{Service: coreC.service, User: &corev1.User{}, Session: &corev1.Session{}},
		{Service: &corev1.Service{Spec: &corev1.Service_Spec{}}, User: di.User, Session: di.Session},
	} {
		resp, err := s.DoAuthorize(t.Context(), invalid, nil)
		assert.Nil(t, resp)
		requirePanicErr(t, err)
		allow()
	}
}

func TestPolicyTriggerCtlPanic(t *testing.T) {
	c := &policyTriggerCtl{
		ptMap: make(map[string]*corev1.PolicyTrigger),
	}
	pt := &corev1.PolicyTrigger{
		Metadata: &metav1.Metadata{Uid: "trigger"},
	}

	for _, fn := range []func(i *corev1.PolicyTrigger) error{
		c.SetPolicyTrigger, c.DeletePolicyTrigger,
	} {
		assert.Panics(t, func() { fn(&corev1.PolicyTrigger{}) })
		require.True(t, c.TryLock())
		c.Unlock()

		assert.Nil(t, c.SetPolicyTrigger(pt))
		assert.Equal(t, []*corev1.PolicyTrigger{pt}, c.getPolicyTriggers())
	}
}

func TestWatchPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	octeliumC := tst.C.OcteliumC
	coreC := octeliumC.CoreC()
	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  octeliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(octeliumC)

	newConnectedUser := func() *tstuser.User {
		ret, err := tstuser.NewUserWithType(octeliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		require.Nil(t, err)
		require.Nil(t, ret.Connect())
		ret.Resync()
		return ret
	}
	usr := newConnectedUser()
	otherUsr := newConnectedUser()

	newService := func(inlinePolicies ...*corev1.InlinePolicy) *corev1.Service {
		svc, err := adminSrv.CreateService(ctx, tests.GenService(""))
		require.Nil(t, err)
		svc.Spec.Authorization = &corev1.Service_Spec_Authorization{
			InlinePolicies: inlinePolicies,
		}
		svc, err = coreC.UpdateService(ctx, svc)
		require.Nil(t, err)
		return svc
	}
	svc := newService(newTstInlinePolicy("allow", corev1.Policy_Spec_Rule_ALLOW))
	invalidSvc := newService(newTstInlinePolicy("allow", corev1.Policy_Spec_Rule_ALLOW),
		&corev1.InlinePolicy{Name: "no-spec"})

	srv, err := New(ctx, octeliumC)
	require.Nil(t, err)
	t.Cleanup(func() { srv.Close() })
	require.Nil(t, srv.ccCtl.Run(ctx))
	require.Nil(t, srv.jwkCtl.Run(ctx))
	require.Nil(t, srv.runWatchers(ctx, 2*time.Second))

	listener := bufconn.Listen(1024 * 1024)
	srv.grpcSrv = srv.newGRPCServer()
	go srv.grpcSrv.Serve(listener)

	conn, err := grpc.NewClient("passthrough:///octovigil",
		grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.Nil(t, err)
	t.Cleanup(func() { conn.Close() })
	octovigilC := coctovigilv1.NewInternalServiceClient(conn)

	authorize := func(usr *tstuser.User, svc *corev1.Service) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
		return octovigilC.AuthenticateAndAuthorize(ctx, &coctovigilv1.AuthenticateAndAuthorizeRequest{
			ServiceUID: svc.Metadata.Uid,
			Request: &coctovigilv1.DownstreamRequest{
				Source: &coctovigilv1.DownstreamRequest_Source{
					Address: umetav1.ToDualStackNetwork(usr.Session.Status.Connection.Addresses[0]).ToIP().Ipv4,
				},
			},
		})
	}
	isAuthorized := func(usr *tstuser.User) bool {
		resp, err := authorize(usr, svc)
		return err == nil && resp.IsAuthenticated && resp.IsAuthorized
	}

	require.Eventually(t, func() bool {
		return isAuthorized(usr) && isAuthorized(otherUsr)
	}, 30*time.Second, 50*time.Millisecond)

	for range 5 {
		resp, err := authorize(usr, invalidSvc)
		assert.Nil(t, resp)
		requirePanicErr(t, err)
		assert.True(t, isAuthorized(usr))
	}

	sess, err := coreC.GetSession(ctx, &rmetav1.GetOptions{Uid: usr.Session.Metadata.Uid})
	require.Nil(t, err)
	sessStatus := sess.Status
	sess.Status = nil
	sess, err = coreC.UpdateSession(ctx, sess)
	require.Nil(t, err)

	require.Eventually(t, func() bool {
		resp, err := authorize(usr, svc)
		return err == nil && !resp.IsAuthenticated && !resp.IsAuthorized
	}, 30*time.Second, 50*time.Millisecond)
	{
		_, err := octovigilC.Authorize(ctx, &coctovigilv1.AuthorizeRequest{
			ServiceUID: svc.Metadata.Uid,
			SessionUID: sess.Metadata.Uid,
		})
		requirePanicErr(t, err)
	}

	otherSess, err := coreC.GetSession(ctx, &rmetav1.GetOptions{Uid: otherUsr.Session.Metadata.Uid})
	require.Nil(t, err)
	assert.True(t, isAuthorized(otherUsr))
	otherSess.Status.IsLocked = true
	_, err = coreC.UpdateSession(ctx, otherSess)
	require.Nil(t, err)
	require.Eventually(t, func() bool {
		resp, err := authorize(otherUsr, svc)
		return err == nil && resp.IsAuthenticated && !resp.IsAuthorized
	}, 30*time.Second, 50*time.Millisecond)

	sess.Status = sessStatus
	sess, err = coreC.UpdateSession(ctx, sess)
	require.Nil(t, err)
	require.Eventually(t, func() bool {
		return isAuthorized(usr)
	}, 30*time.Second, 50*time.Millisecond)

	newUsr := newConnectedUser()
	newPolicy, err := coreC.CreatePolicy(ctx, &corev1.Policy{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Policy_Spec{},
	})
	require.Nil(t, err)
	require.Eventually(t, func() bool {
		_, err := srv.cache.GetPolicy(newPolicy.Metadata.Uid)
		return err == nil && isAuthorized(newUsr)
	}, 30*time.Second, 50*time.Millisecond)
}
