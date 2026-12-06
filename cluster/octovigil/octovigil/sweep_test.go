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
	"slices"
	"testing"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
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
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestDoSweep(t *testing.T) {
	ctx := context.Background()

	newPolicy := func(uid string) *corev1.Policy {
		return &corev1.Policy{Metadata: &metav1.Metadata{Uid: uid, Name: uid}}
	}

	cached := []*corev1.Policy{
		newPolicy("listed-1"),
		newPolicy("listed-2"),
		newPolicy("deleted"),
		newPolicy("not-listed"),
		newPolicy("get-error"),
	}

	var pages []uint32
	listFn := func(ctx context.Context, req *rmetav1.ListOptions, opts ...grpc.CallOption) (*corev1.PolicyList, error) {
		pages = append(pages, req.Page)
		assert.True(t, req.Paginate)
		assert.Equal(t, uint32(sweepItemsPerPage), req.ItemsPerPage)
		switch req.Page {
		case 0:
			return &corev1.PolicyList{
				Items:            []*corev1.Policy{newPolicy("listed-1")},
				ListResponseMeta: &metav1.ListResponseMeta{HasMore: true},
			}, nil
		default:
			return &corev1.PolicyList{
				Items:            []*corev1.Policy{newPolicy("listed-2"), newPolicy("uncached")},
				ListResponseMeta: &metav1.ListResponseMeta{},
			}, nil
		}
	}

	var gets []string
	getFn := func(ctx context.Context, req *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Policy, error) {
		gets = append(gets, req.Uid)
		switch req.Uid {
		case "deleted":
			return nil, status.Error(codes.NotFound, "not found")
		case "get-error":
			return nil, status.Error(codes.Unavailable, "unavailable")
		default:
			return newPolicy(req.Uid), nil
		}
	}

	var deleted []string
	deleteFn := func(p *corev1.Policy) error {
		deleted = append(deleted, p.Metadata.Uid)
		return nil
	}

	assert.Nil(t, doSweep(ctx, cached, listFn, getFn, deleteFn))
	assert.Equal(t, []uint32{0, 1}, pages)
	assert.Equal(t, []string{"deleted", "not-listed", "get-error"}, gets)
	assert.Equal(t, []string{"deleted"}, deleted)

	pages = nil
	assert.Nil(t, doSweep(ctx, nil, listFn, getFn, deleteFn))
	assert.Empty(t, pages)

	errList := errors.New("list failed")
	deleted = nil
	assert.ErrorIs(t, doSweep(ctx, cached,
		func(ctx context.Context, req *rmetav1.ListOptions, opts ...grpc.CallOption) (*corev1.PolicyList, error) {
			return nil, errList
		}, getFn, deleteFn), errList)
	assert.Empty(t, deleted)

	errDelete := errors.New("delete failed")
	assert.ErrorIs(t, doSweep(ctx, cached, listFn, getFn, func(p *corev1.Policy) error {
		return errDelete
	}), errDelete)
}

func TestSweep(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	octeliumC := tst.C.OcteliumC
	adminSrv := admin.NewServer(&admin.Opts{
		OcteliumC:  octeliumC,
		IsEmbedded: true,
	})
	usrSrv := user.NewServer(octeliumC)

	srv, err := New(ctx, octeliumC)
	assert.Nil(t, err)
	c := srv.cache

	genPolicy := func() *corev1.Policy {
		ret, err := adminSrv.CreatePolicy(ctx, &corev1.Policy{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Policy_Spec{
				Rules: []*corev1.Policy_Spec_Rule{
					{
						Effect: corev1.Policy_Spec_Rule_ALLOW,
						Condition: &corev1.Condition{
							Type: &corev1.Condition_MatchAny{
								MatchAny: true,
							},
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		return ret
	}

	genGroup := func() *corev1.Group {
		ret, err := adminSrv.CreateGroup(ctx, &corev1.Group{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Group_Spec{},
		})
		assert.Nil(t, err)
		return ret
	}

	genNamespace := func() *corev1.Namespace {
		ret, err := adminSrv.CreateNamespace(ctx, tests.GenNamespace())
		assert.Nil(t, err)
		return ret
	}

	genService := func(policy *corev1.Policy) *corev1.Service {
		ret, err := adminSrv.CreateService(ctx, tests.GenService(""))
		assert.Nil(t, err)
		ret.Spec.IsPublic = true
		ret.Spec.Authorization = &corev1.Service_Spec_Authorization{
			Policies: []string{policy.Metadata.Name},
		}
		return ret
	}

	genPolicyTrigger := func() *corev1.PolicyTrigger {
		ret, err := octeliumC.CoreC().CreatePolicyTrigger(ctx, &corev1.PolicyTrigger{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec:   &corev1.PolicyTrigger_Spec{},
			Status: &corev1.PolicyTrigger_Status{},
		})
		assert.Nil(t, err)
		return ret
	}

	genUser := func(sessType corev1.Session_Status_Type) *tstuser.User {
		ret, err := tstuser.NewUserWithType(octeliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, sessType)
		assert.Nil(t, err)
		return ret
	}

	usr := genUser(corev1.Session_Status_CLIENTLESS)
	liveUsr := genUser(corev1.Session_Status_CLIENTLESS)
	connUsr := genUser(corev1.Session_Status_CLIENT)
	assert.Nil(t, connUsr.Connect())
	connUsr.Resync()
	assert.NotEmpty(t, connUsr.Session.Status.Connection.Addresses)

	policy := genPolicy()
	livePolicy := genPolicy()
	grp := genGroup()
	liveGrp := genGroup()
	ns := genNamespace()
	liveNs := genNamespace()
	svc := genService(policy)
	liveSvc := genService(livePolicy)
	pt := genPolicyTrigger()
	livePt := genPolicyTrigger()

	for _, u := range []*tstuser.User{usr, liveUsr, connUsr} {
		assert.Nil(t, c.SetUser(u.Usr))
		assert.Nil(t, c.SetDevice(u.Device))
		assert.Nil(t, c.SetSession(u.Session))
	}
	for _, p := range []*corev1.Policy{policy, livePolicy} {
		assert.Nil(t, c.SetPolicy(p))
	}
	for _, g := range []*corev1.Group{grp, liveGrp} {
		assert.Nil(t, c.SetGroup(g))
	}
	for _, n := range []*corev1.Namespace{ns, liveNs} {
		assert.Nil(t, c.SetNamespace(n))
	}
	for _, s := range []*corev1.Service{svc, liveSvc} {
		assert.Nil(t, c.SetService(s))
	}
	for _, p := range []*corev1.PolicyTrigger{pt, livePt} {
		assert.Nil(t, srv.policyTriggerCtl.SetPolicyTrigger(p))
	}

	accessToken, err := srv.jwkCtl.CreateAccessToken(usr.Session)
	assert.Nil(t, err)
	liveAccessToken, err := srv.jwkCtl.CreateAccessToken(liveUsr.Session)
	assert.Nil(t, err)

	authenticateAndAuthorize := func(svc *corev1.Service, accessToken string) *coctovigilv1.AuthenticateAndAuthorizeResponse {
		ret, err := srv.AuthenticateAndAuthorize(ctx, &coctovigilv1.DoAuthenticateAndAuthorizeRequest{
			Service: svc,
			Request: &coctovigilv1.DownstreamRequest{
				Source: &coctovigilv1.DownstreamRequest_Source{
					Address: "1.2.3.4",
				},
				Request: &corev1.RequestContext_Request{
					Type: &corev1.RequestContext_Request_Http{
						Http: &corev1.RequestContext_Request_HTTP{
							Path:   "/",
							Method: "GET",
							Headers: map[string]string{
								"x-octelium-auth": accessToken,
							},
						},
					},
				},
			},
		})
		assert.Nil(t, err)
		return ret
	}

	coreC := octeliumC.CoreC()
	for _, fn := range []func() error{
		func() error {
			_, err := coreC.DeleteSession(ctx, &rmetav1.DeleteOptions{Uid: usr.Session.Metadata.Uid})
			return err
		},
		func() error {
			_, err := coreC.DeleteSession(ctx, &rmetav1.DeleteOptions{Uid: connUsr.Session.Metadata.Uid})
			return err
		},
		func() error {
			_, err := coreC.DeleteUser(ctx, &rmetav1.DeleteOptions{Uid: usr.Usr.Metadata.Uid})
			return err
		},
		func() error {
			_, err := coreC.DeleteDevice(ctx, &rmetav1.DeleteOptions{Uid: usr.Device.Metadata.Uid})
			return err
		},
		func() error {
			_, err := coreC.DeletePolicy(ctx, &rmetav1.DeleteOptions{Uid: policy.Metadata.Uid})
			return err
		},
		func() error {
			_, err := coreC.DeleteGroup(ctx, &rmetav1.DeleteOptions{Uid: grp.Metadata.Uid})
			return err
		},
		func() error {
			_, err := coreC.DeleteNamespace(ctx, &rmetav1.DeleteOptions{Uid: ns.Metadata.Uid})
			return err
		},
		func() error {
			_, err := coreC.DeleteService(ctx, &rmetav1.DeleteOptions{Uid: svc.Metadata.Uid})
			return err
		},
		func() error {
			_, err := coreC.DeletePolicyTrigger(ctx, &rmetav1.DeleteOptions{Uid: pt.Metadata.Uid})
			return err
		},
	} {
		assert.Nil(t, fn())
	}

	reusedSess := pbutils.Clone(liveUsr.Session).(*corev1.Session)
	reusedSess.Status.Connection = pbutils.Clone(connUsr.Session.Status.Connection).(*corev1.Session_Status_Connection)
	assert.Nil(t, c.SetSession(reusedSess))

	{
		resp := authenticateAndAuthorize(svc, accessToken)
		assert.True(t, resp.IsAuthenticated)
		assert.True(t, resp.IsAuthorized)
	}

	srv.sweep(ctx)

	{
		resp := authenticateAndAuthorize(svc, accessToken)
		assert.False(t, resp.IsAuthenticated)
		assert.False(t, resp.IsAuthorized)
	}

	{
		resp := authenticateAndAuthorize(liveSvc, liveAccessToken)
		assert.True(t, resp.IsAuthenticated)
		assert.True(t, resp.IsAuthorized)
	}

	assertCached := func(get func(string) error, deleted, live string) {
		t.Helper()
		assert.NotNil(t, get(deleted), deleted)
		assert.Nil(t, get(live), live)
	}

	assertCached(func(key string) error {
		_, err := c.GetSession(key)
		return err
	}, usr.Session.Metadata.Uid, liveUsr.Session.Metadata.Uid)
	_, err = c.GetSession(connUsr.Session.Metadata.Uid)
	assert.True(t, c.IsErrNotFound(err))
	assertCached(func(key string) error {
		_, err := c.GetUser(key)
		return err
	}, usr.Usr.Metadata.Uid, liveUsr.Usr.Metadata.Uid)
	assertCached(func(key string) error {
		_, err := c.GetDevice(key)
		return err
	}, usr.Device.Metadata.Uid, liveUsr.Device.Metadata.Uid)
	assertCached(func(key string) error {
		_, err := c.GetPolicy(key)
		return err
	}, policy.Metadata.Name, livePolicy.Metadata.Name)
	assertCached(func(key string) error {
		_, err := c.GetGroup(key)
		return err
	}, grp.Metadata.Name, liveGrp.Metadata.Name)
	assertCached(func(key string) error {
		_, err := c.GetNamespace(key)
		return err
	}, ns.Metadata.Name, liveNs.Metadata.Name)
	assertCached(func(key string) error {
		_, err := c.GetService(key)
		return err
	}, svc.Metadata.Uid, liveSvc.Metadata.Uid)
	assertCached(func(key string) error {
		if slices.ContainsFunc(srv.policyTriggerCtl.getPolicyTriggers(), func(p *corev1.PolicyTrigger) bool {
			return p.Metadata.Uid == key
		}) {
			return nil
		}
		return errors.New("not found")
	}, pt.Metadata.Uid, livePt.Metadata.Uid)

	for _, addr := range connUsr.Session.Status.Connection.Addresses {
		ip := umetav1.ToDualStackNetwork(addr).ToIP()
		for _, key := range []string{ip.Ipv4, ip.Ipv6} {
			if key == "" {
				continue
			}
			got, err := c.GetSession(key)
			assert.Nil(t, err, key)
			assert.Same(t, reusedSess, got)
		}
	}
}
