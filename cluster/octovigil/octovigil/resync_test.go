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
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/postgresutils"
	"github.com/octelium/octelium/cluster/common/redisutils"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/common/watchers"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
)

func TestWatchResync(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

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

	assert.Nil(t, srv.runWatchers(ctx, &watchers.Opts{
		ResyncInterval: 2 * time.Second,
	}))

	hasPolicyTrigger := func(uid string) bool {
		return slices.ContainsFunc(srv.policyTriggerCtl.getPolicyTriggers(), func(p *corev1.PolicyTrigger) bool {
			return p.Metadata.Uid == uid
		})
	}

	countCached := func(users []*tstuser.User, policy *corev1.Policy, grp *corev1.Group,
		ns *corev1.Namespace, svc *corev1.Service, pt *corev1.PolicyTrigger) int {
		ret := 0
		add := func(err error) {
			if err == nil {
				ret++
			}
		}
		for _, u := range users {
			_, err := c.GetUser(u.Usr.Metadata.Uid)
			add(err)
			_, err = c.GetDevice(u.Device.Metadata.Uid)
			add(err)
			_, err = c.GetSession(u.Session.Metadata.Uid)
			add(err)
		}
		for _, key := range []string{policy.Metadata.Uid, policy.Metadata.Name} {
			_, err := c.GetPolicy(key)
			add(err)
		}
		for _, key := range []string{grp.Metadata.Uid, grp.Metadata.Name} {
			_, err := c.GetGroup(key)
			add(err)
		}
		for _, key := range []string{ns.Metadata.Uid, ns.Metadata.Name} {
			_, err := c.GetNamespace(key)
			add(err)
		}
		_, err := c.GetService(svc.Metadata.Uid)
		add(err)
		if hasPolicyTrigger(pt.Metadata.Uid) {
			ret++
		}
		return ret
	}

	countDeleted := func() int {
		return countCached([]*tstuser.User{usr, connUsr}, policy, grp, ns, svc, pt)
	}
	countLive := func() int {
		return countCached([]*tstuser.User{liveUsr}, livePolicy, liveGrp, liveNs, liveSvc, livePt)
	}

	assert.Eventually(t, func() bool {
		return countDeleted() == 14 && countLive() == 11
	}, 30*time.Second, 50*time.Millisecond)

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

	{
		resp := authenticateAndAuthorize(svc, accessToken)
		assert.True(t, resp.IsAuthenticated)
		assert.True(t, resp.IsAuthorized)
	}

	db, err := postgresutils.NewDB()
	assert.Nil(t, err)
	defer db.Close()

	deleteLost := func(uids ...string) {
		for _, uid := range uids {
			_, err := db.ExecContext(ctx, `DELETE FROM octelium_resources WHERE uid = $1`, uid)
			assert.Nil(t, err)
			assert.Nil(t, redisutils.NewClient().Del(ctx, fmt.Sprintf("rsc:%s", uid)).Err())
		}
	}

	updateLost := func(uid, path, val string) {
		_, err := db.ExecContext(ctx, `UPDATE octelium_resources SET resource =
			jsonb_set(jsonb_set(jsonb_set(resource,
			$1::text[], $2::jsonb, true),
			'{metadata,lastResourceVersion}', resource->'metadata'->'resourceVersion'),
			'{metadata,resourceVersion}', to_jsonb($3::text))
			WHERE uid = $4`, path, val, vutils.UUIDv7(), uid)
		assert.Nil(t, err, "%+v", err)
		assert.Nil(t, redisutils.NewClient().Del(ctx, fmt.Sprintf("rsc:%s", uid)).Err())
	}

	deleteLost(usr.Session.Metadata.Uid, usr.Usr.Metadata.Uid, usr.Device.Metadata.Uid,
		connUsr.Session.Metadata.Uid, connUsr.Usr.Metadata.Uid, connUsr.Device.Metadata.Uid,
		policy.Metadata.Uid, grp.Metadata.Uid, ns.Metadata.Uid, svc.Metadata.Uid, pt.Metadata.Uid)

	connJSON, err := pbutils.MarshalJSON(connUsr.Session.Status.Connection, false)
	assert.Nil(t, err)
	updateLost(liveUsr.Session.Metadata.Uid, "{status,connection}", string(connJSON))
	updateLost(liveGrp.Metadata.Uid, "{metadata,displayName}", `"updated"`)

	assert.Eventually(t, func() bool {
		grp, err := c.GetGroup(liveGrp.Metadata.Name)
		return err == nil && grp.Metadata.DisplayName == "updated" && countDeleted() == 0
	}, 30*time.Second, 50*time.Millisecond)
	assert.Equal(t, 11, countLive())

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

	assert.Eventually(t, func() bool {
		sess, err := c.GetSession(liveUsr.Session.Metadata.Uid)
		return err == nil && sess.Status.Connection != nil
	}, 30*time.Second, 50*time.Millisecond)
	assert.NotEmpty(t, connUsr.Session.Status.Connection.Addresses)
	for _, addr := range connUsr.Session.Status.Connection.Addresses {
		ip := umetav1.ToDualStackNetwork(addr).ToIP()
		for _, key := range []string{ip.Ipv4, ip.Ipv6} {
			if key == "" {
				continue
			}
			got, err := c.GetSession(key)
			assert.Nil(t, err, key)
			assert.Equal(t, liveUsr.Session.Metadata.Uid, got.Metadata.Uid)
		}
	}
}
