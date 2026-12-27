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

package suite

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/postgresutils"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/e2e/harness"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/pkg/errors"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func newAllowPolicy(t *testing.T, h *harness.H, name string) *corev1.Policy {
	t.Helper()

	return h.CreatePolicy(t, &corev1.Policy{
		Metadata: &metav1.Metadata{Name: name},
		Spec: &corev1.Policy_Spec{
			Rules: []*corev1.Policy_Spec_Rule{harness.AllowAnyRule("allow", 0)},
		},
	})
}

func testRscServerMetadata(t *testing.T, h *harness.H) {
	ctx := t.Context()

	policy := newAllowPolicy(t, h, h.Name())

	require.NotEmpty(t, policy.Metadata.Uid)
	require.NotEmpty(t, policy.Metadata.ResourceVersion)
	require.NotNil(t, policy.Metadata.CreatedAt)

	t.Run("ActorTrail", func(t *testing.T) {
		require.NotNil(t, policy.Metadata.ActorRef,
			"a resource written through the API must record its actor")

		assert.NotEmpty(t, policy.Metadata.ActorRef.Uid)
		assert.Equal(t, "Session", policy.Metadata.ActorRef.Kind)

		assert.Equal(t, "octelium.api.main.core.v1.MainService/CreatePolicy",
			policy.Metadata.ActorOperation)

		sess := h.Status(t).Session
		require.NotNil(t, sess)
		assert.Equal(t, sess.Metadata.Uid, policy.Metadata.ActorRef.Uid)
	})

	t.Run("UpdateBumpsResourceVersion", func(t *testing.T) {
		before := policy.Metadata.ResourceVersion

		policy.Metadata.DisplayName = "updated"
		policy = h.UpdatePolicy(t, policy)

		assert.NotEqual(t, before, policy.Metadata.ResourceVersion)
		assert.Equal(t, before, policy.Metadata.LastResourceVersion)
		assert.Equal(t, "octelium.api.main.core.v1.MainService/UpdatePolicy",
			policy.Metadata.ActorOperation)
	})

	t.Run("NoOpUpdateKeepsResourceVersion", func(t *testing.T) {
		before := policy.Metadata.ResourceVersion

		policy = h.UpdatePolicy(t, policy)

		assert.Equal(t, before, policy.Metadata.ResourceVersion,
			"an update that changes nothing must not create a new resource version")
	})

	t.Run("IdentityIsStable", func(t *testing.T) {
		got, err := h.CoreC().GetPolicy(ctx, &metav1.GetOptions{Name: policy.Metadata.Name})
		require.Nil(t, err)

		assert.Equal(t, policy.Metadata.Uid, got.Metadata.Uid)
		assert.Equal(t, policy.Metadata.CreatedAt.AsTime(), got.Metadata.CreatedAt.AsTime())
		assert.Equal(t, "updated", got.Metadata.DisplayName)
	})

	t.Run("GetByUID", func(t *testing.T) {
		got, err := h.CoreC().GetPolicy(ctx, &metav1.GetOptions{Uid: policy.Metadata.Uid})
		require.Nil(t, err)

		assert.Equal(t, policy.Metadata.Name, got.Metadata.Name)
	})

	t.Run("LabelsRoundTrip", func(t *testing.T) {
		policy.Metadata.Labels = map[string]string{"e2e": "yes", "kind": "policy"}
		policy.Metadata.Annotations = map[string]string{"note": "written by the e2e suite"}
		policy.Metadata.Tags = []string{"e2e"}
		policy = h.UpdatePolicy(t, policy)

		got, err := h.CoreC().GetPolicy(ctx, &metav1.GetOptions{Uid: policy.Metadata.Uid})
		require.Nil(t, err)

		assert.Equal(t, "yes", got.Metadata.Labels["e2e"])
		assert.Equal(t, "policy", got.Metadata.Labels["kind"])
		assert.Equal(t, "written by the e2e suite", got.Metadata.Annotations["note"])
		assert.Equal(t, []string{"e2e"}, got.Metadata.Tags)
	})
}

func testRscServerLifecycle(t *testing.T, h *harness.H) {
	ctx := t.Context()

	name := h.Name()
	policy := newAllowPolicy(t, h, name)

	t.Run("DuplicateNameRejected", func(t *testing.T) {
		_, err := h.CoreC().CreatePolicy(ctx, &corev1.Policy{
			Metadata: &metav1.Metadata{Name: name},
			Spec: &corev1.Policy_Spec{
				Rules: []*corev1.Policy_Spec_Rule{harness.AllowAnyRule("allow", 0)},
			},
		})
		require.NotNil(t, err)
		assert.True(t, grpcerr.AlreadyExists(err),
			"a duplicate name should be rejected as AlreadyExists, got: %+v", err)
	})

	t.Run("GetUnknownIsNotFound", func(t *testing.T) {
		_, err := h.CoreC().GetPolicy(ctx, &metav1.GetOptions{Name: h.Name()})
		require.NotNil(t, err)
		assert.True(t, grpcerr.IsNotFound(err))
	})

	t.Run("DeleteIsNotIdempotent", func(t *testing.T) {
		_, err := h.CoreC().DeletePolicy(ctx, &metav1.DeleteOptions{Uid: policy.Metadata.Uid})
		require.Nil(t, err)

		_, err = h.CoreC().DeletePolicy(ctx, &metav1.DeleteOptions{Uid: policy.Metadata.Uid})
		require.NotNil(t, err)
		assert.True(t, grpcerr.IsNotFound(err))

		_, err = h.CoreC().GetPolicy(ctx, &metav1.GetOptions{Uid: policy.Metadata.Uid})
		require.NotNil(t, err)
		assert.True(t, grpcerr.IsNotFound(err))
	})
}

func testRscServerList(t *testing.T, h *harness.H) {
	ctx := t.Context()

	const total = 24
	prefix := fmt.Sprintf("e2e-list-%s", h.Name())

	var created []string
	createdUIDs := map[string]string{}
	for i := range total {
		p := newAllowPolicy(t, h, fmt.Sprintf("%s-%03d", prefix, i))
		created = append(created, p.Metadata.Name)
		createdUIDs[p.Metadata.Uid] = p.Metadata.Name
	}

	listPage := func(t *testing.T, page, itemsPerPage uint32,
		orderBy *metav1.CommonListOptions_OrderBy) *corev1.PolicyList {

		t.Helper()

		ret, err := h.CoreC().ListPolicy(ctx, &corev1.ListPolicyOptions{
			Common: &metav1.CommonListOptions{
				Page:         page,
				ItemsPerPage: itemsPerPage,
				OrderBy:      orderBy,
			},
		})
		require.Nil(t, err)
		require.NotNil(t, ret.ListResponseMeta)

		return ret
	}

	t.Run("Pagination", func(t *testing.T) {
		const perPage = 7

		first := listPage(t, 0, perPage, nil)
		totalCount := first.ListResponseMeta.TotalCount

		require.True(t, totalCount >= total,
			"the Cluster reports %d Policies, expected at least the %d just created",
			totalCount, total)

		assert.Equal(t, uint32(perPage), first.ListResponseMeta.ItemsPerPage)
		assert.Equal(t, uint32(0), first.ListResponseMeta.Page)

		seen := map[string]struct{}{}
		var page uint32

		for {
			res := listPage(t, page, perPage, nil)

			assert.Equal(t, totalCount, res.ListResponseMeta.TotalCount,
				"the total count changed between pages")
			assert.True(t, uint32(len(res.Items)) <= perPage,
				"page %d returned %d items, more than the requested %d",
				page, len(res.Items), perPage)

			for _, itm := range res.Items {
				if _, ok := seen[itm.Metadata.Uid]; ok {
					t.Fatalf("the Policy %s was returned on more than one page",
						itm.Metadata.Name)
				}
				seen[itm.Metadata.Uid] = struct{}{}
			}

			if !res.ListResponseMeta.HasMore {
				break
			}

			page++
			require.True(t, page < 1000, "the pagination never reported the last page")
		}

		assert.Equal(t, int(totalCount), len(seen),
			"walking every page returned %d Policies, want the reported %d",
			len(seen), totalCount)

		for uid, name := range createdUIDs {
			_, ok := seen[uid]
			assert.True(t, ok, "the Policy %s was never returned by any page", name)
		}
	})

	t.Run("OrderByName", func(t *testing.T) {
		collect := func(mode metav1.CommonListOptions_OrderBy_Mode) []string {
			var ret []string
			var page uint32

			for {
				res := listPage(t, page, 100, &metav1.CommonListOptions_OrderBy{
					Type: metav1.CommonListOptions_OrderBy_NAME,
					Mode: mode,
				})

				for _, itm := range res.Items {
					if strings.HasPrefix(itm.Metadata.Name, prefix) {
						ret = append(ret, itm.Metadata.Name)
					}
				}

				if !res.ListResponseMeta.HasMore {
					return ret
				}
				page++
			}
		}

		asc := collect(metav1.CommonListOptions_OrderBy_ASC)
		require.Equal(t, total, len(asc))
		assert.True(t, sort.StringsAreSorted(asc),
			"NAME ASC returned an unsorted list: %v", asc)

		desc := collect(metav1.CommonListOptions_OrderBy_DESC)
		require.Equal(t, total, len(desc))

		reversed := make([]string, len(desc))
		copy(reversed, desc)
		for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
			reversed[i], reversed[j] = reversed[j], reversed[i]
		}
		assert.Equal(t, asc, reversed, "NAME DESC is not the reverse of NAME ASC")
	})

	t.Run("OrderByCreatedAt", func(t *testing.T) {
		var got []string
		var page uint32

		for {
			res := listPage(t, page, 100, &metav1.CommonListOptions_OrderBy{
				Type: metav1.CommonListOptions_OrderBy_CREATED_AT,
				Mode: metav1.CommonListOptions_OrderBy_ASC,
			})

			for _, itm := range res.Items {
				if strings.HasPrefix(itm.Metadata.Name, prefix) {
					got = append(got, itm.Metadata.Name)
				}
			}

			if !res.ListResponseMeta.HasMore {
				break
			}
			page++
		}

		assert.Equal(t, created, got,
			"CREATED_AT ASC did not return the Policies in creation order")
	})

	t.Run("PageBeyondTheEnd", func(t *testing.T) {
		_, err := h.CoreC().ListPolicy(ctx, &corev1.ListPolicyOptions{
			Common: &metav1.CommonListOptions{Page: 9000, ItemsPerPage: 10},
		})
		require.NotNil(t, err)
		assert.True(t, grpcerr.IsNotFound(err),
			"a page past the end should be reported as NotFound, got: %+v", err)
	})

	t.Run("PageTooHighRejected", func(t *testing.T) {
		_, err := h.CoreC().ListPolicy(ctx, &corev1.ListPolicyOptions{
			Common: &metav1.CommonListOptions{Page: 20000, ItemsPerPage: 10},
		})
		require.NotNil(t, err)
		assert.True(t, grpcerr.IsInvalidArg(err),
			"an out-of-range page should be rejected as InvalidArgument, got: %+v", err)
	})
}

func testRscServerBlockedWrites(t *testing.T, h *harness.H) {
	const writeLimit = 16
	const total = 40
	ctx, cancel := context.WithTimeout(t.Context(), harness.DecisionBudget)
	defer cancel()
	db, err := h.ClusterDB(ctx)
	require.Nil(t, err)

	policies := make([]*corev1.Policy, total)
	uids := make([]string, total)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), propagationBudget)
		defer cancel()
		res := harness.ForEach(ctx, total, 8, func(ctx context.Context, i int) error {
			if uids[i] == "" {
				return nil
			}
			_, err := h.CoreC().DeletePolicy(ctx, &metav1.DeleteOptions{Uid: uids[i]})
			return err
		})
		assert.Zero(t, res.Failed(), "%s", res)
	})
	res := harness.ForEach(ctx, total, 8, func(ctx context.Context, i int) error {
		policy, err := h.CoreC().CreatePolicy(ctx, &corev1.Policy{
			Metadata: &metav1.Metadata{Name: h.Name()},
			Spec:     &corev1.Policy_Spec{Rules: []*corev1.Policy_Spec_Rule{harness.AllowAnyRule("allow", 0)}},
		})
		if err != nil {
			return err
		}
		policies[i] = policy
		uids[i] = policy.Metadata.Uid
		return nil
	})
	require.Zero(t, res.Failed(), "%s", res)

	lockCtx, unlock := context.WithTimeout(ctx, 8*time.Second)
	defer unlock()
	tx, err := db.BeginTx(lockCtx, nil)
	require.Nil(t, err)
	defer tx.Rollback()
	var pid, locked int
	require.Nil(t, tx.QueryRowContext(lockCtx, `SELECT pg_backend_pid(), count(*) FROM
		(SELECT uid FROM octelium_resources WHERE uid = ANY($1) FOR UPDATE) AS locked`,
		pq.Array(uids)).Scan(&pid, &locked))
	require.Equal(t, total, locked)

	done := make(chan *harness.PoolResult, 1)
	go func() {
		done <- harness.ForEach(ctx, total, total, func(ctx context.Context, i int) error {
			policy := policies[i]
			policy.Metadata.DisplayName = "unblocked"
			got, err := h.CoreC().UpdatePolicy(ctx, policy)
			if err != nil {
				return err
			}
			if got.Metadata.LastResourceVersion != policy.Metadata.ResourceVersion || got.Metadata.Uid != uids[i] {
				return errors.Errorf("unexpected version or UID after unblocking %s", policy.Metadata.Name)
			}
			return nil
		})
	}()

	var waiting int
	err = h.EventuallyErr(lockCtx, "the Policy updates to be blocked in Postgres", 5*time.Second,
		func(ctx context.Context) error {
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
				WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))`, pid).Scan(&waiting); err != nil {
				return err
			}
			if waiting < writeLimit {
				return errors.Errorf("only %d writes waiting for the row locks", waiting)
			}
			return nil
		})
	var listed *corev1.PolicyList
	if err == nil {
		readCtx, stop := context.WithTimeout(lockCtx, 2*time.Second)
		listed, err = h.CoreC().ListPolicy(readCtx, &corev1.ListPolicyOptions{
			Common: &metav1.CommonListOptions{
				ItemsPerPage: 100,
				OrderBy: &metav1.CommonListOptions_OrderBy{
					Type: metav1.CommonListOptions_OrderBy_CREATED_AT,
					Mode: metav1.CommonListOptions_OrderBy_DESC,
				},
			},
		})
		stop()
	}
	rollbackErr := tx.Rollback()
	res = <-done
	harness.LogPool("Resource server blocked updates", res)
	require.Nil(t, err)
	require.Nil(t, rollbackErr)
	require.Equal(t, writeLimit, waiting, "the resource server exceeded its Postgres write limit")
	require.Zero(t, res.Failed(), "%s", res)

	versions := make(map[string]string)
	for _, item := range listed.Items {
		versions[item.Metadata.Uid] = item.Metadata.ResourceVersion
	}
	for _, policy := range policies {
		require.Equal(t, policy.Metadata.ResourceVersion, versions[policy.Metadata.Uid],
			"the read during the blocked writes must return the committed Policy %s", policy.Metadata.Name)
	}

	res = harness.ForEach(ctx, total, 8, func(ctx context.Context, i int) error {
		got, err := h.CoreC().GetPolicy(ctx, &metav1.GetOptions{Name: policies[i].Metadata.Name})
		if err != nil {
			return err
		}
		if got.Metadata.Uid != uids[i] || got.Metadata.DisplayName != "unblocked" ||
			got.Metadata.LastResourceVersion != policies[i].Metadata.ResourceVersion {
			return errors.Errorf("stale Policy after unblocking %s", policies[i].Metadata.Name)
		}
		return nil
	})
	require.Zero(t, res.Failed(), "%s", res)
}

func deleteWithoutWatchEvent(t *testing.T, h *harness.H, svc *corev1.Service, sess *corev1.Session) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), propagationBudget)
	defer cancel()
	db, err := h.ClusterDB(ctx)
	require.Nil(t, err)
	opts := h.Scenario.Storage.Redis
	name, host, ok := strings.Cut(opts.Host, ".")
	require.True(t, ok)
	ns, _, _ := strings.Cut(host, ".")
	store, err := h.K8sC().CoreV1().Services(ns).Get(ctx, name, k8smetav1.GetOptions{})
	require.Nil(t, err)
	c := redis.NewClient(&redis.Options{
		Addr:                  net.JoinHostPort(store.Spec.ClusterIP, fmt.Sprint(opts.Port)),
		Password:              h.State.RedisPassword,
		ContextTimeoutEnabled: true,
	})
	defer c.Close()
	require.Nil(t, c.Ping(ctx).Err())

	result, err := db.ExecContext(ctx, `DELETE FROM octelium_resources WHERE api = $1 AND version = $2
		AND ((kind = $3 AND uid = $4) OR (kind = $5 AND uid = $6))`,
		ucorev1.API, ucorev1.Version, ucorev1.KindService, svc.Metadata.Uid, ucorev1.KindSession, sess.Metadata.Uid)
	require.Nil(t, err)
	n, err := result.RowsAffected()
	require.Nil(t, err)
	require.Equal(t, int64(2), n)
	for kind, md := range map[string]*metav1.Metadata{
		ucorev1.KindService: svc.Metadata,
		ucorev1.KindSession: sess.Metadata,
	} {
		require.Nil(t, c.Del(ctx, "rsc:"+md.Uid,
			fmt.Sprintf("rsc:%s:%s:%s:%s", ucorev1.API, ucorev1.Version, kind, md.Name)).Err())
	}

	_, err = h.CoreC().GetService(ctx, &metav1.GetOptions{Name: svc.Metadata.Name})
	require.True(t, grpcerr.IsNotFound(err), "the deleted Service is still readable: %+v", err)
	_, err = h.CoreC().GetSession(ctx, &metav1.GetOptions{Uid: sess.Metadata.Uid})
	require.True(t, grpcerr.IsNotFound(err), "the deleted Session is still readable: %+v", err)
}

func testRscServerResilience(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)
	svc := newManagedService(t, h, "nginx", 80)
	svc.Spec.IsPublic = true
	svc = h.UpdateService(t, svc)
	usr := h.CreateWorkloadUser(t, &corev1.User_Spec_Authorization{
		InlinePolicies: harness.InlineAllowAny("allow"),
	})

	c := h.HTTPNoRetry().SetBaseURL(h.ServiceURL(svc)).SetAuthToken(h.AccessToken(t, usr))
	t.Cleanup(c.GetClient().CloseIdleConnections)
	h.WaitAllowed(t, c)

	sess := h.NewAuthSession(t, harness.AuthSessionOpts{User: usr})
	stale := h.HTTPNoRetry().SetBaseURL(h.ServiceURL(svc)).SetAuthToken(sess.Token().AccessToken)
	t.Cleanup(stale.GetClient().CloseIdleConnections)
	h.WaitAllowed(t, stale)
	removed := newIngressRoute(t, h, true)
	route := h.HTTPNoRetry().SetBaseURL(h.ServiceURL(removed))
	t.Cleanup(route.GetClient().CloseIdleConnections)
	h.WaitStatus(t, route, "/", http.StatusUnauthorized)
	owners := h.K8sC().CoreV1().ConfigMaps(vutils.K8sNS)
	owner, err := owners.Get(t.Context(), h.SvcHostname(removed), k8smetav1.GetOptions{})
	require.Nil(t, err)
	require.Equal(t, removed.Metadata.Uid, owner.Data["uid"])
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), propagationBudget)
		defer cancel()
		err := owners.Delete(ctx, owner.Name, k8smetav1.DeleteOptions{
			Preconditions: &k8smetav1.Preconditions{UID: &owner.UID},
		})
		if !k8serr.IsNotFound(err) {
			assert.Nil(t, err)
		}
	})

	watchers := []string{"octovigil", "nocturne", "ingress"}

	watcherPods := func() map[string]int32 {
		ctx, cancel := context.WithTimeout(t.Context(), propagationBudget)
		defer cancel()
		ret := make(map[string]int32)
		for _, component := range watchers {
			pods, err := h.ComponentPods(ctx, component)
			require.Nil(t, err)
			for _, pod := range pods {
				require.NotEmpty(t, pod.Status.ContainerStatuses, "missing container status for %s", pod.Name)
				for _, cs := range pod.Status.ContainerStatuses {
					ret[pod.Name+"/"+string(pod.UID)+"/"+cs.Name] = cs.RestartCount
				}
			}
		}
		return ret
	}
	before := watcherPods()
	deleteWithoutWatchEvent(t, h, removed, sess.Session(t))
	h.GetStatus(t, stale, "/", http.StatusOK)

	replaced := h.RestartComponentWithin(t, "rscserver", time.Minute)
	zap.L().Info("rscServer replaced", zap.Duration("elapsed", replaced))

	h.Eventually(t, "the admin API to answer again", harness.DecisionBudget,
		func(ctx context.Context) error {
			_, err := h.CoreC().ListPolicy(ctx, &corev1.ListPolicyOptions{})
			return err
		})

	h.WaitAllowed(t, c)

	t.Run("MissedDeletes", func(t *testing.T) {
		h.Eventually(t, "Octovigil, ingress and nocturne to reconcile the missed deletes", harness.DecisionBudget,
			func(ctx context.Context) error {
				got, err := h.StatusOf(ctx, stale, "/")
				if err != nil {
					return err
				}
				if got != http.StatusUnauthorized {
					return errors.Errorf("the deleted Session returned %d", got)
				}
				got, err = h.StatusOf(ctx, route, "/")
				if err != nil {
					return err
				}
				if got != http.StatusNotFound {
					return errors.Errorf("the deleted Service returned %d", got)
				}
				exists, err := h.K8sObjectExists(ctx, owner.Name)
				if err != nil {
					return err
				}
				if exists {
					return errors.Errorf("the Kubernetes resources of %s still exist", owner.Name)
				}
				return nil
			})
		h.GetStatus(t, c, "/", http.StatusOK)
	})

	usr.Spec.Authorization = nil
	usr = h.UpdateUser(t, usr)

	revoke := h.WaitDenied(t, c)

	usr.Spec.Authorization = &corev1.User_Spec_Authorization{
		InlinePolicies: harness.InlineAllowAny("allow"),
	}
	usr = h.UpdateUser(t, usr)

	grant := h.WaitAllowed(t, c)

	zap.L().Info("Authorization propagation after the rscServer restart",
		zap.Duration("revoke", revoke), zap.Duration("grant", grant))

	assert.Less(t, revoke, propagationBudget,
		"revoking access after the rscServer restart took %s, budget is %s",
		revoke, propagationBudget)

	assert.Equal(t, before, watcherPods(), "the watchers must recover without restarting")

	h.Eventually(t, "every component to be running again", harness.DecisionBudget,
		func(ctx context.Context) error {
			for _, component := range append([]string{"rscserver"}, watchers...) {
				pods, err := h.ComponentPods(ctx, component)
				if err != nil {
					return err
				}
				for _, pod := range pods {
					if pod.Status.Phase != "Running" {
						return errors.Errorf("the %s pod %s is %s",
							component, pod.Name, pod.Status.Phase)
					}
				}
			}
			return nil
		})
}

func testRscServerConcurrentLifecycle(t *testing.T, h *harness.H) {
	ctx := t.Context()
	const total = 64
	prefix := h.Name()
	policies := make([]*corev1.Policy, total)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), harness.DecisionBudget)
		defer cancel()
		for _, policy := range policies {
			if policy == nil {
				continue
			}
			_, err := h.CoreC().DeletePolicy(ctx, &metav1.DeleteOptions{Uid: policy.Metadata.Uid})
			if err != nil && !grpcerr.IsNotFound(err) {
				t.Errorf("Could not delete Policy: %+v", err)
			}
		}
	})

	res := harness.ForEach(ctx, total, 16, func(ctx context.Context, i int) error {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		policy, err := h.CoreC().CreatePolicy(ctx, &corev1.Policy{
			Metadata: &metav1.Metadata{Name: fmt.Sprintf("%s-%03d", prefix, i)},
			Spec:     &corev1.Policy_Spec{Rules: []*corev1.Policy_Spec_Rule{harness.AllowAnyRule("allow", 0)}},
		})
		if err != nil {
			return err
		}
		policies[i] = policy
		for _, req := range []*metav1.GetOptions{{Name: policy.Metadata.Name}, {Uid: policy.Metadata.Uid}} {
			got, err := h.CoreC().GetPolicy(ctx, req)
			if err != nil {
				return err
			}
			if got.Metadata.Uid != policy.Metadata.Uid || got.Metadata.ResourceVersion != policy.Metadata.ResourceVersion {
				return errors.Errorf("Created Policy does not match Get: %s", policy.Metadata.Name)
			}
		}
		before := policy.Metadata.ResourceVersion
		policy.Metadata.DisplayName = fmt.Sprintf("updated-%d", i)
		policy.Metadata.Labels = map[string]string{"worker": fmt.Sprintf("%d", i)}
		updated, err := h.CoreC().UpdatePolicy(ctx, policy)
		if err != nil {
			return err
		}
		policies[i] = updated
		if updated.Metadata.Uid != policy.Metadata.Uid || updated.Metadata.ResourceVersion == before || updated.Metadata.LastResourceVersion != before {
			return errors.Errorf("Invalid updated Policy metadata: %s", policy.Metadata.Name)
		}
		for _, req := range []*metav1.GetOptions{{Name: policy.Metadata.Name}, {Uid: policy.Metadata.Uid}} {
			got, err := h.CoreC().GetPolicy(ctx, req)
			if err != nil {
				return err
			}
			if got.Metadata.ResourceVersion != updated.Metadata.ResourceVersion || got.Metadata.DisplayName != updated.Metadata.DisplayName || got.Metadata.Labels["worker"] != fmt.Sprintf("%d", i) {
				return errors.Errorf("Updated Policy does not match Get: %s", policy.Metadata.Name)
			}
		}
		return nil
	})
	harness.LogPool("Resource server concurrent create, update and read", res)
	require.Zero(t, res.Failed(), "%s", res)

	res = harness.ForEach(ctx, total, 16, func(ctx context.Context, i int) error {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		policy := policies[i]
		_, err := h.CoreC().DeletePolicy(ctx, &metav1.DeleteOptions{Uid: policy.Metadata.Uid})
		if err != nil {
			return err
		}
		for _, req := range []*metav1.GetOptions{{Name: policy.Metadata.Name}, {Uid: policy.Metadata.Uid}} {
			_, err := h.CoreC().GetPolicy(ctx, req)
			if !grpcerr.IsNotFound(err) {
				return errors.Errorf("Deleted Policy remains readable: %s: %+v", policy.Metadata.Name, err)
			}
		}
		created, err := h.CoreC().CreatePolicy(ctx, &corev1.Policy{
			Metadata: &metav1.Metadata{Name: policy.Metadata.Name},
			Spec:     &corev1.Policy_Spec{Rules: []*corev1.Policy_Spec_Rule{harness.AllowAnyRule("allow", 0)}},
		})
		if err != nil {
			return err
		}
		policies[i] = created
		if created.Metadata.Uid == policy.Metadata.Uid {
			return errors.Errorf("Re-created Policy reused its UID: %s", policy.Metadata.Name)
		}
		_, err = h.CoreC().GetPolicy(ctx, &metav1.GetOptions{Uid: policy.Metadata.Uid})
		if !grpcerr.IsNotFound(err) {
			return errors.Errorf("Old Policy UID remains readable: %+v", err)
		}
		got, err := h.CoreC().GetPolicy(ctx, &metav1.GetOptions{Name: policy.Metadata.Name})
		if err != nil {
			return err
		}
		if got.Metadata.Uid != created.Metadata.Uid || got.Metadata.DisplayName != "" || len(got.Metadata.Labels) != 0 {
			return errors.Errorf("Re-created Policy returned stale data: %s", policy.Metadata.Name)
		}
		return nil
	})
	harness.LogPool("Resource server concurrent deletion and name reuse", res)
	require.Zero(t, res.Failed(), "%s", res)
}

func testRscServerKindIsolation(t *testing.T, h *harness.H) {
	ctx := t.Context()
	name := h.Name()
	policy := newAllowPolicy(t, h, name)
	group := h.CreateGroup(t, &corev1.Group{
		Metadata: &metav1.Metadata{Name: name},
		Spec:     &corev1.Group_Spec{},
	})

	res := harness.ForEach(ctx, 256, 16, func(ctx context.Context, i int) error {
		ctx, cancel := context.WithTimeout(ctx, harness.DecisionBudget)
		defer cancel()
		if i%2 == 0 {
			_, err := h.CoreC().GetGroup(ctx, &metav1.GetOptions{Uid: policy.Metadata.Uid})
			if !grpcerr.IsNotFound(err) {
				return errors.Errorf("Group lookup of a Policy UID must return NotFound: %+v", err)
			}
		} else {
			_, err := h.CoreC().GetPolicy(ctx, &metav1.GetOptions{Uid: group.Metadata.Uid})
			if !grpcerr.IsNotFound(err) {
				return errors.Errorf("Policy lookup of a Group UID must return NotFound: %+v", err)
			}
		}
		for _, req := range []*metav1.GetOptions{{Uid: policy.Metadata.Uid}, {Name: name}} {
			got, err := h.CoreC().GetPolicy(ctx, req)
			if err != nil {
				return err
			}
			if got.Kind != policy.Kind || got.ApiVersion != policy.ApiVersion || got.Metadata.Uid != policy.Metadata.Uid {
				return errors.Errorf("Policy lookup returned the wrong resource: %+v", got)
			}
		}
		for _, req := range []*metav1.GetOptions{{Uid: group.Metadata.Uid}, {Name: name}} {
			got, err := h.CoreC().GetGroup(ctx, req)
			if err != nil {
				return err
			}
			if got.Kind != group.Kind || got.ApiVersion != group.ApiVersion || got.Metadata.Uid != group.Metadata.Uid {
				return errors.Errorf("Group lookup returned the wrong resource: %+v", got)
			}
		}
		return nil
	})
	harness.LogPool("Resource server cache kind isolation", res)
	require.Zero(t, res.Failed(), "%s", res)
}

func testRscServerConcurrentCreate(t *testing.T, h *harness.H) {
	ctx := t.Context()
	prefix := h.Name()
	const names = 4
	var mu sync.Mutex
	var created []*corev1.Policy
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), harness.DecisionBudget)
		defer cancel()
		for _, obj := range created {
			_, err := h.CoreC().DeletePolicy(ctx, &metav1.DeleteOptions{Uid: obj.Metadata.Uid})
			if err != nil && !grpcerr.IsNotFound(err) {
				t.Errorf("Could not delete Policy: %+v", err)
			}
		}
	})

	res := harness.ForEach(ctx, names*16, 32, func(ctx context.Context, i int) error {
		ctx, cancel := context.WithTimeout(ctx, harness.DecisionBudget)
		defer cancel()
		obj, err := h.CoreC().CreatePolicy(ctx, &corev1.Policy{
			Metadata: &metav1.Metadata{Name: fmt.Sprintf("%s-%02d", prefix, i%names)},
			Spec: &corev1.Policy_Spec{
				Rules: []*corev1.Policy_Spec_Rule{harness.AllowAnyRule("allow", 0)},
			},
		})
		if grpcerr.AlreadyExists(err) {
			return nil
		}
		if err != nil {
			return err
		}
		mu.Lock()
		created = append(created, obj)
		mu.Unlock()
		return nil
	})
	harness.LogPool("Resource server concurrent creates of the same name", res)
	require.Zero(t, res.Failed(), "%s", res)
	require.Len(t, created, names)
	byName := map[string]*corev1.Policy{}
	for _, obj := range created {
		_, exists := byName[obj.Metadata.Name]
		require.False(t, exists, "Multiple creates succeeded for %s", obj.Metadata.Name)
		byName[obj.Metadata.Name] = obj
		got, err := h.CoreC().GetPolicy(ctx, &metav1.GetOptions{Uid: obj.Metadata.Uid})
		require.Nil(t, err)
		assert.Equal(t, obj.Metadata.ResourceVersion, got.Metadata.ResourceVersion)
	}

	counts := map[string]int{}
	for page := uint32(0); ; page++ {
		require.Less(t, page, uint32(1000))
		list, err := h.CoreC().ListPolicy(ctx, &corev1.ListPolicyOptions{
			Common: &metav1.CommonListOptions{Page: page, ItemsPerPage: 100},
		})
		require.Nil(t, err)
		for _, obj := range list.Items {
			if expected := byName[obj.Metadata.Name]; expected != nil {
				counts[obj.Metadata.Name]++
				assert.Equal(t, expected.Metadata.Uid, obj.Metadata.Uid)
			}
		}
		if !list.GetListResponseMeta().GetHasMore() {
			break
		}
	}
	for name := range byName {
		assert.Equal(t, 1, counts[name], name)
	}
}

func testRscServerListIndex(t *testing.T, h *harness.H) {
	ctx := t.Context()
	db, err := h.ClusterDB(ctx)
	require.Nil(t, err)

	var def string
	var valid bool
	require.Nil(t, db.QueryRowContext(ctx, `SELECT pg_get_indexdef(indexrelid), indisvalid
		FROM pg_index WHERE indexrelid = to_regclass($1)`,
		"idx_octelium_resources_api_version_kind_id").Scan(&def, &valid))
	assert.True(t, valid, def)
	assert.Contains(t, def, "(api, version, kind, id) WHERE (id > 0)")

	var count int
	require.Nil(t, db.QueryRowContext(ctx,
		`SELECT count(*) FROM octelium_resources WHERE id <= 0`).Scan(&count))
	assert.Zero(t, count)
}

func testRscServerMigration(t *testing.T, h *harness.H) {
	ctx := t.Context()
	db, err := h.ClusterDB(ctx)
	require.Nil(t, err)

	policy := newAllowPolicy(t, h, h.Name())
	tx, err := db.BeginTx(ctx, nil)
	require.Nil(t, err)
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx,
		`UPDATE octelium_resources SET kind = kind WHERE uid = $1`, policy.Metadata.Uid)
	require.Nil(t, err)

	replaced := h.RestartComponentWithin(t, "rscserver", time.Minute)
	zap.L().Info("rscServer replaced during an open write", zap.Duration("elapsed", replaced))

	h.Eventually(t, "the admin API to answer again", harness.DecisionBudget,
		func(ctx context.Context) error {
			_, err := h.CoreC().ListPolicy(ctx, &corev1.ListPolicyOptions{})
			return err
		})

	created := newAllowPolicy(t, h, h.Name())
	created.Metadata.DisplayName = "updated"
	_, err = h.CoreC().UpdatePolicy(ctx, created)
	require.Nil(t, err)
	require.Nil(t, tx.Rollback())
}

func testRscServerUniqueNames(t *testing.T, h *harness.H) {
	ctx := t.Context()
	db, err := h.ClusterDB(ctx)
	require.Nil(t, err)

	var def string
	var valid bool
	require.Nil(t, db.QueryRowContext(ctx, `SELECT pg_get_indexdef(indexrelid), indisunique AND indisvalid
		FROM pg_index WHERE indexrelid = to_regclass($1)`,
		"idx_octelium_resources_api_version_kind_name").Scan(&def, &valid))
	assert.True(t, valid, def)
	assert.Equal(t, 4, strings.Count(def, `COLLATE "C"`), def)

	var duplicates int
	require.Nil(t, db.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM octelium_resources
		GROUP BY api, version, kind, resource->'metadata'->>'name' HAVING count(*) > 1) AS d`).Scan(&duplicates))
	assert.Zero(t, duplicates)

	policy := newAllowPolicy(t, h, h.Name())
	tx, err := db.BeginTx(ctx, nil)
	require.Nil(t, err)
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO octelium_resources (uid, created_at, api, version, kind, resource)
		SELECT $1, created_at, api, version, kind, resource FROM octelium_resources WHERE uid = $2`,
		vutils.UUIDv4(), policy.Metadata.Uid)
	assert.True(t, postgresutils.IsUniqueViolation(err), "%+v", err)
	require.Nil(t, tx.Rollback())

	_, err = h.CoreC().CreatePolicy(ctx, &corev1.Policy{
		Metadata: &metav1.Metadata{Name: policy.Metadata.Name},
		Spec: &corev1.Policy_Spec{
			Rules: []*corev1.Policy_Spec_Rule{harness.AllowAnyRule("allow", 0)},
		},
	})
	assert.True(t, grpcerr.AlreadyExists(err), "%+v", err)

	got, err := h.CoreC().GetPolicy(ctx, &metav1.GetOptions{Name: policy.Metadata.Name})
	require.Nil(t, err)
	assert.Equal(t, policy.Metadata.Uid, got.Metadata.Uid)
	assert.Equal(t, policy.Metadata.ResourceVersion, got.Metadata.ResourceVersion)
}
