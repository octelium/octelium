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

package cluster_config

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestPolicyTrigger(t *testing.T) {
	ctx := context.Background()
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	octeliumC := tst.C.OcteliumC

	run := func() context.CancelFunc {
		ctx, cancel := context.WithCancel(ctx)
		c, err := NewController(ctx, octeliumC)
		require.Nil(t, err)
		require.Nil(t, c.Run(ctx))
		return cancel
	}

	updateClusterConfig := func(fn func(cc *corev1.ClusterConfig)) *corev1.ClusterConfig {
		cc, err := octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		require.Nil(t, err)
		fn(cc)
		cc, err = octeliumC.CoreC().UpdateClusterConfig(ctx, cc)
		require.Nil(t, err)
		return cc
	}

	setAuthorization := func(authorization *corev1.ClusterConfig_Spec_Authorization) *corev1.ClusterConfig {
		return updateClusterConfig(func(cc *corev1.ClusterConfig) {
			cc.Spec.Authorization = authorization
		})
	}

	getAuthorization := func(policies ...string) *corev1.ClusterConfig_Spec_Authorization {
		ret := &corev1.ClusterConfig_Spec_Authorization{Policies: policies}
		for _, policy := range policies {
			ret.InlinePolicies = append(ret.InlinePolicies, &corev1.InlinePolicy{
				Name: "inline-" + policy,
				Spec: &corev1.Policy_Spec{
					Rules: []*corev1.Policy_Spec_Rule{
						{
							Effect: corev1.Policy_Spec_Rule_DENY,
							Condition: &corev1.Condition{
								Type: &corev1.Condition_MatchAny{MatchAny: true},
							},
						},
					},
				},
			})
		}
		return ret
	}

	getPolicyTrigger := func() *corev1.PolicyTrigger {
		pt, err := octeliumC.CoreC().GetPolicyTrigger(ctx, &rmetav1.GetOptions{Name: "cc-global"})
		if err != nil {
			require.True(t, grpcerr.IsNotFound(err))
			return nil
		}
		return pt
	}

	waitPolicyTrigger := func(want *corev1.ClusterConfig_Spec_Authorization) *corev1.PolicyTrigger {
		var pt *corev1.PolicyTrigger
		require.Eventually(t, func() bool {
			pt = getPolicyTrigger()
			return pt != nil && pbutils.IsEqual(want, &corev1.ClusterConfig_Spec_Authorization{
				Policies:       pt.Status.Policies,
				InlinePolicies: pt.Status.InlinePolicies,
			})
		}, 10*time.Second, 20*time.Millisecond)
		assert.True(t, pt.Status.PreCondition.GetMatchAny())
		return pt
	}

	stop := run()
	time.Sleep(time.Second)
	assert.Nil(t, getPolicyTrigger())

	cc := setAuthorization(getAuthorization("first"))
	pt := waitPolicyTrigger(getAuthorization("first"))
	assert.True(t, proto.Equal(umetav1.GetObjectReference(cc), pt.Status.OwnerRef))
	uid := pt.Metadata.Uid

	cc = setAuthorization(getAuthorization("second", "third"))
	pt = waitPolicyTrigger(getAuthorization("second", "third"))
	assert.Equal(t, uid, pt.Metadata.Uid)
	assert.True(t, proto.Equal(umetav1.GetObjectReference(cc), pt.Status.OwnerRef))

	updateClusterConfig(func(cc *corev1.ClusterConfig) {
		cc.Metadata.DisplayName = "My Cluster"
	})
	time.Sleep(time.Second)
	assert.Equal(t, pt.Metadata.ResourceVersion, getPolicyTrigger().Metadata.ResourceVersion)

	stop()
	setAuthorization(getAuthorization("fourth"))
	time.Sleep(time.Second)
	assert.Equal(t, pt.Metadata.ResourceVersion, getPolicyTrigger().Metadata.ResourceVersion)

	stop = run()
	pt = waitPolicyTrigger(getAuthorization("fourth"))
	assert.Equal(t, uid, pt.Metadata.Uid)

	stop()
	pt.Status.Policies = nil
	pt.Status.PreCondition = nil
	pt.Status.IsDisabled = true
	_, err = octeliumC.CoreC().UpdatePolicyTrigger(ctx, pt)
	require.Nil(t, err)

	stop = run()
	assert.True(t, waitPolicyTrigger(getAuthorization("fourth")).Status.IsDisabled)

	stop()
	_, err = octeliumC.CoreC().DeletePolicyTrigger(ctx, &rmetav1.DeleteOptions{Uid: uid})
	require.Nil(t, err)

	stop = run()
	defer func() {
		stop()
	}()
	pt = waitPolicyTrigger(getAuthorization("fourth"))
	assert.NotEqual(t, uid, pt.Metadata.Uid)

	setAuthorization(nil)
	assert.Equal(t, pt.Metadata.Uid, waitPolicyTrigger(getAuthorization()).Metadata.Uid)
}

type fakeOcteliumC struct {
	octeliumc.ClientInterface
	coreC *fakeCoreC
}

func (c *fakeOcteliumC) CoreC() rcorev1.ResourceServiceClient {
	return c.coreC
}

func (c *fakeOcteliumC) CoreV1Utils() octeliumc.CoreV1Utils {
	return c
}

func (c *fakeOcteliumC) GetClusterConfig(ctx context.Context) (*corev1.ClusterConfig, error) {
	c.coreC.mu.Lock()
	defer c.coreC.mu.Unlock()
	return proto.Clone(c.coreC.cc).(*corev1.ClusterConfig), c.coreC.getClusterConfigErr
}

type fakeCoreC struct {
	rcorev1.ResourceServiceClient
	mu      sync.Mutex
	cc      *corev1.ClusterConfig
	pt      *corev1.PolicyTrigger
	eventCh chan *corev1.ClusterConfig

	getClusterConfigErr error
	getErr              error
	createErr           error
	updateErr           error

	attempts []time.Time
	writes   int
}

func (c *fakeCoreC) GetPolicyTrigger(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.PolicyTrigger, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.attempts = append(c.attempts, time.Now())
	if c.getErr != nil {
		return nil, c.getErr
	}
	if c.pt == nil {
		return nil, status.Error(codes.NotFound, "not found")
	}
	return proto.Clone(c.pt).(*corev1.PolicyTrigger), nil
}

func (c *fakeCoreC) CreatePolicyTrigger(ctx context.Context,
	in *corev1.PolicyTrigger, opts ...grpc.CallOption) (*corev1.PolicyTrigger, error) {
	return c.setPolicyTrigger(in, c.createErr)
}

func (c *fakeCoreC) UpdatePolicyTrigger(ctx context.Context,
	in *corev1.PolicyTrigger, opts ...grpc.CallOption) (*corev1.PolicyTrigger, error) {
	return c.setPolicyTrigger(in, c.updateErr)
}

func (c *fakeCoreC) setPolicyTrigger(in *corev1.PolicyTrigger, err error) (*corev1.PolicyTrigger, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	c.writes++
	c.pt = proto.Clone(in).(*corev1.PolicyTrigger)
	return in, nil
}

func (c *fakeCoreC) WatchClusterConfig(ctx context.Context,
	in *rmetav1.WatchOptions, opts ...grpc.CallOption) (grpc.ServerStreamingClient[rmetav1.WatchEvent], error) {
	return &fakeStream{ctx: ctx, eventCh: c.eventCh}, nil
}

type fakeStream struct {
	grpc.ServerStreamingClient[rmetav1.WatchEvent]
	ctx     context.Context
	eventCh chan *corev1.ClusterConfig
}

func (s *fakeStream) RecvMsg(m any) error {
	select {
	case <-s.ctx.Done():
		return s.ctx.Err()
	case cc := <-s.eventCh:
		m.(*rmetav1.WatchEvent).Event = &rmetav1.WatchEvent_Event{
			Type: &rmetav1.WatchEvent_Event_Update_{
				Update: &rmetav1.WatchEvent_Event_Update{
					NewItem: pbutils.MessageToAnyMust(cc),
					OldItem: pbutils.MessageToAnyMust(cc),
				},
			},
		}
		return nil
	}
}

func (c *fakeCoreC) set(fn func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fn()
}

func (c *fakeCoreC) getPolicyTrigger() *corev1.PolicyTrigger {
	c.mu.Lock()
	defer c.mu.Unlock()
	return proto.Clone(c.pt).(*corev1.PolicyTrigger)
}

func (c *fakeCoreC) getPolicies() []string {
	return c.getPolicyTrigger().GetStatus().GetPolicies()
}

func (c *fakeCoreC) getWrites() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writes
}

func (c *fakeCoreC) getAttempts() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.attempts)
}

func newTstClusterConfig(policies ...string) *corev1.ClusterConfig {
	return &corev1.ClusterConfig{
		Metadata: &metav1.Metadata{Name: "default", Uid: "cluster-uid", ResourceVersion: vutils.UUIDv7()},
		Spec: &corev1.ClusterConfig_Spec{
			Authorization: &corev1.ClusterConfig_Spec_Authorization{Policies: policies},
		},
	}
}

func runTstController(t *testing.T, coreC *fakeCoreC) {
	t.Helper()
	coreC.eventCh = make(chan *corev1.ClusterConfig)
	c, err := NewController(t.Context(), &fakeOcteliumC{coreC: coreC})
	require.Nil(t, err)
	require.Nil(t, c.Run(t.Context()))
	synctest.Wait()
}

func TestResyncInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		coreC := &fakeCoreC{cc: newTstClusterConfig("first")}
		runTstController(t, coreC)
		assert.Equal(t, []string{"first"}, coreC.getPolicies())
		assert.Equal(t, 1, coreC.getWrites())

		time.Sleep(3 * resyncInterval)
		synctest.Wait()
		assert.Len(t, coreC.getAttempts(), 4)
		assert.Equal(t, 1, coreC.getWrites())

		coreC.set(func() {
			coreC.cc = newTstClusterConfig("second")
		})
		time.Sleep(resyncInterval)
		synctest.Wait()
		assert.Equal(t, []string{"second"}, coreC.getPolicies())

		want := coreC.getPolicyTrigger()
		for i, fn := range []func(st *corev1.PolicyTrigger_Status){
			func(st *corev1.PolicyTrigger_Status) { st.Policies = []string{"first"} },
			func(st *corev1.PolicyTrigger_Status) { st.InlinePolicies = []*corev1.InlinePolicy{{Name: "first"}} },
			func(st *corev1.PolicyTrigger_Status) { st.PreCondition = nil },
		} {
			coreC.set(func() {
				fn(coreC.pt.Status)
			})
			time.Sleep(resyncInterval)
			synctest.Wait()
			assert.True(t, proto.Equal(want, coreC.getPolicyTrigger()))
			assert.Equal(t, 3+i, coreC.getWrites())
		}
	})
}

func TestStaleClusterConfig(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		coreC := &fakeCoreC{cc: newTstClusterConfig("first")}
		runTstController(t, coreC)

		coreC.eventCh <- newTstClusterConfig("second")
		synctest.Wait()
		assert.Equal(t, []string{"second"}, coreC.getPolicies())

		time.Sleep(3 * resyncInterval)
		synctest.Wait()
		assert.Equal(t, []string{"second"}, coreC.getPolicies())
		assert.Equal(t, 2, coreC.getWrites())

		coreC.set(func() {
			coreC.cc = newTstClusterConfig("third")
		})
		time.Sleep(resyncInterval)
		synctest.Wait()
		assert.Equal(t, []string{"third"}, coreC.getPolicies())

		cc := newTstClusterConfig("other")
		cc.Metadata.Uid = "other-uid"
		coreC.eventCh <- cc
		synctest.Wait()
		assert.Equal(t, []string{"third"}, coreC.getPolicies())
	})
}

func TestRetry(t *testing.T) {
	errTst := errors.New("could not reconcile PolicyTrigger")
	pt := &corev1.PolicyTrigger{Status: &corev1.PolicyTrigger_Status{Policies: []string{"old"}}}

	for name, coreC := range map[string]*fakeCoreC{
		"get":    {getErr: errTst},
		"create": {createErr: errTst},
		"update": {pt: pt, updateErr: errTst},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				reader := metricstest.New(t)
				kindAttr := metrics.AttrResourceKind.String("ClusterConfig")
				get := func(outcome string) int {
					return int(reader.GetValue(metrics.ReconcileOperations.Definition,
						metrics.AttrResourceAPIVersion.String("core/v1"), kindAttr, metrics.AttrOutcome.String(outcome)))
				}
				coreC.cc = newTstClusterConfig("first")
				runTstController(t, coreC)

				time.Sleep(4 * time.Minute)
				synctest.Wait()
				assert.Zero(t, coreC.getWrites())

				attempts := coreC.getAttempts()
				require.Greater(t, len(attempts), 10)
				assert.Equal(t, len(attempts), get(metrics.OutcomeFailure))
				assert.Equal(t, float64(1), reader.GetValue(metrics.ReconcileFailingCount.Definition, kindAttr))
				assert.Equal(t, retryMinInterval, attempts[1].Sub(attempts[0]))
				assert.Equal(t, retryMaxInterval, attempts[len(attempts)-1].Sub(attempts[len(attempts)-2]))

				coreC.set(func() {
					coreC.getErr, coreC.createErr, coreC.updateErr = nil, nil, nil
				})
				time.Sleep(retryMaxInterval)
				synctest.Wait()
				assert.Equal(t, []string{"first"}, coreC.getPolicies())
				assert.Equal(t, 1, coreC.getWrites())
				assert.Equal(t, 1, get(metrics.OutcomeSuccess))
				assert.Zero(t, reader.GetValue(metrics.ReconcileFailingCount.Definition, kindAttr))

				coreC.set(func() {
					coreC.attempts = nil
					coreC.getErr = errTst
				})
				time.Sleep(resyncInterval)
				synctest.Wait()
				attempts = coreC.getAttempts()
				require.Greater(t, len(attempts), 1)
				assert.Equal(t, retryMinInterval, attempts[1].Sub(attempts[0]))
			})
		})
	}
}

func TestRetryClusterConfig(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		coreC := &fakeCoreC{cc: newTstClusterConfig("first")}
		runTstController(t, coreC)

		coreC.set(func() {
			coreC.getClusterConfigErr = errors.New("could not get ClusterConfig")
		})
		coreC.eventCh <- newTstClusterConfig("second")
		time.Sleep(time.Minute)
		synctest.Wait()
		assert.Equal(t, []string{"first"}, coreC.getPolicies())

		coreC.set(func() {
			coreC.getClusterConfigErr = nil
		})
		time.Sleep(retryMaxInterval)
		synctest.Wait()
		assert.Equal(t, []string{"second"}, coreC.getPolicies())
	})
}
