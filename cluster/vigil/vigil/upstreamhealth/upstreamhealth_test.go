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

package upstreamhealth

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/grpcutils"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type tstCoreClient struct {
	rcorev1.ResourceServiceClient
	secrets map[string]*corev1.Secret
}

func (c *tstCoreClient) GetSecret(ctx context.Context,
	req *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Secret, error) {
	if secret, ok := c.secrets[req.Name]; ok {
		return secret, nil
	}

	return nil, grpcutils.NotFound("Secret not found: %s", req.Name)
}

type tstClient struct {
	octeliumc.ClientInterface
	core rcorev1.ResourceServiceClient
}

func (c *tstClient) CoreC() rcorev1.ResourceServiceClient {
	return c.core
}

func tstSecret(name, value string) *corev1.Secret {
	return &corev1.Secret{
		Metadata: &metav1.Metadata{Name: name},
		Data:     &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: value}},
	}
}

func tstService(mode corev1.Service_Spec_Mode,
	cfg *corev1.Service_Spec_Config, cfgs ...*corev1.Service_Spec_Config) *corev1.Service {
	ret := &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: "svc.default",
			Uid:  "6f6b4b3e-1c8e-4c5a-9d7e-3f1c2b0a9e11",
		},
		Spec: &corev1.Service_Spec{
			Mode:   mode,
			Config: cfg,
		},
		Status: &corev1.Service_Status{
			NamespaceRef: &metav1.ObjectReference{Name: "default"},
			RegionRef:    &metav1.ObjectReference{Name: "default"},
		},
	}

	if len(cfgs) > 0 {
		ret.Spec.DynamicConfig = &corev1.Service_Spec_DynamicConfig{Configs: cfgs}
	}

	return ret
}

func tstHealthCheck(path string) *corev1.Service_Spec_Config_HTTP_HealthCheck {
	return &corev1.Service_Spec_Config_HTTP_HealthCheck{
		Type: &corev1.Service_Spec_Config_HTTP_HealthCheck_Http{
			Http: &corev1.Service_Spec_Config_HTTP_HealthCheck_HTTP{
				Path: path,
			},
		},
	}
}

func tstConfig(name string, healthCheck *corev1.Service_Spec_Config_HTTP_HealthCheck,
	urls ...string) *corev1.Service_Spec_Config {
	ret := &corev1.Service_Spec_Config{
		Name: name,
	}

	switch len(urls) {
	case 0:
	case 1:
		ret.Upstream = &corev1.Service_Spec_Config_Upstream{
			Type: &corev1.Service_Spec_Config_Upstream_Url{Url: urls[0]},
		}
	default:
		lb := &corev1.Service_Spec_Config_Upstream_Loadbalance{}
		for _, u := range urls {
			lb.Endpoints = append(lb.Endpoints, &corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
				Url: u,
			})
		}
		ret.Upstream = &corev1.Service_Spec_Config_Upstream{
			Type: &corev1.Service_Spec_Config_Upstream_Loadbalance_{Loadbalance: lb},
		}
	}

	ret.Type = &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
		HealthCheck: healthCheck,
	}}

	return ret
}

func newTstChecker(t *testing.T, secrets ...*corev1.Secret) *Checker {
	secretMap := make(map[string]*corev1.Secret)
	for _, secret := range secrets {
		secretMap[secret.Metadata.Name] = secret
	}

	cache, err := vcache.NewCache(t.Context())
	require.Nil(t, err)

	secretMan, err := secretman.New(t.Context(), &tstClient{
		core: &tstCoreClient{secrets: secretMap},
	}, cache)
	require.Nil(t, err)

	ret := New(t.Context(), &Opts{
		SecretMan: secretMan,
		Domain:    "example.com",
	})
	t.Cleanup(ret.Close)

	return ret
}

func tstEndpoint(u string) *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint {
	return &corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{Url: u}
}

func getTstTarget(c *Checker, configName, u string) *target {
	return c.snapshot.Load().configs[configName][endpointKey{url: u}]
}

func isTstTargetDone(t *target) bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

func TestGetNextState(t *testing.T) {
	for _, tc := range []struct {
		cur       State
		isSuccess bool
		successes uint32
		failures  uint32
		want      State
	}{
		{cur: StateUnknown, isSuccess: true, successes: 1, want: StateHealthy},
		{cur: StateUnknown, isSuccess: false, failures: 1, want: StateUnhealthy},
		{cur: StateHealthy, isSuccess: true, successes: 5, want: StateHealthy},
		{cur: StateHealthy, isSuccess: false, failures: 1, want: StateHealthy},
		{cur: StateHealthy, isSuccess: false, failures: 2, want: StateHealthy},
		{cur: StateHealthy, isSuccess: false, failures: 3, want: StateUnhealthy},
		{cur: StateHealthy, isSuccess: false, failures: 4, want: StateUnhealthy},
		{cur: StateUnhealthy, isSuccess: false, failures: 9, want: StateUnhealthy},
		{cur: StateUnhealthy, isSuccess: true, successes: 1, want: StateUnhealthy},
		{cur: StateUnhealthy, isSuccess: true, successes: 2, want: StateHealthy},
	} {
		assert.Equal(t, tc.want, getNextState(tc.cur, tc.isSuccess, tc.successes, tc.failures, 2, 3),
			"%+v", tc)
	}

	assert.Equal(t, StateHealthy, getNextState(StateUnhealthy, true, 1, 0, 1, 1))
	assert.Equal(t, StateUnhealthy, getNextState(StateHealthy, false, 0, 1, 1, 1))
}

func TestSetResultFlapping(t *testing.T) {
	metricsReader := metricstest.New(t)
	c := newTstChecker(t)
	healthCheck := tstHealthCheck("/health")
	healthCheck.SuccessThreshold = 2
	healthCheck.FailureThreshold = 2
	spec := &targetSpec{
		endpoint:    tstEndpoint("http://localhost"),
		healthCheck: healthCheck,
		configNames: []string{"default"},
		svc:         tstService(corev1.Service_Spec_HTTP, nil),
	}
	tgt := &target{}

	for _, tc := range []struct {
		isSuccess bool
		want      State
	}{
		{isSuccess: false, want: StateUnhealthy},
		{isSuccess: true, want: StateUnhealthy},
		{isSuccess: false, want: StateUnhealthy},
		{isSuccess: true, want: StateUnhealthy},
		{isSuccess: true, want: StateHealthy},
		{isSuccess: false, want: StateHealthy},
		{isSuccess: true, want: StateHealthy},
		{isSuccess: false, want: StateHealthy},
		{isSuccess: false, want: StateUnhealthy},
	} {
		var err error
		if !tc.isSuccess {
			err = context.DeadlineExceeded
		}
		c.setResult(tgt, spec, err)
		assert.Equal(t, tc.want, State(tgt.state.Load()))
	}

	assert.Equal(t, 5.0, metricsReader.GetValue(metrics.UpstreamHealthChecks.Definition,
		metrics.AttrServiceConfig.String("default"),
		metrics.AttrOutcome.String(metrics.OutcomeFailure)))
}

func TestSchedulingDelays(t *testing.T) {
	for range 1000 {
		assert.Less(t, getInitialDelay(10*time.Second), time.Second)
		assert.Less(t, getInitialDelay(500*time.Millisecond), 500*time.Millisecond)

		d := getJitteredInterval(10 * time.Second)
		assert.GreaterOrEqual(t, d, 9*time.Second)
		assert.LessOrEqual(t, d, 11*time.Second)
	}
}

func TestReconcile(t *testing.T) {
	metricsReader := metricstest.New(t)

	synctest.Test(t, func(t *testing.T) {
		c := newTstChecker(t)

		inheriting := &corev1.Service_Spec_Config{
			Name:   "inheriting",
			Parent: "default",
		}
		svc := tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/health"), "http://a.example.com", "http://b.example.com"),
			inheriting,
			tstConfig("other", tstHealthCheck("/other"), "http://a.example.com"),
			tstConfig("unchecked", nil, "http://c.example.com"))

		c.Reconcile(svc)

		assert.Len(t, c.targets, 3)

		targetA := getTstTarget(c, "default", "http://a.example.com")
		targetB := getTstTarget(c, "default", "http://b.example.com")
		require.NotNil(t, targetA)
		require.NotNil(t, targetB)
		assert.Same(t, targetA, getTstTarget(c, "inheriting", "http://a.example.com"))
		assert.Same(t, targetB, getTstTarget(c, "inheriting", "http://b.example.com"))
		assert.NotSame(t, targetA, getTstTarget(c, "other", "http://a.example.com"))
		assert.Nil(t, getTstTarget(c, "unchecked", "http://c.example.com"))
		assert.Equal(t, []string{"default", "inheriting"}, targetA.spec.Load().configNames)

		assert.Equal(t, StateUnknown, c.GetState("default", tstEndpoint("http://a.example.com")))
		assert.True(t, c.IsHealthy("default", tstEndpoint("http://a.example.com")))

		targetA.state.Store(int32(StateUnhealthy))

		assert.False(t, c.IsHealthy("default", tstEndpoint("http://a.example.com")))
		assert.False(t, c.IsHealthy("inheriting", tstEndpoint("http://a.example.com")))
		assert.True(t, c.IsHealthy("other", tstEndpoint("http://a.example.com")))
		assert.True(t, c.IsHealthy("default", tstEndpoint("http://b.example.com")))
		assert.True(t, c.IsHealthy("unchecked", tstEndpoint("http://c.example.com")))
		assert.True(t, c.IsHealthy("unknown", tstEndpoint("http://a.example.com")))
		assert.True(t, c.IsHealthy("", tstEndpoint("http://a.example.com")))
		assert.True(t, c.IsHealthy("default", &corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
			Url:  "http://a.example.com",
			User: "john",
		}))
		assert.Equal(t, 1.0, metricsReader.GetValue(metrics.UpstreamEndpointUnhealthyCount.Definition))

		svc = pbutils.Clone(svc).(*corev1.Service)
		svc.Spec.Config.GetHttp().EnableRequestBuffering = true
		svc.Spec.DynamicConfig.Configs[2].GetHttp().IsUpstreamHTTP2 = true
		c.Reconcile(svc)

		assert.Same(t, targetA, getTstTarget(c, "default", "http://a.example.com"))
		assert.Same(t, targetB, getTstTarget(c, "default", "http://b.example.com"))
		assert.False(t, c.IsHealthy("default", tstEndpoint("http://a.example.com")))
		assert.Same(t, svc, targetA.spec.Load().svc)
		assert.False(t, isTstTargetDone(targetA))

		svc = pbutils.Clone(svc).(*corev1.Service)
		svc.Spec.Config.GetHttp().HealthCheck.GetHttp().Path = "/ready"
		svc.Spec.Config.GetUpstream().GetLoadbalance().Endpoints = svc.Spec.Config.GetUpstream().GetLoadbalance().Endpoints[:1]
		c.Reconcile(svc)
		synctest.Wait()

		assert.True(t, isTstTargetDone(targetA))
		assert.True(t, isTstTargetDone(targetB))
		assert.Len(t, c.targets, 2)

		newTargetA := getTstTarget(c, "default", "http://a.example.com")
		require.NotNil(t, newTargetA)
		assert.NotSame(t, targetA, newTargetA)
		assert.Equal(t, StateUnknown, State(newTargetA.state.Load()))
		assert.True(t, c.IsHealthy("default", tstEndpoint("http://a.example.com")))
		assert.Nil(t, getTstTarget(c, "default", "http://b.example.com"))
		assert.Nil(t, getTstTarget(c, "inheriting", "http://b.example.com"))

		svc = pbutils.Clone(svc).(*corev1.Service)
		svc.Spec.Config.GetHttp().HealthCheck.IsDisabled = true
		svc.Spec.DynamicConfig.Configs[1].GetHttp().HealthCheck = nil
		c.Reconcile(svc)
		synctest.Wait()

		assert.Empty(t, c.targets)
		assert.True(t, isTstTargetDone(newTargetA))

		svc = tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/health"), "http://a.example.com"))
		c.Reconcile(svc)
		last := getTstTarget(c, "default", "http://a.example.com")
		require.NotNil(t, last)

		c.Close()
		synctest.Wait()

		assert.True(t, isTstTargetDone(last))
		assert.Empty(t, c.targets)
		assert.True(t, c.IsHealthy("default", tstEndpoint("http://a.example.com")))

		c.Reconcile(svc)
		assert.Empty(t, c.targets)
	})
}

func TestReconcileModes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTstChecker(t)

		svc := tstService(corev1.Service_Spec_LLM, &corev1.Service_Spec_Config{
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "http://a.example.com"},
			},
			Type: &corev1.Service_Spec_Config_Llm{Llm: &corev1.Service_Spec_Config_LLM{
				HealthCheck: tstHealthCheck("/v1/models"),
			}},
		})
		c.Reconcile(svc)
		assert.Len(t, c.targets, 1)

		svc = tstService(corev1.Service_Spec_TCP,
			tstConfig("", tstHealthCheck("/health"), "tcp://a.example.com:80"))
		c.Reconcile(svc)
		synctest.Wait()
		assert.Empty(t, c.targets)

		svc = tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/health"), "http://a.example.com"))
		svc.Status.ManagedService = &corev1.Service_Status_ManagedService{}
		c.Reconcile(svc)
		assert.Empty(t, c.targets)

		c.Reconcile(nil)
		assert.Empty(t, c.targets)
	})
}

func TestReconcileMaxTargets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTstChecker(t)

		var cfgs []*corev1.Service_Spec_Config
		for i := range maxTargets + 6 {
			cfgs = append(cfgs, tstConfig(fmt.Sprintf("cfg-%d", i), tstHealthCheck("/health"),
				fmt.Sprintf("http://%d.example.com", i)))
		}

		c.Reconcile(tstService(corev1.Service_Spec_HTTP,
			tstConfig("", tstHealthCheck("/health"), "http://0.example.com"), cfgs...))

		assert.Len(t, c.targets, maxTargets)
		assert.Same(t, getTstTarget(c, "default", "http://0.example.com"),
			getTstTarget(c, "cfg-0", "http://0.example.com"))
		assert.NotNil(t, getTstTarget(c, "cfg-63", "http://63.example.com"))
		assert.Nil(t, getTstTarget(c, "cfg-64", "http://64.example.com"))
		assert.True(t, c.IsHealthy("cfg-64", tstEndpoint("http://64.example.com")))
	})
}
