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

package httpg

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/llm"
	"github.com/octelium/octelium/cluster/vigil/vigil/upstreamhealth"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tstHealthUpstream struct {
	name string
	srv  *httptest.Server

	healthStatus atomic.Int32
	healthCount  atomic.Int32
	reqCount     atomic.Int32

	mu           sync.Mutex
	healthHeader http.Header
}

func newHealthUpstream(t *testing.T, name string) *tstHealthUpstream {
	ret := &tstHealthUpstream{
		name: name,
	}
	ret.healthStatus.Store(http.StatusOK)

	ret.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			ret.healthCount.Add(1)
			ret.mu.Lock()
			ret.healthHeader = r.Header.Clone()
			ret.mu.Unlock()
			w.WriteHeader(int(ret.healthStatus.Load()))
			return
		}

		ret.reqCount.Add(1)
		w.Header().Set("X-Upstream", name)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(name))
	}))
	t.Cleanup(ret.srv.Close)

	return ret
}

func (u *tstHealthUpstream) getHealthHeader(k string) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.healthHeader == nil {
		return ""
	}
	return u.healthHeader.Get(k)
}

func (u *tstHealthUpstream) endpoint() *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint {
	return &corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
		Url: u.srv.URL,
	}
}

func newTstHealthCheck() *corev1.Service_Spec_Config_HTTP_HealthCheck {
	return &corev1.Service_Spec_Config_HTTP_HealthCheck{
		Type: &corev1.Service_Spec_Config_HTTP_HealthCheck_Http{
			Http: &corev1.Service_Spec_Config_HTTP_HealthCheck_HTTP{
				Path: "/health",
			},
		},
		Interval: &metav1.Duration{
			Type: &metav1.Duration_Seconds{Seconds: 1},
		},
	}
}

func (e *tstLLMEnv) newHealthChecker(t *testing.T, ctx context.Context) *upstreamhealth.Checker {
	ret, err := upstreamhealth.New(ctx, &upstreamhealth.Opts{
		Service:   e.svcV,
		SecretMan: e.srv.secretMan,
		Domain:    "example.com",
	})
	require.Nil(t, err)
	t.Cleanup(ret.Close)

	e.srv.lbManager.SetEndpointFilter(ret)
	ret.Reconcile(e.vCache.GetServiceReadOnly())

	return ret
}

func waitHealthState(t *testing.T, checker *upstreamhealth.Checker, cfgName string,
	upstream *tstHealthUpstream, state upstreamhealth.State) {
	t.Helper()
	assert.Eventually(t, func() bool {
		return checker.GetState(cfgName, upstream.endpoint()) == state
	}, 10*time.Second, 20*time.Millisecond, "%s: %s", upstream.name, state)
}

func TestServerHealthCheckHTTP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	env := newLLMEnv(t, ctx)
	upA1 := newHealthUpstream(t, "a1")
	upA2 := newHealthUpstream(t, "a2")
	upB := newHealthUpstream(t, "b")

	env.startService(t, ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			IsPublic: true,
			Port:     uint32(tests.GetPort()),
			Mode:     corev1.Service_Spec_HTTP,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Loadbalance_{
						Loadbalance: &corev1.Service_Spec_Config_Upstream_Loadbalance{
							Endpoints: []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
								upA1.endpoint(),
								upA2.endpoint(),
							},
						},
					},
				},
				Type: &corev1.Service_Spec_Config_Http{
					Http: &corev1.Service_Spec_Config_HTTP{
						HealthCheck: newTstHealthCheck(),
						Failover: &corev1.Service_Spec_Config_HTTP_Failover{
							Configs: []string{"backup"},
						},
					},
				},
			},
			DynamicConfig: &corev1.Service_Spec_DynamicConfig{
				Configs: []*corev1.Service_Spec_Config{
					{
						Name:     "backup",
						Upstream: newURLUpstream(upB.srv.URL),
					},
				},
			},
			Authorization: newAllowAllAuthorization(),
		},
	})

	checker := env.newHealthChecker(t, ctx)
	svcURL := env.getURL("/path")

	doRequests := func(n int) map[string]int {
		t.Helper()
		ret := make(map[string]int)
		for range n {
			resp, err := resty.New().R().Get(svcURL)
			require.Nil(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
			ret[resp.String()]++
		}
		return ret
	}

	type counts struct {
		a1, a2, b int32
	}
	getCounts := func() counts {
		return counts{a1: upA1.reqCount.Load(), a2: upA2.reqCount.Load(), b: upB.reqCount.Load()}
	}

	t.Run("healthy", func(t *testing.T) {
		waitHealthState(t, checker, "default", upA1, upstreamhealth.StateHealthy)
		waitHealthState(t, checker, "default", upA2, upstreamhealth.StateHealthy)

		got := doRequests(40)
		assert.Positive(t, got["a1"])
		assert.Positive(t, got["a2"])
		assert.Zero(t, got["b"])

		assert.Equal(t, "octelium-health-check", upA1.getHealthHeader("User-Agent"))
		assert.Positive(t, upA1.healthCount.Load())
		assert.Zero(t, upB.healthCount.Load())
	})

	t.Run("one unhealthy endpoint", func(t *testing.T) {
		upA1.healthStatus.Store(http.StatusServiceUnavailable)
		waitHealthState(t, checker, "default", upA1, upstreamhealth.StateUnhealthy)

		before := getCounts()
		assert.Equal(t, map[string]int{"a2": 40}, doRequests(40))
		after := getCounts()
		assert.Equal(t, before.a1, after.a1)
		assert.Equal(t, before.a2+40, after.a2)
		assert.Equal(t, before.b, after.b)
	})

	t.Run("all unhealthy with failover", func(t *testing.T) {
		upA2.healthStatus.Store(http.StatusServiceUnavailable)
		waitHealthState(t, checker, "default", upA2, upstreamhealth.StateUnhealthy)

		before := getCounts()
		assert.Equal(t, map[string]int{"b": 10}, doRequests(10))
		after := getCounts()
		assert.Equal(t, before.a1, after.a1)
		assert.Equal(t, before.a2, after.a2)
		assert.Equal(t, before.b+10, after.b)
	})

	t.Run("all unhealthy without failover", func(t *testing.T) {
		env.updateService(t, func(svc *corev1.Service) {
			svc.Spec.Config.GetHttp().Failover = nil
		})
		checker.Reconcile(env.vCache.GetServiceReadOnly())

		assert.Equal(t, upstreamhealth.StateUnhealthy, checker.GetState("default", upA1.endpoint()))
		assert.Equal(t, upstreamhealth.StateUnhealthy, checker.GetState("default", upA2.endpoint()))

		before := getCounts()
		resp, err := resty.New().R().Get(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode())
		assert.Equal(t, "octelium", resp.Header().Get("Server"))
		assert.Equal(t, before, getCounts())
	})

	t.Run("recovery", func(t *testing.T) {
		upA1.healthStatus.Store(http.StatusOK)
		waitHealthState(t, checker, "default", upA1, upstreamhealth.StateHealthy)

		assert.Equal(t, map[string]int{"a1": 10}, doRequests(10))
	})

	t.Run("disabled", func(t *testing.T) {
		env.updateService(t, func(svc *corev1.Service) {
			svc.Spec.Config.GetHttp().HealthCheck.IsDisabled = true
		})
		checker.Reconcile(env.vCache.GetServiceReadOnly())

		assert.Equal(t, upstreamhealth.StateUnknown, checker.GetState("default", upA2.endpoint()))

		got := doRequests(40)
		assert.Positive(t, got["a1"])
		assert.Positive(t, got["a2"])

		count := upA2.healthCount.Load()
		time.Sleep(2500 * time.Millisecond)
		assert.Equal(t, count, upA2.healthCount.Load())
	})
}

func TestServerHealthCheckLLM(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	env := newLLMEnv(t, ctx)
	upA := newHealthUpstream(t, "a")
	upA.healthStatus.Store(http.StatusUnauthorized)

	tkn := utilrand.GetRandomString(32)
	sec, err := env.adminSrv.CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Secret_Spec{},
		Data: &corev1.Secret_Data{
			Type: &corev1.Secret_Data_Value{
				Value: tkn,
			},
		},
	})
	require.Nil(t, err)

	healthCheck := newTstHealthCheck()
	healthCheck.GetHttp().IncludeAuth = true

	env.startService(t, ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			IsPublic: true,
			Port:     uint32(tests.GetPort()),
			Mode:     corev1.Service_Spec_LLM,
			Config: &corev1.Service_Spec_Config{
				Upstream: newURLUpstream(upA.srv.URL),
				Type: &corev1.Service_Spec_Config_Llm{
					Llm: &corev1.Service_Spec_Config_LLM{
						Auth: &corev1.Service_Spec_Config_HTTP_Auth{
							Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_{
								Bearer: &corev1.Service_Spec_Config_HTTP_Auth_Bearer{
									Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_FromSecret{
										FromSecret: sec.Metadata.Name,
									},
								},
							},
						},
						HealthCheck: healthCheck,
					},
				},
			},
			Authorization: newAllowAllAuthorization(),
		},
	})

	checker := env.newHealthChecker(t, ctx)
	chatURL := env.getURL("/v1/chat/completions")

	waitHealthState(t, checker, "default", upA, upstreamhealth.StateUnhealthy)
	assert.Equal(t, "Bearer "+tkn, upA.getHealthHeader("Authorization"))

	{
		resp, err := resty.New().R().SetBody(env.newChatBody("gpt-4o")).Post(chatURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode(), resp.String())
		assert.Contains(t, resp.String(), llm.ErrCodeUnavailable)
		assert.Zero(t, upA.reqCount.Load())
	}

	upA.healthStatus.Store(http.StatusOK)
	waitHealthState(t, checker, "default", upA, upstreamhealth.StateHealthy)

	{
		resp, err := resty.New().R().SetBody(env.newChatBody("gpt-4o")).Post(chatURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.Equal(t, int32(1), upA.reqCount.Load())
	}

	assert.False(t, env.srv.lbManager.IsAvailable(&loadbalancer.GetUpstreamRequest{
		Service:    env.svcV,
		Config:     &corev1.Service_Spec_Config{},
		ConfigName: "default",
	}))
}
