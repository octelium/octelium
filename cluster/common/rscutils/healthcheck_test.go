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

package rscutils

import (
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tstHealthCheck(path string) *corev1.Service_Spec_Config_HTTP_HealthCheck {
	return &corev1.Service_Spec_Config_HTTP_HealthCheck{
		Type: &corev1.Service_Spec_Config_HTTP_HealthCheck_Http{
			Http: &corev1.Service_Spec_Config_HTTP_HealthCheck_HTTP{
				Path: path,
			},
		},
	}
}

func tstHealthCheckConfig(name, parent string, healthCheck *corev1.Service_Spec_Config_HTTP_HealthCheck,
	urls ...string) *corev1.Service_Spec_Config {
	ret := &corev1.Service_Spec_Config{
		Name:   name,
		Parent: parent,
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

	if healthCheck != nil {
		ret.Type = &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
			HealthCheck: healthCheck,
		}}
	}

	return ret
}

func tstHealthCheckService(cfg *corev1.Service_Spec_Config, cfgs ...*corev1.Service_Spec_Config) *corev1.Service {
	ret := &corev1.Service{
		Spec: &corev1.Service_Spec{
			Mode:   corev1.Service_Spec_HTTP,
			Config: cfg,
		},
		Status: &corev1.Service_Status{},
	}

	if len(cfgs) > 0 {
		ret.Spec.DynamicConfig = &corev1.Service_Spec_DynamicConfig{Configs: cfgs}
	}

	return ret
}

func TestMergedServiceConfigHealthCheck(t *testing.T) {
	{
		parentCheck := tstHealthCheck("/parent")
		parentCheck.GetHttp().ExpectedStatusCodes = []int32{200}
		parentCheck.FailureThreshold = 5
		parent := tstHealthCheckConfig("", "", parentCheck, "https://parent.example.com")
		child := tstHealthCheckConfig("child", "default", nil)
		svc := tstHealthCheckService(parent, child)

		merged := GetMergedServiceConfig(child, svc)
		assert.Equal(t, "/parent", merged.GetHttp().HealthCheck.GetHttp().Path)
		assert.Equal(t, uint32(5), merged.GetHttp().HealthCheck.FailureThreshold)

		child.Type = &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
			HealthCheck: tstHealthCheck("/child"),
		}}

		merged = GetMergedServiceConfig(child, svc)
		assert.Equal(t, "/child", merged.GetHttp().HealthCheck.GetHttp().Path)
		assert.Empty(t, merged.GetHttp().HealthCheck.GetHttp().ExpectedStatusCodes)
		assert.Zero(t, merged.GetHttp().HealthCheck.FailureThreshold)
		assert.NotSame(t, child.GetHttp().HealthCheck, merged.GetHttp().HealthCheck)
		assert.Equal(t, "/parent", parent.GetHttp().HealthCheck.GetHttp().Path)
		assert.Equal(t, []int32{200}, parent.GetHttp().HealthCheck.GetHttp().ExpectedStatusCodes)

		child.Type = &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
			HealthCheck: &corev1.Service_Spec_Config_HTTP_HealthCheck{IsDisabled: true},
		}}

		merged = GetMergedServiceConfig(child, svc)
		assert.True(t, merged.GetHttp().HealthCheck.IsDisabled)
		assert.Nil(t, merged.GetHttp().HealthCheck.Type)
	}

	{
		parent := &corev1.Service_Spec_Config{
			Name: "parent",
			Type: &corev1.Service_Spec_Config_Llm{Llm: &corev1.Service_Spec_Config_LLM{
				HealthCheck: tstHealthCheck("/v1/models"),
			}},
		}
		parent.GetLlm().HealthCheck.GetHttp().IncludeAuth = true
		child := &corev1.Service_Spec_Config{
			Name: "child", Parent: "parent",
			Type: &corev1.Service_Spec_Config_Llm{Llm: &corev1.Service_Spec_Config_LLM{
				HealthCheck: tstHealthCheck("/health"),
			}},
		}
		svc := &corev1.Service{Spec: &corev1.Service_Spec{
			Mode: corev1.Service_Spec_LLM,
			DynamicConfig: &corev1.Service_Spec_DynamicConfig{Configs: []*corev1.Service_Spec_Config{
				parent, child,
			}},
		}}

		merged := GetMergedServiceConfig(child, svc)
		assert.Equal(t, "/health", merged.GetLlm().HealthCheck.GetHttp().Path)
		assert.False(t, merged.GetLlm().HealthCheck.GetHttp().IncludeAuth)
		assert.True(t, parent.GetLlm().HealthCheck.GetHttp().IncludeAuth)
	}
}

func TestGetServiceHealthCheck(t *testing.T) {
	healthCheck := tstHealthCheck("/health")

	httpCfg := &corev1.Service_Spec_Config{
		Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
			HealthCheck: healthCheck,
		}},
	}
	llmCfg := &corev1.Service_Spec_Config{
		Type: &corev1.Service_Spec_Config_Llm{Llm: &corev1.Service_Spec_Config_LLM{
			HealthCheck: healthCheck,
		}},
	}

	for _, tc := range []struct {
		mode corev1.Service_Spec_Mode
		cfg  *corev1.Service_Spec_Config
		want bool
	}{
		{mode: corev1.Service_Spec_HTTP, cfg: httpCfg, want: true},
		{mode: corev1.Service_Spec_WEB, cfg: httpCfg, want: true},
		{mode: corev1.Service_Spec_GRPC, cfg: httpCfg, want: true},
		{mode: corev1.Service_Spec_LLM, cfg: llmCfg, want: true},
		{mode: corev1.Service_Spec_LLM, cfg: httpCfg},
		{mode: corev1.Service_Spec_HTTP, cfg: llmCfg},
		{mode: corev1.Service_Spec_MCP, cfg: httpCfg},
		{mode: corev1.Service_Spec_KUBERNETES, cfg: httpCfg},
		{mode: corev1.Service_Spec_TCP, cfg: httpCfg},
		{mode: corev1.Service_Spec_HTTP},
	} {
		svc := &corev1.Service{Spec: &corev1.Service_Spec{Mode: tc.mode}}
		if tc.want {
			assert.Same(t, healthCheck, GetServiceHealthCheck(svc, tc.cfg), "%s", tc.mode)
		} else {
			assert.Nil(t, GetServiceHealthCheck(svc, tc.cfg), "%s", tc.mode)
		}
	}

	svc := &corev1.Service{Spec: &corev1.Service_Spec{Mode: corev1.Service_Spec_HTTP}}

	assert.Nil(t, GetServiceHealthCheck(svc, &corev1.Service_Spec_Config{
		Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
			HealthCheck: &corev1.Service_Spec_Config_HTTP_HealthCheck{
				Type:       healthCheck.Type,
				IsDisabled: true,
			},
		}},
	}))
	assert.Nil(t, GetServiceHealthCheck(svc, &corev1.Service_Spec_Config{
		Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
			HealthCheck: &corev1.Service_Spec_Config_HTTP_HealthCheck{},
		}},
	}))
	assert.Nil(t, GetServiceHealthCheck(nil, httpCfg))
}

func TestIsServiceHealthCheckInherited(t *testing.T) {
	parent := tstHealthCheckConfig("", "", tstHealthCheck("/health"), "https://parent.example.com")
	inheriting := tstHealthCheckConfig("inheriting", "default", nil, "https://other.example.com")
	own := tstHealthCheckConfig("own", "default", tstHealthCheck("/own"), "https://own.example.com")
	disabled := tstHealthCheckConfig("disabled", "default",
		&corev1.Service_Spec_Config_HTTP_HealthCheck{IsDisabled: true}, "https://disabled.example.com")
	grandchild := tstHealthCheckConfig("grandchild", "inheriting", nil, "https://grandchild.example.com")
	svc := tstHealthCheckService(parent, inheriting, own, disabled, grandchild)

	assert.False(t, IsServiceHealthCheckInherited(svc, parent))
	assert.True(t, IsServiceHealthCheckInherited(svc, inheriting))
	assert.False(t, IsServiceHealthCheckInherited(svc, own))
	assert.False(t, IsServiceHealthCheckInherited(svc, disabled))
	assert.False(t, IsServiceHealthCheckInherited(svc, grandchild))
	assert.False(t, IsServiceHealthCheckInherited(svc, nil))

	svc = tstHealthCheckService(tstHealthCheckConfig("", "", nil, "https://parent.example.com"), inheriting)
	assert.False(t, IsServiceHealthCheckInherited(svc, inheriting))
}

func TestGetHealthCheckDefaults(t *testing.T) {
	assert.Equal(t, 10*time.Second, GetHealthCheckInterval(nil))
	assert.Equal(t, 5*time.Second, GetHealthCheckTimeout(nil))
	assert.Equal(t, uint32(1), GetHealthCheckSuccessThreshold(nil))
	assert.Equal(t, uint32(3), GetHealthCheckFailureThreshold(nil))

	healthCheck := &corev1.Service_Spec_Config_HTTP_HealthCheck{
		Interval: &metav1.Duration{
			Type: &metav1.Duration_Seconds{Seconds: 2},
		},
		SuccessThreshold: 4,
		FailureThreshold: 7,
	}
	assert.Equal(t, 2*time.Second, GetHealthCheckInterval(healthCheck))
	assert.Equal(t, time.Second, GetHealthCheckTimeout(healthCheck))
	assert.Equal(t, uint32(4), GetHealthCheckSuccessThreshold(healthCheck))
	assert.Equal(t, uint32(7), GetHealthCheckFailureThreshold(healthCheck))

	healthCheck.Interval = &metav1.Duration{Type: &metav1.Duration_Minutes{Minutes: 1}}
	assert.Equal(t, 5*time.Second, GetHealthCheckTimeout(healthCheck))

	healthCheck.Timeout = &metav1.Duration{Type: &metav1.Duration_Milliseconds{Milliseconds: 300}}
	assert.Equal(t, 300*time.Millisecond, GetHealthCheckTimeout(healthCheck))
}

func TestGetHealthCheckTargets(t *testing.T) {
	{
		svc := tstHealthCheckService(tstHealthCheckConfig("", "", nil, "https://a.example.com"),
			tstHealthCheckConfig("named", "default", nil, "https://b.example.com"))
		assert.Nil(t, GetHealthCheckTargets(svc))
		assert.Nil(t, GetHealthCheckTargets(nil))
	}

	{
		def := tstHealthCheckConfig("", "", tstHealthCheck("/health"),
			"https://a.example.com", "https://b.example.com")
		def.GetUpstream().GetLoadbalance().Endpoints = append(def.GetUpstream().GetLoadbalance().Endpoints,
			&corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
				Url:  "http://localhost:8080",
				User: "john",
			})
		inheriting := tstHealthCheckConfig("inheriting", "default", nil)
		other := tstHealthCheckConfig("other", "default", tstHealthCheck("/other"), "https://a.example.com")
		disabled := tstHealthCheckConfig("disabled", "default",
			&corev1.Service_Spec_Config_HTTP_HealthCheck{IsDisabled: true}, "https://c.example.com")
		svc := tstHealthCheckService(def, inheriting, other, disabled)

		targets := GetHealthCheckTargets(svc)
		require.Len(t, targets, 5)

		assert.Equal(t, "default", targets[0].ConfigName)
		assert.Same(t, def, targets[0].Config)
		assert.Equal(t, "https://a.example.com", targets[0].Endpoint.Url)
		assert.Equal(t, "default", targets[1].ConfigName)
		assert.Equal(t, "https://b.example.com", targets[1].Endpoint.Url)

		assert.Equal(t, "inheriting", targets[2].ConfigName)
		assert.Equal(t, "https://a.example.com", targets[2].Endpoint.Url)
		assert.Equal(t, "inheriting", targets[3].ConfigName)
		assert.Equal(t, "/health", targets[3].HealthCheck.GetHttp().Path)

		assert.Equal(t, "other", targets[4].ConfigName)
		assert.Equal(t, "/other", targets[4].HealthCheck.GetHttp().Path)

		assert.Equal(t, targets[0].Fingerprint, targets[2].Fingerprint)
		assert.Equal(t, targets[1].Fingerprint, targets[3].Fingerprint)
		assert.NotEqual(t, targets[0].Fingerprint, targets[1].Fingerprint)
		assert.NotEqual(t, targets[0].Fingerprint, targets[4].Fingerprint)

		svc.Status.ManagedService = &corev1.Service_Status_ManagedService{}
		assert.Nil(t, GetHealthCheckTargets(svc))
	}

	getFingerprint := func(fn func(cfg *corev1.Service_Spec_Config)) string {
		cfg := tstHealthCheckConfig("", "", tstHealthCheck("/health"), "https://a.example.com")
		if fn != nil {
			fn(cfg)
		}
		targets := GetHealthCheckTargets(tstHealthCheckService(cfg))
		require.Len(t, targets, 1)
		return targets[0].Fingerprint
	}

	base := getFingerprint(nil)
	assert.Equal(t, base, getFingerprint(nil))

	setAuth := func(cfg *corev1.Service_Spec_Config) {
		cfg.GetHttp().Auth = &corev1.Service_Spec_Config_HTTP_Auth{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_{
				Bearer: &corev1.Service_Spec_Config_HTTP_Auth_Bearer{
					Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_FromSecret{
						FromSecret: "secret",
					},
				},
			},
		}
	}

	assert.Equal(t, base, getFingerprint(setAuth))
	assert.Equal(t, base, getFingerprint(func(cfg *corev1.Service_Spec_Config) {
		cfg.GetHttp().EnableRequestBuffering = true
	}))

	for _, fn := range []func(cfg *corev1.Service_Spec_Config){
		func(cfg *corev1.Service_Spec_Config) {
			cfg.GetHttp().HealthCheck.GetHttp().Path = "/ready"
		},
		func(cfg *corev1.Service_Spec_Config) {
			cfg.GetHttp().HealthCheck.FailureThreshold = 2
		},
		func(cfg *corev1.Service_Spec_Config) {
			cfg.GetUpstream().Type = &corev1.Service_Spec_Config_Upstream_Url{Url: "https://b.example.com"}
		},
		func(cfg *corev1.Service_Spec_Config) {
			cfg.Tls = &corev1.Service_Spec_Config_TLS{InsecureSkipVerify: true}
		},
		func(cfg *corev1.Service_Spec_Config) {
			cfg.GetHttp().IsUpstreamHTTP2 = true
		},
		func(cfg *corev1.Service_Spec_Config) {
			cfg.GetHttp().Header = &corev1.Service_Spec_Config_HTTP_Header{
				Host: &corev1.Service_Spec_Config_HTTP_Header_Host{
					Type: &corev1.Service_Spec_Config_HTTP_Header_Host_Value{Value: "example.org"},
				},
			}
		},
		func(cfg *corev1.Service_Spec_Config) {
			cfg.GetHttp().HealthCheck.GetHttp().IncludeAuth = true
		},
	} {
		assert.NotEqual(t, base, getFingerprint(fn))
	}

	withAuth := getFingerprint(func(cfg *corev1.Service_Spec_Config) {
		setAuth(cfg)
		cfg.GetHttp().HealthCheck.GetHttp().IncludeAuth = true
	})
	assert.NotEqual(t, withAuth, getFingerprint(func(cfg *corev1.Service_Spec_Config) {
		cfg.GetHttp().HealthCheck.GetHttp().IncludeAuth = true
	}))

	{
		cfg := tstHealthCheckConfig("", "", tstHealthCheck("/health"), "https://a.example.com")
		svc := tstHealthCheckService(cfg)
		fingerprint := GetHealthCheckTargets(svc)[0].Fingerprint
		svc.Spec.Mode = corev1.Service_Spec_WEB
		assert.NotEqual(t, fingerprint, GetHealthCheckTargets(svc)[0].Fingerprint)
	}
}
