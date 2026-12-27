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

package loadbalancer

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeCache struct {
	s *corev1.Service
}

func TestUpstreamEndpointAddresses(t *testing.T) {
	lb := NewLbManager(nil, nil, nil)
	svc := &corev1.Service{Spec: &corev1.Service_Spec{}}
	for _, tc := range []struct {
		url  string
		addr string
		sni  string
		path string
	}{
		{"http://example.com", "example.com:80", "example.com", ""},
		{"https://example.com/base/?ignored=true", "example.com:443", "example.com", "/base"},
		{"ssh://example.com", "example.com:22", "example.com", ""},
		{"postgres://example.com", "example.com:5432", "example.com", ""},
		{"mysql://example.com", "example.com:3306", "example.com", ""},
		{"tcp://192.0.2.1:9000", "192.0.2.1:9000", "", ""},
		{"https://[2001:db8::1]:8443/a", "[2001:db8::1]:8443", "", "/a"},
	} {
		t.Run(tc.url, func(t *testing.T) {
			got, err := lb.doGetUpstream(&corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{Url: tc.url}, svc)
			require.Nil(t, err)
			assert.Equal(t, tc.addr, got.HostPort)
			assert.Equal(t, tc.sni, got.SNIHost)
			assert.Equal(t, tc.path, got.GetPath())
			assert.Empty(t, got.URL.RawQuery)
			assert.False(t, got.IsUser)
		})
	}
	got, err := lb.doGetUpstream(&corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{Url: "http://%zz"}, svc)
	assert.NotNil(t, err)
	assert.Nil(t, got)
	var upstream *Upstream
	assert.Empty(t, upstream.GetPath())
	for _, path := range []string{"", "/", "relative"} {
		assert.Empty(t, (&Upstream{Path: path}).GetPath())
	}
}

func TestUpstreamSessionAddressFamilies(t *testing.T) {
	vc, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	svc := &corev1.Service{Metadata: &metav1.Metadata{Uid: "service"}, Spec: &corev1.Service_Spec{}}
	vc.SetService(svc)
	for _, tc := range []struct {
		name string
		mode corev1.Session_Status_Connection_L3Mode
		addr *metav1.DualStackNetwork
		want string
	}{
		{"V4", corev1.Session_Status_Connection_V4, &metav1.DualStackNetwork{V4: "192.0.2.1/32"}, "192.0.2.1:8080"},
		{"V6", corev1.Session_Status_Connection_V6, &metav1.DualStackNetwork{V6: "2001:db8::1/128"}, "[2001:db8::1]:8080"},
		{"Both", corev1.Session_Status_Connection_BOTH, &metav1.DualStackNetwork{V4: "192.0.2.1/32", V6: "2001:db8::1/128"}, "[2001:db8::1]:8080"},
		{"MissingV4", corev1.Session_Status_Connection_V4, &metav1.DualStackNetwork{V6: "2001:db8::1/128"}, ""},
		{"MissingV6", corev1.Session_Status_Connection_V6, &metav1.DualStackNetwork{V4: "192.0.2.1/32"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lb := NewLbManager(nil, vc, nil)
			sess := newTestSession("session", "user", "service", 8080)
			sess.Status.Connection.L3Mode = tc.mode
			sess.Status.Connection.Addresses = []*metav1.DualStackNetwork{tc.addr}
			sess.Status.Connection.Ed25519PublicKey = []byte("public-key")
			lb.SetSession(sess)
			got, err := lb.doGetUpstream(&corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
				Url: "https://virtual.example.com/base", User: "user",
			}, svc)
			if tc.want == "" {
				assert.ErrorIs(t, err, ErrNoUpstream)
				assert.Nil(t, got)
				return
			}
			require.Nil(t, err)
			assert.Equal(t, tc.want, got.HostPort)
			assert.Equal(t, "virtual.example.com", got.SNIHost)
			assert.Equal(t, "session", got.SessionRef.Uid)
			assert.Equal(t, []byte("public-key"), got.Ed25519PublicKey)
			assert.True(t, got.IsUser)
			assert.Equal(t, "/base", got.GetPath())
			lb.DeleteSession(sess)
			_, err = lb.doGetUpstream(&corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
				Url: "https://virtual.example.com", User: "user",
			}, svc)
			assert.ErrorIs(t, err, ErrNoUpstream)
		})
	}
}

func TestSessionStopsServingService(t *testing.T) {
	vc, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	svc := &corev1.Service{Metadata: &metav1.Metadata{Uid: "service"}}
	vc.SetService(svc)
	lb := NewLbManager(nil, vc, nil)
	old := newTestSession("session", "user", "service", 80)
	lb.SetSession(old)
	updated := pbutils.Clone(old).(*corev1.Session)
	updated.Status.Connection.Upstreams = nil
	require.Nil(t, lb.OnUpdate(t.Context(), updated, old))
	assert.Nil(t, lb.cache.getByUserName("user", svc))
	unrelated := newTestSession("other", "user", "other-service", 80)
	require.Nil(t, lb.onAdd(t.Context(), unrelated))
	assert.Empty(t, lb.cache.sMap)
}

func TestManagedUpstreamSchemes(t *testing.T) {
	for _, mode := range []corev1.Service_Spec_Mode{
		corev1.Service_Spec_HTTP, corev1.Service_Spec_WEB, corev1.Service_Spec_GRPC,
		corev1.Service_Spec_KUBERNETES, corev1.Service_Spec_MCP, corev1.Service_Spec_LLM,
		corev1.Service_Spec_SSH, corev1.Service_Spec_DNS, corev1.Service_Spec_UDP,
		corev1.Service_Spec_TCP, corev1.Service_Spec_MYSQL, corev1.Service_Spec_POSTGRES,
	} {
		t.Run(mode.String(), func(t *testing.T) {
			svc := &corev1.Service{Spec: &corev1.Service_Spec{Mode: mode}}
			want := "tcp"
			switch mode {
			case corev1.Service_Spec_HTTP, corev1.Service_Spec_WEB, corev1.Service_Spec_GRPC,
				corev1.Service_Spec_KUBERNETES, corev1.Service_Spec_MCP, corev1.Service_Spec_LLM:
				want = "http"
			case corev1.Service_Spec_SSH:
				want = "ssh"
			case corev1.Service_Spec_DNS, corev1.Service_Spec_UDP:
				want = "udp"
			}
			assert.Equal(t, want, getScheme(svc))
		})
	}
}

func newTestSession(uid, user, service string, port int32) *corev1.Session {
	return &corev1.Session{
		Metadata: &metav1.Metadata{Uid: uid},
		Status: &corev1.Session_Status{
			Type:    corev1.Session_Status_CLIENT,
			UserRef: &metav1.ObjectReference{Name: user},
			Connection: &corev1.Session_Status_Connection{
				L3Mode:    corev1.Session_Status_Connection_V4,
				Addresses: []*metav1.DualStackNetwork{{V4: "192.0.2.1/32"}},
				Upstreams: []*corev1.Session_Status_Connection_Upstream{
					{ServiceRef: &metav1.ObjectReference{Uid: service}, Port: port},
				},
			},
		},
	}
}

func TestSessionCacheLifecycle(t *testing.T) {
	c := newCache()
	svc := &corev1.Service{Metadata: &metav1.Metadata{Uid: "service"}}
	assert.Nil(t, c.getByUserName("user", svc))
	c.deleteSession(newTestSession("missing", "user", "service", 80))

	first := newTestSession("first", "user", "other", 80)
	second := newTestSession("second", "user", "service", 81)
	c.setSession(first)
	c.setSession(second)
	assert.Equal(t, second, c.getByUserName("user", svc))
	assert.Nil(t, c.getByUserName("other-user", svc))

	replacement := newTestSession("second", "user", "service", 82)
	c.setSession(replacement)
	assert.Equal(t, replacement, c.getByUserName("user", svc))
	assert.Len(t, c.sMap["user"], 2)
	c.deleteSession(replacement)
	assert.Nil(t, c.getByUserName("user", svc))
	assert.Len(t, c.sMap["user"], 1)
	c.deleteSession(first)
	assert.Empty(t, c.sMap)
}

func TestSessionCacheConcurrentAccess(t *testing.T) {
	c := newCache()
	svc := &corev1.Service{Metadata: &metav1.Metadata{Uid: "service"}}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			sess := newTestSession(fmt.Sprintf("session-%d", i), "user", "service", 80)
			for range 32 {
				c.setSession(sess)
				got := c.getByUserName("user", svc)
				if got != nil {
					assert.Equal(t, int32(80), got.Status.Connection.Upstreams[0].Port)
				}
				c.deleteSession(sess)
			}
		})
	}
	wg.Wait()
	assert.Empty(t, c.sMap)
}

func TestSessionUpdate(t *testing.T) {
	vc, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	svc := &corev1.Service{Metadata: &metav1.Metadata{Uid: "service"}}
	vc.SetService(svc)
	lb := NewLbManager(nil, vc, nil)

	old := newTestSession("session", "user", "service", 80)
	require.Nil(t, lb.onAdd(t.Context(), old))
	assert.Equal(t, old, lb.cache.getByUserName("user", svc))

	updated := newTestSession("session", "user", "service", 81)
	require.Nil(t, lb.OnUpdate(t.Context(), updated, old))
	assert.Equal(t, updated, lb.cache.getByUserName("user", svc))
	require.Nil(t, lb.OnUpdate(t.Context(), updated, updated))

	disconnected := newTestSession("session", "user", "service", 81)
	disconnected.Status.Connection = nil
	require.Nil(t, lb.OnUpdate(t.Context(), disconnected, updated))
	assert.Nil(t, lb.cache.getByUserName("user", svc))

	lb.SetSession(updated)
	require.Nil(t, lb.onDelete(t.Context(), updated))
	assert.Nil(t, lb.cache.getByUserName("user", svc))
}

func TestSessionUpdateDecisions(t *testing.T) {
	vc, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	vc.SetService(&corev1.Service{Metadata: &metav1.Metadata{Uid: "service"}, Spec: &corev1.Service_Spec{}})
	svc := vc.GetServiceReadOnly()
	expected := pbutils.Clone(svc).(*corev1.Service)

	served := newTestSession("session", "user", "service", 80)
	servedCopy := newTestSession("session", "user", "service", 80)
	servedOtherPort := newTestSession("session", "user", "service", 81)
	servedOtherStatus := newTestSession("session", "user", "service", 80)
	servedOtherStatus.Status.TotalConnections = 2
	unserved := newTestSession("session", "user", "other-service", 80)
	unservedCopy := newTestSession("session", "user", "other-service", 80)
	unservedOtherPort := newTestSession("session", "user", "other-service", 81)
	disconnected := newTestSession("session", "user", "service", 80)
	disconnected.Status.Connection = nil
	disconnectedCopy := newTestSession("session", "user", "service", 80)
	disconnectedCopy.Status.Connection = nil

	for _, tc := range []struct {
		name   string
		cached []*corev1.Session
		new    *corev1.Session
		old    *corev1.Session
		want   []*corev1.Session
	}{
		{"UnchangedNotCached", nil, servedCopy, served, nil},
		{"UnchangedCached", []*corev1.Session{served}, servedCopy, served, []*corev1.Session{served}},
		{"UnchangedConnectionNotCached", nil, servedOtherStatus, served, nil},
		{"UnchangedUnservedCached", []*corev1.Session{unserved}, unservedCopy, unserved, []*corev1.Session{unserved}},
		{"UnchangedDisconnectedCached", []*corev1.Session{served}, disconnectedCopy, disconnected, []*corev1.Session{served}},
		{"Changed", nil, servedOtherPort, served, []*corev1.Session{servedOtherPort}},
		{"ChangedCached", []*corev1.Session{served}, servedOtherPort, served, []*corev1.Session{servedOtherPort}},
		{"StopsServing", []*corev1.Session{served}, unserved, served, nil},
		{"Disconnects", []*corev1.Session{served}, disconnected, served, nil},
		{"StartsServing", nil, served, unserved, []*corev1.Session{served}},
		{"Connects", nil, served, disconnected, []*corev1.Session{served}},
		{"NeverServes", nil, unservedOtherPort, unserved, nil},
		{"NeverServesCached", []*corev1.Session{unserved}, unservedOtherPort, unserved, []*corev1.Session{unserved}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lb := NewLbManager(nil, vc, nil)
			for _, sess := range tc.cached {
				lb.cache.setSession(sess)
			}
			require.Nil(t, lb.OnUpdate(t.Context(), tc.new, tc.old))
			if len(tc.want) == 0 {
				assert.Empty(t, lb.cache.sMap)
				return
			}
			require.Len(t, lb.cache.sMap["user"], len(tc.want))
			for i, sess := range tc.want {
				assert.Same(t, sess, lb.cache.sMap["user"][i])
			}
		})
	}

	lb := NewLbManager(nil, vc, nil)
	lb.SetSession(unserved)
	require.Nil(t, lb.onAdd(t.Context(), unservedOtherPort))
	assert.Empty(t, lb.cache.sMap)
	lb.SetSession(served)
	assert.Same(t, served, lb.cache.getByUserName("user", svc))
	require.Nil(t, lb.onAdd(t.Context(), servedOtherPort))
	assert.Same(t, servedOtherPort, lb.cache.getByUserName("user", svc))

	assert.Same(t, svc, vc.GetServiceReadOnly())
	assert.True(t, pbutils.IsEqual(expected, svc))
}

func TestGetUpstreamMissing(t *testing.T) {
	lb := NewLbManager(nil, nil, nil)
	for _, resp := range []*coctovigilv1.AuthenticateAndAuthorizeResponse{
		nil,
		{},
		{RequestContext: &corev1.RequestContext{}},
		{RequestContext: &corev1.RequestContext{Service: &corev1.Service{Spec: &corev1.Service_Spec{}, Status: &corev1.Service_Status{}}}},
	} {
		got, err := lb.GetUpstream(t.Context(), resp)
		assert.ErrorIs(t, err, ErrNoUpstream)
		assert.Nil(t, got)
	}
}

func (c *fakeCache) GetService() *corev1.Service {
	return c.s
}

func TestKubeconfigUpstream(t *testing.T) {
	ctx := t.Context()

	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	getKubeconfig := func(server string) string {
		return fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: first
clusters:
- name: first
  cluster:
    server: %s
- name: second
  cluster:
    server: https://second.example.com
users:
- name: user
  user:
    token: token
contexts:
- name: first
  context:
    cluster: first
    user: user
- name: second
  context:
    cluster: second
    user: user
`, server)
	}

	for name, server := range map[string]string{
		"kc1":     "https://kc1.example.com:6443",
		"kc2":     "https://kc2.example.com:7443/base",
		"invalid": "ssh://invalid.example.com",
	} {
		_, err := fakeC.OcteliumC.CoreC().CreateSecret(ctx, &corev1.Secret{
			Metadata: &metav1.Metadata{Name: name},
			Spec:     &corev1.Secret_Spec{},
			Data:     &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: getKubeconfig(server)}},
		})
		require.Nil(t, err)
	}

	getConfig := func(value string) *corev1.Service_Spec_Config {
		ret := &corev1.Service_Spec_Config{}
		require.Nil(t, pbutils.UnmarshalJSON([]byte(value), ret))
		return ret
	}

	svc := &corev1.Service{
		Metadata: &metav1.Metadata{Name: "k8s.default", Uid: "k8s"},
		Spec: &corev1.Service_Spec{
			Mode:          corev1.Service_Spec_KUBERNETES,
			Config:        getConfig(`{"kubernetes":{"kubeconfig":{"fromSecret":"kc1"}}}`),
			DynamicConfig: &corev1.Service_Spec_DynamicConfig{},
		},
		Status: &corev1.Service_Status{},
	}
	for _, value := range []string{
		`{"name":"context","kubernetes":{"kubeconfig":{"fromSecret":"kc1","context":"second"}}}`,
		`{"name":"secret","kubernetes":{"kubeconfig":{"fromSecret":"kc2"}}}`,
		`{"name":"inherited","parent":"default"}`,
		`{"name":"override","parent":"default","upstream":{"url":"https://override.example.com"}}`,
		`{"name":"container","upstream":{"container":{"image":"image","port":8080}},"kubernetes":{"kubeconfig":{"fromSecret":"kc1"}}}`,
		`{"name":"invalid","kubernetes":{"kubeconfig":{"fromSecret":"invalid"}}}`,
		`{"name":"missing","kubernetes":{"kubeconfig":{"fromSecret":"missing"}}}`,
		`{"name":"orphan","kubernetes":{"kubeconfig":{"fromSecret":"kc1","context":"orphan"}}}`,
		`{"name":"bearer","kubernetes":{"bearerToken":{"fromSecret":"kc1"}}}`,
	} {
		svc.Spec.DynamicConfig.Configs = append(svc.Spec.DynamicConfig.Configs, getConfig(value))
	}

	vCache, err := vcache.NewCache(ctx)
	require.Nil(t, err)
	vCache.SetService(svc)
	secretMan, err := secretman.New(ctx, fakeC.OcteliumC, vCache)
	require.Nil(t, err)
	lb := NewLbManager(fakeC.OcteliumC, vCache, secretMan)

	getUpstream := func(lb *LBManager, cfgName string, cfg *corev1.Service_Spec_Config) (*Upstream, error) {
		return lb.GetUpstream(ctx, &coctovigilv1.AuthenticateAndAuthorizeResponse{
			RequestContext:    &corev1.RequestContext{Service: svc},
			ServiceConfigName: cfgName,
			Config:            cfg,
		})
	}

	for _, tc := range []struct {
		cfgName  string
		cfg      *corev1.Service_Spec_Config
		hostPort string
		path     string
	}{
		{"", nil, "kc1.example.com:6443", ""},
		{"context", nil, "second.example.com:443", ""},
		{"secret", nil, "kc2.example.com:7443", "/base"},
		{"inherited", nil, "kc1.example.com:6443", ""},
		{"override", nil, "override.example.com:443", ""},
		{"container", nil, "upstream-svc-k8s-default-container:8080", ""},
		{"", getConfig(`{"kubernetes":{"kubeconfig":{"fromSecret":"kc2"}}}`), "kc2.example.com:7443", "/base"},
	} {
		u, err := getUpstream(lb, tc.cfgName, tc.cfg)
		require.Nil(t, err, "%+v", tc)
		assert.Equal(t, tc.hostPort, u.HostPort, "%+v", tc)
		assert.Equal(t, tc.path, u.GetPath(), "%+v", tc)
		assert.False(t, u.IsUser)
	}

	for _, cfgName := range []string{"invalid", "missing", "orphan", "bearer"} {
		u, err := getUpstream(lb, cfgName, nil)
		assert.NotNil(t, err, cfgName)
		assert.Nil(t, u)
	}
	_, err = getUpstream(lb, "bearer", nil)
	assert.ErrorIs(t, err, ErrNoUpstream)
	_, err = getUpstream(NewLbManager(fakeC.OcteliumC, vCache, nil), "", nil)
	assert.ErrorIs(t, err, ErrNoUpstream)

	secret, err := secretMan.GetByName(ctx, "kc1")
	require.Nil(t, err)
	secret = pbutils.Clone(secret).(*corev1.Secret)
	secret.Data = &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: getKubeconfig("https://kc1-new.example.com")}}
	secretMan.Set(secret)
	for _, cfgName := range []string{"", "inherited"} {
		u, err := getUpstream(lb, cfgName, nil)
		require.Nil(t, err)
		assert.Equal(t, "kc1-new.example.com:443", u.HostPort)
	}
}

func TestLoadBalancer(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	{
		vCache, err := vcache.NewCache(ctx)
		assert.Nil(t, err)
		vCache.SetService(&corev1.Service{
			Metadata: &metav1.Metadata{},
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{
							Url: "https://google.com",
						},
					},
				},
			},
			Status: &corev1.Service_Status{},
		})
		lb := NewLbManager(fakeC.OcteliumC, vCache, nil)

		u, err := lb.GetUpstream(ctx, &coctovigilv1.AuthenticateAndAuthorizeResponse{
			RequestContext: &corev1.RequestContext{
				Service: vCache.GetService(),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, "google.com:443", u.HostPort)
	}

	{
		vCache, err := vcache.NewCache(ctx)
		assert.Nil(t, err)
		vCache.SetService(&corev1.Service{
			Metadata: &metav1.Metadata{},
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{
							Url: "https://google.com/search?q=linux",
						},
					},
				},
			},
			Status: &corev1.Service_Status{},
		})
		lb := NewLbManager(fakeC.OcteliumC, vCache, nil)

		u, err := lb.GetUpstream(ctx, &coctovigilv1.AuthenticateAndAuthorizeResponse{
			RequestContext: &corev1.RequestContext{
				Service: vCache.GetService(),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, "https://google.com", u.URL.String())
		assert.Equal(t, "google.com:443", u.HostPort)
		assert.Equal(t, "/search", u.GetPath())
	}

	{
		vCache, err := vcache.NewCache(ctx)
		assert.Nil(t, err)
		vCache.SetService(&corev1.Service{
			Metadata: &metav1.Metadata{},
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{
							Url: "https://google.com",
						},
					},
				},
				DynamicConfig: &corev1.Service_Spec_DynamicConfig{
					Configs: []*corev1.Service_Spec_Config{
						{
							Name: "example",

							Upstream: &corev1.Service_Spec_Config_Upstream{
								Type: &corev1.Service_Spec_Config_Upstream_Url{
									Url: "https://example.com",
								},
							},
						},
					},
				},
			},
			Status: &corev1.Service_Status{},
		})
		lb := NewLbManager(fakeC.OcteliumC, vCache, nil)

		u, err := lb.GetUpstream(ctx, &coctovigilv1.AuthenticateAndAuthorizeResponse{
			RequestContext: &corev1.RequestContext{
				Service: vCache.GetService(),
			},
			ServiceConfigName: "example",
		})
		assert.Nil(t, err)
		assert.Equal(t, "example.com:443", u.HostPort)
	}

	{
		vCache, err := vcache.NewCache(ctx)
		assert.Nil(t, err)
		vCache.SetService(&corev1.Service{
			Metadata: &metav1.Metadata{},
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,

				DynamicConfig: &corev1.Service_Spec_DynamicConfig{
					Configs: []*corev1.Service_Spec_Config{
						{
							Name: "v1",

							Upstream: &corev1.Service_Spec_Config_Upstream{
								Type: &corev1.Service_Spec_Config_Upstream_Url{
									Url: "https://v1.example.com",
								},
							},
						},
						{
							Name: "v2",

							Upstream: &corev1.Service_Spec_Config_Upstream{
								Type: &corev1.Service_Spec_Config_Upstream_Url{
									Url: "https://v2.example.com",
								},
							},
						},
					},
				},
			},
			Status: &corev1.Service_Status{},
		})
		lb := NewLbManager(fakeC.OcteliumC, vCache, nil)

		u, err := lb.GetUpstream(ctx, &coctovigilv1.AuthenticateAndAuthorizeResponse{
			RequestContext: &corev1.RequestContext{
				Service: vCache.GetService(),
			},
			ServiceConfigName: "v2",
		})
		assert.Nil(t, err)
		assert.Equal(t, "v2.example.com:443", u.HostPort)
	}

	/*
		{
			lb := NewLbManager(fakeC.OcteliumC)

			err = lb.Set(ctx, &corev1.Service{
				Metadata: &metav1.Metadata{},
				Spec: &corev1.Service_Spec{
					Config: &corev1.Service_Spec_Config{
						Upstream: &corev1.Service_Spec_Config_Upstream{
							Type: &corev1.Service_Spec_Config_Upstream_Loadbalance_{
								Loadbalance: &corev1.Service_Spec_Config_Upstream_Loadbalance{
									Endpoints: []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
										{
											Url: "https://google.com",
										},
										{
											Url: "https://wikipedia.org",
										},
										{
											Url: "https://linux.org",
										},
									},
								},
							},
						},
					},
				},
				Status: &corev1.Service_Status{},
			})
			assert.Nil(t, err)
			assert.Equal(t, 3, len(lb.upstreams))
			u, err := lb.GetUpstream()
			assert.Nil(t, err)
			assert.Equal(t, "google.com:443", u.HostPort)
			u, err = lb.GetUpstream()
			assert.Nil(t, err)
			assert.Equal(t, "wikipedia.org:443", u.HostPort)
			u, err = lb.GetUpstream()
			assert.Nil(t, err)
			assert.Equal(t, "linux.org:443", u.HostPort)
			u, err = lb.GetUpstream()
			assert.Nil(t, err)
			assert.Equal(t, "google.com:443", u.HostPort)
		}
	*/

	{

		vCache, err := vcache.NewCache(ctx)
		assert.Nil(t, err)
		vCache.SetService(&corev1.Service{
			Spec: &corev1.Service_Spec{},
			Status: &corev1.Service_Status{
				ManagedService: &corev1.Service_Status_ManagedService{},
			},
		})
		lb := NewLbManager(fakeC.OcteliumC, vCache, nil)

		u, err := lb.GetUpstream(ctx, &coctovigilv1.AuthenticateAndAuthorizeResponse{
			RequestContext: &corev1.RequestContext{
				Service: vCache.GetService(),
			},
		})
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, "localhost:49999", u.HostPort)
	}

	{
		vCache, err := vcache.NewCache(ctx)
		assert.Nil(t, err)
		vCache.SetService(&corev1.Service{
			Spec: &corev1.Service_Spec{},
			Status: &corev1.Service_Status{
				ManagedService: &corev1.Service_Status_ManagedService{
					Port: 7890,
				},
			},
		})
		lb := NewLbManager(fakeC.OcteliumC, vCache, nil)

		u, err := lb.GetUpstream(ctx, &coctovigilv1.AuthenticateAndAuthorizeResponse{
			RequestContext: &corev1.RequestContext{
				Service: vCache.GetService(),
			},
		})
		assert.Nil(t, err)
		assert.Equal(t, "localhost:7890", u.HostPort)
	}
}

func TestSetUpstreamSession(t *testing.T) {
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

	usr, err := tstuser.NewUserWithType(fakeC.OcteliumC, adminSrv, nil, nil, corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	assert.Nil(t, err)

	svc := &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Service_Spec{
			Mode: corev1.Service_Spec_HTTP,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Loadbalance_{
						Loadbalance: &corev1.Service_Spec_Config_Upstream_Loadbalance{
							Endpoints: []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
								{
									Url:  "https://example.com",
									User: usr.Usr.Metadata.Name,
								},
							},
						},
					},
				},
			},
		},
	}

	svc, err = adminSrv.DoCreateService(ctx, svc, false)
	assert.Nil(t, err)

	vCache, err := vcache.NewCache(ctx)
	assert.Nil(t, err)
	vCache.SetService(svc)
	lb := NewLbManager(fakeC.OcteliumC, vCache, nil)

	err = usr.ConnectWithServeAll()
	assert.Nil(t, err)

	_, err = lb.GetUpstream(ctx, &coctovigilv1.AuthenticateAndAuthorizeResponse{
		RequestContext: &corev1.RequestContext{
			Service: vCache.GetService(),
		},
	})
	assert.NotNil(t, err)
	assert.ErrorIs(t, err, ErrNoUpstream)
	assert.ErrorIs(t, err, ErrSessionNotConnected)

	lb.SetSession(usr.Session)

	upstream, err := lb.GetUpstream(ctx, &coctovigilv1.AuthenticateAndAuthorizeResponse{
		RequestContext: &corev1.RequestContext{
			Service: vCache.GetService(),
		},
	})
	assert.Nil(t, err)

	assert.Equal(t, usr.Session.Metadata.Uid, upstream.SessionRef.Uid)
	assert.True(t, upstream.IsUser)

	lb.DeleteSession(usr.Session)
	_, err = lb.GetUpstream(ctx, &coctovigilv1.AuthenticateAndAuthorizeResponse{
		RequestContext: &corev1.RequestContext{
			Service: vCache.GetService(),
		},
	})
	assert.NotNil(t, err)
	assert.ErrorIs(t, err, ErrNoUpstream)
	assert.ErrorIs(t, err, ErrSessionNotConnected)
}

func TestUpstreamGetPath(t *testing.T) {
	assert.Equal(t, "", (*Upstream)(nil).GetPath())
	assert.Equal(t, "", (&Upstream{}).GetPath())
	assert.Equal(t, "", (&Upstream{Path: "/"}).GetPath())
	assert.Equal(t, "", (&Upstream{Path: "v1"}).GetPath())

	assert.Equal(t, "/api/v1", (&Upstream{Path: "/api/v1"}).GetPath())
	assert.Equal(t, "/api/v1", (&Upstream{Path: "/api/v1/"}).GetPath())
	assert.Equal(t, "/mcp", (&Upstream{Path: "/mcp"}).GetPath())
}

func TestGetUpstreamUsesAuthorizedConfiguration(t *testing.T) {
	config := func(name, target string) *corev1.Service_Spec_Config {
		return &corev1.Service_Spec_Config{
			Name: name,
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{Url: target},
			},
		}
	}
	svc := &corev1.Service{
		Metadata: &metav1.Metadata{Uid: "service"},
		Spec: &corev1.Service_Spec{
			Mode:   corev1.Service_Spec_HTTP,
			Config: config("default", "https://default.example.com/base"),
			DynamicConfig: &corev1.Service_Spec_DynamicConfig{
				Configs: []*corev1.Service_Spec_Config{
					config("blue", "https://blue.example.com:8443/blue"),
					{Name: "inherited", Parent: "default"},
				},
			},
		},
		Status: &corev1.Service_Status{},
	}
	before := pbutils.Clone(svc)
	lb := NewLbManager(nil, nil, nil)
	for _, tt := range []struct {
		name   string
		config *corev1.Service_Spec_Config
		addr   string
		path   string
	}{
		{name: "default", addr: "default.example.com:443", path: "/base"},
		{name: "blue", addr: "blue.example.com:8443", path: "/blue"},
		{name: "inherited", addr: "default.example.com:443", path: "/base"},
		{name: "missing", addr: "default.example.com:443", path: "/base"},
		{name: "blue", config: config("computed", "http://computed.example.com:8080/computed"), addr: "computed.example.com:8080", path: "/computed"},
	} {
		t.Run(tt.name+tt.path, func(t *testing.T) {
			got, err := lb.GetUpstream(t.Context(), &coctovigilv1.AuthenticateAndAuthorizeResponse{
				RequestContext:    &corev1.RequestContext{Service: svc},
				ServiceConfigName: tt.name,
				Config:            tt.config,
			})
			require.Nil(t, err)
			assert.Equal(t, tt.addr, got.HostPort)
			assert.Equal(t, tt.path, got.GetPath())
			assert.False(t, got.IsUser)
			assert.True(t, pbutils.IsEqual(before, svc))
		})
	}
}

func TestUpstreamReconnectUsesNewConnection(t *testing.T) {
	vc, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	svc := &corev1.Service{
		Metadata: &metav1.Metadata{Uid: "service"},
		Spec:     &corev1.Service_Spec{},
	}
	vc.SetService(svc)
	lb := NewLbManager(nil, vc, nil)
	old := newTestSession("session", "user", "service", 8080)
	old.Status.Connection.Ed25519PublicKey = []byte("old-key")
	lb.SetSession(old)
	endpoint := &corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
		Url: "https://virtual.example.com/base", User: "user",
	}
	initial, err := lb.doGetUpstream(endpoint, svc)
	require.Nil(t, err)
	assert.Equal(t, "192.0.2.1:8080", initial.HostPort)
	assert.Equal(t, []byte("old-key"), initial.Ed25519PublicKey)

	updated := pbutils.Clone(old).(*corev1.Session)
	updated.Status.Connection.Addresses = []*metav1.DualStackNetwork{{V4: "192.0.2.2/32"}}
	updated.Status.Connection.Upstreams[0].Port = 9090
	updated.Status.Connection.Ed25519PublicKey = []byte("new-key")
	require.Nil(t, lb.OnUpdate(t.Context(), updated, old))
	current, err := lb.doGetUpstream(endpoint, svc)
	require.Nil(t, err)
	assert.Equal(t, "192.0.2.2:9090", current.HostPort)
	assert.Equal(t, []byte("new-key"), current.Ed25519PublicKey)
	assert.Equal(t, "session", current.SessionRef.Uid)
	assert.Equal(t, "virtual.example.com", current.SNIHost)
	assert.Equal(t, "/base", current.GetPath())
	assert.Len(t, lb.cache.sMap["user"], 1)
	assert.Equal(t, "192.0.2.1:8080", initial.HostPort)
	assert.Equal(t, []byte("old-key"), initial.Ed25519PublicKey)

	require.Nil(t, lb.onDelete(t.Context(), updated))
	got, err := lb.doGetUpstream(endpoint, svc)
	assert.Nil(t, got)
	assert.ErrorIs(t, err, ErrNoUpstream)
}

func TestGetUpstreamByConfig(t *testing.T) {
	vc, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	svc := &corev1.Service{
		Metadata: &metav1.Metadata{Uid: "service"},
		Spec: &corev1.Service_Spec{
			Mode: corev1.Service_Spec_HTTP,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "https://default.example.com"},
				},
			},
		},
		Status: &corev1.Service_Status{},
	}
	vc.SetService(svc)
	lb := NewLbManager(nil, vc, nil)

	userCfg := &corev1.Service_Spec_Config{
		Upstream: &corev1.Service_Spec_Config_Upstream{
			Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "http://localhost:8080"},
			User: "user",
		},
	}

	{
		got, err := lb.GetUpstreamByConfig(t.Context(), &GetUpstreamRequest{
			Service: svc,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "https://named.example.com:8443/base"},
				},
			},
		})
		require.Nil(t, err)
		assert.Equal(t, "named.example.com:8443", got.HostPort)
		assert.Equal(t, "/base", got.GetPath())
	}

	{
		got, err := lb.GetUpstreamByConfig(t.Context(), &GetUpstreamRequest{
			Service: svc,
			Config:  svc.Spec.Config,
		})
		require.Nil(t, err)
		assert.Equal(t, "default.example.com:443", got.HostPort)
	}

	{
		_, err := lb.GetUpstreamByConfig(t.Context(), &GetUpstreamRequest{
			Service: svc,
			Config:  &corev1.Service_Spec_Config{},
		})
		assert.ErrorIs(t, err, ErrNoUpstream)

		_, err = lb.GetUpstreamByConfig(t.Context(), nil)
		assert.ErrorIs(t, err, ErrNoUpstream)

		_, err = lb.GetUpstreamByConfig(t.Context(), &GetUpstreamRequest{})
		assert.ErrorIs(t, err, ErrNoUpstream)
	}

	{
		assert.True(t, lb.IsAvailable(&GetUpstreamRequest{Service: svc, Config: svc.Spec.Config}))
		assert.False(t, lb.IsAvailable(&GetUpstreamRequest{Service: svc, Config: &corev1.Service_Spec_Config{}}))
		assert.False(t, lb.IsAvailable(&GetUpstreamRequest{Service: svc}))
		assert.False(t, lb.IsAvailable(nil))
		assert.False(t, lb.IsAvailable(&GetUpstreamRequest{Service: svc, Config: userCfg}))

		_, err := lb.GetUpstreamByConfig(t.Context(), &GetUpstreamRequest{Service: svc, Config: userCfg})
		assert.ErrorIs(t, err, ErrNoUpstream)

		sess := newTestSession("session", "user", "service", 8080)
		lb.SetSession(sess)
		assert.True(t, lb.IsAvailable(&GetUpstreamRequest{Service: svc, Config: userCfg}))

		got, err := lb.GetUpstreamByConfig(t.Context(), &GetUpstreamRequest{Service: svc, Config: userCfg})
		require.Nil(t, err)
		assert.True(t, got.IsUser)
		assert.Equal(t, "192.0.2.1:8080", got.HostPort)

		lb.DeleteSession(sess)
		assert.False(t, lb.IsAvailable(&GetUpstreamRequest{Service: svc, Config: userCfg}))
	}

	{
		mixedCfg := &corev1.Service_Spec_Config{
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Loadbalance_{
					Loadbalance: &corev1.Service_Spec_Config_Upstream_Loadbalance{
						Endpoints: []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
							{Url: "http://localhost:8080", User: "user"},
							{Url: "https://backup.example.com"},
						},
					},
				},
			},
		}
		assert.True(t, lb.IsAvailable(&GetUpstreamRequest{Service: svc, Config: mixedCfg}))
	}

	{
		managed := pbutils.Clone(svc).(*corev1.Service)
		managed.Status.ManagedService = &corev1.Service_Status_ManagedService{Port: 9000}
		assert.True(t, lb.IsAvailable(&GetUpstreamRequest{Service: managed, Config: &corev1.Service_Spec_Config{}}))
	}
}

type tstEndpointFilter struct {
	unhealthy map[string][]string
}

func (f *tstEndpointFilter) IsHealthy(configName string,
	endpoint *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint) bool {
	for _, u := range f.unhealthy[configName] {
		if u == endpoint.Url {
			return false
		}
	}

	return true
}

func TestGetUpstreamByConfigHealth(t *testing.T) {
	vc, err := vcache.NewCache(t.Context())
	require.Nil(t, err)

	cfg := &corev1.Service_Spec_Config{
		Upstream: &corev1.Service_Spec_Config_Upstream{
			Type: &corev1.Service_Spec_Config_Upstream_Loadbalance_{
				Loadbalance: &corev1.Service_Spec_Config_Upstream_Loadbalance{
					Endpoints: []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
						{Url: "https://a.example.com"},
						{Url: "https://b.example.com"},
						{Url: "https://c.example.com"},
					},
				},
			},
		},
	}
	svc := &corev1.Service{
		Metadata: &metav1.Metadata{Uid: "service"},
		Spec: &corev1.Service_Spec{
			Mode:   corev1.Service_Spec_HTTP,
			Config: cfg,
		},
		Status: &corev1.Service_Status{},
	}
	vc.SetService(svc)
	lb := NewLbManager(nil, vc, nil)

	getHosts := func(cfgName string) map[string]bool {
		ret := make(map[string]bool)
		for range 200 {
			got, err := lb.GetUpstreamByConfig(t.Context(), &GetUpstreamRequest{
				Service:    svc,
				Config:     cfg,
				ConfigName: cfgName,
			})
			require.Nil(t, err)
			ret[got.Host] = true
		}
		return ret
	}

	all := map[string]bool{"a.example.com": true, "b.example.com": true, "c.example.com": true}

	assert.Equal(t, all, getHosts("default"))

	filter := &tstEndpointFilter{unhealthy: map[string][]string{
		"default": {"https://a.example.com", "https://c.example.com"},
	}}
	lb.SetEndpointFilter(filter)

	assert.Equal(t, map[string]bool{"b.example.com": true}, getHosts("default"))
	assert.Equal(t, all, getHosts("other"))
	assert.Equal(t, all, getHosts(""))
	assert.True(t, lb.IsAvailable(&GetUpstreamRequest{Service: svc, Config: cfg, ConfigName: "default"}))

	filter.unhealthy["default"] = []string{"https://b.example.com"}
	assert.Equal(t, map[string]bool{"a.example.com": true, "c.example.com": true}, getHosts("default"))

	filter.unhealthy["default"] = []string{"https://a.example.com", "https://b.example.com", "https://c.example.com"}

	_, err = lb.GetUpstreamByConfig(t.Context(), &GetUpstreamRequest{
		Service:    svc,
		Config:     cfg,
		ConfigName: "default",
	})
	assert.ErrorIs(t, err, ErrNoHealthyUpstream)
	assert.NotErrorIs(t, err, ErrNoUpstream)
	assert.False(t, lb.IsAvailable(&GetUpstreamRequest{Service: svc, Config: cfg, ConfigName: "default"}))
	assert.True(t, lb.IsAvailable(&GetUpstreamRequest{Service: svc, Config: cfg}))
	assert.Equal(t, all, getHosts(""))

	_, err = lb.GetUpstreamByConfig(t.Context(), &GetUpstreamRequest{
		Service:    svc,
		Config:     &corev1.Service_Spec_Config{},
		ConfigName: "default",
	})
	assert.ErrorIs(t, err, ErrNoUpstream)

	{
		mixedCfg := &corev1.Service_Spec_Config{
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Loadbalance_{
					Loadbalance: &corev1.Service_Spec_Config_Upstream_Loadbalance{
						Endpoints: []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
							{Url: "https://a.example.com"},
							{Url: "http://localhost:8080", User: "user"},
						},
					},
				},
			},
		}
		filter.unhealthy["mixed"] = []string{"https://a.example.com"}

		req := &GetUpstreamRequest{Service: svc, Config: mixedCfg, ConfigName: "mixed"}
		assert.False(t, lb.IsAvailable(req))

		_, err := lb.GetUpstreamByConfig(t.Context(), req)
		assert.ErrorIs(t, err, ErrNoUpstream)

		sess := newTestSession("session", "user", "service", 8080)
		lb.SetSession(sess)
		assert.True(t, lb.IsAvailable(req))

		for range 50 {
			got, err := lb.GetUpstreamByConfig(t.Context(), req)
			require.Nil(t, err)
			assert.True(t, got.IsUser)
		}
	}
}

func TestNewURLUpstream(t *testing.T) {
	got, err := NewURLUpstream(&corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
		Url: "https://example.com:8443/base",
	})
	require.Nil(t, err)
	assert.Equal(t, "example.com:8443", got.HostPort)
	assert.Equal(t, "example.com", got.Host)
	assert.Equal(t, 8443, got.Port)
	assert.Equal(t, "example.com", got.SNIHost)
	assert.Equal(t, "https", got.URL.Scheme)
	assert.Equal(t, "/base", got.GetPath())
	assert.False(t, got.IsUser)

	got, err = NewURLUpstream(&corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
		Url: "http://192.0.2.10",
	})
	require.Nil(t, err)
	assert.Equal(t, "192.0.2.10:80", got.HostPort)
	assert.Empty(t, got.SNIHost)

	_, err = NewURLUpstream(&corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
		Url:  "http://localhost:8080",
		User: "user",
	})
	assert.NotNil(t, err)
}
