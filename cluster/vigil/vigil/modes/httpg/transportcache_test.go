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
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/k8sutils"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tstRoundTripper struct {
	id     int
	closed atomic.Int32
}

func TestTransportModeSelection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    corev1.Service_Spec_Mode
		url     string
		http2   bool
		upgrade bool
		want    transportMode
	}{
		{"HTTP1", corev1.Service_Spec_HTTP, "http://upstream", false, false, transportModeHTTP1},
		{"HTTP2TLS", corev1.Service_Spec_HTTP, "https://upstream", true, false, transportModeHTTP2TLS},
		{"H2C", corev1.Service_Spec_HTTP, "h2c://upstream", false, false, transportModeH2},
		{"GRPC", corev1.Service_Spec_GRPC, "https://upstream", false, false, transportModeH2},
		{"Upgrade", corev1.Service_Spec_HTTP, "https://upstream", true, true, transportModeHTTP1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{Type: &corev1.Service_Spec_Config_Upstream_Url{Url: tc.url}},
				Type:     &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{IsUpstreamHTTP2: tc.http2}},
			}
			svc := &corev1.Service{Spec: &corev1.Service_Spec{Mode: tc.mode, Config: cfg}}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.upgrade {
				req.Header.Set("Connection", "keep-alive, Upgrade")
			}
			assert.Equal(t, tc.want, getTransportMode(req, svc, cfg))
		})
	}
}

func TestTransportKeyUsesRoutingAndSecretGeneration(t *testing.T) {
	vc, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	svc := &corev1.Service{Metadata: &metav1.Metadata{Uid: "service"}, Spec: &corev1.Service_Spec{}}
	vc.SetService(svc)
	sm, err := secretman.New(t.Context(), nil, vc)
	require.Nil(t, err)
	r := &roundTripper{
		secretMan: sm, transports: newTransportCache(),
		upstream: &loadbalancer.Upstream{HostPort: "192.0.2.1:443", URL: &url.URL{Scheme: "https", Host: "virtual.example.com"}},
	}
	base, err := r.getTransportKey(svc, nil, transportModeHTTP1, true)
	require.Nil(t, err)
	for _, tc := range []struct {
		name   string
		change func()
	}{
		{"Session", func() { r.upstream.SessionRef = &metav1.ObjectReference{Uid: "session"} }},
		{"ClientServed", func() { r.upstream.IsUser = true }},
		{"Address", func() { r.upstream.HostPort = "192.0.2.2:443" }},
		{"VirtualHost", func() { r.upstream.URL.Host = "other.example.com" }},
		{"Service", func() { svc.Metadata.Uid = "other-service" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.change()
			got, err := r.getTransportKey(svc, nil, transportModeHTTP1, true)
			require.Nil(t, err)
			assert.NotEqual(t, base, got)
			base = got
		})
	}
	require.Nil(t, sm.ApplyService(t.Context()))
	rotated, err := r.getTransportKey(svc, nil, transportModeHTTP1, true)
	require.Nil(t, err)
	assert.NotEqual(t, base, rotated)
	for _, mode := range []transportMode{transportModeHTTP2TLS, transportModeH2} {
		got, err := r.getTransportKey(svc, nil, mode, true)
		require.Nil(t, err)
		assert.NotEqual(t, rotated, got)
	}
	plain, err := r.getTransportKey(svc, nil, transportModeHTTP1, false)
	require.Nil(t, err)
	assert.NotEqual(t, rotated, plain)
	configured, err := r.getTransportKey(svc, &corev1.Service_Spec_Config{Name: "dynamic"}, transportModeHTTP1, true)
	require.Nil(t, err)
	assert.NotEqual(t, rotated, configured)
}

func TestUpstreamTransportsCloneTLSConfig(t *testing.T) {
	cfg := &tls.Config{ServerName: "original.example.com"}
	http1 := newUpstreamTransportHTTP1(cfg)
	http2 := newUpstreamTransportH2(cfg, true)
	cleartext := newUpstreamTransportH2(nil, false)
	cfg.ServerName = "changed.example.com"
	assert.Equal(t, "original.example.com", http1.TLSClientConfig.ServerName)
	assert.Equal(t, "original.example.com", http2.TLSClientConfig.ServerName)
	assert.False(t, http2.AllowHTTP)
	assert.True(t, cleartext.AllowHTTP)
	assert.Positive(t, http1.MaxIdleConnsPerHost)
	assert.Positive(t, http1.TLSHandshakeTimeout)
}

func (t *tstRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, errors.Errorf("tstRoundTripper does not perform requests")
}

func (t *tstRoundTripper) doCloseIdle() {
	t.closed.Add(1)
}

func (t *tstRoundTripper) closedCount() int {
	return int(t.closed.Load())
}

type tstTransportBuilder struct {
	mu           sync.Mutex
	calls        int
	built        []*tstRoundTripper
	err          error
	delay        time.Duration
	nilCloseIdle bool
}

func (b *tstTransportBuilder) build() (http.RoundTripper, func(), error) {
	b.mu.Lock()
	b.calls++
	id := b.calls
	err := b.err
	delay := b.delay
	nilCloseIdle := b.nilCloseIdle
	b.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}

	if err != nil {
		return nil, nil, err
	}

	ret := &tstRoundTripper{id: id}

	b.mu.Lock()
	b.built = append(b.built, ret)
	b.mu.Unlock()

	if nilCloseIdle {
		return ret, nil, nil
	}

	return ret, ret.doCloseIdle, nil
}

func (b *tstTransportBuilder) callCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls
}

func (b *tstTransportBuilder) allBuilt() []*tstRoundTripper {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]*tstRoundTripper(nil), b.built...)
}

func (b *tstTransportBuilder) setErr(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.err = err
}

func (b *tstTransportBuilder) totalClosed() int {
	var ret int
	for _, rt := range b.allBuilt() {
		ret += rt.closedCount()
	}
	return ret
}

func (c *transportCache) tstGetEntry(key string) (*transportEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.m[key]
	return entry, ok
}

func (c *transportCache) tstSetLastUsed(key string, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.m[key]; ok {
		entry.lastUsed = at
	}
}

func TestTransportCacheReusesEntry(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}

	rt1, err := c.getOrCreate("k1", b.build)
	assert.Nil(t, err, "%+v", err)
	assert.NotNil(t, rt1)

	for i := 0; i < 10; i++ {
		rt, err := c.getOrCreate("k1", b.build)
		assert.Nil(t, err, "%+v", err)
		assert.Same(t, rt1, rt)
	}

	assert.Equal(t, 1, b.callCount())
	assert.Equal(t, 1, c.Len())
	assert.Equal(t, 0, b.totalClosed())
}

func TestTransportCacheDistinctKeys(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}

	rt1, err := c.getOrCreate("k1", b.build)
	assert.Nil(t, err, "%+v", err)

	rt2, err := c.getOrCreate("k2", b.build)
	assert.Nil(t, err, "%+v", err)

	assert.NotSame(t, rt1, rt2)
	assert.Equal(t, 2, b.callCount())
	assert.Equal(t, 2, c.Len())
}

func TestTransportCacheUpdatesLastUsedOnHit(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}

	_, err := c.getOrCreate("k1", b.build)
	assert.Nil(t, err, "%+v", err)

	past := time.Now().Add(-1 * time.Hour)
	c.tstSetLastUsed("k1", past)

	_, err = c.getOrCreate("k1", b.build)
	assert.Nil(t, err, "%+v", err)

	entry, ok := c.tstGetEntry("k1")
	assert.True(t, ok)
	assert.True(t, entry.lastUsed.After(past))
}

func TestTransportCacheBuildError(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{
		err: errors.Errorf("could not resolve the upstream TLS material"),
	}

	rt, err := c.getOrCreate("k1", b.build)
	assert.NotNil(t, err)
	assert.Nil(t, rt)
	assert.Equal(t, 0, c.Len())

	b.setErr(nil)

	rt, err = c.getOrCreate("k1", b.build)
	assert.Nil(t, err, "%+v", err)
	assert.NotNil(t, rt)
	assert.Equal(t, 1, c.Len())
	assert.Equal(t, 2, b.callCount())
}

func TestTransportCacheConcurrentSameKey(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{
		delay: 50 * time.Millisecond,
	}

	const n = 32

	results := make([]http.RoundTripper, n)
	errs := make([]error, n)

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = c.getOrCreate("k1", b.build)
		}(i)
	}
	wg.Wait()

	for i := 0; i < n; i++ {
		assert.Nil(t, errs[i], "%+v", errs[i])
		assert.NotNil(t, results[i])
		assert.Same(t, results[0], results[i])
	}

	assert.Equal(t, 1, c.Len())
	assert.Equal(t, b.callCount()-1, b.totalClosed())
}

func TestTransportCacheConcurrentDistinctKeys(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}

	const n = 16

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := c.getOrCreate(fmt.Sprintf("k-%d", i), b.build)
			assert.Nil(t, err, "%+v", err)
		}(i)
	}
	wg.Wait()

	assert.Equal(t, n, c.Len())
	assert.Equal(t, n, b.callCount())
	assert.Equal(t, 0, b.totalClosed())
}

func TestTransportCacheEvictsLeastRecentlyUsed(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}

	for i := 0; i < transportCacheMaxEntries; i++ {
		_, err := c.getOrCreate(fmt.Sprintf("k-%d", i), b.build)
		assert.Nil(t, err, "%+v", err)
	}

	assert.Equal(t, transportCacheMaxEntries, c.Len())

	victim, ok := c.tstGetEntry("k-7")
	assert.True(t, ok)
	c.tstSetLastUsed("k-7", time.Now().Add(-1*time.Hour))

	_, err := c.getOrCreate("k-new", b.build)
	assert.Nil(t, err, "%+v", err)

	assert.Equal(t, transportCacheMaxEntries, c.Len())

	_, ok = c.tstGetEntry("k-7")
	assert.False(t, ok)

	_, ok = c.tstGetEntry("k-new")
	assert.True(t, ok)

	assert.Eventually(t, func() bool {
		return victim.rt.(*tstRoundTripper).closedCount() == 1
	}, 5*time.Second, 10*time.Millisecond)
}

func TestTransportCacheSweepRemovesUnused(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}

	_, err := c.getOrCreate("k-stale", b.build)
	assert.Nil(t, err, "%+v", err)

	_, err = c.getOrCreate("k-fresh", b.build)
	assert.Nil(t, err, "%+v", err)

	stale, ok := c.tstGetEntry("k-stale")
	assert.True(t, ok)

	c.tstSetLastUsed("k-stale", time.Now().Add(-2*transportUnusedTTL))

	c.sweep()

	assert.Equal(t, 1, c.Len())

	_, ok = c.tstGetEntry("k-stale")
	assert.False(t, ok)

	_, ok = c.tstGetEntry("k-fresh")
	assert.True(t, ok)

	assert.Equal(t, 1, stale.rt.(*tstRoundTripper).closedCount())
}

func TestTransportCacheSweepKeepsFresh(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}

	for i := 0; i < 5; i++ {
		_, err := c.getOrCreate(fmt.Sprintf("k-%d", i), b.build)
		assert.Nil(t, err, "%+v", err)
	}

	c.sweep()

	assert.Equal(t, 5, c.Len())
	assert.Equal(t, 0, b.totalClosed())
}

func TestTransportCacheSweepRebuildsAfterRemoval(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}

	rt1, err := c.getOrCreate("k1", b.build)
	assert.Nil(t, err, "%+v", err)

	c.tstSetLastUsed("k1", time.Now().Add(-2*transportUnusedTTL))
	c.sweep()

	rt2, err := c.getOrCreate("k1", b.build)
	assert.Nil(t, err, "%+v", err)

	assert.NotSame(t, rt1, rt2)
	assert.Equal(t, 2, b.callCount())
	assert.Equal(t, 1, c.Len())
}

func TestTransportCacheCloseAll(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}

	for i := 0; i < 5; i++ {
		_, err := c.getOrCreate(fmt.Sprintf("k-%d", i), b.build)
		assert.Nil(t, err, "%+v", err)
	}
	assert.Equal(t, 5, c.Len())

	c.closeAll()

	assert.Equal(t, 0, c.Len())
	for _, rt := range b.allBuilt() {
		assert.Equal(t, 1, rt.closedCount())
	}

	assert.NotPanics(t, func() {
		c.closeAll()
	})
	assert.Equal(t, 0, c.Len())
}

func TestTransportCacheSweepLoopClosesOnShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	c := newTransportCache()
	b := &tstTransportBuilder{}

	c.startSweepLoop(ctx)

	_, err := c.getOrCreate("k1", b.build)
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, 1, c.Len())

	cancel()

	assert.Eventually(t, func() bool {
		return c.Len() == 0
	}, 5*time.Second, 10*time.Millisecond)

	for _, rt := range b.allBuilt() {
		assert.Equal(t, 1, rt.closedCount())
	}
}

func TestTransportCacheNilCloseIdle(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{
		nilCloseIdle: true,
	}

	_, err := c.getOrCreate("k1", b.build)
	assert.Nil(t, err, "%+v", err)

	c.tstSetLastUsed("k1", time.Now().Add(-2*transportUnusedTTL))

	assert.NotPanics(t, func() {
		c.sweep()
	})
	assert.Equal(t, 0, c.Len())

	_, err = c.getOrCreate("k2", b.build)
	assert.Nil(t, err, "%+v", err)

	assert.NotPanics(t, func() {
		c.closeAll()
	})
	assert.Equal(t, 0, c.Len())
}

func TestTransportCacheRace(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}

	var wg sync.WaitGroup

	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_, err := c.getOrCreate(fmt.Sprintf("k-%d", j%8), b.build)
				assert.Nil(t, err, "%+v", err)
				c.Len()
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 100; j++ {
			c.sweep()
			time.Sleep(time.Millisecond)
		}
	}()

	wg.Wait()

	c.closeAll()
	assert.Equal(t, 0, c.Len())
}

func TestConfigHasherNil(t *testing.T) {
	h := &configHasher{}

	ret, err := h.get(nil)
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, "no-cfg", ret)
}

func TestConfigHasherDistinctContent(t *testing.T) {
	h := &configHasher{}

	h1, err := h.get(&corev1.Service_Spec_Config{Name: "cfg-1"})
	assert.Nil(t, err, "%+v", err)

	h2, err := h.get(&corev1.Service_Spec_Config{Name: "cfg-2"})
	assert.Nil(t, err, "%+v", err)

	assert.NotEqual(t, h1, h2)
	assert.NotEqual(t, "no-cfg", h1)
}

func TestConfigHasherEqualContentDistinctPointers(t *testing.T) {
	h := &configHasher{}

	h1, err := h.get(&corev1.Service_Spec_Config{Name: "cfg"})
	assert.Nil(t, err, "%+v", err)

	h2, err := h.get(&corev1.Service_Spec_Config{Name: "cfg"})
	assert.Nil(t, err, "%+v", err)

	assert.Equal(t, h1, h2)
}

func TestConfigHasherIsStableAcrossCalls(t *testing.T) {
	h := &configHasher{}

	newCfg := func() *corev1.Service_Spec_Config {

		return &corev1.Service_Spec_Config{
			Name: "cfg",
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{
					Url: "https://example.com",
				},
			},
		}
	}

	first, err := h.get(newCfg())
	assert.Nil(t, err, "%+v", err)

	for i := 0; i < 50; i++ {
		ret, err := h.get(newCfg())
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, first, ret)
	}
}

func TestConfigHasherMemoizesByPointer(t *testing.T) {
	h := &configHasher{}

	cfg := &corev1.Service_Spec_Config{Name: "cfg-1"}

	h1, err := h.get(cfg)
	assert.Nil(t, err, "%+v", err)

	cfg.Name = "cfg-2"

	h2, err := h.get(cfg)
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, h1, h2)

	h3, err := h.get(&corev1.Service_Spec_Config{Name: "cfg-2"})
	assert.Nil(t, err, "%+v", err)
	assert.NotEqual(t, h1, h3)
}

func TestConfigHasherAlternatingPointers(t *testing.T) {
	h := &configHasher{}

	cfg1 := &corev1.Service_Spec_Config{Name: "cfg-1"}
	cfg2 := &corev1.Service_Spec_Config{Name: "cfg-2"}

	first1, err := h.get(cfg1)
	assert.Nil(t, err, "%+v", err)
	first2, err := h.get(cfg2)
	assert.Nil(t, err, "%+v", err)

	for i := 0; i < 20; i++ {
		ret1, err := h.get(cfg1)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, first1, ret1)

		ret2, err := h.get(cfg2)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, first2, ret2)
	}

	assert.NotEqual(t, first1, first2)
}

func TestConfigHasherAlternatingPointersMemoized(t *testing.T) {
	h := &configHasher{}

	cfg1 := &corev1.Service_Spec_Config{Name: "cfg-1"}
	cfg2 := &corev1.Service_Spec_Config{Name: "cfg-2"}

	first1, err := h.get(cfg1)
	assert.Nil(t, err, "%+v", err)
	first2, err := h.get(cfg2)
	assert.Nil(t, err, "%+v", err)

	cfg1.Name = "cfg-1-changed"
	cfg2.Name = "cfg-2-changed"

	for range 10 {
		ret1, err := h.get(cfg1)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, first1, ret1)
		assert.Same(t, cfg1, h.last)

		ret2, err := h.get(cfg2)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, first2, ret2)
		assert.Same(t, cfg2, h.last)
	}
}

func TestConfigHasherBounded(t *testing.T) {
	h := &configHasher{}

	first := &corev1.Service_Spec_Config{Name: "first"}
	firstHash, err := h.get(first)
	assert.Nil(t, err, "%+v", err)

	for i := range 3 * maxConfigHasherEntries {
		_, err := h.get(&corev1.Service_Spec_Config{Name: fmt.Sprintf("cfg-%d", i)})
		assert.Nil(t, err, "%+v", err)
		assert.LessOrEqual(t, len(h.hashes), maxConfigHasherEntries)
	}

	first.Name = "changed"
	ret, err := h.get(first)
	assert.Nil(t, err, "%+v", err)
	assert.NotEqual(t, firstHash, ret)
}

func TestConfigHasherRace(t *testing.T) {
	h := &configHasher{}

	cfgs := []*corev1.Service_Spec_Config{
		{Name: "cfg-1"},
		{Name: "cfg-2"},
		{Name: "cfg-3"},
		{Name: "cfg-4"},
	}

	expected := make([]string, len(cfgs))
	for i, cfg := range cfgs {
		ret, err := h.get(cfg)
		assert.Nil(t, err, "%+v", err)
		expected[i] = ret
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				idx := j % len(cfgs)
				ret, err := h.get(cfgs[idx])
				assert.Nil(t, err, "%+v", err)
				assert.Equal(t, expected[idx], ret)
			}
		}()
	}
	wg.Wait()
}

func TestTransportCacheKeyDrivenInvalidation(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}

	keyGen1 := fmt.Sprintf("svc=%s;secretManGen=1", utilrand.GetRandomStringCanonical(8))
	keyGen2 := strings.Replace(keyGen1, "secretManGen=1", "secretManGen=2", 1)

	rt1, err := c.getOrCreate(keyGen1, b.build)
	assert.Nil(t, err, "%+v", err)

	rt2, err := c.getOrCreate(keyGen2, b.build)
	assert.Nil(t, err, "%+v", err)

	assert.NotSame(t, rt1, rt2)
	assert.Equal(t, 2, c.Len())

	c.tstSetLastUsed(keyGen1, time.Now().Add(-2*transportUnusedTTL))
	c.sweep()

	assert.Equal(t, 1, c.Len())
	_, ok := c.tstGetEntry(keyGen2)
	assert.True(t, ok)
}

func TestKubeconfigTransportRejectsInvalidRotation(t *testing.T) {
	ctx := t.Context()
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { tst.Destroy() })
	var calls atomic.Int64
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Write([]byte("ok"))
	}))
	defer backend.Close()
	kube := &k8sutils.KubeConfig{
		APIVersion: "v1", Kind: "Config", CurrentContext: "selected",
		Clusters: []k8sutils.KubeConfigCluster{{Name: "cluster", Cluster: k8sutils.KubeConfigClusterConfig{
			Server: backend.URL, CertificateAuthorityData: base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: backend.Certificate().Raw,
			})),
		}}},
		Users:    []k8sutils.KubeConfigUser{{Name: "user"}},
		Contexts: []k8sutils.KubeConfigContext{{Name: "selected", Context: k8sutils.KubeConfigContextConfig{Cluster: "cluster", User: "user"}}},
	}
	original, err := kube.MarshalToYAML()
	require.Nil(t, err)
	secret, err := tst.C.OcteliumC.CoreC().CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{Name: utilrand.GetRandomStringCanonical(8)},
		Data:     &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: string(original)}},
	})
	require.Nil(t, err)
	cfg := &corev1.Service_Spec_Config{
		Upstream: &corev1.Service_Spec_Config_Upstream{Type: &corev1.Service_Spec_Config_Upstream_Url{Url: backend.URL}},
		Type: &corev1.Service_Spec_Config_Kubernetes_{Kubernetes: &corev1.Service_Spec_Config_Kubernetes{
			Type: &corev1.Service_Spec_Config_Kubernetes_Kubeconfig_{Kubeconfig: &corev1.Service_Spec_Config_Kubernetes_Kubeconfig{
				Type:    &corev1.Service_Spec_Config_Kubernetes_Kubeconfig_FromSecret{FromSecret: secret.Metadata.Name},
				Context: "selected",
			}},
		}},
	}
	svc := &corev1.Service{Metadata: &metav1.Metadata{Uid: "service"}, Spec: &corev1.Service_Spec{Mode: corev1.Service_Spec_KUBERNETES, Config: cfg}}
	vc, err := vcache.NewCache(ctx)
	require.Nil(t, err)
	vc.SetService(svc)
	sm, err := secretman.New(ctx, tst.C.OcteliumC, vc)
	require.Nil(t, err)
	upstreamURL, err := url.Parse(backend.URL)
	require.Nil(t, err)
	r := &roundTripper{
		upstream:  &loadbalancer.Upstream{URL: upstreamURL, HostPort: upstreamURL.Host},
		secretMan: sm, transports: newTransportCache(),
	}
	defer r.transports.closeAll()
	request := func() (*http.Response, error) {
		req := httptest.NewRequest(http.MethodGet, backend.URL, nil)
		req = req.WithContext(context.WithValue(ctx, middlewares.CtxRequestContext, &middlewares.RequestContext{
			Service: svc, ServiceConfig: cfg,
		}))
		return r.RoundTrip(req)
	}
	expectSuccess := func(t *testing.T) {
		t.Helper()
		response, err := request()
		require.Nil(t, err)
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, response.StatusCode)
		assert.Equal(t, "ok", string(body))
		assert.NotEmpty(t, response.TLS.VerifiedChains)
	}
	rotate := func(t *testing.T, data []byte) {
		t.Helper()
		next := pbutils.Clone(secret).(*corev1.Secret)
		next.Data = &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: string(data)}}
		secret, err = tst.C.OcteliumC.CoreC().UpdateSecret(ctx, next)
		require.Nil(t, err)
		sm.Set(secret)
	}
	expectSuccess(t)
	assert.Equal(t, int64(1), calls.Load())
	for _, tc := range []struct {
		kind   string
		change func(*k8sutils.KubeConfig)
	}{
		{kind: "context", change: func(k *k8sutils.KubeConfig) { k.Contexts = nil }},
		{kind: "cluster", change: func(k *k8sutils.KubeConfig) { k.Clusters = nil }},
		{kind: "user", change: func(k *k8sutils.KubeConfig) { k.Users = nil }},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			next, err := k8sutils.UnmarshalKubeConfigFromYAML(original)
			require.Nil(t, err)
			tc.change(next)
			data, err := next.MarshalToYAML()
			require.Nil(t, err)
			rotate(t, data)
			previous := calls.Load()
			var response *http.Response
			require.NotPanics(t, func() { response, err = request() })
			require.ErrorContains(t, err, "Kubeconfig "+tc.kind)
			assert.Nil(t, response)
			assert.Equal(t, previous, calls.Load())
			rotate(t, original)
			expectSuccess(t)
			assert.Equal(t, previous+1, calls.Load())
		})
	}
}

func TestTransportCacheConcurrentBuildClosesLoser(t *testing.T) {
	c := newTransportCache()
	started := make(chan struct{})
	release := make(chan struct{})
	loser := &tstRoundTripper{id: 1}
	winner := &tstRoundTripper{id: 2}
	type result struct {
		rt  http.RoundTripper
		err error
	}
	completed := make(chan result, 1)
	go func() {
		rt, err := c.getOrCreate("shared", func() (http.RoundTripper, func(), error) {
			close(started)
			<-release
			return loser, loser.doCloseIdle, nil
		})
		completed <- result{rt: rt, err: err}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("Timed out waiting for the first transport builder")
	}
	rt, err := c.getOrCreate("shared", func() (http.RoundTripper, func(), error) {
		return winner, winner.doCloseIdle, nil
	})
	require.Nil(t, err)
	assert.Same(t, winner, rt)
	close(release)
	select {
	case res := <-completed:
		require.Nil(t, res.err)
		assert.Same(t, winner, res.rt)
	case <-time.After(5 * time.Second):
		t.Fatal("Timed out waiting for the losing transport builder")
	}
	assert.Equal(t, 1, c.Len())
	assert.Equal(t, 1, loser.closedCount())
	assert.Zero(t, winner.closedCount())
	c.closeAll()
	assert.Equal(t, 1, loser.closedCount())
	assert.Equal(t, 1, winner.closedCount())
}

func TestTransportCacheConcurrentCapacity(t *testing.T) {
	c := newTransportCache()
	b := &tstTransportBuilder{}
	for i := range transportCacheMaxEntries {
		_, err := c.getOrCreate(fmt.Sprintf("initial-%d", i), b.build)
		require.Nil(t, err)
	}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			rt, err := c.getOrCreate(fmt.Sprintf("new-%d", i), b.build)
			assert.Nil(t, err)
			assert.NotNil(t, rt)
			assert.LessOrEqual(t, c.Len(), transportCacheMaxEntries)
		})
	}
	wg.Wait()
	assert.Equal(t, transportCacheMaxEntries, c.Len())
	assert.Equal(t, transportCacheMaxEntries+32, b.callCount())
	c.closeAll()
	assert.Zero(t, c.Len())
	assert.Eventually(t, func() bool {
		return b.totalClosed() == b.callCount()
	}, 5*time.Second, time.Millisecond)
	for _, rt := range b.allBuilt() {
		assert.Equal(t, 1, rt.closedCount())
	}
}
