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
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/e2e/harness"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8scorev1 "k8s.io/api/core/v1"
)

type preAuthBodyCtx struct {
	h           *harness.H
	svc         *corev1.Service
	accessToken string
	clients     map[string]*http.Client

	reqs     atomic.Int64
	lastSize atomic.Int64
}

func newPreAuthBodyCtx(t *testing.T, h *harness.H, mode corev1.Service_Spec_Mode) *preAuthBodyCtx {
	t.Helper()

	ret := &preAuthBodyCtx{h: h, clients: make(map[string]*http.Client)}

	upstream := h.StartHTTPUpstream(t, nil)
	upstream.SetServeFn(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		ret.reqs.Add(1)
		ret.lastSize.Store(n)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	})

	svc := &corev1.Service{
		Metadata: &metav1.Metadata{Name: fmt.Sprintf("%s.default", h.Name())},
		Spec: &corev1.Service_Spec{
			Mode:     mode,
			IsPublic: true,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: fmt.Sprintf("http://localhost:%d", upstream.Port),
					},
					User: "root",
				},
			},
		},
	}

	match := `ctx.request.http.bodyMap.model == "denied"`
	if mode == corev1.Service_Spec_LLM {
		match = `ctx.request.llm.model == "denied"`
		svc.Spec.Config.Type = &corev1.Service_Spec_Config_Llm{Llm: &corev1.Service_Spec_Config_LLM{}}
	} else {
		svc.Spec.Config.Type = &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
			EnableRequestBuffering: true,
			Body:                   &corev1.Service_Spec_Config_HTTP_Body{Mode: corev1.Service_Spec_Config_HTTP_Body_JSON},
		}}
	}
	svc.Spec.Authorization = &corev1.Service_Spec_Authorization{
		InlinePolicies: []*corev1.InlinePolicy{{
			Spec: &corev1.Policy_Spec{Rules: []*corev1.Policy_Spec_Rule{
				harness.MatchRule("deny", 0, corev1.Policy_Spec_Rule_DENY, match),
				harness.AllowAnyRule("allow", 1),
			}},
		}},
	}

	ret.svc = h.CreateService(t, svc)
	h.MustWaitService(t, ret.svc.Metadata.Name)
	h.Connect(t, harness.ConnectOpts{Serve: []string{ret.svc.Metadata.Name}})
	ret.accessToken = h.AccessToken(t, h.CreateWorkloadUser(t, nil))

	roots, err := h.TLSRoots()
	require.Nil(t, err)
	for name, setProtocols := range map[string]func(p *http.Protocols){
		"HTTP1": func(p *http.Protocols) { p.SetHTTP1(true) },
		"HTTP2": func(p *http.Protocols) { p.SetHTTP2(true) },
	} {
		transport := &http.Transport{
			Protocols:       &http.Protocols{},
			TLSClientConfig: &tls.Config{RootCAs: roots},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dialer := net.Dialer{Timeout: 5 * time.Second}
				return dialer.DialContext(ctx, network, h.IngressAddr())
			},
		}
		setProtocols(transport.Protocols)
		t.Cleanup(transport.CloseIdleConnections)
		ret.clients[name] = &http.Client{Transport: transport, Timeout: 60 * time.Second}
	}

	h.Eventually(t, "the Service to serve an authenticated request", harness.DecisionBudget,
		func(ctx context.Context) error {
			code, err := ret.do(ctx, "HTTP1", ret.accessToken, newPreAuthBody("allowed", 1024))
			if err != nil {
				return err
			}
			if code != http.StatusOK {
				return errUnexpectedStatus(code, http.StatusOK)
			}
			return nil
		})

	return ret
}

func newPreAuthBody(model string, size int) []byte {
	return fmt.Appendf(nil, `{"model":%q,"messages":[{"role":"user","content":%q}]}`,
		model, strings.Repeat("x", size))
}

func newPreAuthExpensiveBody(size int) []byte {
	const item = `{"a":0},`
	return fmt.Appendf(nil, `{"model":"allowed","messages":[%s{}]}`, strings.Repeat(item, size/len(item)))
}

func (c *preAuthBodyCtx) newRequest(ctx context.Context, accessToken string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.h.ServiceURL(c.svc)+"/v1/chat/completions", body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	return req, nil
}

func (c *preAuthBodyCtx) do(ctx context.Context, protocol, accessToken string, body []byte) (int, error) {
	req, err := c.newRequest(ctx, accessToken, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	resp, err := c.clients[protocol].Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, err
}

func (c *preAuthBodyCtx) vigilPods(t *testing.T) map[string]int32 {
	t.Helper()

	pods, err := c.h.ServicePods(t.Context(), c.svc.Metadata.Name)
	require.Nil(t, err)

	ret := make(map[string]int32)
	for _, pod := range pods {
		i := slices.IndexFunc(pod.Status.ContainerStatuses, func(cs k8scorev1.ContainerStatus) bool {
			return cs.Name == "vigil"
		})
		if i >= 0 {
			ret[string(pod.UID)] = pod.Status.ContainerStatuses[i].RestartCount
		}
	}
	require.NotEmpty(t, ret)
	return ret
}

func testVigilPreAuthBody(t *testing.T, h *harness.H) {
	h.Require(t, capHostPortIngress)

	for _, mode := range []corev1.Service_Spec_Mode{corev1.Service_Spec_HTTP, corev1.Service_Spec_LLM} {
		t.Run(mode.String(), func(t *testing.T) {
			c := newPreAuthBodyCtx(t, h, mode)

			t.Run("MemoryLimit", func(t *testing.T) {
				pods, err := h.ServicePods(t.Context(), c.svc.Metadata.Name)
				require.Nil(t, err)
				for _, pod := range pods {
					for _, container := range pod.Spec.Containers {
						if container.Name == "vigil" {
							assert.True(t, slices.ContainsFunc(container.Env, func(env k8scorev1.EnvVar) bool {
								return env.Name == "GOMEMLIMIT" && env.Value != ""
							}))
						}
					}
				}
			})

			t.Run("Requests", func(t *testing.T) { testVigilPreAuthBodyRequests(t, c) })
			t.Run("Unauthenticated", func(t *testing.T) { testVigilPreAuthBodyUnauthenticated(t, c) })
			t.Run("Stalled", func(t *testing.T) { testVigilPreAuthBodyStalled(t, c) })
		})
	}
}

func testVigilPreAuthBodyRequests(t *testing.T, c *preAuthBodyCtx) {
	sizes := []int{1024, 1024 * 1024}
	if c.svc.Spec.Mode == corev1.Service_Spec_LLM {
		sizes = append(sizes, 6*1024*1024)
	}

	for protocol := range c.clients {
		for _, size := range sizes {
			t.Run(fmt.Sprintf("%s/%d", protocol, size), func(t *testing.T) {
				body := newPreAuthBody("allowed", size)
				cnt := c.reqs.Load()

				code, err := c.do(t.Context(), protocol, c.accessToken, body)
				require.Nil(t, err, "%+v", err)
				assert.Equal(t, http.StatusOK, code)
				assert.Equal(t, cnt+1, c.reqs.Load())
				assert.Equal(t, int64(len(body)), c.lastSize.Load())

				code, err = c.do(t.Context(), protocol, c.accessToken, newPreAuthBody("denied", size))
				require.Nil(t, err, "%+v", err)
				assert.Equal(t, http.StatusForbidden, code)

				for _, accessToken := range []string{"", "invalid"} {
					code, err = c.do(t.Context(), protocol, accessToken, body)
					require.Nil(t, err, "%+v", err)
					assert.Equal(t, http.StatusUnauthorized, code)
				}
				assert.Equal(t, cnt+1, c.reqs.Load())
			})
		}
	}
}

func testVigilPreAuthBodyUnauthenticated(t *testing.T, c *preAuthBodyCtx) {
	const (
		rounds       = 4
		largeWorkers = 24
		smallWorkers = 48
	)

	pods := c.vigilPods(t)
	cnt := c.reqs.Load()
	large := newPreAuthExpensiveBody(8*1024*1024 - 1024)
	small := newPreAuthExpensiveBody(500 * 1024)
	valid := newPreAuthBody("allowed", 1024*1024)

	var unauthenticated, served atomic.Int64
	var wg sync.WaitGroup
	attack := func(protocol string, body []byte) {
		for range rounds {
			code, err := c.do(t.Context(), protocol, "", body)
			if assert.Nil(t, err, "%+v", err) && assert.Equal(t, http.StatusUnauthorized, code) {
				unauthenticated.Add(1)
			}
		}
	}
	for i := range largeWorkers + smallWorkers {
		protocol, body := "HTTP1", large
		if i%2 == 0 {
			protocol = "HTTP2"
		}
		if i >= largeWorkers {
			body = small
		}
		wg.Go(func() { attack(protocol, body) })
	}

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	for isDone := false; !isDone; {
		select {
		case <-doneCh:
			isDone = true
		case <-time.After(100 * time.Millisecond):
		}
		code, err := c.do(t.Context(), "HTTP2", c.accessToken, valid)
		require.Nil(t, err, "%+v", err)
		require.Equal(t, http.StatusOK, code)
		served.Add(1)
	}

	assert.Equal(t, int64(rounds*(largeWorkers+smallWorkers)), unauthenticated.Load())
	assert.Equal(t, cnt+served.Load(), c.reqs.Load())
	assert.Equal(t, pods, c.vigilPods(t), "Vigil has been restarted")
	t.Logf("Served %d authenticated requests during %d unauthenticated ones", served.Load(), unauthenticated.Load())
}

func testVigilPreAuthBodyStalled(t *testing.T, c *preAuthBodyCtx) {
	const uploads = 48

	pods := c.vigilPods(t)
	cnt := c.reqs.Load()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var stalled atomic.Int64
	var wg sync.WaitGroup
	for i := range uploads {
		wg.Go(func() {
			protocol := []string{"HTTP1", "HTTP2"}[i%2]
			req, err := c.newRequest(ctx, "", io.MultiReader(
				io.LimitReader(zeroReader{}, 1024*1024), &stalledReader{ctx: ctx, stalled: &stalled}))
			if !assert.Nil(t, err) {
				return
			}
			req.ContentLength = 7 * 1024 * 1024
			resp, err := c.clients[protocol].Do(req)
			if err == nil {
				resp.Body.Close()
			}
		})
	}

	c.h.Eventually(t, "the uploads to stall", harness.DecisionBudget, func(ctx context.Context) error {
		if n := stalled.Load(); n != uploads {
			return errors.Errorf("%d uploads are stalled, want %d", n, uploads)
		}
		return nil
	})

	const requests = 10
	for range requests {
		code, err := c.do(t.Context(), "HTTP2", c.accessToken, newPreAuthBody("allowed", 1024*1024))
		require.Nil(t, err, "%+v", err)
		assert.Equal(t, http.StatusOK, code)
	}

	cancel()
	wg.Wait()
	assert.Equal(t, cnt+requests, c.reqs.Load())
	assert.Equal(t, pods, c.vigilPods(t), "Vigil has been restarted")
}

type stalledReader struct {
	ctx     context.Context
	stalled *atomic.Int64
	once    sync.Once
}

func (r *stalledReader) Read(p []byte) (int, error) {
	r.once.Do(func() { r.stalled.Add(1) })
	<-r.ctx.Done()
	return 0, r.ctx.Err()
}
