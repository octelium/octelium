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
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/gorilla/websocket"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/llm"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tstFailoverUpstream struct {
	name string
	srv  *httptest.Server

	mu         sync.Mutex
	statusCode int
	delay      time.Duration
	body       string
	isAborted  bool
	lastPath   string
	reqCount   int
	lastBody   string
	lastHeader http.Header
}

func newFailoverUpstream(t *testing.T, name string) *tstFailoverUpstream {
	ret := &tstFailoverUpstream{
		name:       name,
		statusCode: http.StatusOK,
		body:       name,
	}

	ret.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)

		ret.mu.Lock()
		ret.reqCount++
		ret.lastBody = string(body)
		ret.lastHeader = r.Header.Clone()
		ret.lastPath = r.URL.Path
		statusCode := ret.statusCode
		delay := ret.delay
		respBody := ret.body
		isAborted := ret.isAborted
		ret.mu.Unlock()

		if websocket.IsWebSocketUpgrade(r) && statusCode == http.StatusOK {
			upgrader := websocket.Upgrader{}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			for {
				typ, msg, err := conn.ReadMessage()
				if err != nil {
					return
				}
				if err := conn.WriteMessage(typ, append([]byte(name+":"), msg...)); err != nil {
					return
				}
			}
		}

		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}

		w.Header().Set("X-Upstream", name)
		w.Header().Set("Content-Type", "application/json")
		if isAborted {
			w.Header().Set("Content-Length", "1024")
		}
		w.WriteHeader(statusCode)
		w.Write([]byte(respBody))
		if isAborted {
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
	}))
	t.Cleanup(func() {
		ret.srv.Close()
	})

	return ret
}

func (u *tstFailoverUpstream) set(statusCode int, delay time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.statusCode = statusCode
	u.delay = delay
}

func (u *tstFailoverUpstream) setBody(body string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.body = body
}

func (u *tstFailoverUpstream) setAborted(isAborted bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.isAborted = isAborted
}

func (u *tstFailoverUpstream) getLastPath() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.lastPath
}

func (u *tstFailoverUpstream) getLastBodyMap() map[string]any {
	u.mu.Lock()
	defer u.mu.Unlock()

	ret := map[string]any{}
	json.Unmarshal([]byte(u.lastBody), &ret)
	return ret
}

func (u *tstFailoverUpstream) getReqCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.reqCount
}

func (u *tstFailoverUpstream) getLastBody() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.lastBody
}

func (u *tstFailoverUpstream) getLastHeader(k string) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.lastHeader == nil {
		return ""
	}
	return u.lastHeader.Get(k)
}

func newAllowAllAuthorization() *corev1.Service_Spec_Authorization {
	return &corev1.Service_Spec_Authorization{
		InlinePolicies: []*corev1.InlinePolicy{
			{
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
			},
		},
	}
}

func newURLUpstream(url string) *corev1.Service_Spec_Config_Upstream {
	return &corev1.Service_Spec_Config_Upstream{
		Type: &corev1.Service_Spec_Config_Upstream_Url{
			Url: url,
		},
	}
}

func (e *tstLLMEnv) updateService(t *testing.T, fn func(svc *corev1.Service)) {
	svc := e.vCache.GetService()
	fn(svc)
	e.vCache.SetService(svc)
}

func getClosedURL(t *testing.T) string {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.Nil(t, err)
	addr := lis.Addr().String()
	lis.Close()
	return fmt.Sprintf("http://%s", addr)
}

func TestServerFailoverHTTP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	env := newLLMEnv(t, ctx)
	upA := newFailoverUpstream(t, "a")
	upB := newFailoverUpstream(t, "b")

	env.startService(t, ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			IsPublic: true,
			Port:     uint32(tests.GetPort()),
			Mode:     corev1.Service_Spec_HTTP,
			Config: &corev1.Service_Spec_Config{
				Upstream: newURLUpstream(upA.srv.URL),
				Type: &corev1.Service_Spec_Config_Http{
					Http: &corev1.Service_Spec_Config_HTTP{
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

	svcURL := env.getURL("/path")
	defaultCfg := pbutils.Clone(env.vCache.GetServiceReadOnly().Spec.Config).(*corev1.Service_Spec_Config)

	setFailover := func(fn func(cfg *corev1.Service_Spec_Config)) {
		env.updateService(t, func(svc *corev1.Service) {
			svc.Spec.Config = pbutils.Clone(defaultCfg).(*corev1.Service_Spec_Config)
			if fn != nil {
				fn(svc.Spec.Config)
			}
		})
	}

	type counts struct {
		a, b int
	}
	getCounts := func() counts {
		return counts{a: upA.getReqCount(), b: upB.getReqCount()}
	}
	assertDelta := func(before counts, a, b int) {
		t.Helper()
		after := getCounts()
		assert.Equal(t, a, after.a-before.a, "upstream a")
		assert.Equal(t, b, after.b-before.b, "upstream b")
	}

	t.Run("status code", func(t *testing.T) {
		upA.set(http.StatusServiceUnavailable, 0)
		before := getCounts()

		resp, err := resty.New().R().Get(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.Equal(t, "b", resp.String())
		assert.Equal(t, "b", resp.Header().Get("X-Upstream"))
		assertDelta(before, 1, 1)
	})

	t.Run("body replay", func(t *testing.T) {
		upA.set(http.StatusServiceUnavailable, 0)
		before := getCounts()

		resp, err := resty.New().R().SetBody("payload").Put(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.Equal(t, "payload", upA.getLastBody())
		assert.Equal(t, "payload", upB.getLastBody())
		assertDelta(before, 1, 1)
	})

	t.Run("non idempotent", func(t *testing.T) {
		upA.set(http.StatusServiceUnavailable, 0)
		before := getCounts()

		resp, err := resty.New().R().SetBody("payload").Post(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode())
		assert.Equal(t, "a", resp.String())
		assertDelta(before, 1, 0)
	})

	t.Run("status code not listed", func(t *testing.T) {
		upA.set(http.StatusInternalServerError, 0)
		before := getCounts()

		resp, err := resty.New().R().Get(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode())
		assert.Equal(t, "a", resp.String())
		assertDelta(before, 1, 0)
	})

	t.Run("last failure passes through", func(t *testing.T) {
		upA.set(http.StatusServiceUnavailable, 0)
		upB.set(http.StatusBadGateway, 0)
		defer upB.set(http.StatusOK, 0)
		before := getCounts()

		resp, err := resty.New().R().Get(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusBadGateway, resp.StatusCode())
		assert.Equal(t, "b", resp.String())
		assert.Equal(t, "b", resp.Header().Get("X-Upstream"))
		assertDelta(before, 1, 1)
	})

	t.Run("non-idempotent replay enabled", func(t *testing.T) {
		setFailover(func(cfg *corev1.Service_Spec_Config) {
			cfg.GetHttp().Failover.NonIdempotentReplayMode = corev1.Service_Spec_Config_HTTP_Failover_ENABLED
			cfg.GetHttp().Failover.StatusCodes = []int32{http.StatusTooManyRequests}
		})
		defer setFailover(nil)

		upA.set(http.StatusTooManyRequests, 0)
		before := getCounts()

		resp, err := resty.New().R().SetBody("payload").Post(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.Equal(t, "payload", upB.getLastBody())
		assertDelta(before, 1, 1)

		upA.set(http.StatusServiceUnavailable, 0)
		before = getCounts()
		resp, err = resty.New().R().SetBody("payload").Post(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode())
		assertDelta(before, 1, 0)
	})

	t.Run("disabled", func(t *testing.T) {
		setFailover(func(cfg *corev1.Service_Spec_Config) {
			cfg.GetHttp().Failover.IsDisabled = true
		})
		defer setFailover(nil)

		upA.set(http.StatusServiceUnavailable, 0)
		before := getCounts()

		resp, err := resty.New().R().Get(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode())
		assertDelta(before, 1, 0)
	})

	t.Run("response header timeout", func(t *testing.T) {
		setFailover(func(cfg *corev1.Service_Spec_Config) {
			cfg.GetHttp().Failover.ResponseHeaderTimeout = &metav1.Duration{
				Type: &metav1.Duration_Milliseconds{Milliseconds: 300},
			}
		})
		defer setFailover(nil)

		upA.set(http.StatusOK, 5*time.Second)
		defer upA.set(http.StatusOK, 0)

		before := getCounts()
		startedAt := time.Now()
		resp, err := resty.New().R().Get(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.Equal(t, "b", resp.String())
		assert.Less(t, time.Since(startedAt), 3*time.Second)
		assertDelta(before, 1, 1)

		before = getCounts()
		startedAt = time.Now()
		resp, err = resty.New().R().SetBody("payload").Post(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusGatewayTimeout, resp.StatusCode())
		assert.Less(t, time.Since(startedAt), 3*time.Second)
		assertDelta(before, 1, 0)
	})

	t.Run("connection error", func(t *testing.T) {
		setFailover(func(cfg *corev1.Service_Spec_Config) {
			cfg.Upstream = newURLUpstream(getClosedURL(t))
		})
		defer setFailover(nil)

		before := getCounts()
		resp, err := resty.New().R().SetBody("payload").Post(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.Equal(t, "payload", upB.getLastBody())
		assertDelta(before, 0, 1)
	})

	t.Run("retry", func(t *testing.T) {
		setFailover(func(cfg *corev1.Service_Spec_Config) {
			cfg.GetHttp().Retry = &corev1.Service_Spec_Config_HTTP_Retry{
				MaxRetries:  3,
				StatusCodes: []int32{http.StatusServiceUnavailable},
				InitialInterval: &metav1.Duration{
					Type: &metav1.Duration_Milliseconds{Milliseconds: 20},
				},
			}
		})
		defer setFailover(nil)

		upA.set(http.StatusServiceUnavailable, 0)
		before := getCounts()

		resp, err := resty.New().R().Get(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.Equal(t, "b", resp.String())
		assertDelta(before, 3, 1)
	})

	t.Run("unavailable", func(t *testing.T) {
		setFailover(func(cfg *corev1.Service_Spec_Config) {
			cfg.Upstream.User = "nobody"
		})
		defer setFailover(nil)

		before := getCounts()
		resp, err := resty.New().R().SetBody("payload").Post(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.Equal(t, "payload", upB.getLastBody())
		assertDelta(before, 0, 1)

		env.updateService(t, func(svc *corev1.Service) {
			svc.Spec.DynamicConfig.Configs[0].Upstream.User = "nobody"
		})
		defer env.updateService(t, func(svc *corev1.Service) {
			svc.Spec.DynamicConfig.Configs[0].Upstream.User = ""
		})

		before = getCounts()
		resp, err = resty.New().R().Get(svcURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode())
		assert.Equal(t, "octelium", resp.Header().Get("Server"))
		assertDelta(before, 0, 0)
	})

	t.Run("after commit", func(t *testing.T) {
		upA.set(http.StatusOK, 0)
		upA.setAborted(true)
		defer upA.setAborted(false)
		before := getCounts()

		_, err := resty.New().R().Get(svcURL)
		assert.NotNil(t, err)
		assertDelta(before, 1, 0)
	})

	t.Run("websocket", func(t *testing.T) {
		wsURL := strings.Replace(svcURL, "http://", "ws://", 1)
		dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}

		for _, tc := range []struct {
			statusCode int
			name       string
		}{
			{statusCode: http.StatusOK, name: "a"},
			{statusCode: http.StatusServiceUnavailable, name: "b"},
		} {
			upA.set(tc.statusCode, 0)

			conn, _, err := dialer.DialContext(ctx, wsURL, nil)
			require.Nil(t, err, "%+v", err)

			for range 3 {
				msg := utilrand.GetRandomString(16)
				require.Nil(t, conn.WriteMessage(websocket.TextMessage, []byte(msg)))
				_, read, err := conn.ReadMessage()
				require.Nil(t, err)
				assert.Equal(t, tc.name+":"+msg, string(read))
			}
			conn.Close()
		}
	})
}

func TestServerFailoverLLM(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	env := newLLMEnv(t, ctx)
	upA := newFailoverUpstream(t, "a")
	upA.set(http.StatusTooManyRequests, 0)
	upA.setBody(`{"error":{"message":"rate limited","type":"rate_limit_error"}}`)

	tknA := utilrand.GetRandomString(32)
	tknB := utilrand.GetRandomString(32)
	env.upstream.bearerToken = tknB

	newSecret := func(val string) string {
		sec, err := env.adminSrv.CreateSecret(ctx, &corev1.Secret{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(6),
			},
			Spec: &corev1.Secret_Spec{},
			Data: &corev1.Secret_Data{
				Type: &corev1.Secret_Data_Value{
					Value: val,
				},
			},
		})
		require.Nil(t, err)
		return sec.Metadata.Name
	}

	newAuth := func(secretName string) *corev1.Service_Spec_Config_HTTP_Auth {
		return &corev1.Service_Spec_Config_HTTP_Auth{
			Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_{
				Bearer: &corev1.Service_Spec_Config_HTTP_Auth_Bearer{
					Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_FromSecret{
						FromSecret: secretName,
					},
				},
			},
		}
	}

	secA := newSecret(tknA)
	secB := newSecret(tknB)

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
						Auth: newAuth(secA),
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
						Upstream: newURLUpstream(fmt.Sprintf("http://localhost:%d", env.upstream.port)),
						Type: &corev1.Service_Spec_Config_Llm{
							Llm: &corev1.Service_Spec_Config_LLM{
								Auth: newAuth(secB),
							},
						},
					},
				},
			},
			Authorization: newAllowAllAuthorization(),
		},
	})

	chatURL := env.getURL("/v1/chat/completions")

	t.Run("status code", func(t *testing.T) {
		countA := upA.getReqCount()
		countB := env.upstream.getReqCount()

		resp, err := resty.New().R().
			SetBody(env.newChatBody("gpt-4o")).
			Post(chatURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.Contains(t, resp.String(), `"content":"hello"`)
		assert.Empty(t, resp.Header().Get("X-Upstream"))

		assert.Equal(t, countA+1, upA.getReqCount())
		assert.Equal(t, countB+1, env.upstream.getReqCount())
		assert.Equal(t, "Bearer "+tknA, upA.getLastHeader("Authorization"))
		assert.Equal(t, "Bearer "+tknB, env.upstream.getLastHeader("Authorization"))
		assert.Equal(t, "gpt-4o", env.upstream.getLastBodyMap()["model"])
	})

	t.Run("stream", func(t *testing.T) {
		upA.set(529, 0)
		defer upA.set(http.StatusTooManyRequests, 0)

		body := env.newChatBody("gpt-4o")
		body["stream"] = true

		resp, err := resty.New().R().SetBody(body).Post(chatURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.True(t, strings.HasPrefix(resp.Header().Get("Content-Type"), "text/event-stream"))
		assert.Contains(t, resp.String(), `"delta":{"content":"hello"}`)
		assert.Contains(t, resp.String(), "data: [DONE]")
	})

	t.Run("status code not listed", func(t *testing.T) {
		upA.set(http.StatusBadRequest, 0)
		defer upA.set(http.StatusTooManyRequests, 0)
		countB := env.upstream.getReqCount()

		resp, err := resty.New().R().
			SetBody(env.newChatBody("gpt-4o")).
			Post(chatURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode())
		assert.Contains(t, resp.String(), "rate limited")
		assert.Equal(t, countB, env.upstream.getReqCount())
	})

	t.Run("models", func(t *testing.T) {
		upA.set(http.StatusServiceUnavailable, 0)
		defer upA.set(http.StatusTooManyRequests, 0)

		resp, err := resty.New().R().Get(env.getURL("/v1/models"))
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.Contains(t, resp.String(), "gpt-4o")
		assert.Equal(t, "/v1/models", env.upstream.getLastPath())
	})

	t.Run("translation", func(t *testing.T) {
		upC := newFailoverUpstream(t, "c")
		upC.setBody(`{"id":"msg_1","type":"message","role":"assistant","model":"backup-model",` +
			`"content":[{"type":"text","text":"translated"}],"stop_reason":"end_turn",` +
			`"usage":{"input_tokens":10,"output_tokens":5}}`)

		newModel := func(val string) *corev1.Service_Spec_Config_LLM_Model {
			return &corev1.Service_Spec_Config_LLM_Model{
				Type: &corev1.Service_Spec_Config_LLM_Model_Value{
					Value: val,
				},
			}
		}

		original := env.vCache.GetService()
		defer env.vCache.SetService(original)

		env.updateService(t, func(svc *corev1.Service) {
			svc.Spec.Config.GetLlm().Model = newModel("primary-model")
			svc.Spec.Config.GetLlm().Failover.Configs = []string{"anthropic"}
			svc.Spec.DynamicConfig.Configs = append(svc.Spec.DynamicConfig.Configs, &corev1.Service_Spec_Config{
				Name:     "anthropic",
				Upstream: newURLUpstream(upC.srv.URL),
				Type: &corev1.Service_Spec_Config_Llm{
					Llm: &corev1.Service_Spec_Config_LLM{
						Model: newModel("backup-model"),
						Translation: &corev1.Service_Spec_Config_LLM_Translation{
							UpstreamProtocol:       corev1.Service_Spec_Config_LLM_ANTHROPIC,
							DefaultMaxOutputTokens: 64,
						},
					},
				},
			})
		})

		countA := upA.getReqCount()

		resp, err := resty.New().R().
			SetBody(env.newChatBody("gpt-4o")).
			Post(chatURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode(), resp.String())
		assert.Contains(t, resp.String(), `"object":"chat.completion"`)
		assert.Contains(t, resp.String(), "translated")

		assert.Equal(t, countA+1, upA.getReqCount())
		assert.Equal(t, "primary-model", upA.getLastBodyMap()["model"])
		assert.Equal(t, "/v1/chat/completions", upA.getLastPath())

		assert.Equal(t, 1, upC.getReqCount())
		assert.Equal(t, "/v1/messages", upC.getLastPath())
		assert.Equal(t, "backup-model", upC.getLastBodyMap()["model"])
		assert.NotNil(t, upC.getLastBodyMap()["messages"])
		assert.Nil(t, upC.getLastBodyMap()["choices"])
		assert.Empty(t, upC.getLastHeader("Authorization"))
	})

	t.Run("unavailable", func(t *testing.T) {
		env.updateService(t, func(svc *corev1.Service) {
			for _, cfg := range []*corev1.Service_Spec_Config{svc.Spec.Config, svc.Spec.DynamicConfig.Configs[0]} {
				cfg.Upstream.User = "nobody"
			}
		})

		countA := upA.getReqCount()
		countB := env.upstream.getReqCount()

		resp, err := resty.New().R().
			SetBody(env.newChatBody("gpt-4o")).
			Post(chatURL)
		require.Nil(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode())

		errResp := &tstLLMErrResp{}
		require.Nil(t, json.Unmarshal(resp.Body(), errResp))
		assert.Equal(t, llm.ErrCodeUnavailable, errResp.Error.Code)
		assert.Equal(t, llm.ErrTypeAPI, errResp.Error.Type)

		assert.Equal(t, countA, upA.getReqCount())
		assert.Equal(t, countB, env.upstream.getReqCount())
	})

}
