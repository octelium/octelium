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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const tstBrowserUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"

func newTestPreAuthService(env *tstLLMEnv, mode corev1.Service_Spec_Mode) *corev1.Service {
	ret := &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			IsPublic: true,
			Port:     uint32(tests.GetPort()),
			Mode:     mode,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: fmt.Sprintf("http://localhost:%d", env.upstream.port),
					},
				},
			},
			Authorization: newLLMDenyAuthz(`ctx.request.http.bodyMap.model == "denied"`),
		},
	}

	switch mode {
	case corev1.Service_Spec_LLM:
		ret.Spec.Config.Type = &corev1.Service_Spec_Config_Llm{Llm: &corev1.Service_Spec_Config_LLM{}}
		ret.Spec.Authorization = newLLMDenyAuthz(`ctx.request.llm.model == "denied"`)
	case corev1.Service_Spec_MCP:
		ret.Spec.Config.Type = &corev1.Service_Spec_Config_Mcp{Mcp: &corev1.Service_Spec_Config_MCP{
			Limits: &corev1.Service_Spec_Config_MCP_Limits{MaxRequestBytes: 8 * 1024 * 1024},
		}}
		ret.Spec.Authorization = newLLMDenyAuthz(`ctx.request.mcp.name == "denied"`)
	default:
		ret.Spec.Config.Type = &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
			EnableRequestBuffering: true,
			Body: &corev1.Service_Spec_Config_HTTP_Body{
				Mode: corev1.Service_Spec_Config_HTTP_Body_JSON,
			},
		}}
	}

	return ret
}

func newTestPreAuthBody(t *testing.T, mode corev1.Service_Spec_Mode, name string, size int) []byte {
	body := map[string]any{"model": name, "text": strings.Repeat("x", size)}
	switch mode {
	case corev1.Service_Spec_LLM:
		body = map[string]any{
			"model":    name,
			"messages": []any{map[string]any{"role": "user", "content": strings.Repeat("x", size)}},
		}
	case corev1.Service_Spec_MCP:
		body = newMCPToolCallBody(name)
		body["params"].(map[string]any)["arguments"] = map[string]any{"text": strings.Repeat("x", size)}
	}

	ret, err := json.Marshal(body)
	require.Nil(t, err)
	return ret
}

func getTestPreAuthPath(mode corev1.Service_Spec_Mode) string {
	if mode == corev1.Service_Spec_MCP {
		return "/mcp"
	}
	return "/v1/chat/completions"
}

func deleteTestSession(t *testing.T, ctx context.Context, env *tstLLMEnv) {
	_, err := env.fakeC.OcteliumC.CoreC().DeleteSession(ctx, &rmetav1.DeleteOptions{Uid: env.usr.Session.Metadata.Uid})
	assert.Nil(t, err)
	assert.Nil(t, env.octovigilC.GetCache().DeleteSession(env.usr.Session))
}

type tstPreAuthResponse struct {
	code   int
	header http.Header
	body   string
}

func doTestPreAuthRequest(t *testing.T, addr string, body io.Reader, setReq func(req *http.Request)) *tstPreAuthResponse {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr, body)
	require.Nil(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if setReq != nil {
		setReq(req)
	}
	resp, err := (&http.Transport{DisableKeepAlives: true}).RoundTrip(req)
	require.Nil(t, err, "%+v", err)
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	require.Nil(t, err)
	return &tstPreAuthResponse{code: resp.StatusCode, header: resp.Header, body: string(respBody)}
}

func TestServerPreAuthBody(t *testing.T) {
	const (
		smallSize = 1024
		largeSize = 1024 * 1024
	)

	for _, mode := range []corev1.Service_Spec_Mode{
		corev1.Service_Spec_LLM, corev1.Service_Spec_MCP, corev1.Service_Spec_HTTP,
	} {
		t.Run(mode.String(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			env := newLLMEnv(t, ctx)
			env.startService(t, ctx, newTestPreAuthService(env, mode))
			addr := env.getURL(getTestPreAuthPath(mode))

			for _, size := range []int{smallSize, largeSize, 3 * largeSize} {
				for _, isUnknown := range []bool{false, true} {
					newBody := func(name string) io.Reader {
						body := newTestPreAuthBody(t, mode, name, size)
						if isUnknown {
							return io.MultiReader(bytes.NewReader(body))
						}
						return bytes.NewReader(body)
					}

					cnt := env.upstream.getReqCount()
					resp := doTestPreAuthRequest(t, addr, newBody("allowed"), nil)
					if size > 2*largeSize && mode != corev1.Service_Spec_LLM && mode != corev1.Service_Spec_MCP {
						assert.NotEqual(t, http.StatusOK, resp.code)
						continue
					}
					assert.Equal(t, http.StatusOK, resp.code, resp.body)
					require.Equal(t, cnt+1, env.upstream.getReqCount())
					assert.Equal(t, string(newTestPreAuthBody(t, mode, "allowed", size)), string(env.upstream.lastBody))

					resp = doTestPreAuthRequest(t, addr, newBody("denied"), nil)
					assert.Equal(t, http.StatusForbidden, resp.code, resp.body)
					assert.Equal(t, cnt+1, env.upstream.getReqCount())
				}
			}

			deleteTestSession(t, ctx, env)
			cnt := env.upstream.getReqCount()

			for _, tc := range []struct {
				name   string
				setReq func(req *http.Request)
			}{
				{name: "API"},
				{name: "Browser", setReq: func(req *http.Request) {
					req.Method = http.MethodGet
					req.Header.Set("Accept", "text/html")
					req.Header.Set("User-Agent", tstBrowserUserAgent)
				}},
				{name: "InvalidToken", setReq: func(req *http.Request) {
					req.Header.Set("Authorization", "Bearer invalid")
				}},
				{name: "InvalidUTF8", setReq: func(req *http.Request) {
					req.Header.Set("X-Invalid", "\xff\xfe")
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					small := doTestPreAuthRequest(t, addr,
						bytes.NewReader(newTestPreAuthBody(t, mode, "allowed", smallSize)), tc.setReq)
					switch {
					case tc.name != "Browser":
						assert.Equal(t, http.StatusUnauthorized, small.code)
					case mode == corev1.Service_Spec_HTTP:
						assert.Equal(t, http.StatusSeeOther, small.code)
						assert.Contains(t, small.header.Get("Location"), "/login?redirect=")
					}

					for _, isUnknown := range []bool{false, true} {
						body := newTestPreAuthBody(t, mode, "allowed", largeSize)
						reader := io.Reader(bytes.NewReader(body))
						if isUnknown {
							reader = io.MultiReader(reader)
						}
						large := doTestPreAuthRequest(t, addr, reader, tc.setReq)
						if mode != corev1.Service_Spec_HTTP && tc.name == "Browser" {
							assert.NotEqual(t, http.StatusOK, small.code)
							assert.Equal(t, http.StatusUnauthorized, large.code)
							continue
						}
						assert.Equal(t, small.code, large.code)
						for _, header := range []http.Header{small.header, large.header} {
							header.Del("Date")
							header.Del("Connection")
							header.Del("Content-Length")
						}
						assert.Equal(t, small.header, large.header)
						if mode == corev1.Service_Spec_MCP {
							smallBody, largeBody := map[string]any{}, map[string]any{}
							require.Nil(t, json.Unmarshal([]byte(small.body), &smallBody))
							require.Nil(t, json.Unmarshal([]byte(large.body), &largeBody))
							assert.NotNil(t, smallBody["error"])
							assert.Equal(t, smallBody["error"], largeBody["error"])
						} else {
							assert.Equal(t, small.body, large.body)
						}
					}
				})
			}

			assert.Equal(t, cnt, env.upstream.getReqCount())
		})
	}
}

func TestServerPreAuthBodySlow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	env := newLLMEnv(t, ctx)
	env.startService(t, ctx, newTestPreAuthService(env, corev1.Service_Spec_LLM))
	addr := env.getURL("/v1/chat/completions")
	body := newTestPreAuthBody(t, corev1.Service_Spec_LLM, "allowed", 1024)

	doSlow := func(onDelay func()) *tstPreAuthResponse {
		reader, writer := io.Pipe()
		go func() {
			writer.Write(body[:100])
			for i := range 4 {
				time.Sleep(time.Second)
				if i == 3 && onDelay != nil {
					onDelay()
				}
				if _, err := writer.Write(body[100+i : 101+i]); err != nil {
					return
				}
			}
			writer.Write(body[104:])
			writer.Close()
		}()
		return doTestPreAuthRequest(t, addr, reader, nil)
	}

	resp := doSlow(nil)
	assert.Equal(t, http.StatusOK, resp.code, resp.body)
	assert.Equal(t, string(body), string(env.upstream.lastBody))
	assert.Equal(t, 1, env.upstream.getReqCount())

	resp = doSlow(func() {
		deleteTestSession(t, ctx, env)
	})
	assert.Equal(t, http.StatusUnauthorized, resp.code, resp.body)
	assert.Equal(t, 1, env.upstream.getReqCount())

	resp = doSlow(nil)
	assert.Equal(t, http.StatusUnauthorized, resp.code, resp.body)
	assert.Equal(t, 1, env.upstream.getReqCount())
}

func TestServerPreAuthBodyAnonymous(t *testing.T) {
	for _, enableAnonymous := range []bool{false, true} {
		t.Run(fmt.Sprintf("Authorization-%t", enableAnonymous), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			env := newLLMEnv(t, ctx)
			svc := newTestPreAuthService(env, corev1.Service_Spec_LLM)
			svc.Spec.IsAnonymous = true
			svc.Spec.Authorization.EnableAnonymous = true
			if !enableAnonymous {
				svc.Spec.Authorization = nil
			}
			env.startService(t, ctx, svc)
			deleteTestSession(t, ctx, env)

			addr := env.getURL("/v1/chat/completions")
			for _, size := range []int{1024, 1024 * 1024} {
				body := newTestPreAuthBody(t, corev1.Service_Spec_LLM, "allowed", size)
				resp := doTestPreAuthRequest(t, addr, bytes.NewReader(body), nil)
				assert.Equal(t, http.StatusOK, resp.code, resp.body)
				assert.Equal(t, string(body), string(env.upstream.lastBody))

				resp = doTestPreAuthRequest(t, addr,
					bytes.NewReader(newTestPreAuthBody(t, corev1.Service_Spec_LLM, "denied", size)), nil)
				if enableAnonymous {
					assert.Equal(t, http.StatusForbidden, resp.code, resp.body)
				} else {
					assert.Equal(t, http.StatusOK, resp.code, resp.body)
				}
			}
		})
	}
}

func TestServerPreAuthBodyPlugin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	env := newLLMEnv(t, ctx)
	svc := newTestPreAuthService(env, corev1.Service_Spec_HTTP)
	plugin := &corev1.Service_Spec_Config_HTTP_Plugin{
		Name:  "direct",
		Phase: corev1.Service_Spec_Config_HTTP_Plugin_PRE_AUTH,
		Condition: &corev1.Condition{Type: &corev1.Condition_Match{
			Match: `ctx.request.http.bodyMap.model == "allowed"`,
		}},
		Type: &corev1.Service_Spec_Config_HTTP_Plugin_Direct_{
			Direct: &corev1.Service_Spec_Config_HTTP_Plugin_Direct{StatusCode: http.StatusTeapot},
		},
	}
	svc.Spec.Config.GetHttp().Plugins = []*corev1.Service_Spec_Config_HTTP_Plugin{plugin}
	env.startService(t, ctx, svc)
	deleteTestSession(t, ctx, env)

	for _, size := range []int{1024, 1024 * 1024} {
		for name, code := range map[string]int{"allowed": http.StatusTeapot, "other": http.StatusUnauthorized} {
			resp := doTestPreAuthRequest(t, env.getURL("/"),
				bytes.NewReader(newTestPreAuthBody(t, corev1.Service_Spec_HTTP, name, size)), nil)
			assert.Equal(t, code, resp.code, resp.body)
		}
	}

	disabled := pbutils.Clone(env.vCache.GetService()).(*corev1.Service)
	disabled.Spec.Config.GetHttp().Plugins[0].IsDisabled = true
	env.vCache.SetService(disabled)
	resp := doTestPreAuthRequest(t, env.getURL("/"),
		bytes.NewReader(newTestPreAuthBody(t, corev1.Service_Spec_HTTP, "allowed", 1024*1024)), nil)
	assert.Equal(t, http.StatusUnauthorized, resp.code, resp.body)
	assert.Zero(t, env.upstream.getReqCount())
}
