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
	"bufio"
	"bytes"
	"compress/gzip"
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

	"github.com/klauspost/compress/zstd"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

const tstDeniedWord = "xylophone"

type tstEncoder interface {
	io.WriteCloser
	Flush() error
}

type tstEncodingUpstream struct {
	srv *httptest.Server

	mu             sync.Mutex
	forced         string
	acceptEncoding []string
	onFirstEvent   func()
}

func newEncodingUpstream(t *testing.T) *tstEncodingUpstream {
	ret := &tstEncodingUpstream{}
	ret.srv = httptest.NewServer(h2c.NewHandler(ret, &http2.Server{}))
	t.Cleanup(ret.srv.Close)
	return ret
}

func (u *tstEncodingUpstream) set(forced string, onFirstEvent func()) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.forced = forced
	u.onFirstEvent = onFirstEvent
	u.acceptEncoding = nil
}

func (u *tstEncodingUpstream) getAcceptEncoding() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.acceptEncoding
}

func (u *tstEncodingUpstream) getURL(scheme string) string {
	return fmt.Sprintf("%s://%s", scheme, u.srv.Listener.Addr().String())
}

func (u *tstEncodingUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)

	u.mu.Lock()
	u.acceptEncoding = r.Header.Values("Accept-Encoding")
	onFirstEvent := u.onFirstEvent
	encoding := u.forced
	accepted := strings.Join(u.acceptEncoding, ",")
	u.mu.Unlock()

	if encoding == "" {
		switch {
		case strings.Contains(accepted, "zstd"):
			encoding = "zstd"
		case strings.Contains(accepted, "gzip"):
			encoding = "gzip"
		}
	}

	var out io.Writer = w
	flush := func() {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}

	var encoder tstEncoder
	switch encoding {
	case "gzip":
		encoder = gzip.NewWriter(w)
	case "zstd":
		encoder, _ = zstd.NewWriter(w)
	}
	if encoder != nil {
		w.Header().Set("Content-Encoding", encoding)
		w.Header().Set("Vary", "Accept-Encoding")
		defer encoder.Close()

		out = encoder
		flushResponse := flush
		flush = func() {
			encoder.Flush()
			flushResponse()
		}
	}

	req := struct {
		ID       any    `json:"id"`
		Model    string `json:"model"`
		Stream   bool   `json:"stream"`
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}{}
	json.Unmarshal(body, &req)

	usage := map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}

	writeEvent := func(val any) {
		data, _ := json.Marshal(val)
		fmt.Fprintf(out, "data: %s\n\n", data)
		flush()
	}

	switch {
	case len(req.Messages) == 0:
		result := map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"content": []any{map[string]any{"type": "text", "text": req.Params.Name}},
			},
		}
		if strings.HasSuffix(req.Params.Name, "-stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			writeEvent(result)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(out).Encode(result)
	case req.Stream:
		w.Header().Set("Content-Type", "text/event-stream")
		writeEvent(map[string]any{
			"model":   req.Model,
			"choices": []any{map[string]any{"delta": map[string]any{"content": req.Messages[0].Content}}},
		})
		if onFirstEvent != nil {
			onFirstEvent()
		}
		writeEvent(map[string]any{
			"model":   req.Model,
			"choices": []any{map[string]any{"delta": map[string]any{}, "finish_reason": "stop"}},
			"usage":   usage,
		})
		fmt.Fprint(out, "data: [DONE]\n\n")
	default:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(out).Encode(map[string]any{
			"model": req.Model,
			"choices": []any{map[string]any{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": req.Messages[0].Content},
			}},
			"usage": usage,
		})
	}
}

type tstEncodingResponse struct {
	statusCode int
	header     http.Header
	body       string
}

func doEncodingRequest(t *testing.T, url string, acceptEncoding []string, body any) *tstEncodingResponse {
	t.Helper()

	reqBody, err := json.Marshal(body)
	require.Nil(t, err)

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(reqBody))
	require.Nil(t, err)
	req.Header.Set("Content-Type", "application/json")
	if len(acceptEncoding) > 0 {
		req.Header["Accept-Encoding"] = acceptEncoding
	}

	client := &http.Client{
		Transport: &http.Transport{DisableCompression: true, DisableKeepAlives: true},
		Timeout:   20 * time.Second,
	}
	resp, err := client.Do(req)
	require.Nil(t, err)
	defer resp.Body.Close()

	var reader io.Reader = resp.Body
	switch resp.Header.Get("Content-Encoding") {
	case "gzip":
		reader, err = gzip.NewReader(resp.Body)
		require.Nil(t, err)
	case "zstd":
		reader, err = zstd.NewReader(resp.Body)
		require.Nil(t, err)
	}

	respBody, err := io.ReadAll(reader)
	require.Nil(t, err)

	return &tstEncodingResponse{
		statusCode: resp.StatusCode,
		header:     resp.Header,
		body:       string(respBody),
	}
}

func newDenyPattern() *corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern {
	return &corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern{
		Match: &corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern_Regex{
			Regex: tstDeniedWord,
		},
		Action: corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern_DENY,
	}
}

func newResponseGuardrailLLM() *corev1.Service_Spec_Config_LLM {
	return &corev1.Service_Spec_Config_LLM{
		Plugins: []*corev1.Service_Spec_Config_LLM_Plugin{
			{
				Name: "guardrail",
				Condition: &corev1.Condition{
					Type: &corev1.Condition_MatchAny{
						MatchAny: true,
					},
				},
				Type: &corev1.Service_Spec_Config_LLM_Plugin_Guardrail_{
					Guardrail: &corev1.Service_Spec_Config_LLM_Plugin_Guardrail{
						Leg: corev1.Service_Spec_Config_LLM_Plugin_Guardrail_RESPONSE,
						Patterns: []*corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern{
							newDenyPattern(),
						},
					},
				},
			},
		},
	}
}

func (e *tstLLMEnv) startEncodingService(t *testing.T, ctx context.Context,
	url string, llmCfg *corev1.Service_Spec_Config_LLM) {
	e.startService(t, ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			IsPublic: true,
			Port:     uint32(tests.GetPort()),
			Mode:     corev1.Service_Spec_LLM,
			Config: &corev1.Service_Spec_Config{
				Upstream: newURLUpstream(url),
				Type: &corev1.Service_Spec_Config_Llm{
					Llm: llmCfg,
				},
			},
			Authorization: newAllowAllAuthorization(),
		},
	})
}

type tstLLMAccessLogs struct {
	mu     sync.Mutex
	svcUID string
	logs   []*corev1.AccessLog
}

func (p *tstLLMAccessLogs) Enabled(ctx context.Context, param sdklog.EnabledParameters) bool {
	return true
}

func (p *tstLLMAccessLogs) OnEmit(ctx context.Context, record *sdklog.Record) error {
	logE := &corev1.AccessLog{}
	if err := pbutils.UnmarshalJSON([]byte(record.Body().String()), logE); err != nil {
		return nil
	}

	llmC := logE.GetEntry().GetInfo().GetLlm()
	if logE.GetEntry().GetCommon().GetServiceRef().GetUid() != p.svcUID || llmC == nil ||
		llmC.Type == corev1.AccessLog_Entry_Info_LLM_STREAM_START {
		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.logs = append(p.logs, logE)
	return nil
}

func (p *tstLLMAccessLogs) Shutdown(ctx context.Context) error {
	return nil
}

func (p *tstLLMAccessLogs) ForceFlush(ctx context.Context) error {
	return nil
}

func (p *tstLLMAccessLogs) waitPop(t *testing.T) *corev1.AccessLog_Entry_Info_LLM {
	t.Helper()
	var ret *corev1.AccessLog
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		if len(p.logs) == 0 {
			return false
		}
		ret = p.logs[0]
		p.logs = nil
		return true
	}, 5*time.Second, 10*time.Millisecond)
	return ret.Entry.Info.GetLlm()
}

func setLLMAccessLogs(t *testing.T, svcUID string) *tstLLMAccessLogs {
	recorder := &tstLLMAccessLogs{svcUID: svcUID}
	previous := otel.GetLoggerProvider()
	provider := sdklog.NewLoggerProvider(sdklog.WithProcessor(recorder))
	otel.SetLoggerProvider(provider)
	t.Cleanup(func() {
		otel.SetLoggerProvider(previous)
		assert.Nil(t, provider.Shutdown(context.Background()))
	})
	return recorder
}

var tstAcceptEncodings = []struct {
	name       string
	values     []string
	upstream   []string
	downstream string
}{
	{"none", nil, []string{"gzip"}, ""},
	{"gzip", []string{"gzip"}, []string{"gzip"}, "gzip"},
	{"sdk", []string{"gzip, deflate, br, zstd"}, []string{"gzip"}, "zstd"},
	{"zstd", []string{"zstd"}, []string{"gzip"}, "zstd"},
	{"identity", []string{"identity"}, []string{"identity"}, ""},
	{"identityAndZstd", []string{"identity", "zstd"}, []string{"gzip"}, ""},
	{"identityRefused", []string{"zstd, identity;q=0"}, []string{"gzip"}, "zstd"},
}

func TestServerLLMResponseEncoding(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstream := newEncodingUpstream(t)

	cleanText := strings.Repeat("a clean answer ", 200)

	newBody := func(content string, isStream bool) map[string]any {
		return map[string]any{
			"model":    "gpt-4o",
			"stream":   isStream,
			"messages": []any{map[string]any{"role": "user", "content": content}},
		}
	}

	env := newLLMEnv(t, ctx)

	for _, scheme := range []string{"http", "h2c"} {
		t.Run(scheme, func(t *testing.T) {
			upstream.set("", nil)
			env.startEncodingService(t, ctx, upstream.getURL(scheme), newResponseGuardrailLLM())
			recorder := setLLMAccessLogs(t, env.svcV.Metadata.Uid)
			url := env.getURL("/v1/chat/completions")

			for _, tc := range tstAcceptEncodings {
				for _, isStream := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/stream=%t", tc.name, isStream), func(t *testing.T) {
						res := doEncodingRequest(t, url, tc.values,
							newBody("the word is "+tstDeniedWord, isStream))
						assert.Equal(t, http.StatusForbidden, res.statusCode)
						assert.NotContains(t, res.body, tstDeniedWord)
						assert.Equal(t, tc.upstream, upstream.getAcceptEncoding())
						logC := recorder.waitPop(t)
						require.Len(t, logC.Guardrails, 1)
						assert.Equal(t, corev1.AccessLog_Entry_Info_LLM_Guardrail_DENIED,
							logC.Guardrails[0].Result)

						res = doEncodingRequest(t, url, tc.values, newBody(cleanText, isStream))
						assert.Equal(t, http.StatusOK, res.statusCode, res.body)
						assert.Contains(t, res.body, cleanText)

						if isStream {
							assert.Empty(t, res.header.Get("Content-Encoding"))
						} else {
							assert.Equal(t, tc.downstream, res.header.Get("Content-Encoding"))
						}

						logC = recorder.waitPop(t)
						assert.Equal(t, "stop", logC.RawFinishReason)
						require.NotNil(t, logC.Usage)
						assert.Equal(t, uint64(15), logC.Usage.TotalTokens)
					})
				}
			}

			t.Run("forcedGzip", func(t *testing.T) {
				upstream.set("gzip", nil)

				res := doEncodingRequest(t, url, []string{"zstd"}, newBody(cleanText, false))
				assert.Equal(t, http.StatusOK, res.statusCode)
				assert.Contains(t, res.body, cleanText)
				recorder.waitPop(t)

				res = doEncodingRequest(t, url, []string{"zstd"}, newBody(tstDeniedWord, false))
				assert.Equal(t, http.StatusForbidden, res.statusCode)
				recorder.waitPop(t)
			})

			t.Run("forcedZstd", func(t *testing.T) {
				upstream.set("zstd", nil)

				for _, isStream := range []bool{false, true} {
					res := doEncodingRequest(t, url, []string{"zstd"},
						newBody("the word is "+tstDeniedWord, isStream))
					assert.Equal(t, http.StatusForbidden, res.statusCode)
					assert.Empty(t, res.header.Get("Content-Encoding"))
					assert.Contains(t, res.body, "not allowed by this Service")
					logC := recorder.waitPop(t)
					require.Len(t, logC.Guardrails, 1)
					assert.Equal(t, corev1.AccessLog_Entry_Info_LLM_Guardrail_ERROR,
						logC.Guardrails[0].Result)
				}
			})
		})
	}
}

func TestServerLLMResponseEncodingWithoutGuardrail(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstream := newEncodingUpstream(t)

	env := newLLMEnv(t, ctx)
	env.startEncodingService(t, ctx, upstream.getURL("http"), &corev1.Service_Spec_Config_LLM{})
	url := env.getURL("/v1/chat/completions")

	{
		upstream.set("zstd", nil)
		res := doEncodingRequest(t, url, []string{"zstd"}, env.newChatBody("gpt-4o"))
		assert.Equal(t, http.StatusOK, res.statusCode)
		assert.Equal(t, "zstd", res.header.Get("Content-Encoding"))
		assert.Contains(t, res.body, "hello")
	}

	{
		isReceived := make(chan struct{})
		isDelivered := make(chan bool, 1)
		upstream.set("", func() {
			select {
			case <-isReceived:
				isDelivered <- true
			case <-time.After(10 * time.Second):
				isDelivered <- false
			}
		})

		body := env.newChatBody("gpt-4o")
		body["stream"] = true
		reqBody, err := json.Marshal(body)
		require.Nil(t, err)

		conn, err := net.Dial("tcp", strings.TrimPrefix(env.getURL(""), "http://"))
		require.Nil(t, err)
		defer conn.Close()
		require.Nil(t, conn.SetDeadline(time.Now().Add(20*time.Second)))

		_, err = fmt.Fprintf(conn, "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n"+
			"Content-Type: application/json\r\nAccept-Encoding: gzip, deflate, br, zstd\r\n"+
			"Content-Length: %d\r\n\r\n%s", len(reqBody), reqBody)
		require.Nil(t, err)

		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.Nil(t, err)
		defer resp.Body.Close()
		assert.Empty(t, resp.Header.Get("Content-Encoding"))

		reader := bufio.NewReader(resp.Body)
		line, err := reader.ReadString('\n')
		require.Nil(t, err)
		assert.Contains(t, line, `"content":"hello"`)
		close(isReceived)

		rest, err := io.ReadAll(reader)
		require.Nil(t, err)
		assert.Contains(t, string(rest), "data: [DONE]")
		assert.True(t, <-isDelivered)
		assert.Equal(t, []string{"gzip"}, upstream.getAcceptEncoding())
	}
}

func TestServerMCPResponseEncoding(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstream := newEncodingUpstream(t)

	env := newMCPEnv(t, ctx)
	env.upstream = &tstSrvMCP{port: upstream.srv.Listener.Addr().(*net.TCPAddr).Port}
	env.start(t, ctx, &corev1.Service_Spec_Config_MCP{
		Plugins: []*corev1.Service_Spec_Config_MCP_Plugin{
			{
				Name: "guardrail",
				Condition: &corev1.Condition{
					Type: &corev1.Condition_MatchAny{
						MatchAny: true,
					},
				},
				Type: &corev1.Service_Spec_Config_MCP_Plugin_Guardrail_{
					Guardrail: &corev1.Service_Spec_Config_MCP_Plugin_Guardrail{
						Leg: corev1.Service_Spec_Config_MCP_Plugin_Guardrail_RESPONSE,
						Patterns: []*corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern{
							newDenyPattern(),
						},
					},
				},
			},
		},
	}, "")

	url := env.getURL("/mcp")

	for _, tc := range tstAcceptEncodings {
		for _, suffix := range []string{"", "-stream"} {
			t.Run(tc.name+suffix, func(t *testing.T) {
				res := doEncodingRequest(t, url, tc.values, newMCPToolCallBody(tstDeniedWord+suffix))
				assert.Equal(t, http.StatusForbidden, res.statusCode)
				assert.NotContains(t, res.body, tstDeniedWord)
				assert.Equal(t, tc.upstream, upstream.getAcceptEncoding())

				res = doEncodingRequest(t, url, tc.values, newMCPToolCallBody("report"+suffix))
				assert.Equal(t, http.StatusOK, res.statusCode)
				assert.Contains(t, res.body, `"text":"report`+suffix+`"`)
			})
		}
	}

	upstream.set("gzip", nil)
	res := doEncodingRequest(t, url, []string{"zstd"}, newMCPToolCallBody("report"))
	assert.Equal(t, http.StatusOK, res.statusCode)
	assert.Contains(t, res.body, `"text":"report"`)

	upstream.set("zstd", nil)
	res = doEncodingRequest(t, url, []string{"zstd"}, newMCPToolCallBody("report"))
	assert.Equal(t, http.StatusForbidden, res.statusCode)
	assert.Empty(t, res.header.Get("Content-Encoding"))
	assert.Contains(t, res.body, "not allowed by this Service")
}
