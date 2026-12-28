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

package llm

import (
	"net/http"
	"strings"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
)

func newPluginServiceMetrics() *metricutils.ServiceMetrics {
	return metricutils.NewServiceMetrics(func() *corev1.Service {
		return &corev1.Service{
			Metadata: &metav1.Metadata{Name: "llm.default"},
			Spec:     &corev1.Service_Spec{Mode: corev1.Service_Spec_LLM},
			Status: &corev1.Service_Status{
				NamespaceRef: &metav1.ObjectReference{Name: "default"},
			},
		}
	})
}

func listPluginResults(t *testing.T, reader *metricstest.Reader) []string {
	t.Helper()

	var ret []string
	for _, point := range reader.ListPoints(metrics.PluginResults.Definition) {
		typ, _ := point.Attributes.Value(metrics.AttrPluginType)
		leg, _ := point.Attributes.Value(metrics.AttrPluginLeg)
		result, _ := point.Attributes.Value(metrics.AttrPluginResult)
		assert.Equal(t, 1.0, point.Value)
		ret = append(ret, strings.Join([]string{typ.AsString(), leg.AsString(), result.AsString()}, "/"))
	}

	return ret
}

func TestPluginResults(t *testing.T) {
	downstream := newDownstream("8f1a9b7c-0000-0000-0000-000000000001")

	newSystem := func(mode corev1.Service_Spec_Config_LLM_Plugin_Prompt_System_Mode,
		content *corev1.Service_Spec_Config_LLM_Plugin_Prompt_Content) *corev1.Service_Spec_Config_LLM_Plugin {
		return newPlugin("prompt", &corev1.Service_Spec_Config_LLM_Plugin_Prompt{
			Type: &corev1.Service_Spec_Config_LLM_Plugin_Prompt_System_{
				System: &corev1.Service_Spec_Config_LLM_Plugin_Prompt_System{
					Mode:    mode,
					Content: content,
				},
			},
		})
	}
	newEvalContent := func(eval string) *corev1.Service_Spec_Config_LLM_Plugin_Prompt_Content {
		return &corev1.Service_Spec_Config_LLM_Plugin_Prompt_Content{
			Type: &corev1.Service_Spec_Config_LLM_Plugin_Prompt_Content_Eval{Eval: eval},
		}
	}
	newToolsFilter := func(name string,
		decision corev1.Service_Spec_Config_LLM_Plugin_Tools_Filter_Decision) *corev1.Service_Spec_Config_LLM_Plugin {
		return newPlugin("tools", &corev1.Service_Spec_Config_LLM_Plugin_Tools{
			Filters: []*corev1.Service_Spec_Config_LLM_Plugin_Tools_Filter{{
				Match:    &corev1.Service_Spec_Config_LLM_Plugin_Tools_Filter_Name{Name: name},
				Decision: decision,
			}},
		})
	}
	newModel := func(name string) *corev1.Service_Spec_Config_LLM_Model {
		return &corev1.Service_Spec_Config_LLM_Model{
			Type: &corev1.Service_Spec_Config_LLM_Model_Value{Value: name},
		}
	}
	newRegex := func(regex string,
		action corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern_Action) *corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern {
		return &corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern{
			Match:  &corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern_Regex{Regex: regex},
			Action: action,
		}
	}

	deny := corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern_DENY
	redact := corev1.Service_Spec_Config_LLM_Plugin_Guardrail_Pattern_REDACT
	request := corev1.Service_Spec_Config_LLM_Plugin_Guardrail_REQUEST
	response := corev1.Service_Spec_Config_LLM_Plugin_Guardrail_RESPONSE
	both := corev1.Service_Spec_Config_LLM_Plugin_Guardrail_BOTH
	total := corev1.Service_Spec_Config_LLM_Plugin_TokenRateLimit_TOTAL

	conditionError := newSystem(corev1.Service_Spec_Config_LLM_Plugin_Prompt_System_PREPEND, newContentValue("rules"))
	conditionError.Condition = &corev1.Condition{Type: &corev1.Condition_Match{Match: "1 / 0 == 1"}}

	invalidKey := newTokenRateLimit(100000, total)
	invalidKey.Key = &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key{
		Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_Key_Eval{Eval: "(((("},
	}

	failingEmbedding := newFakeEmbeddings(nil)
	failingEmbedding.setErr(true)
	embedding := newFakeEmbeddings(map[string][]float32{
		"Why does this Go program deadlock?": {1, 0, 0, 0},
		"What is the capital of Egypt?":      {0, 1, 0, 0},
		"Why is my Go service hanging?":      {0.99, 0.1, 0, 0},
		"Draw me a picture":                  {0, 0, 1, 0},
	})
	routerWithoutFallback := newSemanticRouterPlugin(embedding)
	routerWithoutFallback.FallbackModel = ""

	failingRateLimit := newFakeRateLimit()
	failingRateLimit.reserveErr = errors.New("Redis is down")
	llmResponse := &middlewares.LLMResponseInfo{
		UsageSource: middlewares.LLMUsageSourceProvider,
		Usage:       httputils.LLMUsage{InputTokens: 10, OutputTokens: 20, TotalTokens: 30},
	}
	failingReconcile := newFakeRateLimit()
	failingReconcile.reconcileErr = errors.New("Redis is down")
	failingVector := newFakeVector()
	failingVector.getErr = errors.New("the vector store is unavailable")

	for _, tc := range []struct {
		name       string
		opts       *pluginOpts
		plugin     *corev1.Service_Spec_Config_LLM_Plugin
		statusCode int
		results    []string
	}{
		{
			name: "ConditionError", plugin: conditionError,
			statusCode: 500, results: []string{"PROMPT/REQUEST/ERROR_DENIED"},
		},
		{
			name:       "Prompt",
			plugin:     newSystem(corev1.Service_Spec_Config_LLM_Plugin_Prompt_System_PREPEND, newContentValue("rules")),
			statusCode: 200, results: []string{"PROMPT/REQUEST/MODIFIED"},
		},
		{
			name:       "PromptEmpty",
			plugin:     newSystem(corev1.Service_Spec_Config_LLM_Plugin_Prompt_System_PREPEND, newContentValue("")),
			statusCode: 200, results: []string{"PROMPT/REQUEST/PASSED"},
		},
		{
			name:       "PromptDenied",
			plugin:     newSystem(corev1.Service_Spec_Config_LLM_Plugin_Prompt_System_REJECT, newContentValue("rules")),
			opts:       &pluginOpts{body: `{"model":"gpt-4o","messages":[{"role":"system","content":"1"},{"role":"user","content":"2"}]}`},
			statusCode: 403, results: []string{"PROMPT/REQUEST/DENIED"},
		},
		{
			name:       "PromptError",
			plugin:     newSystem(corev1.Service_Spec_Config_LLM_Plugin_Prompt_System_PREPEND, newEvalContent("((((")),
			statusCode: 500, results: []string{"PROMPT/REQUEST/ERROR_DENIED"},
		},
		{
			name:       "Tools",
			plugin:     newToolsFilter("read_*", corev1.Service_Spec_Config_LLM_Plugin_Tools_Filter_ALLOW),
			opts:       &pluginOpts{body: newChatBody("1")},
			statusCode: 200, results: []string{"TOOLS/REQUEST/PASSED"},
		},
		{
			name:       "ToolsModified",
			plugin:     newToolsFilter("delete_*", corev1.Service_Spec_Config_LLM_Plugin_Tools_Filter_REMOVE),
			opts:       &pluginOpts{body: newToolsBody()},
			statusCode: 200, results: []string{"TOOLS/REQUEST/MODIFIED"},
		},
		{
			name:       "ToolsDenied",
			plugin:     newToolsFilter("delete_*", corev1.Service_Spec_Config_LLM_Plugin_Tools_Filter_DENY),
			opts:       &pluginOpts{body: newToolsBody()},
			statusCode: 403, results: []string{"TOOLS/REQUEST/DENIED"},
		},
		{
			name: "Model", plugin: newPlugin("model", newModel("gpt-5")),
			statusCode: 200, results: []string{"MODEL/REQUEST/MODIFIED"},
		},
		{
			name: "ModelUnchanged", plugin: newPlugin("model", newModel("gpt-4o")),
			statusCode: 200, results: []string{"MODEL/REQUEST/PASSED"},
		},
		{
			name: "ModelError", plugin: newPlugin("model", newModel("invalid\n")),
			statusCode: 500, results: []string{"MODEL/REQUEST/ERROR_DENIED"},
		},
		{name: "ModelConfig", opts: &pluginOpts{model: newModel("gpt-5")}, statusCode: 200},
		{
			name:       "Reasoning",
			plugin:     newPlugin("reasoning", newReasoningLevelCfg(corev1.Service_Spec_Config_LLM_Reasoning_LOW)),
			statusCode: 200, results: []string{"REASONING/REQUEST/MODIFIED"},
		},
		{
			name: "ReasoningError", plugin: newPlugin("reasoning", newReasoningTokenBudgetCfg(1024)),
			statusCode: 400, results: []string{"REASONING/REQUEST/ERROR_DENIED"},
		},
		{
			name: "ReasoningConfig", statusCode: 200,
			opts: &pluginOpts{reasoning: newReasoningLevelCfg(corev1.Service_Spec_Config_LLM_Reasoning_LOW)},
		},
		{
			name: "TokenRateLimit", plugin: newPlugin("tpm", newTokenRateLimit(100000, total)),
			statusCode: 200, results: []string{"TOKEN_RATE_LIMIT/REQUEST/PASSED"},
		},
		{
			name: "TokenRateLimitReconcile", plugin: newPlugin("tpm", newTokenRateLimit(100000, total)),
			opts:       &pluginOpts{llmResponse: llmResponse},
			statusCode: 200, results: []string{"TOKEN_RATE_LIMIT/REQUEST/PASSED", "TOKEN_RATE_LIMIT/RESPONSE/PASSED"},
		},
		{
			name: "TokenRateLimitReconcileError", plugin: newPlugin("tpm", newTokenRateLimit(100000, total)),
			opts:       &pluginOpts{rateLimitC: failingReconcile, llmResponse: llmResponse},
			statusCode: 200, results: []string{"TOKEN_RATE_LIMIT/REQUEST/PASSED", "TOKEN_RATE_LIMIT/RESPONSE/ERROR_ALLOWED"},
		},
		{
			name: "TokenRateLimitDenied", plugin: newPlugin("tpm", newTokenRateLimit(1, total)),
			opts:       &pluginOpts{body: chatBodyWithMaxTokens},
			statusCode: 429, results: []string{"TOKEN_RATE_LIMIT/REQUEST/DENIED"},
		},
		{
			name: "TokenRateLimitError", plugin: newPlugin("tpm", newTokenRateLimit(1, total)),
			opts:       &pluginOpts{rateLimitC: failingRateLimit},
			statusCode: 200, results: []string{"TOKEN_RATE_LIMIT/REQUEST/ERROR_ALLOWED"},
		},
		{
			name: "TokenRateLimitKeyError", plugin: newPlugin("tpm", invalidKey),
			statusCode: 500, results: []string{"TOKEN_RATE_LIMIT/REQUEST/ERROR_DENIED"},
		},
		{
			name: "SemanticRouter", plugin: newPlugin("router", newSemanticRouterPlugin(embedding)),
			opts:       &pluginOpts{body: newChatBody("Why is my Go service hanging?"), embedding: embedding},
			statusCode: 200, results: []string{"SEMANTIC_ROUTER/REQUEST/MODIFIED"},
		},
		{
			name: "SemanticRouterNoMatch", plugin: newPlugin("router", routerWithoutFallback),
			opts:       &pluginOpts{body: newChatBody("Draw me a picture"), embedding: embedding},
			statusCode: 200, results: []string{"SEMANTIC_ROUTER/REQUEST/PASSED"},
		},
		{
			name: "SemanticRouterError", plugin: newPlugin("router", newSemanticRouterPlugin(failingEmbedding)),
			opts:       &pluginOpts{embedding: failingEmbedding},
			statusCode: 200, results: []string{"SEMANTIC_ROUTER/REQUEST/ERROR_ALLOWED"},
		},
		{
			name: "SemanticCacheMiss", plugin: newSemanticCachePlugin(nil),
			opts:       &pluginOpts{embedding: embedding},
			statusCode: 200, results: []string{"SEMANTIC_CACHE/REQUEST/PASSED"},
		},
		{
			name: "SemanticCacheError", plugin: newSemanticCachePlugin(nil),
			opts:       &pluginOpts{embedding: embedding, vectorC: failingVector},
			statusCode: 200, results: []string{"SEMANTIC_CACHE/REQUEST/ERROR_ALLOWED"},
		},
		{
			name: "Guardrail", plugin: newGuardrailPlugin("guard", request, newRegex("secret", deny)),
			statusCode: 200, results: []string{"GUARDRAIL/REQUEST/PASSED"},
		},
		{
			name: "GuardrailDenied", plugin: newGuardrailPlugin("guard", both, newRegex("secret", deny)),
			opts:       &pluginOpts{body: newChatBody("a secret")},
			statusCode: 403, results: []string{"GUARDRAIL/REQUEST/DENIED"},
		},
		{
			name: "GuardrailModified", plugin: newGuardrailPlugin("guard", request, newRegex("secret", redact)),
			opts:       &pluginOpts{body: newChatBody("a secret")},
			statusCode: 200, results: []string{"GUARDRAIL/REQUEST/MODIFIED"},
		},
		{
			name: "GuardrailPatternError", plugin: newGuardrailPlugin("guard", request, newRegex("((((", deny)),
			statusCode: 403, results: []string{"GUARDRAIL/REQUEST/ERROR_DENIED"},
		},
		{
			name: "GuardrailBoth", plugin: newGuardrailPlugin("guard", both, newRegex("secret", deny)),
			opts:       &pluginOpts{upstream: upstreamCompletion("an answer")},
			statusCode: 200, results: []string{"GUARDRAIL/REQUEST/PASSED", "GUARDRAIL/RESPONSE/PASSED"},
		},
		{
			name: "GuardrailResponseDenied", plugin: newGuardrailPlugin("guard", response, newRegex("secret", deny)),
			opts:       &pluginOpts{upstream: upstreamCompletion("a secret")},
			statusCode: 403, results: []string{"GUARDRAIL/RESPONSE/DENIED"},
		},
		{
			name: "GuardrailResponseError", plugin: newGuardrailPlugin("guard", response, newRegex("secret", deny)),
			opts: &pluginOpts{upstream: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Encoding", "br")
				w.Write([]byte("1"))
			}},
			statusCode: 403, results: []string{"GUARDRAIL/RESPONSE/ERROR_DENIED"},
		},
		{
			name: "GuardrailUpstreamError", plugin: newGuardrailPlugin("guard", response, newRegex("secret", deny)),
			opts: &pluginOpts{upstream: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadGateway)
			}},
			statusCode: 502,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := metricstest.New(t)

			opts := tc.opts
			if opts == nil {
				opts = &pluginOpts{}
			}
			if opts.body == "" {
				opts.body = newChatBody("Why is my Go service hanging?")
			}
			if tc.plugin != nil {
				opts.plugins = []*corev1.Service_Spec_Config_LLM_Plugin{tc.plugin}
			}
			opts.downstream = downstream
			opts.metrics = newPluginServiceMetrics()

			res := servePlugins(t, opts)
			assert.Equal(t, tc.statusCode, res.code)
			assert.ElementsMatch(t, tc.results, listPluginResults(t, reader))
		})
	}
}

func TestSemanticCacheHitResult(t *testing.T) {
	embedding := newFakeEmbeddings(nil)
	vectorC := newFakeVector()

	for _, result := range []string{
		"SEMANTIC_CACHE/REQUEST/PASSED",
		"SEMANTIC_CACHE/REQUEST/RESPONDED",
	} {
		reader := metricstest.New(t)
		servePlugins(t, &pluginOpts{
			body:      newChatBody("What is Octelium?"),
			embedding: embedding,
			vectorC:   vectorC,
			upstream:  upstreamCompletion("Octelium is a zero trust platform"),
			plugins: []*corev1.Service_Spec_Config_LLM_Plugin{
				newSemanticCachePlugin(nil),
			},
			downstream: newDownstream("8f1a9b7c-0000-0000-0000-000000000001"),
			metrics:    newPluginServiceMetrics(),
		})
		assert.Equal(t, []string{result}, listPluginResults(t, reader))
	}
}
