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

package httputils

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/json/jsontext"
	"hash/crc32"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/pkg/errors"
)

const (
	AnthropicVersionHeader  = "Anthropic-Version"
	AnthropicDefaultVersion = "2023-06-01"
)

const (
	maxLLMToolNames = 64
	maxLLMTools     = 256
	maxLLMStringLen = 256
	maxLLMWalkDepth = 24
	maxLLMWalkNodes = 200000
)

type LLMRequest struct {
	Protocol corev1.Service_Spec_Config_LLM_Protocol
	Route    corev1.RequestContext_Request_LLM_Route

	IsKnownRoute      bool
	HasBody           bool
	IsBodyValid       bool
	HasInvalidMembers bool

	Model          string
	IsModelTooLong bool
	Stream         bool

	MaxOutputTokens uint64

	HasTools           bool
	ToolCount          uint32
	ToolNames          []string
	MaxToolSchemaBytes uint32

	InputItemCount uint32
	HasImageInput  bool
	HasAudioInput  bool

	EstimatedInputTokens uint64
	EstimateQuality      corev1.RequestContext_Request_LLM_EstimateQuality
}

func (r *LLMRequest) GetProtocol() corev1.Service_Spec_Config_LLM_Protocol {
	if r == nil {
		return corev1.Service_Spec_Config_LLM_PROTOCOL_UNSET
	}
	return r.Protocol
}

func (r *LLMRequest) GetRoute() corev1.RequestContext_Request_LLM_Route {
	if r == nil {
		return corev1.RequestContext_Request_LLM_ROUTE_UNSET
	}
	return r.Route
}

func (r *LLMRequest) GetOperation() corev1.Service_Spec_Config_LLM_Operation {
	if r == nil {
		return corev1.Service_Spec_Config_LLM_OPERATION_UNSET
	}
	return GetLLMOperation(r.Route)
}

func GetLLMOperation(
	route corev1.RequestContext_Request_LLM_Route) corev1.Service_Spec_Config_LLM_Operation {

	switch route {
	case corev1.RequestContext_Request_LLM_CHAT_COMPLETIONS,
		corev1.RequestContext_Request_LLM_RESPONSES,
		corev1.RequestContext_Request_LLM_COMPLETIONS,
		corev1.RequestContext_Request_LLM_MESSAGES,
		corev1.RequestContext_Request_LLM_GENERATE_CONTENT,
		corev1.RequestContext_Request_LLM_CONVERSE:
		return corev1.Service_Spec_Config_LLM_GENERATE
	case corev1.RequestContext_Request_LLM_EMBEDDINGS,
		corev1.RequestContext_Request_LLM_EMBED_CONTENT:
		return corev1.Service_Spec_Config_LLM_EMBED
	case corev1.RequestContext_Request_LLM_MODERATIONS:
		return corev1.Service_Spec_Config_LLM_MODERATE
	case corev1.RequestContext_Request_LLM_COUNT_TOKENS:
		return corev1.Service_Spec_Config_LLM_COUNT_TOKENS
	case corev1.RequestContext_Request_LLM_MODELS_LIST:
		return corev1.Service_Spec_Config_LLM_LIST_MODELS
	case corev1.RequestContext_Request_LLM_MODELS_GET:
		return corev1.Service_Spec_Config_LLM_GET_MODEL
	case corev1.RequestContext_Request_LLM_INVOKE_MODEL:
		return corev1.Service_Spec_Config_LLM_RAW_INFERENCE
	default:
		return corev1.Service_Spec_Config_LLM_OPERATION_UNSET
	}
}

func (r *LLMRequest) GetModel() string {
	if r == nil {
		return ""
	}
	return r.Model
}

func (r *LLMRequest) GetStream() bool {
	if r == nil {
		return false
	}
	return r.Stream
}

func (r *LLMRequest) GetMaxOutputTokens() uint64 {
	if r == nil {
		return 0
	}
	return r.MaxOutputTokens
}

func (r *LLMRequest) GetToolCount() uint32 {
	if r == nil {
		return 0
	}
	return r.ToolCount
}

func (r *LLMRequest) GetMaxToolSchemaBytes() uint32 {
	if r == nil {
		return 0
	}
	return r.MaxToolSchemaBytes
}

func (r *LLMRequest) GetToolNames() []string {
	if r == nil {
		return nil
	}
	return r.ToolNames
}

func (r *LLMRequest) GetInputItemCount() uint32 {
	if r == nil {
		return 0
	}
	return r.InputItemCount
}

func (r *LLMRequest) GetHasImageInput() bool {
	if r == nil {
		return false
	}
	return r.HasImageInput
}

func (r *LLMRequest) GetHasAudioInput() bool {
	if r == nil {
		return false
	}
	return r.HasAudioInput
}

func (r *LLMRequest) GetEstimatedInputTokens() uint64 {
	if r == nil {
		return 0
	}
	return r.EstimatedInputTokens
}

func (r *LLMRequest) GetEstimateQuality() corev1.RequestContext_Request_LLM_EstimateQuality {
	if r == nil {
		return corev1.RequestContext_Request_LLM_ESTIMATE_QUALITY_UNSET
	}
	return r.EstimateQuality
}

func GetLLMProtocol(cfg *corev1.Service_Spec_Config_LLM) corev1.Service_Spec_Config_LLM_Protocol {
	switch cfg.GetProtocol() {
	case corev1.Service_Spec_Config_LLM_ANTHROPIC:
		return corev1.Service_Spec_Config_LLM_ANTHROPIC
	case corev1.Service_Spec_Config_LLM_GEMINI:
		return corev1.Service_Spec_Config_LLM_GEMINI
	case corev1.Service_Spec_Config_LLM_BEDROCK:
		return corev1.Service_Spec_Config_LLM_BEDROCK
	default:
		return corev1.Service_Spec_Config_LLM_OPENAI
	}
}

type llmRoute struct {
	method string
	path   string
	route  corev1.RequestContext_Request_LLM_Route
}

var llmRoutesOpenAI = []llmRoute{
	{http.MethodPost, "/v1/chat/completions", corev1.RequestContext_Request_LLM_CHAT_COMPLETIONS},
	{http.MethodPost, "/v1/responses", corev1.RequestContext_Request_LLM_RESPONSES},
	{http.MethodPost, "/v1/completions", corev1.RequestContext_Request_LLM_COMPLETIONS},
	{http.MethodPost, "/v1/embeddings", corev1.RequestContext_Request_LLM_EMBEDDINGS},
	{http.MethodPost, "/v1/moderations", corev1.RequestContext_Request_LLM_MODERATIONS},
	{http.MethodGet, "/v1/models", corev1.RequestContext_Request_LLM_MODELS_LIST},
}

var llmRoutesAnthropic = []llmRoute{
	{http.MethodPost, "/v1/messages", corev1.RequestContext_Request_LLM_MESSAGES},
	{http.MethodPost, "/v1/messages/count_tokens", corev1.RequestContext_Request_LLM_COUNT_TOKENS},
	{http.MethodGet, "/v1/models", corev1.RequestContext_Request_LLM_MODELS_LIST},
}

const llmModelsPrefix = "/v1/models/"

const llmGeminiModelsPath = "/v1beta/models"

const llmBedrockModelPrefix = "/model/"

const LLMVersionPrefix = "/v1"

const llmGeminiVersionPrefix = "/v1beta"

func GetLLMVersionPrefix(protocol corev1.Service_Spec_Config_LLM_Protocol) string {
	switch protocol {
	case corev1.Service_Spec_Config_LLM_GEMINI:
		return llmGeminiVersionPrefix
	case corev1.Service_Spec_Config_LLM_BEDROCK:
		return ""
	default:
		return LLMVersionPrefix
	}
}

func getLLMRoutes(protocol corev1.Service_Spec_Config_LLM_Protocol) []llmRoute {
	switch protocol {
	case corev1.Service_Spec_Config_LLM_ANTHROPIC:
		return llmRoutesAnthropic
	default:
		return llmRoutesOpenAI
	}
}

type llmRouteMatch struct {
	route    corev1.RequestContext_Request_LLM_Route
	model    string
	isStream bool
}

func MatchLLMRoute(protocol corev1.Service_Spec_Config_LLM_Protocol,
	method, path string) (corev1.RequestContext_Request_LLM_Route, bool) {

	match, ok := matchLLMRoute(protocol, method, path)
	if !ok {
		return corev1.RequestContext_Request_LLM_ROUTE_UNSET, false
	}

	return match.route, true
}

func matchLLMRoute(protocol corev1.Service_Spec_Config_LLM_Protocol,
	method, path string) (*llmRouteMatch, bool) {

	switch protocol {
	case corev1.Service_Spec_Config_LLM_GEMINI:
		return matchLLMRouteGemini(method, path)
	case corev1.Service_Spec_Config_LLM_BEDROCK:
		return matchLLMRouteBedrock(method, path)
	}

	for _, route := range getLLMRoutes(protocol) {
		if route.path != path {
			continue
		}
		if route.method != method {
			return nil, false
		}
		return &llmRouteMatch{route: route.route}, true
	}

	if strings.HasPrefix(path, llmModelsPrefix) {
		model := path[len(llmModelsPrefix):]
		if model == "" || strings.Contains(model, "/") {
			return nil, false
		}
		if method != http.MethodGet {
			return nil, false
		}
		return &llmRouteMatch{
			route: corev1.RequestContext_Request_LLM_MODELS_GET,
			model: model,
		}, true
	}

	return nil, false
}

func matchLLMRouteGemini(method, path string) (*llmRouteMatch, bool) {
	if path == llmGeminiModelsPath {
		if method != http.MethodGet {
			return nil, false
		}
		return &llmRouteMatch{
			route: corev1.RequestContext_Request_LLM_MODELS_LIST,
		}, true
	}

	if !strings.HasPrefix(path, llmGeminiModelsPath+"/") {
		return nil, false
	}

	rest := path[len(llmGeminiModelsPath)+1:]
	if rest == "" || strings.Contains(rest, "/") {
		return nil, false
	}

	model, verb, hasVerb := strings.Cut(rest, ":")
	if model == "" {
		return nil, false
	}

	if !hasVerb {
		if method != http.MethodGet {
			return nil, false
		}
		return &llmRouteMatch{
			route: corev1.RequestContext_Request_LLM_MODELS_GET,
			model: model,
		}, true
	}

	if method != http.MethodPost {
		return nil, false
	}

	switch verb {
	case "generateContent":
		return &llmRouteMatch{
			route: corev1.RequestContext_Request_LLM_GENERATE_CONTENT,
			model: model,
		}, true
	case "streamGenerateContent":
		return &llmRouteMatch{
			route:    corev1.RequestContext_Request_LLM_GENERATE_CONTENT,
			model:    model,
			isStream: true,
		}, true
	case "countTokens":
		return &llmRouteMatch{
			route: corev1.RequestContext_Request_LLM_COUNT_TOKENS,
			model: model,
		}, true
	case "embedContent", "batchEmbedContents":
		return &llmRouteMatch{
			route: corev1.RequestContext_Request_LLM_EMBED_CONTENT,
			model: model,
		}, true
	default:
		return nil, false
	}
}

func matchLLMRouteBedrock(method, path string) (*llmRouteMatch, bool) {
	if !strings.HasPrefix(path, llmBedrockModelPrefix) {
		return nil, false
	}

	rest := path[len(llmBedrockModelPrefix):]

	idx := strings.LastIndex(rest, "/")
	if idx <= 0 {
		return nil, false
	}

	model, verb := rest[:idx], rest[idx+1:]

	if method != http.MethodPost {
		return nil, false
	}

	switch verb {
	case "converse":
		return &llmRouteMatch{
			route: corev1.RequestContext_Request_LLM_CONVERSE,
			model: model,
		}, true
	case "converse-stream":
		return &llmRouteMatch{
			route:    corev1.RequestContext_Request_LLM_CONVERSE,
			model:    model,
			isStream: true,
		}, true
	case "invoke":
		return &llmRouteMatch{
			route: corev1.RequestContext_Request_LLM_INVOKE_MODEL,
			model: model,
		}, true
	case "invoke-with-response-stream":
		return &llmRouteMatch{
			route:    corev1.RequestContext_Request_LLM_INVOKE_MODEL,
			model:    model,
			isStream: true,
		}, true
	default:
		return nil, false
	}
}

func GetLLMRoutePath(protocol corev1.Service_Spec_Config_LLM_Protocol,
	route corev1.RequestContext_Request_LLM_Route, model string,
	isStream bool) (string, string, string) {

	switch protocol {
	case corev1.Service_Spec_Config_LLM_GEMINI:
		verb := "generateContent"
		var query string
		if isStream {
			verb = "streamGenerateContent"
			query = "alt=sse"
		}
		return llmGeminiModelsPath + "/" + model + ":" + verb,
			llmGeminiModelsPath + "/" + url.PathEscape(model) + ":" + verb, query
	case corev1.Service_Spec_Config_LLM_BEDROCK:
		verb := "converse"
		if isStream {
			verb = "converse-stream"
		}
		return llmBedrockModelPrefix + model + "/" + verb,
			llmBedrockModelPrefix + url.PathEscape(model) + "/" + verb, ""
	case corev1.Service_Spec_Config_LLM_ANTHROPIC:
		return "/v1/messages", "", ""
	default:
		return "/v1/chat/completions", "", ""
	}
}

func IsLLMModelInPath(protocol corev1.Service_Spec_Config_LLM_Protocol) bool {
	switch protocol {
	case corev1.Service_Spec_Config_LLM_GEMINI,
		corev1.Service_Spec_Config_LLM_BEDROCK:
		return true
	default:
		return false
	}
}

func GetLLMModelPath(protocol corev1.Service_Spec_Config_LLM_Protocol,
	path string) string {

	switch protocol {
	case corev1.Service_Spec_Config_LLM_GEMINI:
		rest, ok := strings.CutPrefix(path, llmGeminiModelsPath+"/")
		if !ok {
			return ""
		}
		model, _, hasVerb := strings.Cut(rest, ":")
		if !hasVerb {
			return ""
		}
		return model
	case corev1.Service_Spec_Config_LLM_BEDROCK:
		rest, ok := strings.CutPrefix(path, llmBedrockModelPrefix)
		if !ok {
			return ""
		}
		idx := strings.LastIndex(rest, "/")
		if idx <= 0 {
			return ""
		}
		return rest[:idx]
	default:
		return ""
	}
}

func SetLLMModelPath(protocol corev1.Service_Spec_Config_LLM_Protocol,
	path, model string) (string, string) {

	switch protocol {
	case corev1.Service_Spec_Config_LLM_GEMINI:
		rest, ok := strings.CutPrefix(path, llmGeminiModelsPath+"/")
		if !ok {
			return "", ""
		}
		_, verb, hasVerb := strings.Cut(rest, ":")
		if !hasVerb {
			return "", ""
		}
		return llmGeminiModelsPath + "/" + model + ":" + verb,
			llmGeminiModelsPath + "/" + url.PathEscape(model) + ":" + verb
	case corev1.Service_Spec_Config_LLM_BEDROCK:
		rest, ok := strings.CutPrefix(path, llmBedrockModelPrefix)
		if !ok {
			return "", ""
		}
		idx := strings.LastIndex(rest, "/")
		if idx <= 0 {
			return "", ""
		}
		verb := rest[idx+1:]
		return llmBedrockModelPrefix + model + "/" + verb,
			llmBedrockModelPrefix + url.PathEscape(model) + "/" + verb
	default:
		return "", ""
	}
}

func isLLMStreamInBody(protocol corev1.Service_Spec_Config_LLM_Protocol) bool {
	switch protocol {
	case corev1.Service_Spec_Config_LLM_GEMINI,
		corev1.Service_Spec_Config_LLM_BEDROCK:
		return false
	default:
		return true
	}
}

func IsLLMRouteBodyParsed(route corev1.RequestContext_Request_LLM_Route) bool {
	switch route {
	case corev1.RequestContext_Request_LLM_CHAT_COMPLETIONS,
		corev1.RequestContext_Request_LLM_RESPONSES,
		corev1.RequestContext_Request_LLM_COMPLETIONS,
		corev1.RequestContext_Request_LLM_EMBEDDINGS,
		corev1.RequestContext_Request_LLM_MODERATIONS,
		corev1.RequestContext_Request_LLM_MESSAGES,
		corev1.RequestContext_Request_LLM_COUNT_TOKENS,
		corev1.RequestContext_Request_LLM_GENERATE_CONTENT,
		corev1.RequestContext_Request_LLM_EMBED_CONTENT,
		corev1.RequestContext_Request_LLM_CONVERSE:
		return true
	default:
		return false
	}
}

func IsLLMRouteStreamable(route corev1.RequestContext_Request_LLM_Route) bool {
	switch route {
	case corev1.RequestContext_Request_LLM_CHAT_COMPLETIONS,
		corev1.RequestContext_Request_LLM_RESPONSES,
		corev1.RequestContext_Request_LLM_COMPLETIONS,
		corev1.RequestContext_Request_LLM_MESSAGES,
		corev1.RequestContext_Request_LLM_GENERATE_CONTENT,
		corev1.RequestContext_Request_LLM_CONVERSE,
		corev1.RequestContext_Request_LLM_INVOKE_MODEL:
		return true
	default:
		return false
	}
}

type llmEnvelope struct {
	Model  json.RawMessage `json:"model"`
	Stream json.RawMessage `json:"stream"`

	MaxTokens           json.RawMessage `json:"max_tokens"`
	MaxCompletionTokens json.RawMessage `json:"max_completion_tokens"`
	MaxOutputTokens     json.RawMessage `json:"max_output_tokens"`

	Messages     json.RawMessage `json:"messages"`
	Input        json.RawMessage `json:"input"`
	Prompt       json.RawMessage `json:"prompt"`
	Instructions json.RawMessage `json:"instructions"`
	System       json.RawMessage `json:"system"`

	Tools json.RawMessage `json:"tools"`

	Contents          json.RawMessage      `json:"contents"`
	SystemInstruction json.RawMessage      `json:"systemInstruction"`
	GenerationConfig  *llmGenerationConfig `json:"generationConfig"`

	Content                json.RawMessage `json:"content"`
	Requests               json.RawMessage `json:"requests"`
	GenerateContentRequest json.RawMessage `json:"generateContentRequest"`
	CachedContent          json.RawMessage `json:"cachedContent"`

	InferenceConfig *llmInferenceConfig `json:"inferenceConfig"`
	ToolConfig      *llmToolConfig      `json:"toolConfig"`
}

type llmGenerationConfig struct {
	MaxOutputTokens json.RawMessage `json:"maxOutputTokens"`
}

type llmInferenceConfig struct {
	MaxTokens json.RawMessage `json:"maxTokens"`
}

type llmToolConfig struct {
	Tools json.RawMessage `json:"tools"`
}

type llmToolGroup struct {
	FunctionDeclarations []json.RawMessage `json:"functionDeclarations"`
}

type llmGeminiEnvelope struct {
	SystemInstruction      *llmGeminiContent   `json:"systemInstruction" alias:"system_instruction"`
	Contents               []llmGeminiContent  `json:"contents"`
	Content                *llmGeminiContent   `json:"content"`
	Requests               []llmGeminiEnvelope `json:"requests"`
	GenerateContentRequest *llmGeminiEnvelope  `json:"generateContentRequest" alias:"generate_content_request"`
	CachedContent          json.RawMessage     `json:"cachedContent" alias:"cached_content"`

	GenerationConfig *struct {
		MaxOutputTokens json.RawMessage `json:"maxOutputTokens" alias:"max_output_tokens"`
		ThinkingConfig  *struct {
			ThinkingBudget  json.RawMessage `json:"thinkingBudget" alias:"thinking_budget"`
			IncludeThoughts json.RawMessage `json:"includeThoughts" alias:"include_thoughts"`
		} `json:"thinkingConfig" alias:"thinking_config"`
	} `json:"generationConfig" alias:"generation_config"`

	Tools []struct {
		FunctionDeclarations json.RawMessage `json:"functionDeclarations" alias:"function_declarations"`
	} `json:"tools"`

	ToolConfig *struct {
		FunctionCallingConfig *struct {
			AllowedFunctionNames json.RawMessage `json:"allowedFunctionNames" alias:"allowed_function_names"`
		} `json:"functionCallingConfig" alias:"function_calling_config"`
	} `json:"toolConfig" alias:"tool_config"`
}

type llmGeminiContent struct {
	Parts []struct {
		FunctionCall     json.RawMessage `json:"functionCall" alias:"function_call"`
		FunctionResponse json.RawMessage `json:"functionResponse" alias:"function_response"`
	} `json:"parts"`
}

type llmTool struct {
	Name        string          `json:"name"`
	Function    *llmToolFn      `json:"function"`
	InputSchema json.RawMessage `json:"input_schema"`
	Parameters  json.RawMessage `json:"parameters"`
	ToolSpec    *llmToolSpec    `json:"toolSpec"`
}

type llmToolFn struct {
	Name       string          `json:"name"`
	Parameters json.RawMessage `json:"parameters"`
}

type llmToolSpec struct {
	Name        string          `json:"name"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

func (t *llmTool) schemaLen() int {
	switch {
	case len(t.InputSchema) > 0:
		return len(t.InputSchema)
	case t.Function != nil && len(t.Function.Parameters) > 0:
		return len(t.Function.Parameters)
	case t.ToolSpec != nil && len(t.ToolSpec.InputSchema) > 0:
		return len(t.ToolSpec.InputSchema)
	default:
		return len(t.Parameters)
	}
}

func (e *llmEnvelope) toolsRaw(
	protocol corev1.Service_Spec_Config_LLM_Protocol) (json.RawMessage, error) {

	switch protocol {
	case corev1.Service_Spec_Config_LLM_GEMINI:
		return flattenLLMToolGroups(e.Tools)
	case corev1.Service_Spec_Config_LLM_BEDROCK:
		if e.ToolConfig == nil {
			return nil, nil
		}
		return e.ToolConfig.Tools, nil
	default:
		return e.Tools, nil
	}
}

func flattenLLMToolGroups(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}

	var groups []json.RawMessage
	if err := json.Unmarshal(raw, &groups); err != nil {
		return nil, err
	}

	var ret []json.RawMessage
	for _, rawGroup := range groups {
		group := &llmToolGroup{}
		if err := unmarshalLLMObject(rawGroup, group); err != nil {
			return nil, err
		}
		if len(group.FunctionDeclarations) == 0 {
			ret = append(ret, rawGroup)
			continue
		}
		ret = append(ret, group.FunctionDeclarations...)
	}

	if len(ret) == 0 {
		return nil, nil
	}

	out, err := json.Marshal(ret)
	if err != nil {
		return nil, err
	}

	return out, nil
}

func (e *llmEnvelope) inputRaw(
	protocol corev1.Service_Spec_Config_LLM_Protocol) []json.RawMessage {

	switch protocol {
	case corev1.Service_Spec_Config_LLM_GEMINI:
		return []json.RawMessage{e.SystemInstruction, e.Contents, e.Content,
			e.Requests, e.GenerateContentRequest}
	case corev1.Service_Spec_Config_LLM_BEDROCK:
		return []json.RawMessage{e.System, e.Messages}
	default:
		return []json.RawMessage{
			e.Instructions, e.System, e.Prompt, e.Messages, e.Input,
		}
	}
}

func (e *llmEnvelope) maxOutputTokensRaw(
	protocol corev1.Service_Spec_Config_LLM_Protocol) []json.RawMessage {

	switch protocol {
	case corev1.Service_Spec_Config_LLM_GEMINI:
		if e.GenerationConfig == nil {
			return nil
		}
		return []json.RawMessage{e.GenerationConfig.MaxOutputTokens}
	case corev1.Service_Spec_Config_LLM_BEDROCK:
		if e.InferenceConfig == nil {
			return nil
		}
		return []json.RawMessage{e.InferenceConfig.MaxTokens}
	default:
		return []json.RawMessage{
			e.MaxOutputTokens, e.MaxCompletionTokens, e.MaxTokens,
		}
	}
}

func ParseLLMRequest(req *http.Request,
	protocol corev1.Service_Spec_Config_LLM_Protocol, body []byte) *LLMRequest {

	ret := &LLMRequest{
		Protocol:        GetLLMProtocol(&corev1.Service_Spec_Config_LLM{Protocol: protocol}),
		EstimateQuality: corev1.RequestContext_Request_LLM_UNAVAILABLE,
	}

	if req == nil || req.URL == nil {
		return ret
	}

	match, isKnownRoute := matchLLMRoute(ret.Protocol, req.Method, req.URL.Path)
	ret.IsKnownRoute = isKnownRoute

	if !ret.IsKnownRoute {
		return ret
	}

	ret.Route = match.route
	ret.Stream = match.isStream
	ret.setModel(match.model)

	if !IsLLMRouteBodyParsed(ret.Route) {
		return ret
	}

	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) == 0 {
		return ret
	}

	ret.HasBody = true

	if trimmed[0] != '{' {
		return ret
	}

	env := &llmEnvelope{}
	if err := json.Unmarshal(body, env); err != nil {
		return ret
	}

	ret.IsBodyValid = true

	if !jsontext.Value(body).IsValid() || hasLLMMemberAlias(body, reflect.TypeFor[llmEnvelope]()) {
		ret.HasInvalidMembers = true
		return ret
	}

	if ret.Protocol == corev1.Service_Spec_Config_LLM_GEMINI &&
		hasLLMMemberAlias(body, reflect.TypeFor[llmGeminiEnvelope]()) {
		ret.HasInvalidMembers = true
		return ret
	}

	if len(env.Model) > 0 && ret.Model == "" && !ret.IsModelTooLong {
		var v string
		if err := json.Unmarshal(env.Model, &v); err != nil {
			ret.HasInvalidMembers = true
			return ret
		}
		ret.setModel(v)
	}

	if len(env.Stream) > 0 && isLLMStreamInBody(ret.Protocol) {
		var v bool
		if err := json.Unmarshal(env.Stream, &v); err != nil {
			ret.HasInvalidMembers = true
			return ret
		}
		ret.Stream = v
	}

	for _, raw := range env.maxOutputTokensRaw(ret.Protocol) {
		if len(raw) == 0 {
			continue
		}
		var v uint64
		if err := json.Unmarshal(raw, &v); err != nil {
			ret.HasInvalidMembers = true
			return ret
		}
		ret.MaxOutputTokens = max(ret.MaxOutputTokens, v)
	}

	walker := &llmTextWalker{}

	if len(env.CachedContent) > 0 {
		walker.isTruncated = true
	}

	for _, raw := range env.inputRaw(ret.Protocol) {
		if len(raw) == 0 {
			continue
		}
		ret.InputItemCount += countLLMItems(raw)
		walker.walkRaw(raw, 0)
	}

	toolsRaw, err := env.toolsRaw(ret.Protocol)
	if err != nil {
		ret.HasInvalidMembers = true
		return ret
	}

	if err := ret.parseTools(toolsRaw, walker); err != nil {
		ret.HasInvalidMembers = true
		return ret
	}

	ret.HasImageInput = walker.hasImage
	ret.HasAudioInput = walker.hasAudio

	ret.EstimatedInputTokens = walker.estimate(ret.InputItemCount, ret.ToolCount)
	ret.EstimateQuality = func() corev1.RequestContext_Request_LLM_EstimateQuality {
		if walker.hasImage || walker.hasAudio || walker.isTruncated {
			return corev1.RequestContext_Request_LLM_PARTIAL
		}
		return corev1.RequestContext_Request_LLM_COMPLETE
	}()

	return ret
}

func (r *LLMRequest) setModel(arg string) {
	if arg == "" {
		return
	}
	if len(arg) > maxLLMStringLen {
		r.IsModelTooLong = true
		return
	}
	r.Model = arg
}

func (r *LLMRequest) parseTools(raw json.RawMessage, walker *llmTextWalker) error {
	if len(raw) == 0 {
		return nil
	}

	var tools []json.RawMessage
	if err := json.Unmarshal(raw, &tools); err != nil {
		return err
	}

	if len(tools) == 0 {
		return nil
	}

	r.HasTools = true
	r.ToolCount = uint32(len(tools))

	if len(tools) > maxLLMTools {
		return errors.Errorf("Too many LLM tools: %d", len(tools))
	}

	for _, rawTool := range tools {
		tool := &llmTool{}
		if err := unmarshalLLMObject(rawTool, tool); err != nil {
			return err
		}

		name, err := tool.getName()
		if err != nil {
			return err
		}
		if len(name) > maxLLMStringLen {
			return errors.Errorf("LLM tool name is too long")
		}
		if name != "" {
			r.ToolNames = append(r.ToolNames, name)
		}

		if n := tool.schemaLen(); n > int(r.MaxToolSchemaBytes) {
			r.MaxToolSchemaBytes = uint32(n)
		}

		walker.walkRaw(rawTool, 0)
	}

	sort.Strings(r.ToolNames)

	return nil
}

func (t *llmTool) getName() (string, error) {
	names := []string{t.Name}
	if t.Function != nil {
		names = append(names, t.Function.Name)
	}
	if t.ToolSpec != nil {
		names = append(names, t.ToolSpec.Name)
	}

	var ret string
	for _, name := range names {
		switch {
		case name == "":
		case ret == "":
			ret = name
		case name != ret:
			return "", errors.Errorf("Ambiguous LLM tool name")
		}
	}

	return ret, nil
}

func unmarshalLLMObject(raw json.RawMessage, v any) error {
	if hasLLMMemberAlias(raw, reflect.TypeOf(v).Elem()) {
		return errors.Errorf("Ambiguous LLM member")
	}

	return json.Unmarshal(raw, v)
}

func hasLLMMemberAlias(raw json.RawMessage, typ reflect.Type) bool {
	return hasLLMMemberAliasDepth(raw, typ, 0)
}

func hasLLMMemberAliasDepth(raw json.RawMessage, typ reflect.Type, depth int) bool {
	if len(raw) == 0 {
		return false
	}
	if depth > maxLLMWalkDepth {
		return true
	}

	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ.Kind() == reflect.Slice && typ.Elem().Kind() == reflect.Struct {
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return false
		}
		for _, item := range items {
			if hasLLMMemberAliasDepth(item, typ.Elem(), depth+1) {
				return true
			}
		}
		return false
	}
	if typ.Kind() != reflect.Struct {
		return false
	}

	obj := make(map[string]json.RawMessage)
	if err := json.Unmarshal(raw, &obj); err != nil {
		return false
	}

	for i := range typ.NumField() {
		field := typ.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		alias := field.Tag.Get("alias")

		for k := range obj {
			if k != name && strings.EqualFold(k, name) ||
				alias != "" && strings.EqualFold(k, alias) {
				return true
			}
		}

		if hasLLMMemberAliasDepth(obj[name], field.Type, depth+1) {
			return true
		}
	}

	return false
}

func countLLMItems(raw json.RawMessage) uint32 {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return 1
	}

	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return 1
	}

	return uint32(len(items))
}

type llmTextWalker struct {
	asciiBytes    uint64
	nonASCIIBytes uint64

	imageCount uint64

	hasImage bool
	hasAudio bool

	nodes       int
	isTruncated bool
}

var llmBinaryKeys = map[string]struct{}{
	"data":        {},
	"url":         {},
	"image_url":   {},
	"file_data":   {},
	"b64_json":    {},
	"bytes":       {},
	"fileUri":     {},
	"file_uri":    {},
	"inlineData":  {},
	"inline_data": {},
	"fileData":    {},
}

func (w *llmTextWalker) walkRaw(raw json.RawMessage, depth int) {
	var val any
	if err := json.Unmarshal(raw, &val); err != nil {
		return
	}
	w.walk(val, depth)
}

func (w *llmTextWalker) walk(val any, depth int) {
	if depth > maxLLMWalkDepth {
		w.isTruncated = true
		return
	}

	w.nodes++
	if w.nodes > maxLLMWalkNodes {
		w.isTruncated = true
		return
	}

	switch v := val.(type) {
	case string:
		w.addText(v)
	case []any:
		for _, itm := range v {
			w.walk(itm, depth+1)
		}
	case map[string]any:
		w.walkObject(v, depth)
	}
}

func (w *llmTextWalker) walkObject(obj map[string]any, depth int) {
	switch getLLMModality(obj) {
	case llmModalityImage:
		w.hasImage = true
		w.imageCount++
	case llmModalityAudio:
		w.hasAudio = true
	case llmModalityOpaque:
		w.isTruncated = true
	}

	for key, val := range obj {
		if _, ok := llmBinaryKeys[key]; ok {
			continue
		}
		w.walk(val, depth+1)
	}
}

type llmModality int

const (
	llmModalityNone llmModality = iota
	llmModalityImage
	llmModalityAudio
	llmModalityOpaque
)

func getLLMModality(obj map[string]any) llmModality {
	if typ, ok := obj["type"].(string); ok {
		switch typ {
		case "image", "image_url", "input_image":
			return llmModalityImage
		case "audio", "input_audio", "input_audio_buffer":
			return llmModalityAudio
		case "document", "file", "input_file":
			return llmModalityOpaque
		}
	}

	if src, ok := obj["source"].(map[string]any); ok {
		if mediaType, ok := src["media_type"].(string); ok {
			return getLLMMediaModality(mediaType)
		}
	}

	for _, key := range []string{"inlineData", "inline_data", "fileData", "file_data"} {
		src, ok := obj[key].(map[string]any)
		if !ok {
			continue
		}
		for _, cur := range []string{"mimeType", "mime_type"} {
			if mimeType, ok := src[cur].(string); ok {
				return getLLMMediaModality(mimeType)
			}
		}
		return llmModalityOpaque
	}

	if _, ok := obj["image"].(map[string]any); ok {
		return llmModalityImage
	}

	for _, key := range []string{"video", "document"} {
		if _, ok := obj[key].(map[string]any); ok {
			return llmModalityOpaque
		}
	}

	return llmModalityNone
}

func getLLMMediaModality(mediaType string) llmModality {
	switch {
	case strings.HasPrefix(mediaType, "image/"):
		return llmModalityImage
	case strings.HasPrefix(mediaType, "audio/"):
		return llmModalityAudio
	default:
		return llmModalityOpaque
	}
}

func (w *llmTextWalker) addText(arg string) {
	for i := 0; i < len(arg); i++ {
		if arg[i] < 0x80 {
			w.asciiBytes++
		} else {
			w.nonASCIIBytes++
		}
	}
}

const (
	llmASCIIBytesPerToken    = 4
	llmNonASCIIBytesPerToken = 2

	llmTokensPerInputItem = 4
	llmTokensPerTool      = 8

	llmTokensPerImage = 1000
)

func (w *llmTextWalker) estimate(inputItemCount, toolCount uint32) uint64 {
	ret := ceilDiv(w.asciiBytes, llmASCIIBytesPerToken) +
		ceilDiv(w.nonASCIIBytes, llmNonASCIIBytesPerToken) +
		uint64(inputItemCount)*llmTokensPerInputItem +
		uint64(toolCount)*llmTokensPerTool +
		w.imageCount*llmTokensPerImage

	return ret
}

func ceilDiv(arg, divisor uint64) uint64 {
	if arg == 0 {
		return 0
	}
	return (arg + divisor - 1) / divisor
}

type LLMUsage struct {
	InputTokens  uint64
	OutputTokens uint64
	TotalTokens  uint64

	CacheReadInputTokens     uint64
	CacheCreationInputTokens uint64

	ReasoningTokens uint64

	IsSet bool

	providerTotalTokens uint64
	cacheTokensAdditive bool
}

func (u *LLMUsage) Merge(arg LLMUsage) {
	if !arg.IsSet {
		return
	}

	if arg.InputTokens > 0 {
		u.InputTokens = arg.InputTokens
	}
	if arg.OutputTokens > 0 {
		u.OutputTokens = arg.OutputTokens
	}
	if arg.CacheReadInputTokens > 0 {
		u.CacheReadInputTokens = arg.CacheReadInputTokens
	}
	if arg.CacheCreationInputTokens > 0 {
		u.CacheCreationInputTokens = arg.CacheCreationInputTokens
	}
	if arg.ReasoningTokens > 0 {
		u.ReasoningTokens = arg.ReasoningTokens
	}
	if arg.providerTotalTokens > 0 {
		u.providerTotalTokens = arg.providerTotalTokens
	}
	if arg.cacheTokensAdditive {
		u.cacheTokensAdditive = true
	}

	u.setTotalTokens()
	u.IsSet = true
}

func (u *LLMUsage) setTotalTokens() {
	if u.providerTotalTokens > 0 {
		u.TotalTokens = u.providerTotalTokens
		return
	}

	u.TotalTokens = u.InputTokens + u.OutputTokens
	if u.cacheTokensAdditive {
		u.TotalTokens += u.CacheReadInputTokens + u.CacheCreationInputTokens
	}
}

type LLMResponse struct {
	ResponseID string
	Model      string

	FinishReason string

	Usage LLMUsage

	ToolNames            []string
	ToolCallCount        uint32
	IsToolNamesTruncated bool

	HasContentDelta bool
}

func GetLLMFinishReason(
	arg string) corev1.AccessLog_Entry_Info_LLM_FinishReason {

	switch strings.ToLower(strings.TrimSpace(arg)) {
	case "":
		return corev1.AccessLog_Entry_Info_LLM_FINISH_REASON_UNSET
	case "stop", "end_turn", "stop_sequence", "completed", "finished":
		return corev1.AccessLog_Entry_Info_LLM_STOP
	case "length", "max_tokens", "model_length", "incomplete":
		return corev1.AccessLog_Entry_Info_LLM_LENGTH
	case "tool_calls", "tool_use", "function_call", "malformed_function_call":
		return corev1.AccessLog_Entry_Info_LLM_TOOL_CALL
	case "content_filter", "content_filtered", "safety", "recitation",
		"refusal", "guardrail_intervened", "blocklist", "prohibited_content":
		return corev1.AccessLog_Entry_Info_LLM_CONTENT_FILTER
	case "error", "failed", "unexpected_tool_call":
		return corev1.AccessLog_Entry_Info_LLM_ERROR
	default:
		return corev1.AccessLog_Entry_Info_LLM_OTHER
	}
}

type llmResponseEnvelope struct {
	ID    json.RawMessage `json:"id"`
	Model json.RawMessage `json:"model"`
	Type  json.RawMessage `json:"type"`

	Usage *llmUsageJSON `json:"usage"`

	Choices []struct {
		FinishReason string          `json:"finish_reason"`
		Delta        json.RawMessage `json:"delta"`
		Text         string          `json:"text"`
	} `json:"choices"`

	StopReason string `json:"stop_reason"`
	Status     string `json:"status"`

	Delta json.RawMessage `json:"delta"`

	Response json.RawMessage `json:"response"`
	Message  json.RawMessage `json:"message"`

	StopReasonCamel string `json:"stopReason"`

	Output json.RawMessage `json:"output"`

	Candidates []struct {
		FinishReason string          `json:"finishReason"`
		Content      json.RawMessage `json:"content"`
	} `json:"candidates"`

	UsageMetadata *llmUsageGemini `json:"usageMetadata"`

	ModelVersion json.RawMessage `json:"modelVersion"`
	ResponseID   json.RawMessage `json:"responseId"`
}

type llmUsageGemini struct {
	PromptTokenCount        uint64 `json:"promptTokenCount"`
	CandidatesTokenCount    uint64 `json:"candidatesTokenCount"`
	TotalTokenCount         uint64 `json:"totalTokenCount"`
	ThoughtsTokenCount      uint64 `json:"thoughtsTokenCount"`
	CachedContentTokenCount uint64 `json:"cachedContentTokenCount"`
}

func (u *llmUsageGemini) toUsage() LLMUsage {
	ret := LLMUsage{
		InputTokens:          u.PromptTokenCount,
		OutputTokens:         u.CandidatesTokenCount + u.ThoughtsTokenCount,
		ReasoningTokens:      u.ThoughtsTokenCount,
		CacheReadInputTokens: u.CachedContentTokenCount,

		providerTotalTokens: u.TotalTokenCount,
	}

	ret.setTotalTokens()
	ret.IsSet = true

	return ret
}

type llmUsageJSON struct {
	PromptTokens     uint64 `json:"prompt_tokens"`
	CompletionTokens uint64 `json:"completion_tokens"`
	TotalTokens      uint64 `json:"total_tokens"`

	InputTokens  uint64 `json:"input_tokens"`
	OutputTokens uint64 `json:"output_tokens"`

	CacheReadInputTokens     uint64 `json:"cache_read_input_tokens"`
	CacheCreationInputTokens uint64 `json:"cache_creation_input_tokens"`

	InputTokensCamel  uint64 `json:"inputTokens"`
	OutputTokensCamel uint64 `json:"outputTokens"`
	TotalTokensCamel  uint64 `json:"totalTokens"`

	CacheReadInputTokensCamel  uint64 `json:"cacheReadInputTokens"`
	CacheWriteInputTokensCamel uint64 `json:"cacheWriteInputTokens"`

	PromptTokensDetails *struct {
		CachedTokens uint64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`

	InputTokensDetails *struct {
		CachedTokens uint64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`

	CompletionTokensDetails *struct {
		ReasoningTokens uint64 `json:"reasoning_tokens"`
	} `json:"completion_tokens_details"`

	OutputTokensDetails *struct {
		ReasoningTokens uint64 `json:"reasoning_tokens"`
	} `json:"output_tokens_details"`
}

func (u *llmUsageJSON) toUsage() LLMUsage {
	ret := LLMUsage{
		InputTokens:  max(u.PromptTokens, u.InputTokens, u.InputTokensCamel),
		OutputTokens: max(u.CompletionTokens, u.OutputTokens, u.OutputTokensCamel),

		CacheReadInputTokens: max(u.CacheReadInputTokens,
			u.CacheReadInputTokensCamel),
		CacheCreationInputTokens: max(u.CacheCreationInputTokens,
			u.CacheWriteInputTokensCamel),

		providerTotalTokens: max(u.TotalTokens, u.TotalTokensCamel),
		cacheTokensAdditive: u.CacheReadInputTokens > 0 ||
			u.CacheCreationInputTokens > 0,
	}

	if u.PromptTokensDetails != nil {
		ret.CacheReadInputTokens = max(ret.CacheReadInputTokens,
			u.PromptTokensDetails.CachedTokens)
	}
	if u.InputTokensDetails != nil {
		ret.CacheReadInputTokens = max(ret.CacheReadInputTokens,
			u.InputTokensDetails.CachedTokens)
	}
	if u.CompletionTokensDetails != nil {
		ret.ReasoningTokens = u.CompletionTokensDetails.ReasoningTokens
	}
	if u.OutputTokensDetails != nil {
		ret.ReasoningTokens = max(ret.ReasoningTokens, u.OutputTokensDetails.ReasoningTokens)
	}

	ret.setTotalTokens()
	ret.IsSet = true

	return ret
}

func ParseLLMResponse(body []byte) *LLMResponse {
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}

	env := &llmResponseEnvelope{}
	if err := json.Unmarshal(body, env); err != nil {
		return nil
	}

	ret := &LLMResponse{}
	ret.setFromEnvelope(env)
	ret.ToolNames, ret.ToolCallCount, ret.IsToolNamesTruncated = parseLLMToolCalls(body)

	for _, raw := range []json.RawMessage{env.Response, env.Message, env.Output} {
		if len(raw) == 0 {
			continue
		}
		nested := &llmResponseEnvelope{}
		if err := json.Unmarshal(raw, nested); err != nil {
			continue
		}
		ret.setFromEnvelope(nested)
	}

	return ret
}

type llmToolCallWalker struct {
	names       map[string]struct{}
	callCount   uint32
	isTruncated bool
	nodes       int
}

func parseLLMToolCalls(body []byte) ([]string, uint32, bool) {
	var val any
	if err := json.Unmarshal(body, &val); err != nil {
		return nil, 0, false
	}

	w := &llmToolCallWalker{names: make(map[string]struct{})}
	w.walk(val, 0)

	if len(w.names) == 0 {
		return nil, w.callCount, w.isTruncated
	}

	ret := make([]string, 0, len(w.names))
	for name := range w.names {
		ret = append(ret, name)
	}
	sort.Strings(ret)

	return ret, w.callCount, w.isTruncated
}

func (w *llmToolCallWalker) walk(val any, depth int) {
	if depth > maxLLMWalkDepth {
		return
	}

	w.nodes++
	if w.nodes > maxLLMWalkNodes {
		return
	}

	switch v := val.(type) {
	case map[string]any:
		w.walkObject(v, depth)
	case []any:
		for _, cur := range v {
			w.walk(cur, depth+1)
		}
	}
}

func (w *llmToolCallWalker) walkObject(obj map[string]any, depth int) {
	if typ, ok := obj["type"].(string); ok {
		switch typ {
		case "tool_use", "function_call", "tool_call":
			w.addName(obj["name"])
		}
	}

	for _, key := range llmToolCallKeys {
		nested, ok := obj[key].(map[string]any)
		if !ok {
			continue
		}
		w.addName(nested["name"])
	}

	for _, cur := range obj {
		w.walk(cur, depth+1)
	}
}

func (w *llmToolCallWalker) addName(val any) {
	name, ok := val.(string)
	if !ok || name == "" || len(name) > maxLLMStringLen {
		return
	}

	w.callCount++

	if _, ok := w.names[name]; ok {
		return
	}
	if len(w.names) >= maxLLMToolNames {
		w.isTruncated = true
		return
	}

	w.names[name] = struct{}{}
}

var llmToolCallKeys = []string{"function", "toolUse", "functionCall", "function_call"}

func (r *LLMResponse) setFromEnvelope(env *llmResponseEnvelope) {
	for _, raw := range []json.RawMessage{env.ID, env.ResponseID} {
		if len(raw) == 0 {
			continue
		}
		var v string
		if err := json.Unmarshal(raw, &v); err == nil && v != "" {
			r.ResponseID = v
		}
	}

	for _, raw := range []json.RawMessage{env.Model, env.ModelVersion} {
		if len(raw) == 0 {
			continue
		}
		var v string
		if err := json.Unmarshal(raw, &v); err == nil && v != "" {
			r.Model = v
		}
	}

	delta := parseLLMDelta(env.Delta)

	switch {
	case env.StopReason != "":
		r.FinishReason = env.StopReason
	case env.StopReasonCamel != "":
		r.FinishReason = env.StopReasonCamel
	case len(env.Choices) > 0 && env.Choices[0].FinishReason != "":
		r.FinishReason = env.Choices[0].FinishReason
	case len(env.Candidates) > 0 && env.Candidates[0].FinishReason != "":
		r.FinishReason = env.Candidates[0].FinishReason
	case delta != nil && delta.StopReason != "":
		r.FinishReason = delta.StopReason
	case isLLMTerminalStatus(env.Status):
		r.FinishReason = env.Status
	}

	if env.Usage != nil {
		r.Usage.Merge(env.Usage.toUsage())
	}

	if env.UsageMetadata != nil {
		r.Usage.Merge(env.UsageMetadata.toUsage())
	}

	if len(env.Candidates) > 0 && hasLLMPartsText(env.Candidates[0].Content) {
		r.HasContentDelta = true
	}

	if delta != nil {
		if delta.Usage != nil {
			r.Usage.Merge(delta.Usage.toUsage())
		}

		if delta.Text != "" {
			r.HasContentDelta = true
		}
	}

	if len(env.Choices) > 0 {
		if env.Choices[0].Text != "" {
			r.HasContentDelta = true
		}
		if hasLLMDeltaContent(env.Choices[0].Delta) {
			r.HasContentDelta = true
		}
	}

	if len(env.Type) > 0 {
		var v string
		if err := json.Unmarshal(env.Type, &v); err == nil && isLLMContentEventType(v) {
			r.HasContentDelta = true
		}
	}
}

type llmDelta struct {
	Text       string        `json:"text"`
	StopReason string        `json:"stop_reason"`
	Usage      *llmUsageJSON `json:"usage"`
}

func parseLLMDelta(raw json.RawMessage) *llmDelta {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if len(trimmed) == 0 {
		return nil
	}

	if trimmed[0] == '"' {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return nil
		}
		return &llmDelta{Text: text}
	}

	ret := &llmDelta{}
	if err := json.Unmarshal(raw, ret); err != nil {
		return nil
	}

	return ret
}

type llmChoiceDelta struct {
	Content   json.RawMessage `json:"content"`
	ToolCalls json.RawMessage `json:"tool_calls"`
}

func hasLLMDeltaContent(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}

	delta := &llmChoiceDelta{}
	if err := json.Unmarshal(raw, delta); err != nil {
		return false
	}

	if len(delta.ToolCalls) > 0 {
		return true
	}

	if len(delta.Content) == 0 {
		return false
	}

	var content string
	if err := json.Unmarshal(delta.Content, &content); err == nil {
		return content != ""
	}

	return true
}

const LLMEventStreamMediaType = "application/vnd.amazon.eventstream"

const (
	llmEventStreamPreludeLen = 12
	llmEventStreamCRCLen     = 4

	maxLLMEventStreamMessageLen = 24 * 1024 * 1024
)

func nextLLMEventStreamFrame(buf []byte) ([]byte, []byte, int) {
	if len(buf) < llmEventStreamPreludeLen {
		return nil, nil, 0
	}

	if crc32.ChecksumIEEE(buf[:8]) != binary.BigEndian.Uint32(buf[8:12]) {
		return nil, nil, -1
	}

	totalLen := binary.BigEndian.Uint32(buf[0:4])
	headersLen := binary.BigEndian.Uint32(buf[4:8])

	if totalLen < llmEventStreamPreludeLen+llmEventStreamCRCLen ||
		totalLen > maxLLMEventStreamMessageLen {
		return nil, nil, -1
	}

	if headersLen > totalLen-llmEventStreamPreludeLen-llmEventStreamCRCLen {
		return nil, nil, -1
	}

	if len(buf) < int(totalLen) {
		return nil, nil, 0
	}

	frame := buf[:totalLen]
	messageEnd := len(frame) - llmEventStreamCRCLen
	if crc32.ChecksumIEEE(frame[:messageEnd]) != binary.BigEndian.Uint32(frame[messageEnd:]) {
		return nil, nil, -1
	}

	headersEnd := llmEventStreamPreludeLen + int(headersLen)
	return frame[llmEventStreamPreludeLen:headersEnd], frame[headersEnd:messageEnd], len(frame)
}

func NextLLMEventStreamMessage(buf []byte) ([]byte, int) {
	_, payload, n := nextLLMEventStreamFrame(buf)
	if n <= 0 {
		return nil, n
	}
	return bytes.Clone(payload), n
}

func NextLLMJSONArrayMessage(buf []byte) ([]byte, int) {
	idx := 0
	for idx < len(buf) {
		switch buf[idx] {
		case ' ', '\t', '\r', '\n', ',', '[', ']':
			idx++
			continue
		case '{':
		default:
			return nil, -1
		}
		break
	}

	if idx >= len(buf) {
		return nil, idx
	}

	var depth int
	var isString bool
	var isEscaped bool

	for i := idx; i < len(buf); i++ {
		cur := buf[i]
		switch {
		case isEscaped:
			isEscaped = false
		case isString && cur == '\\':
			isEscaped = true
		case cur == '"':
			isString = !isString
		case isString:
		case cur == '{':
			depth++
		case cur == '}':
			depth--
			if depth == 0 {
				return bytes.Clone(buf[idx : i+1]), i + 1
			}
		}
	}

	return nil, 0
}

func hasLLMPartsText(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}

	var content struct {
		Parts []struct {
			Text         string          `json:"text"`
			FunctionCall json.RawMessage `json:"functionCall"`
		} `json:"parts"`
	}
	if err := json.Unmarshal(raw, &content); err != nil {
		return false
	}

	for _, part := range content.Parts {
		if part.Text != "" || len(part.FunctionCall) > 0 {
			return true
		}
	}

	return false
}

func isLLMTerminalStatus(arg string) bool {
	switch arg {
	case "completed", "failed", "cancelled", "incomplete":
		return true
	default:
		return false
	}
}

func isLLMContentEventType(arg string) bool {
	switch arg {
	case "response.output_text.delta",
		"response.refusal.delta",
		"response.function_call_arguments.delta",
		"content_block_delta":
		return true
	default:
		return false
	}
}

func IsLLMStreamDone(data []byte) bool {
	return bytes.Equal(bytes.TrimSpace(data), []byte("[DONE]"))
}

const (
	llmEventStreamHeaderString = 7
	maxLLMEventStreamHeaders   = 32
)

func NextLLMEventStreamEvent(buf []byte) (string, []byte, int) {
	headers, payload, n := nextLLMEventStreamFrame(buf)
	if n <= 0 {
		return "", nil, n
	}

	eventType, ok := parseLLMEventStreamHeaders(headers)
	if !ok {
		return "", nil, -1
	}

	return eventType, bytes.Clone(payload), n
}

func parseLLMEventStreamHeaders(buf []byte) (string, bool) {
	var ret string

	for i := 0; len(buf) > 0; i++ {
		if i >= maxLLMEventStreamHeaders {
			return "", false
		}

		if len(buf) < 1 {
			return "", false
		}
		nameLen := int(buf[0])
		buf = buf[1:]

		if len(buf) < nameLen+1 {
			return "", false
		}
		name := string(buf[:nameLen])
		valueType := buf[nameLen]
		buf = buf[nameLen+1:]

		if valueType != llmEventStreamHeaderString {
			return "", false
		}

		if len(buf) < 2 {
			return "", false
		}
		valueLen := int(binary.BigEndian.Uint16(buf[0:2]))
		buf = buf[2:]

		if len(buf) < valueLen {
			return "", false
		}
		value := string(buf[:valueLen])
		buf = buf[valueLen:]

		if name == ":event-type" {
			ret = value
		}
	}

	return ret, true
}

func EncodeLLMEventStreamEvent(eventType string, payload []byte) []byte {
	headers := encodeLLMEventStreamHeaders(map[string]string{
		":event-type":   eventType,
		":message-type": "event",
		":content-type": "application/json",
	})

	totalLen := llmEventStreamPreludeLen + len(headers) + len(payload) + llmEventStreamCRCLen

	ret := make([]byte, 0, totalLen)
	ret = binary.BigEndian.AppendUint32(ret, uint32(totalLen))
	ret = binary.BigEndian.AppendUint32(ret, uint32(len(headers)))
	ret = binary.BigEndian.AppendUint32(ret, crc32.ChecksumIEEE(ret[:8]))
	ret = append(ret, headers...)
	ret = append(ret, payload...)
	ret = binary.BigEndian.AppendUint32(ret, crc32.ChecksumIEEE(ret))

	return ret
}

var llmEventStreamHeaderOrder = []string{":event-type", ":content-type", ":message-type"}

func encodeLLMEventStreamHeaders(hdrs map[string]string) []byte {
	var ret []byte

	for _, name := range llmEventStreamHeaderOrder {
		value, ok := hdrs[name]
		if !ok {
			continue
		}
		ret = append(ret, byte(len(name)))
		ret = append(ret, name...)
		ret = append(ret, llmEventStreamHeaderString)
		ret = binary.BigEndian.AppendUint16(ret, uint16(len(value)))
		ret = append(ret, value...)
	}

	return ret
}
