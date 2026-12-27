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

package commonplugin

import (
	"context"
	"net/http"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

type ShouldEnforcePluginOpts struct {
	Plugin    ucorev1.HTTPPlugin
	CELEngine *celengine.CELEngine
	Phase     corev1.Service_Spec_Config_HTTP_Plugin_Phase
}

func ShouldEnforcePlugin(ctx context.Context,
	rw http.ResponseWriter, o *ShouldEnforcePluginOpts) (bool, bool) {
	isEnforced, err := ShouldEnforcePluginErr(ctx, o)
	if err == nil {
		return isEnforced, true
	}

	zap.L().Warn("Could not evaluate the Plugin Condition. Rejecting the request",
		zap.String("plugin", o.Plugin.GetName()), zap.Error(err))

	rw.Header().Set("Server", "octelium")
	http.Error(rw, "Octelium: could not evaluate the Plugins of this Service",
		http.StatusInternalServerError)

	return false, false
}

func ShouldEnforcePluginErr(ctx context.Context, o *ShouldEnforcePluginOpts) (bool, error) {
	plugin := o.Plugin
	if plugin == nil {
		return false, nil
	}

	if plugin.GetIsDisabled() {
		return false, nil
	}

	if !matchesPhase(plugin, o.Phase) {
		return false, nil
	}

	cond := plugin.GetCondition()
	if cond == nil {
		return false, nil
	}

	reqCtx := middlewares.GetCtxRequestContext(ctx)

	isMatched, err := evalCondition(ctx, reqCtx, o.CELEngine, cond)
	if err != nil {
		AddResult(reqCtx, plugin, metrics.PluginLegRequest, metrics.PluginResultErrorDenied)
		return false, err
	}

	return isMatched, nil
}

func evalCondition(ctx context.Context, reqCtx *middlewares.RequestContext,
	celEngine *celengine.CELEngine, cond *corev1.Condition) (bool, error) {
	if ucorev1.GetRequestHTTP(reqCtx.DownstreamInfo.GetRequest()).GetIsBodyOmitted() &&
		celengine.IsBodyCondition(cond) {
		return false, errors.Errorf("Cannot evaluate the Plugin condition without the request body")
	}

	if reqCtx.ReqCtxMap == nil {
		reqCtxMap, err := middlewares.GetRequestContextMap(reqCtx.DownstreamInfo)
		if err != nil {
			return false, err
		}
		reqCtx.ReqCtxMap = reqCtxMap
	}

	inputMap := map[string]any{
		"ctx": reqCtx.ReqCtxMap,
	}

	isMatched, err := celEngine.EvalCondition(ctx, cond, inputMap)
	if err != nil {
		zap.L().Error("Could not eval plugin condition", zap.Any("condition", cond))
		return false, err
	}

	return isMatched, nil
}

func matchesPhase(plugin ucorev1.HTTPPlugin, phase corev1.Service_Spec_Config_HTTP_Plugin_Phase) bool {
	switch phase {
	case corev1.Service_Spec_Config_HTTP_Plugin_PRE_AUTH:
		return plugin.GetPhase() == corev1.Service_Spec_Config_HTTP_Plugin_PRE_AUTH
	case corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH:
		switch plugin.GetPhase() {
		case corev1.Service_Spec_Config_HTTP_Plugin_PHASE_UNSET, corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH:
			return true
		default:
			return false
		}
	default:
		zap.L().Warn("Middleware Phase is unset. This should not happen in production")
		return false
	}
}

func AddResult(reqCtx *middlewares.RequestContext, plugin ucorev1.HTTPPlugin, leg, result string) {
	reqCtx.Metrics.AddPluginResult(getPluginType(plugin), leg, result)
}

func AddResponseResult(reqCtx *middlewares.RequestContext, plugin ucorev1.HTTPPlugin,
	leg string, statusCode int) {
	result := metrics.PluginResultResponded
	if statusCode >= http.StatusBadRequest {
		result = metrics.PluginResultDenied
	}

	AddResult(reqCtx, plugin, leg, result)
}

func getPluginType(plugin ucorev1.HTTPPlugin) string {
	switch plugin := plugin.(type) {
	case *corev1.Service_Spec_Config_HTTP_Plugin:
		switch plugin.Type.(type) {
		case *corev1.Service_Spec_Config_HTTP_Plugin_ExtProc_:
			return "EXT_PROC"
		case *corev1.Service_Spec_Config_HTTP_Plugin_Lua_:
			return "LUA"
		case *corev1.Service_Spec_Config_HTTP_Plugin_Direct_:
			return "DIRECT"
		case *corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_:
			return "RATE_LIMIT"
		case *corev1.Service_Spec_Config_HTTP_Plugin_Cache_:
			return "CACHE"
		case *corev1.Service_Spec_Config_HTTP_Plugin_JsonSchema:
			return "JSON_SCHEMA"
		case *corev1.Service_Spec_Config_HTTP_Plugin_Path_:
			return "PATH"
		}
	case *corev1.Service_Spec_Config_MCP_Plugin:
		switch plugin.Type.(type) {
		case *corev1.Service_Spec_Config_MCP_Plugin_ExtProc:
			return "EXT_PROC"
		case *corev1.Service_Spec_Config_MCP_Plugin_Lua:
			return "LUA"
		case *corev1.Service_Spec_Config_MCP_Plugin_Direct:
			return "DIRECT"
		case *corev1.Service_Spec_Config_MCP_Plugin_RateLimit:
			return "RATE_LIMIT"
		case *corev1.Service_Spec_Config_MCP_Plugin_JsonSchema:
			return "JSON_SCHEMA"
		case *corev1.Service_Spec_Config_MCP_Plugin_Path:
			return "PATH"
		case *corev1.Service_Spec_Config_MCP_Plugin_Guardrail_:
			return "GUARDRAIL"
		}
	case *corev1.Service_Spec_Config_LLM_Plugin:
		switch plugin.Type.(type) {
		case *corev1.Service_Spec_Config_LLM_Plugin_ExtProc:
			return "EXT_PROC"
		case *corev1.Service_Spec_Config_LLM_Plugin_Lua:
			return "LUA"
		case *corev1.Service_Spec_Config_LLM_Plugin_Direct:
			return "DIRECT"
		case *corev1.Service_Spec_Config_LLM_Plugin_RateLimit:
			return "RATE_LIMIT"
		case *corev1.Service_Spec_Config_LLM_Plugin_JsonSchema:
			return "JSON_SCHEMA"
		case *corev1.Service_Spec_Config_LLM_Plugin_Path:
			return "PATH"
		case *corev1.Service_Spec_Config_LLM_Plugin_Prompt_:
			return "PROMPT"
		case *corev1.Service_Spec_Config_LLM_Plugin_Tools_:
			return "TOOLS"
		case *corev1.Service_Spec_Config_LLM_Plugin_Guardrail_:
			return "GUARDRAIL"
		case *corev1.Service_Spec_Config_LLM_Plugin_Model:
			return "MODEL"
		case *corev1.Service_Spec_Config_LLM_Plugin_Reasoning:
			return "REASONING"
		case *corev1.Service_Spec_Config_LLM_Plugin_TokenRateLimit_:
			return "TOKEN_RATE_LIMIT"
		case *corev1.Service_Spec_Config_LLM_Plugin_SemanticCache_:
			return "SEMANTIC_CACHE"
		case *corev1.Service_Spec_Config_LLM_Plugin_SemanticRouter_:
			return "SEMANTIC_ROUTER"
		}
	}

	return metricutils.ValueOther
}
