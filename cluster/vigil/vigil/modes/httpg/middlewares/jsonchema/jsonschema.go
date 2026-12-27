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

package jsonschema

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"sync"

	"github.com/kaptinlin/jsonschema"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/jsonschemautils"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/commonplugin"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
)

type middleware struct {
	next http.Handler
	sync.RWMutex
	cMap      map[string]*jsonschema.Schema
	celEngine *celengine.CELEngine
	phase     corev1.Service_Spec_Config_HTTP_Plugin_Phase
}

func New(ctx context.Context, next http.Handler, celEngine *celengine.CELEngine, phase corev1.Service_Spec_Config_HTTP_Plugin_Phase) (http.Handler, error) {
	return &middleware{
		next:      next,
		phase:     phase,
		celEngine: celEngine,
		cMap:      make(map[string]*jsonschema.Schema),
	}, nil
}

func (m *middleware) ServeHTTP(rw http.ResponseWriter, req *http.Request) {

	ctx := req.Context()

	reqCtx := middlewares.GetCtxRequestContext(ctx)
	cfg := reqCtx.ServiceConfig

	plugins := ucorev1.ToServiceConfig(cfg).GetHTTPPlugins()
	if len(reqCtx.Body) == 0 || len(plugins) == 0 {
		m.next.ServeHTTP(rw, req)
		return
	}

	for _, plugin := range plugins {
		switch {
		case plugin.GetJsonSchema() != nil:

			isEnforced, ok := commonplugin.ShouldEnforcePlugin(ctx, rw, &commonplugin.ShouldEnforcePluginOpts{
				Plugin:    plugin,
				CELEngine: m.celEngine,
				Phase:     m.phase,
			})
			if !ok {
				return
			}
			if !isEnforced {
				continue
			}

			jsonSchemaC := plugin.GetJsonSchema()

			schema := m.getSchema(jsonSchemaC.GetInline())
			if schema == nil {
				commonplugin.AddResult(reqCtx, plugin, metrics.PluginLegRequest, metrics.PluginResultErrorDenied)
				rw.WriteHeader(http.StatusInternalServerError)
				return
			}

			res := schema.Validate(getValidationBody(reqCtx))
			if res == nil || res.IsValid() {
				commonplugin.AddResult(reqCtx, plugin, metrics.PluginLegRequest, metrics.PluginResultPassed)
				continue
			}

			commonplugin.AddResult(reqCtx, plugin, metrics.PluginLegRequest, metrics.PluginResultDenied)

			body := jsonSchemaC.Body

			for _, hdr := range jsonSchemaC.Headers {
				rw.Header().Set(hdr.Key, hdr.Value)
			}
			rw.Header().Set("Server", "octelium")

			if jsonSchemaC.StatusCode >= 200 && jsonSchemaC.StatusCode < 600 {
				rw.WriteHeader(int(jsonSchemaC.StatusCode))
			} else {
				rw.WriteHeader(http.StatusBadRequest)
			}

			if body != nil {
				switch body.Type.(type) {
				case *corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema_Body_Inline:
					rw.Write([]byte(body.GetInline()))
				case *corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema_Body_InlineBytes:
					rw.Write(body.GetInlineBytes())
				}
			}

			return
		default:
			continue
		}
	}

	m.next.ServeHTTP(rw, req)
}

func getValidationBody(reqCtx *middlewares.RequestContext) any {
	if reqCtx.BodyJSONMap != nil {
		return reqCtx.BodyJSONMap
	}

	return reqCtx.Body
}

func (m *middleware) getSchema(arg string) *jsonschema.Schema {
	m.RLock()
	if ret, ok := m.cMap[getKey(arg)]; ok {
		m.RUnlock()
		return ret
	}
	m.RUnlock()

	return m.setAndGetSchema(arg)
}

func (m *middleware) setAndGetSchema(arg string) *jsonschema.Schema {

	schema, err := jsonschemautils.Compile([]byte(arg))
	if err != nil {
		return nil
	}
	m.Lock()
	m.cMap[getKey(arg)] = schema
	m.Unlock()
	return schema
}

func getKey(schemaContent string) string {
	hsh := sha256.Sum256([]byte(schemaContent))
	return fmt.Sprintf("%x", hsh[:])
}
