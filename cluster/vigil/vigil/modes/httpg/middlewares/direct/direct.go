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

package direct

import (
	"context"
	"net/http"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/commonplugin"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
)

type middleware struct {
	next      http.Handler
	phase     corev1.Service_Spec_Config_HTTP_Plugin_Phase
	celEngine *celengine.CELEngine
}

func New(ctx context.Context, next http.Handler, celEngine *celengine.CELEngine, phase corev1.Service_Spec_Config_HTTP_Plugin_Phase) (http.Handler, error) {
	return &middleware{
		next:      next,
		phase:     phase,
		celEngine: celEngine,
	}, nil
}

func (m *middleware) ServeHTTP(rw http.ResponseWriter, req *http.Request) {

	ctx := req.Context()

	reqCtx := middlewares.GetCtxRequestContext(ctx)
	cfg := reqCtx.ServiceConfig

	plugins := ucorev1.ToServiceConfig(cfg).GetHTTPPlugins()
	if len(plugins) == 0 {
		m.next.ServeHTTP(rw, req)
		return
	}

	for _, plugin := range plugins {
		switch {
		case plugin.GetDirect() != nil:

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

			direct := plugin.GetDirect()

			body := direct.Body

			for _, hdr := range direct.Headers {
				rw.Header().Set(hdr.Key, hdr.Value)
			}
			rw.Header().Set("Server", "octelium")

			commonplugin.AddResponseResult(reqCtx, plugin, metrics.PluginLegRequest, int(direct.StatusCode))
			if direct.StatusCode >= 200 && direct.StatusCode < 600 {
				rw.WriteHeader(int(direct.StatusCode))
			}

			if body != nil {
				switch body.Type.(type) {
				case *corev1.Service_Spec_Config_HTTP_Plugin_Direct_Body_Inline:
					rw.Write([]byte(body.GetInline()))
				case *corev1.Service_Spec_Config_HTTP_Plugin_Direct_Body_InlineBytes:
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
