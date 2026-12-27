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
	"net/http"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/stretchr/testify/assert"
)

func TestServerMetrics(t *testing.T) {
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
			metricsReader := metricstest.New(t)
			env.startService(t, ctx, newTestPreAuthService(env, mode))
			addr := env.getURL(getTestPreAuthPath(mode))

			for _, size := range []int{smallSize, largeSize} {
				resp := doTestPreAuthRequest(t, addr,
					bytes.NewReader(newTestPreAuthBody(t, mode, "allowed", size)), nil)
				assert.Equal(t, http.StatusOK, resp.code, resp.body)

				resp = doTestPreAuthRequest(t, addr,
					bytes.NewReader(newTestPreAuthBody(t, mode, "denied", size)), nil)
				assert.Equal(t, http.StatusForbidden, resp.code, resp.body)
			}

			deleteTestSession(t, ctx, env)

			for _, size := range []int{smallSize, largeSize} {
				resp := doTestPreAuthRequest(t, addr,
					bytes.NewReader(newTestPreAuthBody(t, mode, "allowed", size)), nil)
				assert.Equal(t, http.StatusUnauthorized, resp.code, resp.body)
			}

			assert.Equal(t, 6.0, metricsReader.GetValue(metrics.AccessDecisions.Definition))
			for _, decision := range []string{
				metrics.DecisionAllowed, metrics.DecisionDenied, metrics.DecisionUnauthenticated,
			} {
				assert.Equal(t, 2.0, metricsReader.GetValue(metrics.AccessDecisions.Definition,
					metrics.AttrAccessStage.String(metrics.AccessStageRequest),
					metrics.AttrDecision.String(decision)), decision)
			}

			assert.Equal(t, 6, metricsReader.GetCount(metrics.HTTPServerRequestDuration.Definition))
			assert.Equal(t, 0.0, metricsReader.GetValue(metrics.AccessRequestActive.Definition))
			assert.Equal(t, 2.0, metricsReader.GetValue(metrics.UpstreamRequests.Definition))
			assert.Equal(t, 2.0, metricsReader.GetValue(metrics.UpstreamRequests.Definition,
				metrics.AttrOutcome.String(metrics.OutcomeSuccess)))
		})
	}
}
