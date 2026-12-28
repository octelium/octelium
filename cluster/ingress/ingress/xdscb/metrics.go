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

package xdscb

import (
	"context"

	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/octelium/octelium/cluster/common/metrics"
)

func (c *Callback) observeMetrics() {
	metrics.IngressXDSStreamActive.Observe(func(observe metrics.ObserveFn[int64]) {
		for typ, count := range c.countStreams() {
			observe(count, metrics.AttrIngressXDSType.String(getTypeName(typ)))
		}
	})
}

func (c *Callback) countStreams() map[string]int64 {
	ret := map[string]int64{
		resource.ClusterType:  0,
		resource.ListenerType: 0,
		resource.RouteType:    0,
		resource.SecretType:   0,
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for _, s := range c.streams {
		ret[s.typ]++
	}

	return ret
}

func addResponse(ctx context.Context, typ string, isRejected bool) {
	outcome := metrics.OutcomeSuccess
	if isRejected {
		outcome = metrics.OutcomeRejected
	}

	metrics.IngressXDSResponses.Add(ctx, 1,
		metrics.AttrIngressXDSType.String(getTypeName(typ)), metrics.AttrOutcome.String(outcome))
}
