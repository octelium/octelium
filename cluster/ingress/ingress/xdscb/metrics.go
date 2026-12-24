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

	"github.com/octelium/octelium/cluster/common/otelutils"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

type metrics struct {
	activeStreams  metric.Int64UpDownCounter
	totalResponses metric.Int64Counter
}

func newMetrics() (*metrics, error) {
	ret := &metrics{}
	var err error

	meter := otelutils.GetMeter()

	ret.activeStreams, err = meter.Int64UpDownCounter("xds.stream.active",
		metric.WithDescription("Number of active Envoy xDS streams"))
	if err != nil {
		return nil, err
	}

	ret.totalResponses, err = meter.Int64Counter("xds.response.total",
		metric.WithDescription("Total number of xDS responses accepted or rejected by Envoy"))
	if err != nil {
		return nil, err
	}

	return ret, nil
}

func (m *metrics) addActiveStream(typ string, delta int64) {
	m.activeStreams.Add(context.Background(), delta,
		metric.WithAttributes(attribute.String("type", getTypeName(typ))))
}

func (m *metrics) addResponse(typ string, isRejected bool) {
	m.totalResponses.Add(context.Background(), 1,
		metric.WithAttributes(attribute.String("type", getTypeName(typ)), attribute.Bool("error", isRejected)))
}
