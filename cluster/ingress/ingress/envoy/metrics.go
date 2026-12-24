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

package envoy

import (
	"context"
	"time"

	"github.com/octelium/octelium/cluster/common/otelutils"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

type metrics struct {
	snapshotTotal    metric.Int64Counter
	snapshotDuration metric.Float64Histogram
	unusableCerts    metric.Int64Gauge
}

func newMetrics(s *Server) (*metrics, error) {
	ret := &metrics{}
	var err error

	meter := otelutils.GetMeter()

	ret.snapshotTotal, err = meter.Int64Counter("snapshot.total",
		metric.WithDescription("Total number of Envoy snapshots"))
	if err != nil {
		return nil, err
	}

	ret.snapshotDuration, err = meter.Float64Histogram("snapshot.duration",
		metric.WithUnit("ms"), metric.WithDescription("Envoy snapshot duration in milliseconds"))
	if err != nil {
		return nil, err
	}

	ret.unusableCerts, err = meter.Int64Gauge("cert.unusable",
		metric.WithDescription("Number of TLS certificates that cannot be used by Envoy"))
	if err != nil {
		return nil, err
	}

	snapshotAge, err := meter.Int64ObservableGauge("snapshot.age",
		metric.WithUnit("seconds"),
		metric.WithDescription("Time since the last successful Envoy snapshot in seconds"))
	if err != nil {
		return nil, err
	}

	_, err = meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		if lastSnapshotAt := s.lastSnapshotAt.Load(); lastSnapshotAt != nil {
			o.ObserveInt64(snapshotAge, int64(time.Since(*lastSnapshotAt).Seconds()))
		}
		return nil
	}, snapshotAge)
	if err != nil {
		return nil, err
	}

	return ret, nil
}

func (m *metrics) atSnapshotEnd(startedAt time.Time, err error) {
	ctx := context.Background()
	attrs := metric.WithAttributes(attribute.Bool("error", err != nil))

	m.snapshotTotal.Add(ctx, 1, attrs)
	m.snapshotDuration.Record(ctx, float64(time.Since(startedAt).Microseconds())/1000, attrs)
}
