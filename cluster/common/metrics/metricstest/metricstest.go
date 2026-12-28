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

package metricstest

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

var (
	rgxName = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	rgxUnit = regexp.MustCompile(`^(s|By|1|\{[a-z_]+\})$`)

	disallowedNameWords = []string{
		"total", "seconds", "milliseconds", "ms", "bytes",
	}

	disallowedAttributeWords = []string{
		"uid", "name", "email", "ip", "address", "path", "url", "id",
	}

	allowedAttributes = []attribute.Key{
		metrics.AttrServiceName, metrics.AttrNamespaceName, metrics.AttrCertificateName,
	}
)

func init() {
	otel.SetMeterProvider(noop.NewMeterProvider())
}

type Reader struct {
	t      testing.TB
	reader *sdkmetric.ManualReader
}

func New(t testing.TB) *Reader {
	t.Helper()

	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(previous)
		assert.Nil(t, provider.Shutdown(context.Background()))
	})

	return &Reader{
		t:      t,
		reader: reader,
	}
}

type Point struct {
	Value      float64
	Count      uint64
	Attributes attribute.Set
}

func (r *Reader) ListPoints(def *metrics.Definition, attrs ...attribute.KeyValue) []*Point {
	r.t.Helper()

	var ret []*Point
	for _, point := range r.collect()[def.Name] {
		if hasAttributes(point.Attributes, attrs) {
			ret = append(ret, point)
		}
	}

	return ret
}

func (r *Reader) GetValue(def *metrics.Definition, attrs ...attribute.KeyValue) float64 {
	r.t.Helper()

	var ret float64
	for _, point := range r.ListPoints(def, attrs...) {
		ret += point.Value
	}

	return ret
}

func (r *Reader) GetCount(def *metrics.Definition, attrs ...attribute.KeyValue) int {
	r.t.Helper()

	var ret uint64
	for _, point := range r.ListPoints(def, attrs...) {
		ret += point.Count
	}

	return int(ret)
}

func (r *Reader) collect() map[string][]*Point {
	r.t.Helper()

	res := &metricdata.ResourceMetrics{}
	require.Nil(r.t, r.reader.Collect(context.Background(), res))

	ret := make(map[string][]*Point)
	for _, scope := range res.ScopeMetrics {
		if scope.Scope.Name != metrics.ScopeName {
			continue
		}

		assert.Empty(r.t, scope.Scope.Version)
		assert.Empty(r.t, scope.Scope.SchemaURL)

		for _, m := range scope.Metrics {
			points := getPoints(m.Data)
			r.checkMetric(m, points)
			ret[m.Name] = points
		}
	}

	return ret
}

func (r *Reader) checkMetric(m metricdata.Metrics, points []*Point) {
	r.t.Helper()

	defs := metrics.ListDefinitions()
	idx := slices.IndexFunc(defs, func(def *metrics.Definition) bool {
		return def.Name == m.Name
	})
	if idx < 0 {
		return
	}

	def := defs[idx]
	assert.Equal(r.t, def.Unit, m.Unit, "%s", m.Name)
	assert.Equal(r.t, def.Description, m.Description, "%s", m.Name)

	for _, point := range points {
		for _, attr := range point.Attributes.ToSlice() {
			assert.True(r.t, slices.Contains(def.Attributes, attr.Key),
				"The attribute %s of the metric %s is not defined", attr.Key, m.Name)
		}
	}
}

func getPoints(data metricdata.Aggregation) []*Point {
	switch data := data.(type) {
	case metricdata.Sum[int64]:
		return getNumberPoints(data.DataPoints)
	case metricdata.Sum[float64]:
		return getNumberPoints(data.DataPoints)
	case metricdata.Gauge[int64]:
		return getNumberPoints(data.DataPoints)
	case metricdata.Gauge[float64]:
		return getNumberPoints(data.DataPoints)
	case metricdata.Histogram[int64]:
		return getHistogramPoints(data.DataPoints)
	case metricdata.Histogram[float64]:
		return getHistogramPoints(data.DataPoints)
	default:
		return nil
	}
}

func getNumberPoints[N int64 | float64](points []metricdata.DataPoint[N]) []*Point {
	ret := make([]*Point, 0, len(points))
	for _, point := range points {
		ret = append(ret, &Point{
			Value:      float64(point.Value),
			Count:      1,
			Attributes: point.Attributes,
		})
	}

	return ret
}

func getHistogramPoints[N int64 | float64](points []metricdata.HistogramDataPoint[N]) []*Point {
	ret := make([]*Point, 0, len(points))
	for _, point := range points {
		ret = append(ret, &Point{
			Value:      float64(point.Sum),
			Count:      point.Count,
			Attributes: point.Attributes,
		})
	}

	return ret
}

func hasAttributes(set attribute.Set, attrs []attribute.KeyValue) bool {
	for _, attr := range attrs {
		if val, ok := set.Value(attr.Key); !ok || val.Type() != attr.Value.Type() || val.Emit() != attr.Value.Emit() {
			return false
		}
	}

	return true
}

func CheckDefinitions(t testing.TB) {
	t.Helper()

	defs := metrics.ListDefinitions()
	require.NotEmpty(t, defs)

	names := make(map[string]bool)
	for _, def := range defs {
		assert.False(t, names[def.Name], "The metric %s is defined twice", def.Name)
		names[def.Name] = true
	}

	for _, def := range defs {
		checkDefinition(t, def)

		for name := range names {
			assert.False(t, strings.HasPrefix(name, def.Name+"."),
				"The metric %s is also the namespace of %s", def.Name, name)
		}
	}
}

func checkDefinition(t testing.TB, def *metrics.Definition) {
	t.Helper()

	assert.Regexp(t, rgxName, def.Name)
	assert.Regexp(t, rgxUnit, def.Unit, "%s", def.Name)
	assert.True(t, strings.HasSuffix(def.Description, "."), "%s", def.Name)

	if def.Kind == metrics.KindHistogram {
		require.NotEmpty(t, def.Buckets, "%s", def.Name)
		assert.True(t, slices.IsSorted(def.Buckets), "%s", def.Name)
		assert.Len(t, slices.Compact(slices.Clone(def.Buckets)), len(def.Buckets), "%s", def.Name)
	} else {
		assert.Empty(t, def.Buckets, "%s", def.Name)
	}

	assert.Len(t, slices.Compact(slices.Sorted(slices.Values(def.Attributes))), len(def.Attributes), "%s", def.Name)

	for _, key := range def.Attributes {
		assert.Regexp(t, rgxName, string(key), "%s", def.Name)

		if strings.HasPrefix(string(key), "octelium.") && !slices.Contains(allowedAttributes, key) {
			words := strings.Split(string(key), ".")
			assert.NotContains(t, disallowedAttributeWords, words[len(words)-1], "%s of %s", key, def.Name)
		}
	}

	if !strings.HasPrefix(def.Name, "octelium.") {
		return
	}

	for word := range strings.SplitSeq(def.Name, ".") {
		assert.NotContains(t, disallowedNameWords, word, "%s", def.Name)
	}

	if strings.HasSuffix(def.Name, ".count") {
		assert.Contains(t, []metrics.Kind{metrics.KindGauge, metrics.KindUpDownCounter}, def.Kind, "%s", def.Name)
	}
}
