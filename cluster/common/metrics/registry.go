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

package metrics

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/octelium/octelium/cluster/common/components"
	"github.com/pkg/errors"
	"go.opentelemetry.io/otel/attribute"
)

type AttributeDefinition struct {
	Key         attribute.Key
	Description string
	Values      []string
	Examples    []string
}

func DefineAttributes(defs ...*AttributeDefinition) {
	defaultRegistry.mu.Lock()
	defer defaultRegistry.mu.Unlock()

	if defaultRegistry.attributes == nil {
		defaultRegistry.attributes = make(map[attribute.Key]*AttributeDefinition)
	}

	for _, def := range defs {
		defaultRegistry.attributes[def.Key] = def
	}
}

func GetAttributeDefinition(key attribute.Key) *AttributeDefinition {
	defaultRegistry.mu.Lock()
	defer defaultRegistry.mu.Unlock()

	return defaultRegistry.attributes[key]
}

func (d *Definition) GetAttributeValues(key attribute.Key) []string {
	if ret, ok := d.Values[key]; ok {
		return ret
	}

	if def := GetAttributeDefinition(key); def != nil {
		return def.Values
	}

	return nil
}

func (d *Definition) getNamespace() string {
	if len(d.Components) == 0 {
		return components.ComponentNamespaceOctelium
	}

	ret, _, _ := strings.Cut(d.Components[0], "/")
	return ret
}

type exportedRegistry struct {
	Namespace  string               `json:"namespace"`
	Attributes []*exportedAttribute `json:"attributes"`
	Metrics    []*exportedMetric    `json:"metrics"`
}

type exportedAttribute struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Values      []string `json:"values,omitempty"`
	Examples    []string `json:"examples,omitempty"`
}

type exportedMetric struct {
	Name        string                     `json:"name"`
	Type        Kind                       `json:"type"`
	Unit        string                     `json:"unit"`
	Description string                     `json:"description"`
	Components  []string                   `json:"components,omitempty"`
	Attributes  []*exportedMetricAttribute `json:"attributes,omitempty"`
	Buckets     []float64                  `json:"buckets,omitempty"`
}

type exportedMetricAttribute struct {
	Name   string   `json:"name"`
	Values []string `json:"values,omitempty"`
}

func ExportDefinitions(namespace string) ([]byte, error) {
	ret := &exportedRegistry{
		Namespace: namespace,
	}

	attributes := make(map[attribute.Key]*exportedAttribute)

	for _, def := range ListDefinitions() {
		if def.getNamespace() != namespace {
			continue
		}

		metric := &exportedMetric{
			Name:        def.Name,
			Type:        def.Kind,
			Unit:        def.Unit,
			Description: def.Description,
			Components:  def.Components,
			Buckets:     def.Buckets,
		}

		for _, key := range def.Attributes {
			attr := GetAttributeDefinition(key)
			if attr == nil {
				return nil, errors.Errorf("The attribute %s of the metric %s is not defined", key, def.Name)
			}

			attributes[key] = &exportedAttribute{
				Name:        string(key),
				Description: attr.Description,
				Values:      attr.Values,
				Examples:    attr.Examples,
			}
			metric.Attributes = append(metric.Attributes, &exportedMetricAttribute{
				Name:   string(key),
				Values: def.Values[key],
			})
		}

		ret.Metrics = append(ret.Metrics, metric)
	}

	slices.SortFunc(ret.Metrics, func(a, b *exportedMetric) int {
		return strings.Compare(a.Name, b.Name)
	})
	for _, key := range slices.Sorted(maps.Keys(attributes)) {
		ret.Attributes = append(ret.Attributes, attributes[key])
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(ret); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}
