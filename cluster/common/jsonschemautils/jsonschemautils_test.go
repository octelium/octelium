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

package jsonschemautils

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/kaptinlin/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCacheEviction(t *testing.T) {
	c := NewCache()
	c.maxEntries = 2
	for _, schema := range []string{`{"type":"string"}`, `{"type":"number"}`, `{"type":"boolean"}`} {
		res, err := c.Compile([]byte(schema))
		assert.Nil(t, err)
		assert.NotNil(t, res)
	}
	assert.Len(t, c.entries, 1)
	res, err := c.Compile([]byte(`{"type":"string"}`))
	assert.Nil(t, err)
	assert.NotNil(t, res)
	assert.True(t, res.Validate("value").IsValid())
	assert.False(t, res.Validate(true).IsValid())
}

func TestCacheConcurrent(t *testing.T) {
	c := NewCache()
	c.maxEntries = 2
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 16 {
				for _, schema := range []string{`{"type":"string"}`, `{"type":"number"}`, `{"type":"boolean"}`, `{"type":`} {
					res, err := c.Compile([]byte(schema))
					if schema == `{"type":` {
						assert.NotNil(t, err)
						assert.Nil(t, res)
					} else {
						assert.Nil(t, err)
						assert.NotNil(t, res)
					}
				}
			}
		})
	}
	wg.Wait()
}

func TestRemoteRefIsNotFetched(t *testing.T) {
	var hits int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"type": "object"}`)
	}))
	defer srv.Close()

	schema := fmt.Sprintf(`{
		"type": "object",
		"properties": {"a": {"$ref": %q}}
	}`, srv.URL+"/evil.json")

	t.Run("loaderIsDenied", func(t *testing.T) {
		atomic.StoreInt64(&hits, 0)

		compiled, err := NewCompiler().Compile([]byte(schema))

		assert.ErrorIs(t, err, errRemoteRefDisabled)
		assert.Nil(t, compiled)
		assert.Equal(t, int64(0), atomic.LoadInt64(&hits))
	})

	t.Run("schemaIsRejected", func(t *testing.T) {
		atomic.StoreInt64(&hits, 0)

		_, err := Compile([]byte(schema))

		assert.ErrorContains(t, err, "points outside the schema")
		assert.Equal(t, int64(0), atomic.LoadInt64(&hits))
	})

	t.Run("upstreamStillFetches", func(t *testing.T) {
		atomic.StoreInt64(&hits, 0)

		_, _ = jsonschema.NewCompiler().Compile([]byte(schema))

		assert.Equal(t, int64(1), atomic.LoadInt64(&hits))
	})
}

func TestOversizedSchemaRejected(t *testing.T) {
	raw := []byte(`{"type":"object","description":"` +
		strings.Repeat("a", MaxSchemaBytes) + `"}`)

	_, err := NewCache().Compile(raw)

	assert.ErrorContains(t, err, "larger than")
}

func TestCacheReturnsSameSchema(t *testing.T) {
	raw := []byte(`{"type": "object", "required": ["a"]}`)

	c := NewCache()

	first, err := c.Compile(raw)
	require.Nil(t, err)

	second, err := c.Compile(raw)
	require.Nil(t, err)

	assert.Same(t, first, second)

	assert.True(t, first.Validate(map[string]any{"a": 1}).IsValid())
	assert.False(t, first.Validate(map[string]any{"b": 1}).IsValid())
}

func TestCacheMemoizesFailures(t *testing.T) {
	c := NewCache()

	_, first := c.Compile([]byte(`{"type": `))
	_, second := c.Compile([]byte(`{"type": `))

	assert.Error(t, first)
	assert.Equal(t, first, second)
}

func TestSchemaIDsDoNotLeakBetweenCompilations(t *testing.T) {
	c := NewCache()

	_, err := c.Compile([]byte(`{
		"$id": "https://octelium.example/shared",
		"type": "object",
		"properties": {"a": {"type": "string"}}
	}`))
	require.Nil(t, err)

	_, err = c.Compile([]byte(`{
		"type": "object",
		"properties": {"a": {"$ref": "https://octelium.example/shared"}}
	}`))

	assert.Error(t, err)
}

func TestSelfContainedRefsStillWork(t *testing.T) {
	for _, tc := range []struct {
		name   string
		schema string
	}{
		{
			name: "localPointer",
			schema: `{
				"type": "object",
				"$defs": {"name": {"type": "string"}},
				"properties": {"a": {"$ref": "#/$defs/name"}},
				"required": ["a"]
			}`,
		},
		{
			name: "ownIDPointer",
			schema: `{
				"$id": "https://octelium.example/root",
				"type": "object",
				"$defs": {"name": {"type": "string"}},
				"properties": {"a": {"$ref": "https://octelium.example/root#/$defs/name"}},
				"required": ["a"]
			}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compiled, err := Compile([]byte(tc.schema))
			require.Nil(t, err)

			assert.True(t, compiled.Validate(map[string]any{"a": "ok"}).IsValid())
			assert.False(t, compiled.Validate(map[string]any{"a": 1}).IsValid())
		})
	}
}

func TestBooleanSchemas(t *testing.T) {
	for _, tc := range []struct {
		schema string
		allow  bool
	}{
		{schema: "true", allow: true},
		{schema: "false"},
		{schema: `{"allOf":[true,true]}`, allow: true},
		{schema: `{"allOf":[true,false]}`},
	} {
		t.Run(tc.schema, func(t *testing.T) {
			compiled, err := NewCache().Compile([]byte(tc.schema))
			require.Nil(t, err)
			require.NotNil(t, compiled)
			for _, value := range []any{nil, true, "value", float64(1), []any{}, map[string]any{}} {
				assert.Equal(t, tc.allow, compiled.Validate(value).IsValid(), "%#v", value)
			}
		})
	}
}

func TestEvictedSchemaRemainsIndependent(t *testing.T) {
	c := NewCache()
	c.maxEntries = 1
	firstRaw := []byte(`{"$id":"https://example.com/shared","type":"object","properties":{"tenant":{"const":"first"}},"required":["tenant"]}`)
	secondRaw := []byte(`{"$id":"https://example.com/shared","type":"object","properties":{"tenant":{"const":"second"}},"required":["tenant"]}`)
	first, err := c.Compile(firstRaw)
	require.Nil(t, err)
	second, err := c.Compile(secondRaw)
	require.Nil(t, err)
	require.Len(t, c.entries, 1)
	for range 3 {
		assert.True(t, first.Validate(map[string]any{"tenant": "first"}).IsValid())
		assert.False(t, first.Validate(map[string]any{"tenant": "second"}).IsValid())
		assert.True(t, second.Validate(map[string]any{"tenant": "second"}).IsValid())
		assert.False(t, second.Validate(map[string]any{"tenant": "first"}).IsValid())
	}
	recompiled, err := c.Compile(firstRaw)
	require.Nil(t, err)
	assert.NotSame(t, first, recompiled)
	assert.True(t, recompiled.Validate(map[string]any{"tenant": "first"}).IsValid())
	assert.False(t, recompiled.Validate(map[string]any{"tenant": "second"}).IsValid())
	assert.True(t, second.Validate(map[string]any{"tenant": "second"}).IsValid())
}
