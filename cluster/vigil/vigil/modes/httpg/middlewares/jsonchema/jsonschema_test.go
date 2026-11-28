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
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMiddleware(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	celEngine, err := celengine.New(ctx, &celengine.Opts{})
	assert.Nil(t, err)
	mdlwr, err := New(ctx, next, celEngine, corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH)
	assert.Nil(t, err)

	{
		rw := httptest.NewRecorder()

		req := httptest.NewRequest(http.MethodPost, "http://localhost/prefix/v1", nil)

		req = req.WithContext(context.WithValue(context.Background(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				CreatedAt: time.Now(),
				Body:      []byte(`"k1": "v1"`),
				BodyJSONMap: map[string]any{
					"k1": "v1",
				},
				ServiceConfig: &corev1.Service_Spec_Config{
					Type: &corev1.Service_Spec_Config_Http{
						Http: &corev1.Service_Spec_Config_HTTP{
							Plugins: []*corev1.Service_Spec_Config_HTTP_Plugin{
								{
									Condition: &corev1.Condition{
										Type: &corev1.Condition_MatchAny{
											MatchAny: true,
										},
									},
									Type: &corev1.Service_Spec_Config_HTTP_Plugin_JsonSchema{
										JsonSchema: &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema{
											Type: &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema_Inline{
												Inline: schema,
											},
										},
									},
								},
							},
						},
					},
				},
			}))

		mdlwr.ServeHTTP(rw, req)

		assert.Equal(t, http.StatusBadRequest, rw.Code)
	}

	assert.Equal(t, 1, len(mdlwr.(*middleware).cMap))

	{
		rw := httptest.NewRecorder()

		req := httptest.NewRequest(http.MethodPost, "http://localhost/prefix/v1", nil)

		req = req.WithContext(context.WithValue(context.Background(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				CreatedAt: time.Now(),
				Body:      []byte(`"k1": "v1"`),
				BodyJSONMap: map[string]any{
					"id":       utilrand.GetRandomStringCanonical(8),
					"username": utilrand.GetRandomStringCanonical(8),
					"email":    fmt.Sprintf("%s@example.com", utilrand.GetRandomStringCanonical(8)),
				},
				ServiceConfig: &corev1.Service_Spec_Config{
					Type: &corev1.Service_Spec_Config_Http{
						Http: &corev1.Service_Spec_Config_HTTP{
							Plugins: []*corev1.Service_Spec_Config_HTTP_Plugin{
								{
									Condition: &corev1.Condition{
										Type: &corev1.Condition_MatchAny{
											MatchAny: true,
										},
									},
									Type: &corev1.Service_Spec_Config_HTTP_Plugin_JsonSchema{
										JsonSchema: &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema{
											Type: &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema_Inline{
												Inline: schema,
											},
										},
									},
								},
							},
						},
					},
				},
			}))

		mdlwr.ServeHTTP(rw, req)

		assert.Equal(t, http.StatusBadRequest, rw.Code)
	}

	assert.Equal(t, 1, len(mdlwr.(*middleware).cMap))

	{
		rw := httptest.NewRecorder()

		req := httptest.NewRequest(http.MethodPost, "http://localhost/prefix/v1", nil)

		req = req.WithContext(context.WithValue(context.Background(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				CreatedAt: time.Now(),
				Body:      []byte(`"k1": "v1"`),
				BodyJSONMap: map[string]any{
					"id":       utilrand.GetRandomRangeMath(10, 1000),
					"username": utilrand.GetRandomStringCanonical(8),
					"email":    fmt.Sprintf("%s@example.com", utilrand.GetRandomStringCanonical(8)),
				},
				ServiceConfig: &corev1.Service_Spec_Config{
					Type: &corev1.Service_Spec_Config_Http{
						Http: &corev1.Service_Spec_Config_HTTP{
							Plugins: []*corev1.Service_Spec_Config_HTTP_Plugin{
								{
									Condition: &corev1.Condition{
										Type: &corev1.Condition_MatchAny{
											MatchAny: true,
										},
									},
									Type: &corev1.Service_Spec_Config_HTTP_Plugin_JsonSchema{
										JsonSchema: &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema{
											Type: &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema_Inline{
												Inline: schema,
											},
										},
									},
								},
							},
						},
					},
				},
			}))

		mdlwr.ServeHTTP(rw, req)

		assert.Equal(t, http.StatusOK, rw.Code)
	}

	assert.Equal(t, 1, len(mdlwr.(*middleware).cMap))
}

func newJSONSchemaPlugin(inline string) *corev1.Service_Spec_Config_HTTP_Plugin {
	return &corev1.Service_Spec_Config_HTTP_Plugin{
		Condition: &corev1.Condition{
			Type: &corev1.Condition_MatchAny{
				MatchAny: true,
			},
		},
		Type: &corev1.Service_Spec_Config_HTTP_Plugin_JsonSchema{
			JsonSchema: &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema{
				Type: &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema_Inline{
					Inline: inline,
				},
			},
		},
	}
}

func newRateLimitPlugin() *corev1.Service_Spec_Config_HTTP_Plugin {
	return &corev1.Service_Spec_Config_HTTP_Plugin{
		Condition: &corev1.Condition{
			Type: &corev1.Condition_MatchAny{
				MatchAny: true,
			},
		},
		Type: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit_{
			RateLimit: &corev1.Service_Spec_Config_HTTP_Plugin_RateLimit{
				Limit: 1000,
			},
		},
	}
}

func servePlugins(t *testing.T, reqCtx *middlewares.RequestContext) int {
	t.Helper()

	ctx := context.Background()

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	celEngine, err := celengine.New(ctx, &celengine.Opts{})
	assert.Nil(t, err)

	mdlwr, err := New(ctx, next, celEngine,
		corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH)
	assert.Nil(t, err)

	req := httptest.NewRequest(http.MethodGet, "http://localhost/v1/models", nil)
	req = req.WithContext(context.WithValue(context.Background(),
		middlewares.CtxRequestContext, reqCtx))

	rw := httptest.NewRecorder()
	mdlwr.ServeHTTP(rw, req)

	return rw.Code
}

func newPluginReqCtx(body []byte,
	plugins ...*corev1.Service_Spec_Config_HTTP_Plugin) *middlewares.RequestContext {
	return &middlewares.RequestContext{
		CreatedAt: time.Now(),
		Body:      body,
		ServiceConfig: &corev1.Service_Spec_Config{
			Type: &corev1.Service_Spec_Config_Http{
				Http: &corev1.Service_Spec_Config_HTTP{
					Plugins: plugins,
				},
			},
		},
	}
}

func TestEmptyBodyIsNotValidated(t *testing.T) {
	for _, body := range [][]byte{nil, {}} {
		assert.Equal(t, http.StatusOK,
			servePlugins(t, newPluginReqCtx(body, newRateLimitPlugin())))

		assert.Equal(t, http.StatusOK,
			servePlugins(t, newPluginReqCtx(body, newJSONSchemaPlugin(schema))))
	}
}

func TestBodyNotParsedWithoutJSONSchemaPlugin(t *testing.T) {
	for _, body := range [][]byte{
		[]byte(`[1, 2, 3]`),
		[]byte(`username=octelium&id=1`),
		[]byte(`not json at all`),
	} {
		assert.Equal(t, http.StatusOK,
			servePlugins(t, newPluginReqCtx(body, newRateLimitPlugin())))
	}
}

func TestTopLevelArrayIsValidated(t *testing.T) {
	assert.Equal(t, http.StatusOK,
		servePlugins(t, newPluginReqCtx([]byte(`["admin", "viewer"]`),
			newJSONSchemaPlugin(arraySchema))))

	assert.Equal(t, http.StatusBadRequest,
		servePlugins(t, newPluginReqCtx([]byte(`["admin", "admin"]`),
			newJSONSchemaPlugin(arraySchema))))

	assert.Equal(t, http.StatusBadRequest,
		servePlugins(t, newPluginReqCtx([]byte(`["admin", "viewer"]`),
			newJSONSchemaPlugin(schema))))
}

func TestNonJSONBodyIsDeniedByJSONSchemaPlugin(t *testing.T) {
	assert.Equal(t, http.StatusBadRequest,
		servePlugins(t, newPluginReqCtx([]byte(`username=octelium&id=1`),
			newJSONSchemaPlugin(schema))))
}

func TestJSONSchemaConfigurationChanges(t *testing.T) {
	engine, err := celengine.New(t.Context(), nil)
	require.Nil(t, err)
	calls := 0
	h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}), engine, corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH)
	require.Nil(t, err)

	for _, tt := range []struct {
		name       string
		schema     string
		body       string
		status     int
		schemaSize int
	}{
		{name: "Original", schema: `{"type":"object","properties":{"value":{"type":"integer"}}}`, body: `{"value":1}`, status: http.StatusNoContent, schemaSize: 1},
		{name: "UpdatedRejectsOldBody", schema: `{"type":"object","properties":{"value":{"type":"string"}}}`, body: `{"value":1}`, status: http.StatusBadRequest, schemaSize: 2},
		{name: "UpdatedAcceptsNewBody", schema: `{"type":"object","properties":{"value":{"type":"string"}}}`, body: `{"value":"one"}`, status: http.StatusNoContent, schemaSize: 2},
		{name: "InvalidUpdate", schema: `{`, body: `{"value":1}`, status: http.StatusInternalServerError, schemaSize: 2},
		{name: "Restored", schema: `{"type":"object","properties":{"value":{"type":"integer"}}}`, body: `{"value":2}`, status: http.StatusNoContent, schemaSize: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plugin := newJSONSchemaPlugin(tt.schema)
			plugin.Name = "validate-body"
			reqCtx := newPluginReqCtx([]byte(tt.body), plugin)
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext, reqCtx))
			rw := httptest.NewRecorder()
			before := calls
			h.ServeHTTP(rw, req)
			assert.Equal(t, tt.status, rw.Code)
			assert.Len(t, h.(*middleware).cMap, tt.schemaSize)
			if tt.status == http.StatusNoContent {
				assert.Equal(t, before+1, calls)
			} else {
				assert.Equal(t, before, calls)
			}
		})
	}
}

func TestJSONSchemaDenialResponse(t *testing.T) {
	engine, err := celengine.New(t.Context(), nil)
	require.Nil(t, err)
	for _, tt := range []struct {
		name   string
		code   int32
		status int
		binary bool
	}{
		{name: "Default", status: http.StatusBadRequest},
		{name: "Custom", code: http.StatusUnprocessableEntity, status: http.StatusUnprocessableEntity},
		{name: "InformationalStatus", code: 199, status: http.StatusBadRequest},
		{name: "OutOfRangeStatus", code: 600, status: http.StatusBadRequest},
		{name: "BinaryBody", code: http.StatusUnprocessableEntity, status: http.StatusUnprocessableEntity, binary: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plugin := newJSONSchemaPlugin(`{"type":"object","required":["id"]}`)
			cfg := plugin.GetJsonSchema()
			cfg.StatusCode = tt.code
			cfg.Headers = []*corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema_KeyValue{{Key: "X-Validation", Value: "denied"}}
			body := []byte("missing id")
			cfg.Body = &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema_Body{
				Type: &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema_Body_Inline{Inline: string(body)},
			}
			if tt.binary {
				body = []byte{0, 1, 2, 255}
				cfg.Body.Type = &corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema_Body_InlineBytes{InlineBytes: body}
			}
			called := false
			h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
			}), engine, corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH)
			require.Nil(t, err)
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext,
				newPluginReqCtx([]byte(`{}`), plugin)))
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			assert.False(t, called)
			assert.Equal(t, tt.status, rw.Code)
			assert.Equal(t, body, rw.Body.Bytes())
			assert.Equal(t, "denied", rw.Result().Header.Get("X-Validation"))
			assert.Equal(t, "octelium", rw.Result().Header.Get("Server"))
		})
	}
}

func TestJSONSchemaPluginApplicability(t *testing.T) {
	engine, err := celengine.New(t.Context(), nil)
	require.Nil(t, err)
	for _, tt := range []struct {
		name   string
		change func(*corev1.Service_Spec_Config_HTTP_Plugin)
		status int
	}{
		{name: "Disabled", change: func(p *corev1.Service_Spec_Config_HTTP_Plugin) { p.IsDisabled = true }, status: http.StatusNoContent},
		{name: "OtherPhase", change: func(p *corev1.Service_Spec_Config_HTTP_Plugin) {
			p.Phase = corev1.Service_Spec_Config_HTTP_Plugin_PRE_AUTH
		}, status: http.StatusNoContent},
		{name: "NoCondition", change: func(p *corev1.Service_Spec_Config_HTTP_Plugin) { p.Condition = nil }, status: http.StatusNoContent},
		{name: "ConditionDoesNotMatch", change: func(p *corev1.Service_Spec_Config_HTTP_Plugin) {
			p.Condition = &corev1.Condition{Type: &corev1.Condition_Match{Match: "false"}}
		}, status: http.StatusNoContent},
		{name: "ConditionError", change: func(p *corev1.Service_Spec_Config_HTTP_Plugin) {
			p.Condition = &corev1.Condition{Type: &corev1.Condition_Match{Match: "("}}
		}, status: http.StatusInternalServerError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plugin := newJSONSchemaPlugin(`{`)
			tt.change(plugin)
			calls := 0
			h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.WriteHeader(http.StatusNoContent)
			}), engine, corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH)
			require.Nil(t, err)
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext,
				newPluginReqCtx([]byte(`{}`), plugin)))
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			assert.Equal(t, tt.status, rw.Code)
			assert.Empty(t, h.(*middleware).cMap)
			assert.Equal(t, tt.status == http.StatusNoContent, calls == 1)
		})
	}
}

func TestJSONSchemaMultiplePlugins(t *testing.T) {
	engine, err := celengine.New(t.Context(), nil)
	require.Nil(t, err)
	calls := 0
	h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}), engine, corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH)
	require.Nil(t, err)
	first := newJSONSchemaPlugin(`{"type":"object","required":["tenant"]}`)
	second := newJSONSchemaPlugin(`{"type":"object","required":["action"]}`)
	second.GetJsonSchema().StatusCode = http.StatusUnprocessableEntity

	for _, tt := range []struct {
		body   string
		status int
	}{
		{body: `{"action":"read"}`, status: http.StatusBadRequest},
		{body: `{"tenant":"one"}`, status: http.StatusUnprocessableEntity},
		{body: `{"tenant":"one","action":"read"}`, status: http.StatusNoContent},
	} {
		t.Run(tt.body, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext,
				newPluginReqCtx([]byte(tt.body), first, second)))
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			assert.Equal(t, tt.status, rw.Code)
		})
	}
	assert.Equal(t, 1, calls)
	assert.Len(t, h.(*middleware).cMap, 2)
}

func TestConcurrentJSONSchemaIsolation(t *testing.T) {
	engine, err := celengine.New(t.Context(), nil)
	require.Nil(t, err)
	var calls atomic.Int32
	h, err := New(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}), engine, corev1.Service_Spec_Config_HTTP_Plugin_POST_AUTH)
	require.Nil(t, err)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			inline := `{"type":"object","properties":{"value":{"type":"integer"}}}`
			want := http.StatusNoContent
			if i%2 == 1 {
				inline = `{"type":"object","properties":{"value":{"type":"string"}}}`
				want = http.StatusBadRequest
			}
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req = req.WithContext(context.WithValue(t.Context(), middlewares.CtxRequestContext,
				newPluginReqCtx([]byte(`{"value":1}`), newJSONSchemaPlugin(inline))))
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			assert.Equal(t, want, rw.Code)
		})
	}
	wg.Wait()
	assert.Equal(t, int32(16), calls.Load())
	assert.Len(t, h.(*middleware).cMap, 2)
}

const arraySchema = `
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "array",
  "items": {
    "type": "string",
    "enum": ["admin", "editor", "viewer"]
  },
  "minItems": 1,
  "uniqueItems": true
}`

const schema = `
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "User",
  "description": "A user in the system",
  "type": "object",
  "properties": {
    "id": {
      "description": "The unique identifier for the user",
      "type": "integer"
    },
    "username": {
      "description": "The user's username",
      "type": "string",
      "minLength": 3,
      "maxLength": 20,
      "pattern": "^[a-zA-Z0-9_]+$"
    },
    "email": {
      "description": "The user's email address",
      "type": "string",
      "format": "email"
    },
    "age": {
      "description": "Age in years",
      "type": "integer",
      "minimum": 13,
      "maximum": 120
    },
    "isActive": {
      "description": "Whether the user account is active",
      "type": "boolean",
      "default": true
    },
    "roles": {
      "type": "array",
      "items": {
        "type": "string",
        "enum": ["admin", "editor", "viewer"]
      },
      "minItems": 1,
      "uniqueItems": true
    },
    "address": {
      "type": "object",
      "properties": {
        "street": { "type": "string" },
        "city": { "type": "string" },
        "state": { "type": "string" },
        "zip": { "type": "string", "pattern": "^\\d{5}(-\\d{4})?$" }
      },
      "required": ["street", "city", "zip"]
    }
  },
  "required": ["id", "username", "email"],
  "additionalProperties": false
}`
