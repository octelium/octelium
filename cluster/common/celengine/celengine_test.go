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

package celengine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"cel.dev/cel-go/common/types"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEvalPolicyAny(t *testing.T) {

	ctx := context.Background()
	tst, err := tests.Initialize(nil)

	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	srv, err := New(ctx, &Opts{})
	assert.Nil(t, err)

	reqCtx := &corev1.RequestContext{
		User: tests.GenUser(nil),
	}

	res, err := srv.EvalPolicyMapStrAny(ctx,
		`{"upstream": {"url": "https://" + ctx.user.metadata.name + ".example.com"}}`, map[string]any{
			"ctx": pbutils.MustConvertToMap(reqCtx),
		})
	assert.Nil(t, err)

	cfg := &corev1.Service_Spec_Config{}

	err = pbutils.UnmarshalFromMap(res, cfg)
	assert.Nil(t, err)

	assert.Equal(t, fmt.Sprintf("https://%s.example.com", reqCtx.User.Metadata.Name), cfg.Upstream.GetUrl())
}

func TestEvalPolicyAnyResult(t *testing.T) {
	ctx := context.Background()
	srv, err := New(ctx, nil)
	assert.Nil(t, err)

	input := map[string]any{
		"ctx": map[string]any{
			"user": map[string]any{
				"metadata": map[string]any{"name": "john"},
				"spec":     map[string]any{"groups": []any{"admins", "devs"}},
			},
		},
	}

	for _, tc := range []struct {
		exp      string
		expected any
	}{
		{`ctx.user.metadata.name`, "john"},
		{`"admins" in ctx.user.spec.groups`, true},
		{`size(ctx.user.spec.groups)`, int64(2)},
		{`ctx.user.spec.groups`, []any{"admins", "devs"}},
		{`{"name": ctx.user.metadata.name, "level": 1.5}`, map[string]any{"name": "john", "level": 1.5}},
		{`null`, nil},
	} {
		res, err := srv.EvalPolicyAny(ctx, tc.exp, input)
		assert.Nil(t, err, tc.exp)
		assert.Equal(t, tc.expected, res, tc.exp)
	}

	for _, exp := range []string{
		`ctx.user.metadata.unknown`,
		`ctx.request.http.path`,
		`1 / 0`,
		`invalid syntax (`,
	} {
		_, err := srv.EvalPolicyAny(ctx, exp, input)
		assert.NotNil(t, err, exp)
	}

	for _, tc := range []struct {
		script   string
		expected any
	}{
		{`package octelium.eval
result := input.ctx.user.metadata.name`, "john"},
		{`package octelium.eval
result := count(input.ctx.user.spec.groups)`, json.Number("2")},
		{`package octelium.eval
result := [g | some g in input.ctx.user.spec.groups; g != "devs"]`, []any{"admins"}},
		{`package octelium.eval
result := {"admin": "admins" in input.ctx.user.spec.groups}`, map[string]any{"admin": true}},
	} {
		res, err := srv.OPAEvalPolicyAny(ctx, tc.script, input)
		assert.Nil(t, err, tc.script)
		assert.Equal(t, tc.expected, res, tc.script)
	}

	_, err = srv.OPAEvalPolicyAny(ctx, `package octelium.eval
result := input.ctx.user.metadata.unknown`, input)
	assert.True(t, errors.Is(err, ErrOPAUndefined))
}

func TestCELPolicyTypes(t *testing.T) {
	ctx := context.Background()
	srv, err := New(ctx, nil)
	assert.Nil(t, err)

	for _, tc := range []struct {
		expr string
		bool bool
		str  bool
	}{
		{"true", true, false},
		{`"value"`, false, true},
		{"42", false, false},
		{`{"key": "value"}`, false, false},
		{"ctx.value", true, true},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			assert.Nil(t, srv.AddPolicyMapAny(ctx, tc.expr))
			assert.Equal(t, tc.bool, srv.AddPolicy(ctx, tc.expr) == nil)
			assert.Equal(t, tc.str, srv.AddPolicyString(ctx, tc.expr) == nil)
			assert.Equal(t, tc.bool, srv.AddPolicy(ctx, tc.expr) == nil)
		})
	}

	for _, value := range []any{true, false, "value", int64(1), nil, []string{"value"}} {
		input := map[string]any{"ctx": map[string]any{"value": value}}
		res, err := srv.EvalPolicy(ctx, "ctx.value", input)
		if v, ok := value.(bool); ok {
			assert.Nil(t, err)
			assert.Equal(t, v, res)
		} else {
			assert.NotNil(t, err)
			assert.False(t, res)
		}
		str, err := srv.EvalPolicyString(ctx, "ctx.value", input)
		if v, ok := value.(string); ok {
			assert.Nil(t, err)
			assert.Equal(t, v, str)
		} else {
			assert.NotNil(t, err)
			assert.Empty(t, str)
		}
	}

	for _, expr := range []string{"", "(", "unknownVariable", strings.Repeat(" ", 10001)} {
		assert.NotNil(t, srv.AddPolicy(ctx, expr))
		assert.NotNil(t, srv.AddPolicyString(ctx, expr))
		assert.NotNil(t, srv.AddPolicyMapAny(ctx, expr))
		_, err := srv.EvalPolicyMapStrAny(ctx, expr, nil)
		assert.NotNil(t, err)
	}
	assert.Nil(t, srv.AddPolicy(ctx, "true"+strings.Repeat(" ", 9996)))
}

func TestCELMissingInput(t *testing.T) {
	ctx := context.Background()
	srv, err := New(ctx, nil)
	assert.Nil(t, err)

	for _, expr := range []string{
		"ctx.user.name == 'alice'",
		"ctx.values[0] == 'alice'",
		"ctx.values[-1] == 'alice'",
		"ctx.absent.field == 'alice'",
	} {
		res, err := srv.EvalPolicy(ctx, expr, map[string]any{
			"ctx": map[string]any{"values": []string{}, "absent": nil},
		})
		assert.Nil(t, err, expr)
		assert.False(t, res, expr)
	}

	for _, expr := range []string{"1 / ctx.zero == 1", `ctx.value.matches("[")`, "ctx.value + 1 == 2"} {
		res, err := srv.EvalPolicy(ctx, expr, map[string]any{
			"ctx": map[string]any{"zero": int64(0), "value": "value"},
		})
		assert.NotNil(t, err, expr)
		assert.False(t, res, expr)
	}

	_, err = srv.EvalPolicyString(ctx, "ctx.missing", map[string]any{"ctx": map[string]any{}})
	assert.NotNil(t, err)
	_, err = srv.EvalPolicyMapStrAny(ctx, "ctx.missing", map[string]any{"ctx": map[string]any{}})
	assert.NotNil(t, err)
}

func TestCELMissingInputErrors(t *testing.T) {
	ctx := context.Background()
	assert.False(t, isCELMissingInputErr(ctx, nil))
	for _, msg := range []string{
		"no such key: user", "no such field: user", "undefined field: user",
		"unknown field: user", "no such attribute: user", "no such attribute(s): user",
		"null field selection", "null select", "null attribute",
		"index out of bounds", "index out of range",
	} {
		assert.True(t, isCELMissingInputErr(ctx, fmt.Errorf("%s", msg)), msg)
		assert.True(t, isCELMissingInputErr(nil, fmt.Errorf("%s", msg)), msg)
	}
	for _, err := range []error{
		context.Canceled, context.DeadlineExceeded,
		fmt.Errorf("cost limit exceeded: no such key"),
		fmt.Errorf("operation cancelled: no such field"),
		fmt.Errorf("operation canceled: no such field"),
		fmt.Errorf("interrupted: no such key"),
		fmt.Errorf("division by zero"),
	} {
		assert.False(t, isCELMissingInputErr(ctx, err), err)
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	assert.False(t, isCELMissingInputErr(ctx, fmt.Errorf("no such key")))
}

func TestCELResultConversion(t *testing.T) {
	ctx := context.Background()
	srv, err := New(ctx, nil)
	assert.Nil(t, err)

	res, err := srv.EvalPolicyMapStrAny(ctx, `{
		"str": "value", "int": -1, "uint": 2u, "float": 1.5,
		"bool": true, "bytes": b"abc", "null": null,
		"list": [1, {"nested": [false, null, "value"]}],
		"emptyMap": {}, "emptyList": [],
		"timestamp": timestamp("2025-01-01T00:00:00Z"), "duration": duration("1s")
	}`, nil)
	assert.Nil(t, err)
	assert.Equal(t, map[string]any{
		"str": "value", "int": int64(-1), "uint": uint64(2), "float": 1.5,
		"bool": true, "bytes": []byte("abc"), "null": nil,
		"list":     []any{int64(1), map[string]any{"nested": []any{false, nil, "value"}}},
		"emptyMap": map[string]any{}, "emptyList": []any{},
		"timestamp": time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), "duration": time.Second,
	}, res)
	assert.Nil(t, convertCelToGo(nil))
	assert.Equal(t, int64(1), convertCelToGo(types.IntOne))

	for _, expr := range []string{"true", `"value"`, "[1, 2]", "null"} {
		res, err := srv.EvalPolicyMapStrAny(ctx, expr, nil)
		assert.NotNil(t, err)
		assert.Nil(t, res)
	}
}

func TestCELJSONMarshal(t *testing.T) {
	ctx := t.Context()
	srv, err := New(ctx, nil)
	require.Nil(t, err)
	const expr = `json.marshal({"user": ctx.user, "items": ctx.items, "enabled": ctx.enabled, "empty": {}, "null": null})`
	const match = `json.parse(` + expr + `).user == ctx.user && json.parse(` + expr + `).enabled == ctx.enabled`
	require.Nil(t, srv.AddPolicyString(ctx, expr))
	require.Nil(t, srv.AddPolicy(ctx, match))
	for i := range 8 {
		t.Run(fmt.Sprintf("User%d", i), func(t *testing.T) {
			t.Parallel()
			for j := range 16 {
				value := map[string]any{
					"user":    fmt.Sprintf("user-%d-%d\"\\\n", i, j),
					"items":   []any{map[string]any{"index": int64(j)}, nil, []string{"one", "two"}},
					"enabled": i%2 == 0,
					"empty":   map[string]any{}, "null": nil,
				}
				want, err := json.Marshal(value)
				require.Nil(t, err)
				input := map[string]any{"ctx": value}
				out, err := srv.EvalPolicyString(t.Context(), expr, input)
				require.Nil(t, err)
				assert.Equal(t, string(want), out)
				matched, err := srv.EvalPolicy(t.Context(), match, input)
				require.Nil(t, err)
				assert.True(t, matched)
				obj, err := srv.EvalPolicyMapStrAny(t.Context(), `{"body": `+expr+`}`, input)
				require.Nil(t, err)
				assert.Equal(t, map[string]any{"body": string(want)}, obj)
			}
		})
	}
}

func TestCELJSONParseDuplicateNames(t *testing.T) {
	srv, err := New(t.Context(), nil)
	require.Nil(t, err)

	const expr = `json.parse(ctx.body).role == "admin"`

	matched, err := srv.EvalPolicy(t.Context(), expr,
		map[string]any{"ctx": map[string]any{"body": `{"role":"admin"}`}})
	assert.Nil(t, err)
	assert.True(t, matched)

	matched, err = srv.EvalPolicy(t.Context(), expr,
		map[string]any{"ctx": map[string]any{"body": `{"role":"user","role":"admin"}`}})
	assert.ErrorContains(t, err, "Could not parse json")
	assert.False(t, matched)
}

func TestCELJSONMarshalErrors(t *testing.T) {
	srv, err := New(t.Context(), nil)
	require.Nil(t, err)
	for _, expr := range []string{
		`json.marshal({"nested": {true: "value"}})`,
		`json.marshal({"nested": {1: "number", "1": "string"}})`,
	} {
		out, err := srv.EvalPolicyString(t.Context(), expr, nil)
		assert.ErrorContains(t, err, "Could not marshal json")
		assert.Empty(t, out)
		matched, err := srv.EvalPolicy(t.Context(), expr+` != "{}"`, nil)
		assert.ErrorContains(t, err, "Could not marshal json")
		assert.False(t, matched)
		obj, err := srv.EvalPolicyMapStrAny(t.Context(), `{"body": `+expr+`}`, nil)
		assert.ErrorContains(t, err, "Could not marshal json")
		assert.Nil(t, obj)
	}
}

func TestCELPolicyLimits(t *testing.T) {
	ctx := context.Background()
	srv, err := New(ctx, nil)
	assert.Nil(t, err)
	values := make([]int64, 2000)
	expr := "ctx.values.map(x, ctx.values.map(y, x + y)).size() > 0"
	input := map[string]any{"ctx": map[string]any{"values": values}}
	res, err := srv.EvalPolicy(ctx, expr, input)
	assert.ErrorContains(t, err, "cost limit")
	assert.False(t, res)

	ctx, cancel := context.WithCancel(ctx)
	cancel()
	res, err = srv.EvalPolicy(ctx, expr, input)
	assert.NotNil(t, err)
	assert.False(t, res)

	res, err = srv.EvalPolicy(context.Background(), "true", nil)
	assert.Nil(t, err)
	assert.True(t, res)
}

func TestCELJSONEncode(t *testing.T) {
	ctx := t.Context()
	srv, err := New(ctx, nil)
	require.Nil(t, err)

	values := map[string]any{}
	for i := range 32 {
		values[fmt.Sprintf("key-%02d", 31-i)] = map[string]any{"index": float64(i), "items": []any{"<&>", nil, true}}
	}
	want, err := json.Marshal(values)
	require.Nil(t, err)
	input := map[string]any{"ctx": map[string]any{"values": values}}

	for range 16 {
		out, err := srv.EvalPolicyString(ctx, `json.encode(ctx.values)`, input)
		require.Nil(t, err)
		assert.Equal(t, string(want), out)
	}

	matched, err := srv.EvalPolicy(ctx, `json.encode(ctx.values) == json.encode(ctx.values)`, input)
	require.Nil(t, err)
	assert.True(t, matched)

	out, err := srv.EvalPolicyString(ctx, `json.encode({"b": [1, 2], "a": "<&>"})`, nil)
	require.Nil(t, err)
	assert.Equal(t, `{"a":"\u003c\u0026\u003e","b":[1,2]}`, out)

	body := strings.Repeat("a", 4<<20)
	out, err = srv.EvalPolicyString(ctx, `json.encode(ctx.body)`,
		map[string]any{"ctx": map[string]any{"body": body}})
	require.Nil(t, err)
	assert.Equal(t, `"`+body+`"`, out)

	out, err = srv.EvalPolicyString(ctx, `json.encode({"value": 1.0 / 0.0})`, nil)
	assert.NotNil(t, err)
	assert.Empty(t, out)
}

func TestCELComprehensionEmptyRange(t *testing.T) {
	ctx := t.Context()
	srv, err := New(ctx, nil)
	require.Nil(t, err)

	for _, value := range []any{"", []byte{}, []any{}, map[string]any{}} {
		input := map[string]any{"ctx": map[string]any{"value": value}}
		for _, tc := range []struct {
			expr string
			want bool
		}{
			{`ctx.value.all(x, x == "a")`, true},
			{`ctx.value.exists(x, x == "a")`, false},
			{`ctx.value.exists_one(x, x == "a")`, false},
			{`size(ctx.value.map(x, x)) == 0`, true},
			{`size(ctx.value.filter(x, x == "a")) == 0`, true},
		} {
			res, err := srv.EvalPolicy(ctx, tc.expr, input)
			assert.Nil(t, err, "%s: %#v", tc.expr, value)
			assert.Equal(t, tc.want, res, "%s: %#v", tc.expr, value)
		}
	}

	for _, value := range []any{"a", []byte("a")} {
		input := map[string]any{"ctx": map[string]any{"value": value}}
		for _, expr := range []string{
			`ctx.value.all(x, x == "a")`,
			`ctx.value.exists(x, x == "a")`,
			`size(ctx.value.map(x, x)) == 0`,
		} {
			res, err := srv.EvalPolicy(ctx, expr, input)
			assert.ErrorContains(t, err, "expected iterable type", "%s: %#v", expr, value)
			assert.False(t, res)
		}
	}
}

func TestPolicyConcurrent(t *testing.T) {
	ctx := context.Background()
	srv, err := New(ctx, nil)
	assert.Nil(t, err)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for j := range 16 {
				value := fmt.Sprintf("user-%d-%d", i, j)
				input := map[string]any{"ctx": map[string]any{"value": value, "allow": i%2 == 0}}
				res, err := srv.EvalPolicy(ctx, "ctx.allow", input)
				assert.Nil(t, err)
				assert.Equal(t, i%2 == 0, res)
				str, err := srv.EvalPolicyString(ctx, "ctx.value", input)
				assert.Nil(t, err)
				assert.Equal(t, value, str)
				obj, err := srv.EvalPolicyMapStrAny(ctx, `{"value": ctx.value}`, input)
				assert.Nil(t, err)
				assert.Equal(t, map[string]any{"value": value}, obj)
				str, err = srv.EvalPolicyStringOPA(ctx, "package octelium.eval\nresult := input.ctx.value", input)
				assert.Nil(t, err)
				assert.Equal(t, value, str)
				obj, err = srv.OPAEvalPolicyMapStrAny(ctx, `package octelium.eval
result := {"value": input.ctx.value}`, input)
				assert.Nil(t, err)
				assert.Equal(t, map[string]any{"value": value}, obj)
			}
		})
	}
	wg.Wait()
}

func TestCELListPolicyLimits(t *testing.T) {
	ctx := t.Context()
	srv, err := New(ctx, nil)
	require.Nil(t, err)
	const size = 1200
	for _, method := range []string{"hasAny", "hasAll"} {
		t.Run(method, func(t *testing.T) {
			list, args := make([]int64, size), make([]int64, size)
			for i := range args {
				args[i] = 1
			}
			if method == "hasAll" {
				list[len(list)-1] = 1
			}
			input := map[string]any{"ctx": map[string]any{"list": list, "args": args}}
			expr := "ctx.list." + method + "(ctx.args)"
			require.Nil(t, srv.AddPolicy(ctx, expr))
			res, err := srv.EvalPolicy(ctx, expr, input)
			assert.ErrorContains(t, err, "cost limit")
			assert.False(t, res)

			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			res, err = srv.EvalPolicy(cancelled, expr, input)
			assert.ErrorIs(t, err, context.Canceled)
			assert.False(t, res)

			input["ctx"] = map[string]any{"list": []int64{1, 2}, "args": []int64{2}}
			res, err = srv.EvalPolicy(ctx, expr, input)
			assert.Nil(t, err)
			assert.True(t, res)
		})
	}
}

func TestCELListResultLimits(t *testing.T) {
	ctx := t.Context()
	srv, err := New(ctx, nil)
	require.Nil(t, err)
	const size = 1200
	for _, method := range []string{"hasAny", "hasAll"} {
		t.Run(method, func(t *testing.T) {
			list, args := make([]int64, size), make([]int64, size)
			for i := range args {
				args[i] = 1
			}
			if method == "hasAll" {
				list[len(list)-1] = 1
			}
			input := map[string]any{"ctx": map[string]any{"list": list, "args": args}}
			expr := "ctx.list." + method + "(ctx.args)"
			for _, tc := range []struct {
				name string
				eval func(context.Context) error
			}{
				{"String", func(ctx context.Context) error {
					_, err := srv.EvalPolicyString(ctx, expr+` ? "allow" : "deny"`, input)
					return err
				}},
				{"Map", func(ctx context.Context) error {
					_, err := srv.EvalPolicyMapStrAny(ctx, `{"match": `+expr+`}`, input)
					return err
				}},
				{"Match", func(ctx context.Context) error {
					res, err := srv.EvalCondition(ctx, &corev1.Condition{Type: &corev1.Condition_Match{Match: expr}}, input)
					assert.False(t, res)
					return err
				}},
				{"Not", func(ctx context.Context) error {
					res, err := srv.EvalCondition(ctx, &corev1.Condition{Type: &corev1.Condition_Not{Not: expr}}, input)
					assert.False(t, res)
					return err
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assert.ErrorContains(t, tc.eval(ctx), "cost limit")
					cancelled, cancel := context.WithCancel(ctx)
					cancel()
					assert.ErrorIs(t, tc.eval(cancelled), context.Canceled)
				})
			}
		})
	}
}

func TestCELListConcurrentLimits(t *testing.T) {
	ctx := t.Context()
	srv, err := New(ctx, nil)
	require.Nil(t, err)
	const size = 1200
	for _, method := range []string{"hasAny", "hasAll"} {
		list, args := make([]int64, size), make([]int64, size)
		for i := range args {
			args[i] = 1
		}
		if method == "hasAll" {
			list[len(list)-1] = 1
		}
		large := map[string]any{"ctx": map[string]any{"list": list, "args": args}}
		small := map[string]any{"ctx": map[string]any{"list": []int64{1, 2}, "args": []int64{2}}}
		expr := "ctx.list." + method + "(ctx.args)"
		require.Nil(t, srv.AddPolicy(ctx, expr))
		for worker := range 4 {
			t.Run(fmt.Sprintf("%s/%d", method, worker), func(t *testing.T) {
				t.Parallel()
				if worker%2 == 0 {
					res, err := srv.EvalPolicy(ctx, expr, large)
					assert.ErrorContains(t, err, "cost limit")
					assert.False(t, res)
				}
				for range 8 {
					res, err := srv.EvalPolicy(ctx, expr, small)
					assert.Nil(t, err)
					assert.True(t, res)
				}
			})
		}
	}
}

func getOldProgKey(exp string, typ *types.Type) string {
	if typ != nil {
		exp = exp + "\x00" + typ.String()
	}
	hsh := sha256.Sum256([]byte(exp))
	return fmt.Sprintf("%x", hsh[:24])
}

func getOldPQKey(script, mod, qry string) string {
	hsh := sha256.Sum256([]byte(script + "\x00" + mod + "\x00" + qry))
	return fmt.Sprintf("%x", hsh[:24])
}

func TestProgKey(t *testing.T) {
	type arg struct {
		exp string
		typ *types.Type
	}

	var args []arg
	for _, exp := range []string{
		"", " ", "true", "true ", " true", "True", "ctx.value", `"value"`, `{"value": ctx.value}`,
		"bool", "string", "true\x00", "\x00bool", "true\x00bool", "true\x00string", `"value"` + "\x00string",
	} {
		for _, typ := range []*types.Type{
			nil, types.BoolType, types.StringType, types.IntType, types.DynType,
			types.NewListType(types.StringType), types.NewListType(types.StringType),
			types.NewMapType(types.StringType, types.DynType),
		} {
			args = append(args, arg{exp, typ})
		}
	}

	nCollisions := 0
	for _, a := range args {
		for _, b := range args {
			isOldEqual := getOldProgKey(a.exp, a.typ) == getOldProgKey(b.exp, b.typ)
			isEqual := getProgKey(a.exp, a.typ) == getProgKey(b.exp, b.typ)
			if isOldEqual && !isEqual {
				assert.Contains(t, a.exp+b.exp, "\x00")
				nCollisions++
				continue
			}
			assert.Equal(t, isOldEqual, isEqual, "%q %v %q %v", a.exp, a.typ, b.exp, b.typ)
		}
	}
	assert.Equal(t, 8, nCollisions)

	assert.Equal(t, progKey{exp: "true"}, getProgKey("true", nil))
	assert.Equal(t, progKey{exp: "true", typ: "bool"}, getProgKey("true", types.BoolType))
	assert.Equal(t, progKey{exp: "true", typ: "list(string)"}, getProgKey("true", types.NewListType(types.StringType)))
	assert.NotEqual(t, getProgKey("true\x00bool", nil), getProgKey("true", types.BoolType))

	var pqArgs [][3]string
	for _, script := range []string{"", "a", "package octelium", "package octelium\x00condition", "a\x00b"} {
		for _, q := range [][2]string{
			{"condition", "match"}, {"eval", "result"}, {"condition", "result"}, {"eval", "match"},
			{"match", "condition"}, {"b", "c"}, {"b\x00c", "d"}, {"c", "d"},
		} {
			pqArgs = append(pqArgs, [3]string{script, q[0], q[1]})
		}
	}
	nCollisions = 0
	for _, a := range pqArgs {
		for _, b := range pqArgs {
			isOldEqual := getOldPQKey(a[0], a[1], a[2]) == getOldPQKey(b[0], b[1], b[2])
			isEqual := pqKey{a[0], a[1], a[2]} == pqKey{b[0], b[1], b[2]}
			if isOldEqual && !isEqual {
				assert.Contains(t, a[0]+a[1]+a[2]+b[0]+b[1]+b[2], "\x00")
				nCollisions++
				continue
			}
			assert.Equal(t, isOldEqual, isEqual, "%q %q", a, b)
		}
	}
	assert.Equal(t, 2, nCollisions)
}

func TestProgCacheNul(t *testing.T) {
	ctx := context.Background()
	srv, err := New(ctx, nil)
	require.Nil(t, err)

	require.Nil(t, srv.AddPolicy(ctx, "true"))
	require.Nil(t, srv.AddPolicyString(ctx, `"value"`))
	assert.ErrorContains(t, srv.AddPolicyMapAny(ctx, "true\x00bool"), "Could not compile CEL expression")
	assert.ErrorContains(t, srv.AddPolicyMapAny(ctx, `"value"`+"\x00string"), "Could not compile CEL expression")
	_, err = srv.EvalPolicyMapStrAny(ctx, "true\x00bool", nil)
	assert.ErrorContains(t, err, "Could not compile CEL expression")
	assert.Equal(t, 2, srv.c.Len())
}

func TestProgCacheKeyCopy(t *testing.T) {
	ctx := context.Background()
	srv, err := New(ctx, nil)
	require.Nil(t, err)

	buf := strings.Repeat("x", 1<<16) + "ctx.value"
	exp := buf[1<<16:]
	prg, err := srv.getOrSetProg(ctx, exp, types.BoolType)
	require.Nil(t, err)
	cached, err := srv.getOrSetProg(ctx, strings.Clone(exp), types.BoolType)
	require.Nil(t, err)
	assert.True(t, prg == cached)
	assert.Equal(t, 1, srv.c.Len())
	for key := range srv.c.All() {
		assert.Equal(t, progKey{exp: "ctx.value", typ: "bool"}, key)
		assert.NotSame(t, unsafe.StringData(exp), unsafe.StringData(key.exp))
	}

	buf = strings.Repeat("x", 1<<16) + "package octelium.eval\nresult := input.ctx.value"
	script := buf[1<<16:]
	pq, err := srv.opaEngine.getOrSetPQ(ctx, script, "eval", "result")
	require.Nil(t, err)
	cachedPQ, err := srv.opaEngine.getOrSetPQ(ctx, strings.Clone(script), "eval", "result")
	require.Nil(t, err)
	assert.Same(t, pq, cachedPQ)
	assert.Equal(t, 1, srv.opaEngine.c.Len())
	for key := range srv.opaEngine.c.All() {
		assert.Equal(t, pqKey{script: "package octelium.eval\nresult := input.ctx.value", mod: "eval", qry: "result"}, key)
		assert.NotSame(t, unsafe.StringData(script), unsafe.StringData(key.script))
	}
}

func TestProgCacheRandom(t *testing.T) {
	ctx := context.Background()
	srv, err := New(ctx, nil)
	require.Nil(t, err)
	ref, err := New(ctx, nil)
	require.Nil(t, err)

	exps := []string{
		"true", "false", "42", `"value"`, "ctx.value", "ctx.allow", "ctx.missing.value",
		`{"value": ctx.value}`, `ctx.value + "-suffix"`, `ctx.allow && ctx.value == "user"`,
		`[ctx.value]`, "(", "unknownVariable", "", strings.Repeat(" ", 10001),
	}
	scripts := []string{
		"package octelium.eval\nresult := input.ctx.value",
		"package octelium.eval\nresult := {\"value\": input.ctx.value}",
		"package octelium.condition\nmatch := input.ctx.allow",
		"package octelium.condition\nmatch := true",
		"package octelium\ncondition := {\"match\": input.ctx.allow}\neval := {\"result\": input.ctx.value}",
		"package octelium.eval\nresult := ",
		"",
	}
	inputs := []map[string]any{
		nil,
		{"ctx": map[string]any{}},
		{"ctx": map[string]any{"value": "user", "allow": true}},
		{"ctx": map[string]any{"value": "other", "allow": false}},
		{"ctx": map[string]any{"value": true, "allow": "true"}},
	}

	type evalFn func(e *CELEngine, exp string, input map[string]any) (any, error)
	celFns := []evalFn{
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return e.EvalPolicy(ctx, exp, input)
		},
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return e.EvalPolicyString(ctx, exp, input)
		},
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return e.EvalPolicyMapStrAny(ctx, exp, input)
		},
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return nil, e.AddPolicy(ctx, exp)
		},
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return nil, e.AddPolicyString(ctx, exp)
		},
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return nil, e.AddPolicyMapAny(ctx, exp)
		},
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return e.EvalCondition(ctx, &corev1.Condition{Type: &corev1.Condition_Match{Match: exp}}, input)
		},
	}
	celTypes := []*types.Type{types.BoolType, types.StringType, nil, types.BoolType, types.StringType, nil, types.BoolType}
	opaFns := []evalFn{
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return e.EvalPolicyStringOPA(ctx, exp, input)
		},
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return e.OPAEvalPolicyMapStrAny(ctx, exp, input)
		},
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return nil, e.AddPolicyOPA(ctx, exp)
		},
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return nil, e.AddPolicyStringOPA(ctx, exp)
		},
		func(e *CELEngine, exp string, input map[string]any) (any, error) {
			return e.EvalCondition(ctx, &corev1.Condition{Type: &corev1.Condition_Opa{Opa: &corev1.Condition_OPA{
				Type: &corev1.Condition_OPA_Inline{Inline: exp},
			}}}, input)
		},
	}
	opaQueries := [][2]string{{"eval", "result"}, {"eval", "result"}, {"condition", "match"}, {"eval", "result"}, {"condition", "match"}}

	getErr := func(err error) string {
		if err == nil {
			return ""
		}
		return err.Error()
	}

	oldKeys := map[string]bool{}
	oldPQKeys := map[string]bool{}
	nCached, nPQCached, nErr := 0, 0, 0
	r := rand.New(rand.NewPCG(20261125, 11))
	for i := range 2000 {
		input := inputs[r.IntN(len(inputs))]
		if r.IntN(3) > 0 {
			idx := r.IntN(len(celFns))
			exp := exps[r.IntN(len(exps))]
			oldKey := getOldProgKey(exp, celTypes[idx])
			isCached := oldKeys[oldKey]
			_, ok := srv.c.Get(getProgKey(exp, celTypes[idx]))
			assert.Equal(t, isCached, ok, "%d %d %q", i, idx, exp)
			ref.c.Clear()
			want, wantErr := celFns[idx](ref, exp, input)
			if ref.c.Len() == 1 {
				oldKeys[oldKey] = true
			}
			got, err := celFns[idx](srv, exp, input)
			assert.Equal(t, want, got, "%d %d %q", i, idx, exp)
			assert.Equal(t, getErr(wantErr), getErr(err), "%d %d %q", i, idx, exp)
			if isCached {
				nCached++
			}
			if err != nil {
				nErr++
			}
		} else {
			idx := r.IntN(len(opaFns))
			script := scripts[r.IntN(len(scripts))]
			oldKey := getOldPQKey(script, opaQueries[idx][0], opaQueries[idx][1])
			isCached := oldPQKeys[oldKey]
			_, ok := srv.opaEngine.c.Get(pqKey{script: script, mod: opaQueries[idx][0], qry: opaQueries[idx][1]})
			assert.Equal(t, isCached, ok, "%d %d %q", i, idx, script)
			ref.opaEngine.c.Clear()
			want, wantErr := opaFns[idx](ref, script, input)
			if ref.opaEngine.c.Len() == 1 {
				oldPQKeys[oldKey] = true
			}
			got, err := opaFns[idx](srv, script, input)
			assert.Equal(t, want, got, "%d %d %q", i, idx, script)
			assert.Equal(t, getErr(wantErr), getErr(err), "%d %d %q", i, idx, script)
			if isCached {
				nPQCached++
			}
			if err != nil {
				nErr++
			}
		}
		assert.Equal(t, len(oldKeys), srv.c.Len(), "%d", i)
		assert.Equal(t, len(oldPQKeys), srv.opaEngine.c.Len(), "%d", i)
	}
	assert.Greater(t, nCached, 500)
	assert.Greater(t, nPQCached, 200)
	assert.Greater(t, nErr, 200)
	assert.Greater(t, len(oldKeys), 15)
	assert.Greater(t, len(oldPQKeys), 5)
}

func BenchmarkGetOrSetProg(b *testing.B) {
	ctx := context.Background()
	srv, err := New(ctx, nil)
	require.Nil(b, err)
	exp := `ctx.user.spec.type == "HUMAN" && ctx.session.status.isBrowser && ctx.request.http.path.startsWith("/api") && ctx.request.http.path != "/some/longer/padding/to/reach/typical/policy/length"`
	_, err = srv.getOrSetProg(ctx, exp, types.BoolType)
	require.Nil(b, err)
	script := "package octelium.eval\nresult := input.ctx.value"
	_, err = srv.opaEngine.getOrSetPQ(ctx, script, "eval", "result")
	require.Nil(b, err)

	b.Run("cel", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := srv.getOrSetProg(ctx, exp, types.BoolType); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("opa", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := srv.opaEngine.getOrSetPQ(ctx, script, "eval", "result"); err != nil {
				b.Fatal(err)
			}
		}
	})
}
