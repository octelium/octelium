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
	"reflect"
	"strings"
	"time"

	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/checker/decls"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/cache"
	"github.com/octelium/octelium/cluster/common/celengine/cellib"
	"github.com/pkg/errors"
)

type CELEngine struct {
	c         *cache.Cache[progKey, cel.Program]
	env       *cel.Env
	opaEngine *opaEngine
}

type Opts struct {
}

func New(ctx context.Context, opts *Opts) (*CELEngine, error) {

	env, err := cel.NewEnv(
		cel.Declarations(
			decls.NewVar("ctx", decls.Dyn),
			decls.NewVar("attrs", decls.Dyn),
		),
		cellib.CELLib(),
		// cel.OptionalTypes(),
	)
	if err != nil {
		return nil, err
	}

	opaEngine, err := newOPAEngine(ctx, &opaOpts{})
	if err != nil {
		return nil, err
	}

	return &CELEngine{
		c: cache.New(&cache.Opts[progKey, cel.Program]{
			DefaultTTL:      24 * time.Hour,
			CleanupInterval: 10 * time.Minute,
		}),
		env:       env,
		opaEngine: opaEngine,
	}, nil
}

func (e *CELEngine) EvalPolicy(ctx context.Context, exp string, input map[string]any) (bool, error) {
	prg, err := e.getOrSetProg(ctx, exp, cel.BoolType)
	if err != nil {
		return false, err
	}

	out, _, err := prg.ContextEval(ctx, input)
	if err != nil {
		if isCELMissingInputErr(ctx, err) {
			return false, nil
		}
		return false, err
	}

	v, ok := out.Value().(bool)
	if !ok {
		return false, errors.Errorf(
			"CEL policy did not evaluate to bool: expression=%q type=%v value=%v",
			exp,
			out.Type(),
			out.Value(),
		)
	}

	return v, nil
}

func isCELMissingInputErr(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}

	if ctx != nil {
		if cerr := ctx.Err(); cerr != nil {
			return false
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}

	msg := strings.ToLower(err.Error())

	switch {
	case strings.Contains(msg, "cost limit"):
		return false
	case strings.Contains(msg, "operation cancelled"):
		return false
	case strings.Contains(msg, "operation canceled"):
		return false
	case strings.Contains(msg, "interrupted"):
		return false
	}

	switch {
	case strings.Contains(msg, "no such key"):
		return true
	case strings.Contains(msg, "no such field"):
		return true
	case strings.Contains(msg, "undefined field"):
		return true
	case strings.Contains(msg, "unknown field"):
		return true
	case strings.Contains(msg, "no such attribute"):
		return true
	case strings.Contains(msg, "no such attribute(s)"):
		return true
	}

	if strings.Contains(msg, "null") &&
		(strings.Contains(msg, "field") ||
			strings.Contains(msg, "select") ||
			strings.Contains(msg, "attribute")) {
		return true
	}

	if strings.Contains(msg, "index out of bounds") ||
		strings.Contains(msg, "index out of range") {
		return true
	}

	return false
}

func (e *CELEngine) EvalPolicyString(ctx context.Context, exp string, input map[string]any) (string, error) {
	prg, err := e.getOrSetProg(ctx, exp, cel.StringType)
	if err != nil {
		return "", err
	}

	out, _, err := prg.ContextEval(ctx, input)
	if err != nil {
		return "", err
	}

	ret, ok := out.Value().(string)
	if !ok {
		return "", errors.Errorf("CEL expression result is a %T rather than a string", out.Value())
	}

	return ret, nil
}

func (e *CELEngine) EvalPolicyMapStrAny(ctx context.Context, exp string, input map[string]any) (map[string]any, error) {
	prg, err := e.getOrSetProg(ctx, exp, nil)
	if err != nil {
		return nil, err
	}

	out, _, err := prg.ContextEval(ctx, input)
	if err != nil {
		return nil, err
	}

	res, ok := convertCelToGo(out).(map[string]any)
	if !ok {
		return nil, errors.Errorf("Could not assert cel val to map[string]any")
	}

	return res, nil
}

func (e *CELEngine) EvalPolicyAny(ctx context.Context, exp string, input map[string]any) (any, error) {
	prg, err := e.getOrSetProg(ctx, exp, nil)
	if err != nil {
		return nil, err
	}

	out, _, err := prg.ContextEval(ctx, input)
	if err != nil {
		return nil, err
	}

	return convertCelToGo(out), nil
}

func (e *CELEngine) AddPolicyMapAny(ctx context.Context, exp string) error {
	_, err := e.getOrSetProg(ctx, exp, nil)
	return err
}

func (e *CELEngine) AddPolicy(ctx context.Context, exp string) error {
	_, err := e.getOrSetProg(ctx, exp, cel.BoolType)
	return err
}

func (e *CELEngine) AddPolicyString(ctx context.Context, exp string) error {
	_, err := e.getOrSetProg(ctx, exp, cel.StringType)
	return err
}

func (e *CELEngine) AddPolicyOPA(ctx context.Context, exp string) error {
	return e.opaEngine.AddPolicy(ctx, exp)
}

func (e *CELEngine) EvalPolicyStringOPA(ctx context.Context, exp string, input map[string]any) (string, error) {
	res, err := e.opaEngine.doEvalPolicy(ctx, exp, input, "eval", "result")
	if err != nil {
		return "", err
	}

	ret, ok := res.(string)
	if !ok {
		return "", errors.Errorf("Rego script result is a %T rather than a string", res)
	}

	return ret, nil
}

func (e *CELEngine) AddPolicyStringOPA(ctx context.Context, exp string) error {
	_, err := e.opaEngine.getOrSetPQ(ctx, exp, "eval", "result")
	return err
}

func (e *CELEngine) AddPolicyMapAnyOPA(ctx context.Context, exp string) error {
	_, err := e.opaEngine.getOrSetPQ(ctx, exp, "eval", "result")
	return err
}

func (e *CELEngine) getOrSetProg(_ context.Context, exp string, typ *types.Type) (cel.Program, error) {
	if len(exp) > 10000 {
		return nil, errors.Errorf("Expression is too long")
	}

	key := getProgKey(exp, typ)
	if prg, ok := e.c.Get(key); ok {
		return prg, nil
	}

	// startedAt := time.Now()
	ast, iss := e.env.Compile(exp)
	if iss.Err() != nil {
		return nil, errors.Errorf("Could not compile CEL expression: %s: %s", exp, iss.Err())
	}

	if typ != nil {
		switch outputType := ast.OutputType(); outputType {
		case nil, types.DynType, types.AnyType:
		default:
			if !reflect.DeepEqual(outputType, typ) {
				return nil, errors.Errorf(
					"Invalid result type of CEL expression: %s. Output is: %s. Required is: %s",
					exp, outputType.String(), typ.String())
			}
		}
	}

	prg, err := e.env.Program(ast,
		cel.EvalOptions(cel.OptOptimize),
		cel.CostLimit(1_000_000),
		cel.InterruptCheckFrequency(100))
	if err != nil {
		return nil, err
	}

	e.c.Set(progKey{exp: strings.Clone(exp), typ: key.typ}, prg)
	/*
		zap.L().Debug("CEL expression compilation done",
			zap.Float32("time microsec", float32(time.Since(startedAt).Nanoseconds())/1000),
			zap.String("expression", exp),
		)
	*/
	return prg, nil
}

type progKey struct {
	exp string
	typ string
}

func getProgKey(exp string, typ *types.Type) progKey {
	if typ == nil {
		return progKey{exp: exp}
	}
	return progKey{exp: exp, typ: typ.String()}
}

func (e *CELEngine) EvalCondition(ctx context.Context, condition *corev1.Condition, inputMap map[string]any) (bool, error) {
	return e.doEvalCondition(ctx, condition, inputMap)
}

func (e *CELEngine) doEvalCondition(ctx context.Context, condition *corev1.Condition, inputMap map[string]any) (bool, error) {
	if condition == nil {
		return false, nil
	}

	var didMatch bool

	switch condition.Type.(type) {

	case *corev1.Condition_MatchAny:
		if !condition.GetMatchAny() {
			return false, nil
		}
		didMatch = true
	case *corev1.Condition_Match:
		res, err := e.isConditionMatched(ctx, inputMap, condition.GetMatch())
		if err != nil {
			return false, err
		}
		if !res {
			return false, nil
		}
		didMatch = true
	case *corev1.Condition_Not:
		res, err := e.isConditionNotMatched(ctx, inputMap, condition.GetNot())
		if err != nil {
			return false, err
		}
		if !res {
			return false, nil
		}
		didMatch = true
	case *corev1.Condition_All_:
		res, err := e.isConditionMatchedAll(ctx, condition.GetAll(), inputMap)
		if err != nil {
			return false, err
		}
		if !res {
			return false, nil
		}
		didMatch = true
	case *corev1.Condition_Any_:
		res, err := e.isConditionMatchedAny(ctx, condition.GetAny(), inputMap)
		if err != nil {
			return false, err
		}
		if !res {
			return false, nil
		}
		didMatch = true
	case *corev1.Condition_None_:
		res, err := e.isConditionMatchedNone(ctx, condition.GetNone(), inputMap)
		if err != nil {
			return false, err
		}
		if !res {
			return false, nil
		}
		didMatch = true
	case *corev1.Condition_Opa:
		switch condition.GetOpa().Type.(type) {
		case *corev1.Condition_OPA_Inline:
			res, err := e.opaEngine.EvalPolicy(ctx, condition.GetOpa().GetInline(), inputMap)
			if err != nil {
				return false, err
			}
			if !res {
				return false, nil
			}
			didMatch = true
		}
	}

	return didMatch, nil
}

func (s *CELEngine) isConditionMatchedAll(ctx context.Context, condition *corev1.Condition_All, input map[string]any) (bool, error) {

	if condition == nil || len(condition.Of) == 0 {
		return false, nil
	}

	for _, condition := range condition.Of {
		isMatched, err := s.doEvalCondition(ctx, condition, input)
		if err != nil {
			return false, err
		}
		if !isMatched {
			return false, nil
		}
	}

	return true, nil
}

func (s *CELEngine) isConditionMatchedAny(ctx context.Context, condition *corev1.Condition_Any, input map[string]any) (bool, error) {

	if condition == nil || len(condition.Of) == 0 {
		return false, nil
	}

	for _, condition := range condition.Of {
		isMatched, err := s.doEvalCondition(ctx, condition, input)
		if err != nil {
			return false, err
		}

		if isMatched {
			return true, nil
		}
	}

	return false, nil
}

func (s *CELEngine) isConditionMatched(ctx context.Context, input map[string]any, exp string) (bool, error) {

	if len(exp) == 0 {
		return false, nil
	}

	return s.EvalPolicy(ctx, exp, input)
}

func (s *CELEngine) isConditionNotMatched(ctx context.Context, input map[string]any, exp string) (bool, error) {

	if len(exp) == 0 {
		return false, nil
	}

	match, err := s.EvalPolicy(ctx, exp, input)
	if err != nil {
		return false, err
	}
	return !match, nil
}

func (s *CELEngine) isConditionMatchedNone(ctx context.Context, condition *corev1.Condition_None, input map[string]any) (bool, error) {

	if condition == nil || len(condition.Of) == 0 {
		return false, nil
	}

	for _, condition := range condition.Of {
		isMatched, err := s.doEvalCondition(ctx, condition, input)
		if err != nil {
			return false, err
		}

		if isMatched {
			return false, nil
		}
	}

	return true, nil
}

func convertCelToGo(val ref.Val) any {
	if val == nil {
		return nil
	}

	switch val.Type() {
	case types.StringType:
		return string(val.(types.String))
	case types.IntType:
		return int64(val.(types.Int))
	case types.UintType:
		return uint64(val.(types.Uint))
	case types.DoubleType:
		return float64(val.(types.Double))
	case types.BoolType:
		return bool(val.(types.Bool))
	case types.BytesType:
		return []byte(val.(types.Bytes))
	case types.NullType:
		return nil
	case types.MapType:
		m := val.(traits.Mapper)
		result := make(map[string]any)
		it := m.Iterator()
		for it.HasNext() == types.True {
			key := it.Next()
			keyStr := convertCelToGo(key)
			value := m.Get(key)
			if keyString, ok := keyStr.(string); ok {
				result[keyString] = convertCelToGo(value)
			}
		}
		return result
	case types.ListType:
		l := val.(traits.Lister)
		size := int(l.Size().(types.Int))
		result := make([]any, size)
		for i := 0; i < size; i++ {
			result[i] = convertCelToGo(l.Get(types.Int(i)))
		}
		return result
	default:
		if v, ok := val.(interface{ Value() any }); ok {
			underlying := v.Value()
			if celVal, isCelVal := underlying.(ref.Val); isCelVal {
				return convertCelToGo(celVal)
			}
			return underlying
		}
		return val
	}
}

func (e *CELEngine) OPAEvalPolicyAny(ctx context.Context, exp string, input map[string]any) (any, error) {
	return e.opaEngine.doEvalPolicy(ctx, exp, input, "eval", "result")
}

func (e *CELEngine) OPAEvalPolicyMapStrAny(ctx context.Context, exp string, input map[string]any) (map[string]any, error) {
	res, err := e.opaEngine.doEvalPolicy(ctx, exp, input, "eval", "result")
	if err != nil {
		return nil, err
	}

	ret, ok := res.(map[string]any)
	if !ok {
		return nil, errors.Errorf("Result is not a map")
	}

	return ret, nil
}
