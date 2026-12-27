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

package vutils

import (
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

type tstPanicValue struct{}

func (v *tstPanicValue) String() string {
	panic("nested")
}

func TestRecoverErr(t *testing.T) {
	for _, tc := range []struct {
		name string
		fn   func()
		msg  string
	}{
		{
			name: "string",
			fn: func() {
				panic("failed")
			},
			msg: "failed",
		},
		{
			name: "error",
			fn: func() {
				panic(errors.New("an error"))
			},
			msg: "an error",
		},
		{
			name: "nil-pointer",
			fn: func() {
				var gw *corev1.Gateway
				_ = gw.Status.Id
			},
			msg: "nil pointer dereference",
		},
		{
			name: "nil-map",
			fn: func() {
				var arg map[string]string
				arg["key"] = "val"
			},
			msg: "assignment to entry in nil map",
		},
		{
			name: "nil",
			fn: func() {
				panic(nil)
			},
			msg: "panic called with nil argument",
		},
		{
			name: "invalid-value",
			fn: func() {
				panic(&tstPanicValue{})
			},
			msg: "nested",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)
			core, logs := observer.New(zap.ErrorLevel)
			defer zap.ReplaceGlobals(zap.New(core))()

			err := func() (err error) {
				defer RecoverErr(&err)
				tc.fn()
				return nil
			}()
			assert.NotNil(t, err)
			assert.Contains(t, err.Error(), tc.msg)

			entries := logs.All()
			assert.Equal(t, 1, len(entries))
			assert.Contains(t, string(entries[0].ContextMap()["stack"].(string)), "TestRecoverErr")
			assert.Equal(t, 1.0, r.GetValue(metrics.PanicRecoveries.Definition))
		})
	}
}

func TestRecoverErrNoPanic(t *testing.T) {
	r := metricstest.New(t)
	core, logs := observer.New(zap.DebugLevel)
	defer zap.ReplaceGlobals(zap.New(core))()

	failErr := errors.New("failed")
	for _, arg := range []error{nil, failErr} {
		err := func() (err error) {
			defer RecoverErr(&err)
			return arg
		}()
		assert.Equal(t, arg, err)
	}

	assert.Equal(t, 0, logs.Len())
	assert.Empty(t, r.ListPoints(metrics.PanicRecoveries.Definition))
}
