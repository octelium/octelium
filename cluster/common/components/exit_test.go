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

package components

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOnExit(t *testing.T) {
	var got []string

	RunComponent(func(ctx context.Context) error {
		OnExit(func(ctx context.Context) error {
			deadline, ok := ctx.Deadline()
			assert.True(t, ok)
			assert.True(t, time.Until(deadline) <= exitTimeout)
			got = append(got, "first")
			return nil
		})
		OnExit(func(ctx context.Context) error {
			assert.Nil(t, ctx.Err())
			got = append(got, "second")
			return errors.New("exit fn failed")
		})
		return nil
	}, nil)

	assert.Equal(t, []string{"second", "first"}, got)

	runExitFns()
	assert.Equal(t, []string{"second", "first"}, got)
}

func TestOnExitTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		startedAt := time.Now()
		var isRun bool

		OnExit(func(ctx context.Context) error {
			assert.Nil(t, ctx.Err())
			deadline, ok := ctx.Deadline()
			assert.True(t, ok)
			assert.Equal(t, exitTimeout, time.Until(deadline))
			isRun = true
			return nil
		})
		OnExit(func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		})

		runExitFns()
		assert.True(t, isRun)
		assert.Equal(t, exitTimeout, time.Since(startedAt))
	})
}

func TestOnExitMainErr(t *testing.T) {
	const envPath = "OCTELIUM_TEST_EXIT_PATH"

	if path := os.Getenv(envPath); path != "" {
		RunComponent(func(ctx context.Context) error {
			OnExit(func(ctx context.Context) error {
				return os.WriteFile(path, []byte("done"), 0600)
			})
			return errors.New("main failed")
		}, nil)
		return
	}

	path := filepath.Join(t.TempDir(), "exit")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestOnExitMainErr$")
	cmd.Env = append(os.Environ(), envPath+"="+path)
	out, err := cmd.CombinedOutput()

	exitErr := &exec.ExitError{}
	require.ErrorAs(t, err, &exitErr)
	assert.Equal(t, 1, exitErr.ExitCode())
	assert.Contains(t, string(out), "main failed")

	data, err := os.ReadFile(path)
	require.Nil(t, err)
	assert.Equal(t, "done", string(data))
}
