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
	"math"
	"os"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/octelium/octelium/cluster/common/components"
)

func ObserveProcess() {
	ProcessCPUTime.Observe(func(observe ObserveFn[float64]) {
		usage := &syscall.Rusage{}
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, usage); err != nil {
			return
		}

		observe(time.Duration(usage.Utime.Nano()).Seconds(), AttrCPUMode.String("user"))
		observe(time.Duration(usage.Stime.Nano()).Seconds(), AttrCPUMode.String("system"))
	})

	ProcessMemoryUsage.Observe(func(observe ObserveFn[int64]) {
		if val, ok := getResidentMemory(); ok {
			observe(val)
		}
	})

	ProcessUptime.Observe(func(observe ObserveFn[float64]) {
		observe(time.Since(components.RuntimeStartedAt()).Seconds())
	})

	GoMemoryUsed.Observe(func(observe ObserveFn[int64]) {
		vals, ok := readRuntimeMetrics("/memory/classes/total:bytes",
			"/memory/classes/heap/released:bytes", "/memory/classes/heap/stacks:bytes")
		if !ok {
			return
		}

		observe(vals[2], AttrGoMemoryType.String("stack"))
		observe(vals[0]-vals[1]-vals[2], AttrGoMemoryType.String("other"))
	})

	GoMemoryLimit.Observe(func(observe ObserveFn[int64]) {
		if vals, ok := readRuntimeMetrics("/gc/gomemlimit:bytes"); ok && vals[0] != math.MaxInt64 {
			observe(vals[0])
		}
	})

	GoMemoryGCGoal.Observe(func(observe ObserveFn[int64]) {
		if vals, ok := readRuntimeMetrics("/gc/heap/goal:bytes"); ok {
			observe(vals[0])
		}
	})

	GoMemoryGCCycles.Observe(func(observe ObserveFn[int64]) {
		if vals, ok := readRuntimeMetrics("/gc/cycles/total:gc-cycles"); ok {
			observe(vals[0])
		}
	})

	GoGoroutineCount.Observe(func(observe ObserveFn[int64]) {
		observe(int64(runtime.NumGoroutine()))
	})

	GoProcessorLimit.Observe(func(observe ObserveFn[int64]) {
		observe(int64(runtime.GOMAXPROCS(0)))
	})
}

func readRuntimeMetrics(names ...string) ([]int64, bool) {
	samples := make([]metrics.Sample, len(names))
	for i, name := range names {
		samples[i].Name = name
	}

	metrics.Read(samples)

	ret := make([]int64, len(names))
	for i, sample := range samples {
		if sample.Value.Kind() != metrics.KindUint64 {
			return nil, false
		}
		ret[i] = int64(min(sample.Value.Uint64(), math.MaxInt64))
	}

	return ret, true
}

func getResidentMemory() (int64, bool) {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, false
	}

	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, false
	}

	pages, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0, false
	}

	return pages * int64(os.Getpagesize()), true
}
