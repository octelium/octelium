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

package middlewares

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetMaxBodyMemory(t *testing.T) {
	for _, limit := range []int64{math.MaxInt64, 0, -1} {
		assert.Equal(t, int64(defaultMaxBodyMemory), getMaxBodyMemory(limit))
	}
	assert.Equal(t, int64(700), getMaxBodyMemory(1000))
	assert.Equal(t, int64(462422016), getMaxBodyMemory(660602880))
}

func TestBodyMemoryLimits(t *testing.T) {
	assert.Equal(t, int64(maxPreAuthBodyMemory), newBodyMemory(defaultMaxBodyMemory).preAuth.limit)
	assert.Equal(t, int64(1000), newBodyMemory(1000).preAuth.limit)
	assert.Equal(t, int64(500), newBodyMemory(1000).upload.limit)
}

func TestBodyReservation(t *testing.T) {
	ctx := t.Context()
	m := newBodyMemory(1000)
	m.preAuth.limit = 300

	r1 := m.NewReservation(true)
	assert.True(t, r1.IsPreAuth())
	require.Nil(t, r1.Grow(ctx, 200))
	require.Nil(t, r1.Grow(ctx, 200))
	require.Nil(t, r1.Grow(ctx, 100))
	assert.Equal(t, int64(200), m.total.used)
	assert.Equal(t, int64(200), m.preAuth.used)

	r2 := m.NewReservation(true)
	assert.ErrorIs(t, r2.Grow(ctx, 101), ErrPreAuthBodyMemoryExhausted)
	assert.Equal(t, int64(200), m.total.used)
	require.Nil(t, r2.Grow(ctx, 100))
	assert.Equal(t, int64(300), m.preAuth.used)

	r1.SetAuthenticated()
	r1.SetAuthenticated()
	assert.False(t, r1.IsPreAuth())
	assert.Equal(t, int64(300), m.total.used)
	assert.Equal(t, int64(100), m.preAuth.used)

	require.Nil(t, r1.Grow(ctx, 700))
	assert.True(t, r1.IsUnderPressure())
	assert.Equal(t, int64(800), m.total.used)
	assert.Equal(t, int64(100), m.preAuth.used)

	assert.ErrorIs(t, r1.Grow(ctx, 1001), ErrBodyMemoryTooLarge)

	r3 := m.NewReservation(false)
	assert.False(t, r3.IsPreAuth())
	require.Nil(t, r3.Grow(ctx, 200))
	assert.Equal(t, int64(100), m.preAuth.used)

	for _, r := range []*BodyReservation{r1, r2, r3} {
		r.Release()
		r.Release()
	}
	assert.Zero(t, m.total.used)
	assert.Zero(t, m.preAuth.used)
	assert.False(t, r1.IsUnderPressure())

	var r *BodyReservation
	assert.False(t, r.IsPreAuth())
	r.SetAuthenticated()
}

func TestBodyReservationShrink(t *testing.T) {
	for _, isPreAuth := range []bool{false, true} {
		m := newBodyMemory(1000)
		preAuthSize := func(size int64) int64 {
			if isPreAuth {
				return size
			}
			return 0
		}

		r := m.NewReservation(isPreAuth)
		require.Nil(t, r.Grow(t.Context(), 500))
		r.Shrink(600)
		r.Shrink(500)
		assert.Equal(t, int64(500), m.total.used)
		r.Shrink(200)
		assert.Equal(t, int64(200), m.total.used)
		assert.Equal(t, preAuthSize(200), m.preAuth.used)
		require.Nil(t, r.Grow(t.Context(), 300))
		assert.Equal(t, int64(300), m.total.used)
		assert.Equal(t, preAuthSize(300), m.preAuth.used)
		r.SetAuthenticated()
		r.Shrink(100)
		assert.Equal(t, int64(100), m.total.used)
		assert.Zero(t, m.preAuth.used)
		r.Release()
		assert.Zero(t, m.total.used)
		assert.Zero(t, m.preAuth.used)
	}
}

func TestBodyReservationUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newBodyMemory(1000)

		r1 := m.NewReservation(false)
		require.Nil(t, r1.Grow(t.Context(), 100))
		require.Nil(t, r1.GrowUpload(t.Context(), 450))
		require.Nil(t, r1.GrowUpload(t.Context(), 400))
		assert.Equal(t, int64(450), m.total.used)
		assert.Equal(t, int64(450), m.upload.used)
		assert.True(t, r1.IsUnderPressure())
		assert.ErrorIs(t, r1.GrowUpload(t.Context(), 501), ErrBodyMemoryTooLarge)

		r2 := m.NewReservation(false)
		assert.ErrorIs(t, r2.GrowUpload(t.Context(), 100), ErrBodyMemoryExhausted)
		assert.Equal(t, int64(450), m.total.used)
		assert.Equal(t, int64(450), m.upload.used)
		require.Nil(t, r2.Grow(t.Context(), 100))
		r2.Release()

		var wg sync.WaitGroup
		wg.Go(func() {
			startedAt := time.Now()
			assert.Nil(t, r2.GrowUpload(t.Context(), 100))
			assert.Equal(t, time.Second, time.Since(startedAt))
		})
		time.Sleep(time.Second)
		r1.SetUploaded()
		wg.Wait()
		assert.False(t, r1.IsUnderPressure())
		assert.Equal(t, int64(550), m.total.used)
		assert.Equal(t, int64(100), m.upload.used)

		require.Nil(t, r1.Grow(t.Context(), 900))
		r3 := m.NewReservation(false)
		assert.ErrorIs(t, r3.GrowUpload(t.Context(), 50), ErrBodyMemoryExhausted)
		assert.Equal(t, int64(150), m.upload.used)

		for _, r := range []*BodyReservation{r1, r2, r3} {
			r.Release()
		}
		assert.Zero(t, m.total.used)
		assert.Zero(t, m.upload.used)
	})
}

func TestBodyReservationWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newBodyMemory(1000)
		r1 := m.NewReservation(false)
		require.Nil(t, r1.Grow(t.Context(), 900))

		{
			startedAt := time.Now()
			r := m.NewReservation(true)
			assert.ErrorIs(t, r.Grow(t.Context(), 200), ErrBodyMemoryExhausted)
			assert.Equal(t, bodyMemoryTimeout, time.Since(startedAt))
			assert.Zero(t, m.preAuth.used)
			assert.Equal(t, int64(900), m.total.used)
		}

		{
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			startedAt := time.Now()
			assert.ErrorIs(t, m.NewReservation(false).Grow(ctx, 200), ErrBodyMemoryExhausted)
			assert.Equal(t, time.Second, time.Since(startedAt))
		}

		var wg sync.WaitGroup
		startedAt := time.Now()
		large := m.NewReservation(false)
		wg.Go(func() {
			assert.Nil(t, large.Grow(t.Context(), 800))
			assert.Equal(t, 2*time.Second, time.Since(startedAt))
		})
		synctest.Wait()

		small := m.NewReservation(false)
		require.Nil(t, small.Grow(t.Context(), 100))
		assert.Zero(t, time.Since(startedAt))

		time.Sleep(time.Second)
		small.Release()
		time.Sleep(time.Second)
		r1.Release()
		wg.Wait()

		large.Release()
		assert.Zero(t, m.total.used)
	})
}

func TestBodyReservationConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newBodyMemory(1000)
		m.preAuth.limit = 200

		var wg sync.WaitGroup
		for i := range 200 {
			wg.Go(func() {
				for j := range 50 {
					r := m.NewReservation(i%2 == 0)
					grow := r.Grow
					if j%2 == 0 {
						grow = r.GrowUpload
					}
					for _, size := range []int64{10, 50, 120} {
						err := grow(t.Context(), size)
						if errors.Is(err, ErrPreAuthBodyMemoryExhausted) {
							assert.True(t, r.IsPreAuth())
							r.SetAuthenticated()
							err = r.Grow(t.Context(), size)
						}
						if err != nil {
							assert.ErrorIs(t, err, ErrBodyMemoryExhausted)
							break
						}
						time.Sleep(time.Millisecond)
					}
					r.Shrink(20)
					r.Release()
				}
			})
		}
		wg.Wait()

		assert.Zero(t, m.total.used)
		assert.Zero(t, m.upload.used)
		assert.Zero(t, m.preAuth.used)
	})
}

func TestGetJSONBodyMemoryCost(t *testing.T) {
	getRetained := func(size, objects, arrays, members, commas int64) int64 {
		return 3*size + objects*(2*336+344) + arrays*(2*40+144) + members*(2*64+56) + commas*(2*32+88)
	}
	getParsed := func(size, objects, arrays, members, commas int64) int64 {
		return 5*size + objects*(2*336) + arrays*(2*40) + members*(2*64) + commas*(32+64)
	}

	for _, tc := range []struct {
		body                             string
		objects, arrays, members, commas int64
	}{
		{`{}`, 1, 0, 0, 0},
		{" \r\n\t{}", 1, 0, 0, 0},
		{`{"a":1}`, 1, 0, 1, 0},
		{`{"a":[1,2,3],"b":{"c":null}}`, 2, 1, 3, 3},
		{`{"{[:,":"}],:{"}`, 1, 0, 1, 0},
		{`{"a":"\"{,","b":1}`, 1, 0, 2, 1},
		{`{"a":"\\","b":1}`, 1, 0, 2, 1},
		{`{"a":"\\\"{,","b":1}`, 1, 0, 2, 1},
		{`{"a":"","b":""}`, 1, 0, 2, 1},
		{`{"a":"{,`, 1, 0, 1, 0},
		{`{"a":"{,\`, 1, 0, 1, 0},
		{`{"a":"{,\"`, 1, 0, 1, 0},
		{`{"`, 1, 0, 0, 0},
	} {
		size := int64(len(tc.body))
		retained := getRetained(size, tc.objects, tc.arrays, tc.members, tc.commas)
		assert.Equal(t, BodyMemoryCost{Peak: retained, Retained: retained},
			GetJSONBodyMemoryCost([]byte(tc.body), false), tc.body)
		assert.Equal(t, BodyMemoryCost{
			Peak:     max(retained, getParsed(size, tc.objects, tc.arrays, tc.members, tc.commas)),
			Retained: retained,
		}, GetJSONBodyMemoryCost([]byte(tc.body), true), tc.body)
	}

	{
		body := `{"a":"` + strings.Repeat("a", 1024) + `"}`
		assert.Equal(t, BodyMemoryCost{Peak: getParsed(int64(len(body)), 1, 0, 1, 0), Retained: getRetained(int64(len(body)), 1, 0, 1, 0)},
			GetJSONBodyMemoryCost([]byte(body), true))
	}

	{
		body := `{"a":"` + strings.Repeat("a", MaxReqCtxBodySize) + `"}`
		retained := int64(2*len(body)) + 336 + 64
		assert.Equal(t, BodyMemoryCost{Peak: retained, Retained: retained},
			GetJSONBodyMemoryCost([]byte(body), false))
		assert.Equal(t, BodyMemoryCost{Peak: getParsed(int64(len(body)), 1, 0, 1, 0), Retained: retained},
			GetJSONBodyMemoryCost([]byte(body), true))
	}

	for _, body := range []string{"", " ", "text", "[{},{}]", `"{},"`, "\x00{}"} {
		size := int64(len(body))
		assert.Equal(t, BodyMemoryCost{Peak: size, Retained: size}, GetJSONBodyMemoryCost([]byte(body), true), body)
	}
}

func getHeapSize() int64 {
	runtime.GC()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return int64(stats.HeapAlloc)
}

func TestJSONBodyMemoryCostCoversHeap(t *testing.T) {
	const size = 256 * 1024

	getItems := func(item string, size int) string {
		return `{"items":[` + strings.Repeat(item+",", size/(len(item)+1)) + `0]}`
	}
	getObject := func(members int) string {
		var ret strings.Builder
		for i := range members {
			fmt.Fprintf(&ret, `"%x":0,`, i)
		}
		return "{" + strings.TrimSuffix(ret.String(), ",") + "}"
	}

	bodies := map[string]string{
		"nested-objects": getItems(strings.Repeat(`{"a":`, 1000)+"0"+strings.Repeat("}", 1000), size),
		"nested-arrays":  getItems(strings.Repeat("[", 1000)+strings.Repeat("]", 1000), size),
		"wide-object":    getObject(size / 10),
		"text":           getItems(`{"role":"user","content":"`+strings.Repeat("lorem, ipsum: ", 100)+`"}`, size),
		"large-objects":  getItems(`{"a":0}`, MaxReqCtxBodySize+size),
		"large-numbers":  getItems("0", MaxReqCtxBodySize+size),
	}
	for _, item := range []string{"0", "true", "null", "12345", `""`, `"a"`, `"aaaaaaaaaaaaaaaaa"`,
		"[]", "[0]", "{}", `{"a":0}`, `{"":""}`, `{"a":0,"b":0}`} {
		bodies[item] = getItems(item, size)
	}
	for _, members := range []int{7, 8, 9, 14, 15, 28, 29, 57, 113, 225, 449, 897} {
		bodies[fmt.Sprintf("members-%d", members)] = getItems(getObject(members), size)
	}

	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			startSize := getHeapSize()

			b := []byte(body)
			bodyMap := make(map[string]any)
			require.Nil(t, json.Unmarshal(b, &bodyMap))
			var maps []any
			if len(b) <= MaxReqCtxBodySize {
				pbMap, err := pbutils.MapToStruct(bodyMap)
				require.Nil(t, err)
				reqCtxMap, err := pbutils.ConvertToMap(pbMap)
				require.Nil(t, err)
				maps = append(maps, pbMap, reqCtxMap)
			}

			used := getHeapSize() - startSize
			cost := GetJSONBodyMemoryCost(b, false).Retained
			assert.GreaterOrEqual(t, cost, used*95/100)
			if name == "text" {
				assert.Less(t, cost, int64(5*len(b)))
			}

			runtime.KeepAlive(b)
			runtime.KeepAlive(bodyMap)
			runtime.KeepAlive(maps)
		})
	}
}

func BenchmarkGetJSONBodyMemoryCost(b *testing.B) {
	for name, body := range map[string]string{
		"text":    `{"messages":[` + strings.Repeat(`{"role":"user","content":"`+strings.Repeat("lorem ipsum ", 100)+`"},`, 800) + `{}]}`,
		"objects": `{"messages":[` + strings.Repeat(`{"a":0},`, 128*1024) + `{}]}`,
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				GetJSONBodyMemoryCost([]byte(body), true)
			}
		})
	}
}
