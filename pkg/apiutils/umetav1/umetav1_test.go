// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package umetav1

import (
	"math"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/stretchr/testify/assert"
)

func TestDurationToGo(t *testing.T) {
	for _, tc := range []struct {
		arg      *metav1.Duration
		expected time.Duration
	}{
		{nil, 0},
		{&metav1.Duration{}, 0},
		{&metav1.Duration{Type: &metav1.Duration_Milliseconds{Milliseconds: 1500}}, 1500 * time.Millisecond},
		{&metav1.Duration{Type: &metav1.Duration_Seconds{Seconds: 90}}, 90 * time.Second},
		{&metav1.Duration{Type: &metav1.Duration_Minutes{Minutes: 15}}, 15 * time.Minute},
		{&metav1.Duration{Type: &metav1.Duration_Hours{Hours: 4}}, 4 * time.Hour},
		{&metav1.Duration{Type: &metav1.Duration_Days{Days: 7}}, 7 * 24 * time.Hour},
		{&metav1.Duration{Type: &metav1.Duration_Weeks{Weeks: 2}}, 14 * 24 * time.Hour},
		{&metav1.Duration{Type: &metav1.Duration_Months{Months: 3}}, 90 * 24 * time.Hour},
		{&metav1.Duration{Type: &metav1.Duration_Milliseconds{Milliseconds: math.MaxUint32}}, math.MaxUint32 * time.Millisecond},
		{&metav1.Duration{Type: &metav1.Duration_Seconds{Seconds: math.MaxUint32}}, math.MaxUint32 * time.Second},
		{&metav1.Duration{Type: &metav1.Duration_Days{Days: 106751}}, 106751 * 24 * time.Hour},
		{&metav1.Duration{Type: &metav1.Duration_Days{Days: 106752}}, math.MaxInt64},
		{&metav1.Duration{Type: &metav1.Duration_Days{Days: 213504}}, math.MaxInt64},
		{&metav1.Duration{Type: &metav1.Duration_Minutes{Minutes: math.MaxUint32}}, math.MaxInt64},
		{&metav1.Duration{Type: &metav1.Duration_Hours{Hours: math.MaxUint32}}, math.MaxInt64},
		{&metav1.Duration{Type: &metav1.Duration_Weeks{Weeks: math.MaxUint32}}, math.MaxInt64},
		{&metav1.Duration{Type: &metav1.Duration_Months{Months: math.MaxUint32}}, math.MaxInt64},
	} {
		assert.Equal(t, tc.expected, ToDuration(tc.arg).ToGo(), "%+v", tc.arg)
	}
}
