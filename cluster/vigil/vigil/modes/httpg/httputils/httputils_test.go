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

package httputils

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsContentEncoded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		values    []string
		isEncoded bool
	}{
		{"Unset", nil, false},
		{"Empty", []string{""}, false},
		{"Identity", []string{"identity"}, false},
		{"IdentityCase", []string{" Identity "}, false},
		{"Gzip", []string{"gzip"}, true},
		{"Unknown", []string{"x-custom"}, true},
		{"Combined", []string{"identity, br"}, true},
		{"LaterLine", []string{"", "zstd"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hdr := http.Header{}
			if tc.values != nil {
				hdr["Content-Encoding"] = tc.values
			}

			assert.Equal(t, tc.isEncoded, IsContentEncoded(hdr))
		})
	}
}
