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

package vigilutils

import (
	"io"

	"github.com/octelium/octelium/pkg/utils/netutils"
)

const copyChunkSize = 64 * 1024

func CopyAndCloseWrite(dst io.Writer, src io.Reader, closeFn func(), onCopied func(n int64)) (int64, error) {
	var ret int64

	for {
		n, err := io.Copy(dst, io.LimitReader(src, copyChunkSize))
		ret += n
		onCopied(n)
		if err != nil {
			closeFn()
			return ret, err
		}

		if n < copyChunkSize {
			break
		}
	}

	n, err := netutils.CopyAndCloseWrite(dst, src, closeFn)
	onCopied(n)

	return ret + n, err
}
