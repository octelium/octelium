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

package rscserver

import (
	"net"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDBSocketOpts(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		lis, err := net.Listen("tcp", address)
		if err != nil {
			t.Logf("Could not listen on %s: %+v", address, err)
			continue
		}
		defer lis.Close()

		conn, err := (&startupDialer{ctx: t.Context()}).DialContext(t.Context(), "tcp", lis.Addr().String())
		require.Nil(t, err)
		defer conn.Close()

		rawConn, err := conn.(*net.TCPConn).SyscallConn()
		require.Nil(t, err)
		require.Nil(t, rawConn.Control(func(fd uintptr) {
			timeout, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT)
			assert.Nil(t, err)
			assert.Equal(t, int(dbConnUserTimeout.Milliseconds()), timeout)
			keepalive, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_KEEPALIVE)
			assert.Nil(t, err)
			assert.Equal(t, 1, keepalive)
		}))
	}

	lis, err := net.Listen("unix", filepath.Join(t.TempDir(), "pg.sock"))
	require.Nil(t, err)
	defer lis.Close()
	conn, err := (&startupDialer{ctx: t.Context()}).DialContext(t.Context(), "unix", lis.Addr().String())
	require.Nil(t, err, "%+v", err)
	assert.Nil(t, conn.Close())
}
