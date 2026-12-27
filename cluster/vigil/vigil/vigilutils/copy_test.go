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
	"bytes"
	"io"
	"net"
	"testing"
	"testing/iotest"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tstCloseWriter struct {
	bytes.Buffer
	closeWriteErr error
	closed        int
}

func (w *tstCloseWriter) CloseWrite() error {
	w.closed++
	return w.closeWriteErr
}

func TestCopyAndCloseWrite(t *testing.T) {
	errRead := errors.New("read")
	errCloseWrite := errors.New("close write")

	for _, tc := range []struct {
		name          string
		size          int
		readErr       error
		closeWriteErr error
		err           error
		isHalfClosed  bool
		isClosed      bool
	}{
		{name: "Empty", isHalfClosed: true},
		{name: "Small", size: 100, isHalfClosed: true},
		{name: "Chunk", size: copyChunkSize, isHalfClosed: true},
		{name: "Chunks", size: 3*copyChunkSize + 1, isHalfClosed: true},
		{name: "ReadError", size: copyChunkSize + 10, readErr: errRead, err: errRead, isClosed: true},
		{name: "CloseWriteError", size: 10, closeWriteErr: errCloseWrite, err: errCloseWrite, isHalfClosed: true, isClosed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := bytes.Repeat([]byte("a"), tc.size)
			var src io.Reader = bytes.NewReader(data)
			if tc.readErr != nil {
				src = io.MultiReader(src, iotest.ErrReader(tc.readErr))
			}

			dst := &tstCloseWriter{closeWriteErr: tc.closeWriteErr}
			var closed int
			var copied int64
			n, err := CopyAndCloseWrite(dst, src, func() { closed++ }, func(n int64) {
				assert.LessOrEqual(t, n, int64(copyChunkSize))
				copied += n
			})

			assert.ErrorIs(t, err, tc.err)
			assert.Equal(t, int64(tc.size), n)
			assert.Equal(t, n, copied)
			assert.True(t, bytes.Equal(data, dst.Bytes()))
			assert.Equal(t, tc.isHalfClosed, dst.closed == 1)
			assert.Equal(t, tc.isClosed, closed == 1)
		})
	}
}

func TestCopyAndCloseWriteTCP(t *testing.T) {
	newPair := func() (net.Conn, net.Conn) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.Nil(t, err)
		defer lis.Close()

		client, err := net.Dial("tcp", lis.Addr().String())
		require.Nil(t, err)
		srv, err := lis.Accept()
		require.Nil(t, err)
		t.Cleanup(func() {
			client.Close()
			srv.Close()
		})

		return client, srv
	}

	client, downstream := newPair()
	upstream, server := newPair()

	copiedCh := make(chan int64, 16)
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_, err := CopyAndCloseWrite(upstream, downstream, func() {}, func(n int64) {
			copiedCh <- n
		})
		assert.Nil(t, err)
	}()

	data := bytes.Repeat([]byte("a"), copyChunkSize)
	go client.Write(data)
	out := make([]byte, len(data))
	_, err := io.ReadFull(server, out)
	assert.Nil(t, err)
	assert.Equal(t, int64(copyChunkSize), <-copiedCh)

	_, err = client.Write([]byte("last"))
	assert.Nil(t, err)
	assert.Nil(t, client.(*net.TCPConn).CloseWrite())

	out, err = io.ReadAll(server)
	assert.Nil(t, err)
	assert.Equal(t, "last", string(out))

	<-doneCh
	assert.Equal(t, int64(4), <-copiedCh+<-copiedCh)

	_, err = server.Write([]byte("reply"))
	assert.Nil(t, err)
	out = make([]byte, 5)
	_, err = io.ReadFull(upstream, out)
	assert.Nil(t, err)
	assert.Equal(t, "reply", string(out))
}
