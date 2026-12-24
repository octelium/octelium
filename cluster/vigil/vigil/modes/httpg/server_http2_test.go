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

package httpg

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

type tstZeroReader struct{}

func (tstZeroReader) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

func TestHTTP2FlowControlWindows(t *testing.T) {
	_, addr := newTestHTTPServer(t, http.NotFoundHandler(), &corev1.Service_Spec_Config_HTTP{ListenHTTP2: true})

	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(addr, "http://"), 5*time.Second)
	require.Nil(t, err)
	t.Cleanup(func() { conn.Close() })
	require.Nil(t, conn.SetDeadline(time.Now().Add(10*time.Second)))

	_, err = io.WriteString(conn, http2.ClientPreface)
	require.Nil(t, err)
	framer := http2.NewFramer(conn, conn)
	require.Nil(t, framer.WriteSettings())

	var streamWindow, connWindow uint32
	for streamWindow == 0 || connWindow == 0 {
		frame, err := framer.ReadFrame()
		require.Nil(t, err, "%+v", err)
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if val, ok := f.Value(http2.SettingInitialWindowSize); ok {
				streamWindow = val
			}
		case *http2.WindowUpdateFrame:
			require.Zero(t, f.StreamID)
			connWindow = 65535 + f.Increment
		}
	}

	assert.Equal(t, uint32(http2StreamWindowSize), streamWindow)
	assert.Equal(t, uint32(http2ConnectionWindowSize), connWindow)
	assert.Greater(t, connWindow, 3*streamWindow)
	assert.Less(t, connWindow, uint32(4*1024*1024))
}

func TestHTTP2StalledUploads(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	const stalledUploads = 3
	var stalled atomic.Int64
	_, addr := newTestHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stalled" {
			stalled.Add(1)
			<-ctx.Done()
			return
		}
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil || n != r.ContentLength {
			w.WriteHeader(http.StatusBadRequest)
		}
	}), &corev1.Service_Spec_Config_HTTP{ListenHTTP2: true})
	t.Cleanup(cancel)

	var dials atomic.Int64
	tr := &http.Transport{
		Protocols: &http.Protocols{},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	tr.Protocols.SetUnencryptedHTTP2(true)
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr}

	do := func(ctx context.Context, path string, size int64) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr+path, io.LimitReader(tstZeroReader{}, size))
		if err != nil {
			return nil, err
		}
		req.ContentLength = size
		return client.Do(req)
	}
	check := func(size int64) {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		resp, err := do(ctx, "/", size)
		require.Nil(t, err, "%+v", err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}

	check(1024)
	for range stalledUploads {
		go func() {
			resp, err := do(ctx, "/stalled", 64*1024*1024)
			if err == nil {
				resp.Body.Close()
			}
		}()
	}
	require.Eventually(t, func() bool {
		return stalled.Load() == stalledUploads
	}, 10*time.Second, 10*time.Millisecond)
	time.Sleep(2 * time.Second)

	check(1024)
	check(4 * 1024 * 1024)
	assert.Equal(t, int64(1), dials.Load())
}
