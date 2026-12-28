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

package webrdp

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	cmetrics "github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/ocrypto"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/rdp"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/cluster/vigil/vigil/vigilutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type echoSrv struct {
	lis net.Listener
}

func TestRDCleanPathMalformed(t *testing.T) {
	version := derWrapContext(0, derEncodeUint64(rdcleanpathVersion1))
	destination := derWrapContext(2, derWrap(derTagUTF8String, []byte("server:3389")))
	x224 := derWrapContext(6, derWrap(derTagOctetString, []byte{3, 0, 0, 4}))
	valid := derWrap(derTagSequence, concatDER(version, destination, x224))
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"too large", make([]byte, rdcleanpathMaxSize+1)},
		{"wrong outer tag", derWrap(derTagOctetString, concatDER(version, destination, x224))},
		{"trailing bytes", append(append([]byte(nil), valid...), 0)},
		{"missing version", derWrap(derTagSequence, concatDER(destination, x224))},
		{"wrong version", derWrap(derTagSequence, concatDER(derWrapContext(0, derEncodeUint64(0)), destination, x224))},
		{"missing destination", derWrap(derTagSequence, concatDER(version, x224))},
		{"missing X224", derWrap(derTagSequence, concatDER(version, destination))},
		{"empty X224", derWrap(derTagSequence, concatDER(version, destination, derWrapContext(6, derWrap(derTagOctetString, nil))))},
		{"unexpected tag", derWrap(derTagSequence, concatDER(version, destination, x224, derWrap(derTagInteger, []byte{1})))},
		{"indefinite length", []byte{derTagSequence, 0x80, 0, 0}},
		{"length overflow", []byte{derTagSequence, 0x84, 0xff, 0xff, 0xff, 0xff}},
		{"non minimal length", []byte{derTagSequence, 0x81, 1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeRDCleanPathRequest(tc.data)
			assert.NotNil(t, err)
			assert.Nil(t, got)
		})
	}
	for n := range len(valid) {
		got, err := decodeRDCleanPathRequest(valid[:n])
		assert.NotNil(t, err)
		assert.Nil(t, got)
	}
	got, err := decodeRDCleanPathRequest(valid)
	require.Nil(t, err)
	assert.Equal(t, "server:3389", got.Destination)
	assert.Equal(t, []byte{3, 0, 0, 4}, got.X224ConnectionPDU)
	got.X224ConnectionPDU[0] = 0
	again, err := decodeRDCleanPathRequest(valid)
	require.Nil(t, err)
	assert.Equal(t, byte(3), again.X224ConnectionPDU[0])
}

func TestDERInteger(t *testing.T) {
	for _, value := range []uint64{0, 1, 127, 128, 255, 256, 3389, 1 << 63, ^uint64(0)} {
		got, err := derDecodeExplicitUint64(derEncodeUint64(value))
		require.Nil(t, err)
		assert.Equal(t, value, got)
	}
	for _, data := range [][]byte{
		nil,
		derWrap(derTagOctetString, []byte{1}),
		derWrap(derTagInteger, nil),
		derWrap(derTagInteger, []byte{0, 1}),
		derWrap(derTagInteger, []byte{0xff}),
		derWrap(derTagInteger, make([]byte, 10)),
		append(derEncodeUint64(1), 0),
	} {
		_, err := derDecodeExplicitUint64(data)
		assert.NotNil(t, err)
	}
}

func TestWebSocketMalformed(t *testing.T) {
	srv := &Server{}
	ts := httptest.NewServer(http.HandlerFunc(srv.handleWebSocket))
	defer ts.Close()
	url := "ws" + strings.TrimPrefix(ts.URL, "http")
	for _, tc := range []struct {
		name string
		typ  websocket.MessageType
		data []byte
	}{
		{"text", websocket.MessageText, []byte("invalid")},
		{"empty binary", websocket.MessageBinary, nil},
		{"invalid binary", websocket.MessageBinary, []byte{0xff, 0xff}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			ws, _, err := websocket.Dial(ctx, url, nil)
			require.Nil(t, err)
			defer ws.CloseNow()
			require.Nil(t, ws.Write(ctx, tc.typ, tc.data))
			typ, data, err := ws.Read(ctx)
			require.Nil(t, err)
			assert.Equal(t, websocket.MessageBinary, typ)
			assert.Equal(t, encodeRDCleanPathHTTPError(http.StatusBadRequest), data)
			_, _, err = ws.Read(ctx)
			assert.Equal(t, websocket.StatusUnsupportedData, websocket.CloseStatus(err))
		})
	}
}

func FuzzRDCleanPathRequest(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{derTagSequence, 0x80})
	f.Add(derWrap(derTagSequence, concatDER(
		derWrapContext(0, derEncodeUint64(rdcleanpathVersion1)),
		derWrapContext(2, derWrap(derTagUTF8String, []byte("server"))),
		derWrapContext(6, derWrap(derTagOctetString, []byte{3, 0, 0, 4})),
	)))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := decodeRDCleanPathRequest(data)
		if err != nil {
			assert.Nil(t, got)
			return
		}
		require.NotNil(t, got)
		assert.NotEmpty(t, got.Destination)
		assert.NotEmpty(t, got.X224ConnectionPDU)
	})
}

func newEchoSrv(t *testing.T, port int) *echoSrv {
	lis, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	assert.Nil(t, err)

	s := &echoSrv{lis: lis}

	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}

			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if _, err := c.Write(buf[:n]); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	return s
}

func (s *echoSrv) close() {
	if s.lis != nil {
		s.lis.Close()
	}
}

func newServer(ctx context.Context, octeliumC octeliumc.ClientInterface, svc *corev1.Service) (*Server, error) {
	vCache, err := vcache.NewCache(ctx)
	if err != nil {
		return nil, err
	}
	vCache.SetService(svc)

	secretMan, err := secretman.New(ctx, octeliumC, vCache)
	if err != nil {
		return nil, err
	}

	return &Server{
		octeliumC:    octeliumC,
		vCache:       vCache,
		lbManager:    loadbalancer.NewLbManager(octeliumC, vCache, nil),
		secretMan:    secretMan,
		metricsStore: metricutils.NewServiceMetrics(func() *corev1.Service { return svc }),
	}, nil
}

func TestRenderIndex(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	upstreamPort := tests.GetPort()
	echo := newEchoSrv(t, upstreamPort)
	defer echo.close()

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			Port: uint32(tests.GetPort()),
			Mode: corev1.Service_Spec_TCP,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: fmt.Sprintf("tcp://localhost:%d", upstreamPort),
					},
				},
			},
		},
	})
	assert.Nil(t, err)

	srv, err := newServer(ctx, fakeC.OcteliumC, svc)
	assert.Nil(t, err)

	req := httptest.NewRequest("GET", "http://localhost/", nil)
	req = req.WithContext(context.WithValue(req.Context(),
		middlewares.CtxRequestContext,
		&middlewares.RequestContext{
			Service:       svc,
			ServiceConfig: svc.Spec.Config,
		}))
	w := httptest.NewRecorder()
	srv.handleIndex(w, req)

	resp := w.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	assert.Nil(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	csp := resp.Header.Get("Content-Security-Policy")
	assert.True(t, strings.Contains(csp, "frame-ancestors 'none'"))
	assert.True(t, strings.Contains(csp, "default-src 'none'"))
	assert.Equal(t, "DENY", resp.Header.Get("X-Frame-Options"))
	assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	assert.True(t, len(body) > 0)
}

func TestSecurityHeaders(t *testing.T) {
	srv := &Server{}

	w := httptest.NewRecorder()
	srv.setIndexSecurityHeaders(w, "testnonce")

	csp := w.Header().Get("Content-Security-Policy")
	assert.True(t, strings.Contains(csp, "default-src 'none'"))
	assert.True(t, strings.Contains(csp, "script-src 'self' 'nonce-testnonce' 'wasm-unsafe-eval'"))
	assert.True(t, strings.Contains(csp, "frame-ancestors 'none'"))
	assert.True(t, strings.Contains(csp, "object-src 'none'"))
	assert.True(t, strings.Contains(csp, "base-uri 'none'"))
	assert.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))
	assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
}

func TestStaticHeaders(t *testing.T) {
	srv := &Server{}

	w := httptest.NewRecorder()
	srv.setStaticHeaders(w)

	assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "public, max-age=31536000, immutable", w.Header().Get("Cache-Control"))
}

func TestRelay(t *testing.T) {
	ctx := context.Background()

	upstreamPort := tests.GetPort()
	echo := newEchoSrv(t, upstreamPort)
	defer echo.close()

	upstreamConn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", upstreamPort))
	assert.Nil(t, err)

	clientEnd, downstream := net.Pipe()

	resCh := make(chan [2]uint64, 1)
	go func() {
		recv, sent := rdp.Relay(ctx, downstream, upstreamConn, nil, nil)
		resCh <- [2]uint64{recv, sent}
	}()

	msg := []byte("rdp relay payload")

	_, err = clientEnd.Write(msg)
	assert.Nil(t, err)

	buf := make([]byte, 4096)
	n, err := clientEnd.Read(buf)
	assert.Nil(t, err)
	assert.Equal(t, msg, buf[:n])

	clientEnd.Close()

	res := <-resCh
	assert.Equal(t, uint64(len(msg)), res[0])
	assert.Equal(t, uint64(len(msg)), res[1])
}

func TestWebSocketRejectsInvalidRDCleanPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	upstreamPort := tests.GetPort()
	echo := newEchoSrv(t, upstreamPort)
	defer echo.close()

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			Port: uint32(tests.GetPort()),
			Mode: corev1.Service_Spec_TCP,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: fmt.Sprintf("tcp://localhost:%d", upstreamPort),
					},
				},
			},
		},
	})
	assert.Nil(t, err)

	srv, err := newServer(ctx, fakeC.OcteliumC, svc)
	assert.Nil(t, err)

	err = srv.lbManager.Run(ctx)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

	ts := httptest.NewServer(srv.getMux())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + webSocketPath

	ws, _, err := websocket.Dial(ctx, wsURL, nil)
	assert.Nil(t, err, "%+v", err)
	defer ws.CloseNow()

	ws.SetReadLimit(maxMessageSize)

	err = ws.Write(ctx, websocket.MessageBinary, []byte("this is not a valid RDCleanPath request"))
	assert.Nil(t, err)

	var closeErr error
	for {
		_, _, readErr := ws.Read(ctx)
		if readErr != nil {
			closeErr = readErr
			break
		}
	}

	assert.Equal(t, websocket.StatusUnsupportedData, websocket.CloseStatus(closeErr))
}

func TestConnectSrc(t *testing.T) {
	getCSP := func(srv *Server) string {
		w := httptest.NewRecorder()
		srv.setIndexSecurityHeaders(w, "testnonce")
		return w.Header().Get("Content-Security-Policy")
	}

	{
		assert.Contains(t, getCSP(&Server{}), "connect-src 'self' data:")
	}

	{
		ctx := context.Background()

		vCache, err := vcache.NewCache(ctx)
		assert.Nil(t, err)
		vCache.SetService(&corev1.Service{
			Metadata: &metav1.Metadata{Name: "rdp.default"},
			Spec:     &corev1.Service_Spec{},
			Status: &corev1.Service_Status{
				NamespaceRef:        &metav1.ObjectReference{Name: "default"},
				AdditionalHostnames: []string{"rdp.default"},
			},
		})

		csp := getCSP(&Server{vCache: vCache, domain: "example.com"})

		assert.Contains(t, csp, "connect-src 'self' ")
		assert.Contains(t, csp, "wss://rdp.example.com")
		assert.Contains(t, csp, "wss://rdp.local.example.com")
		assert.Contains(t, csp, "wss://rdp.default.example.com")
		assert.Contains(t, csp, "wss://rdp.default.local.example.com")
		assert.Contains(t, csp, "wss://example.com")

		assert.NotContains(t, csp, "connect-src 'self' ws: wss:")
	}
}

func TestWebSocketRejectsForeignOrigin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	upstreamPort := tests.GetPort()
	echo := newEchoSrv(t, upstreamPort)
	defer echo.close()

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			Port: uint32(tests.GetPort()),
			Mode: corev1.Service_Spec_TCP,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: fmt.Sprintf("tcp://localhost:%d", upstreamPort),
					},
				},
			},
		},
	})
	assert.Nil(t, err)

	svc.Status.AdditionalHostnames = []string{"rdp.default"}

	srv, err := newServer(ctx, fakeC.OcteliumC, svc)
	assert.Nil(t, err)
	srv.domain = "example.com"

	err = srv.lbManager.Run(ctx)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

	ts := httptest.NewServer(srv.getMux())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + webSocketPath

	{
		_, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{
				"Origin": []string{"https://evil.example.org"},
			},
		})
		assert.NotNil(t, err)
	}

	{
		ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{
				"Origin": []string{"http://" + strings.TrimPrefix(ts.URL, "http://")},
			},
		})
		assert.Nil(t, err, "%+v", err)
		ws.CloseNow()
	}

	{
		ws, _, err := websocket.Dial(ctx, wsURL, nil)
		assert.Nil(t, err, "%+v", err)
		ws.CloseNow()
	}

	for _, origin := range []string{
		fmt.Sprintf("https://%s", vutils.GetServicePublicFQDN(svc, "example.com")),
		fmt.Sprintf("https://%s", vutils.GetServicePrivateFQDN(svc, "example.com")),
		"https://rdp.default.example.com",
		"https://rdp.default.local.example.com",
		"https://example.com",
	} {
		ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{
				"Origin": []string{origin},
			},
		})
		assert.Nil(t, err, "%s: %+v", origin, err)
		if ws != nil {
			ws.CloseNow()
		}
	}
}

func TestBuildTemplateGlobals(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	sec, err := adminSrv.CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Secret_Spec{},
		Data: &corev1.Secret_Data{
			Type: &corev1.Secret_Data_Value{
				Value: utilrand.GetRandomString(32),
			},
		},
	})
	assert.Nil(t, err)

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			Port: uint32(tests.GetPort()),
			Mode: corev1.Service_Spec_RDP_WEB,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: fmt.Sprintf("tcp://localhost:%d", tests.GetPort()),
					},
				},
				Type: &corev1.Service_Spec_Config_Rdp{
					Rdp: &corev1.Service_Spec_Config_RDP{},
				},
			},
			DynamicConfig: &corev1.Service_Spec_DynamicConfig{
				Configs: []*corev1.Service_Spec_Config{
					{
						Name: "cfg1",
						Upstream: &corev1.Service_Spec_Config_Upstream{
							Type: &corev1.Service_Spec_Config_Upstream_Url{
								Url: fmt.Sprintf("tcp://localhost:%d", tests.GetPort()),
							},
						},
						Type: &corev1.Service_Spec_Config_Rdp{
							Rdp: &corev1.Service_Spec_Config_RDP{
								Auth: &corev1.Service_Spec_Config_RDP_Auth{
									User: "administrator",
									Password: &corev1.Service_Spec_Config_RDP_Auth_Password{
										Type: &corev1.Service_Spec_Config_RDP_Auth_Password_FromSecret{
											FromSecret: sec.Metadata.Name,
										},
									},
								},
							},
						},
					},
				},
			},
		},
	})
	assert.Nil(t, err, "%+v", err)

	srv, err := newServer(ctx, fakeC.OcteliumC, svc)
	assert.Nil(t, err)

	getCtx := func(cfgName string) context.Context {
		authResp := &coctovigilv1.AuthenticateAndAuthorizeResponse{
			RequestContext: &corev1.RequestContext{
				Service: svc,
			},
			ServiceConfigName: cfgName,
		}

		return context.WithValue(ctx, middlewares.CtxRequestContext, &middlewares.RequestContext{
			Service:       svc,
			AuthResponse:  authResp,
			ServiceConfig: vigilutils.GetServiceConfig(ctx, authResp),
		})
	}

	assert.False(t, srv.buildTemplateGlobals(getCtx("")).Secretless)
	assert.True(t, srv.buildTemplateGlobals(getCtx("cfg1")).Secretless)
}

func TestWebSocketUsesSelectedConfig(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	newUpstream := func() (int, chan []byte) {
		port := tests.GetPort()
		lis, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		assert.Nil(t, err)
		t.Cleanup(func() {
			lis.Close()
		})

		ch := make(chan []byte, 1)
		go func() {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			n, _ := conn.Read(buf)
			ch <- buf[:n]
		}()

		return port, ch
	}

	defaultPort, defaultCh := newUpstream()
	cfg1Port, cfg1Ch := newUpstream()

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			Port: uint32(tests.GetPort()),
			Mode: corev1.Service_Spec_RDP_WEB,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: fmt.Sprintf("tcp://localhost:%d", defaultPort),
					},
				},
			},
			DynamicConfig: &corev1.Service_Spec_DynamicConfig{
				Configs: []*corev1.Service_Spec_Config{
					{
						Name: "cfg1",
						Upstream: &corev1.Service_Spec_Config_Upstream{
							Type: &corev1.Service_Spec_Config_Upstream_Url{
								Url: fmt.Sprintf("tcp://localhost:%d", cfg1Port),
							},
						},
						Type: &corev1.Service_Spec_Config_Rdp{
							Rdp: &corev1.Service_Spec_Config_RDP{
								UpstreamTLS: &corev1.Service_Spec_Config_RDP_UpstreamTLS{
									AllowAnyCert: true,
								},
							},
						},
					},
				},
			},
		},
	})
	assert.Nil(t, err, "%+v", err)

	metricsReader := metricstest.New(t)
	srv, err := newServer(ctx, fakeC.OcteliumC, svc)
	assert.Nil(t, err)

	authResp := &coctovigilv1.AuthenticateAndAuthorizeResponse{
		RequestContext: &corev1.RequestContext{
			Service: svc,
		},
		ServiceConfigName: "cfg1",
	}

	mux := srv.getMux()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				Service:       svc,
				AuthResponse:  authResp,
				ServiceConfig: vigilutils.GetServiceConfig(r.Context(), authResp),
			})))
	}))
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + webSocketPath

	ws, _, err := websocket.Dial(ctx, wsURL, nil)
	assert.Nil(t, err, "%+v", err)
	defer ws.CloseNow()

	x224 := []byte(utilrand.GetRandomString(32))

	rdcpReq := derWrap(derTagSequence, concatDER(
		derWrapContext(0, derEncodeUint64(rdcleanpathVersion1)),
		derWrapContext(2, derWrap(derTagUTF8String, []byte("rdp"))),
		derWrapContext(6, derWrap(derTagOctetString, x224)),
	))

	err = ws.Write(ctx, websocket.MessageBinary, rdcpReq)
	assert.Nil(t, err)

	select {
	case recv := <-cfg1Ch:
		assert.Equal(t, x224, recv)
	case <-time.After(10 * time.Second):
		t.Fatal("The selected Config upstream was not used")
	}

	for {
		if _, _, err := ws.Read(ctx); err != nil {
			break
		}
	}

	select {
	case <-defaultCh:
		t.Fatal("The default Config upstream must not be used")
	default:
	}

	assert.Equal(t, 1.0, metricsReader.GetValue(cmetrics.UpstreamOperations.Definition))
	assert.Equal(t, 1.0, metricsReader.GetValue(cmetrics.UpstreamOperations.Definition,
		cmetrics.AttrOutcome.String(cmetrics.OutcomeFailure),
		cmetrics.AttrReason.String(cmetrics.UpstreamReasonReset)))
	assert.Equal(t, 1, metricsReader.GetCount(cmetrics.UpstreamOperationDuration.Definition))
}

func TestWebSocketRequiresUpstreamTLSTrust(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C
	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)

	upstreamPort := tests.GetPort()
	lis, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", upstreamPort))
	assert.Nil(t, err)
	defer lis.Close()

	acceptCh := make(chan struct{}, 1)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			return
		}
		conn.Close()
		acceptCh <- struct{}{}
	}()

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			Port: uint32(tests.GetPort()),
			Mode: corev1.Service_Spec_RDP_WEB,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: fmt.Sprintf("tcp://localhost:%d", upstreamPort),
					},
				},
				Type: &corev1.Service_Spec_Config_Rdp{
					Rdp: &corev1.Service_Spec_Config_RDP{},
				},
			},
		},
	})
	assert.Nil(t, err, "%+v", err)

	metricsReader := metricstest.New(t)
	srv, err := newServer(ctx, fakeC.OcteliumC, svc)
	assert.Nil(t, err)

	authResp := &coctovigilv1.AuthenticateAndAuthorizeResponse{
		RequestContext: &corev1.RequestContext{
			Service: svc,
		},
	}

	mux := srv.getMux()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(),
			middlewares.CtxRequestContext,
			&middlewares.RequestContext{
				Service:       svc,
				AuthResponse:  authResp,
				ServiceConfig: vigilutils.GetServiceConfig(r.Context(), authResp),
			})))
	}))
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + webSocketPath

	ws, _, err := websocket.Dial(ctx, wsURL, nil)
	assert.Nil(t, err, "%+v", err)
	defer ws.CloseNow()

	rdcpReq := derWrap(derTagSequence, concatDER(
		derWrapContext(0, derEncodeUint64(rdcleanpathVersion1)),
		derWrapContext(2, derWrap(derTagUTF8String, []byte("rdp"))),
		derWrapContext(6, derWrap(derTagOctetString, []byte(utilrand.GetRandomString(32)))),
	))

	err = ws.Write(ctx, websocket.MessageBinary, rdcpReq)
	assert.Nil(t, err)

	typ, data, err := ws.Read(ctx)
	assert.Nil(t, err)
	assert.Equal(t, websocket.MessageBinary, typ)
	assert.Equal(t, encodeRDCleanPathGeneralError(), data)

	_, _, err = ws.Read(ctx)
	assert.Equal(t, websocket.StatusInternalError, websocket.CloseStatus(err))

	select {
	case <-acceptCh:
		t.Fatal("The upstream must not be dialed without an upstream TLS trust")
	default:
	}

	assert.Equal(t, 1.0, metricsReader.GetValue(cmetrics.UpstreamOperations.Definition,
		cmetrics.AttrOutcome.String(cmetrics.OutcomeFailure),
		cmetrics.AttrReason.String(cmetrics.UpstreamReasonTLS)))
}

func TestTLSCertificate(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	clusterCrt, err := fakeC.OcteliumC.CoreC().GetSecret(ctx, &rmetav1.GetOptions{Name: vutils.ClusterCertSecretName})
	assert.Nil(t, err)
	expected, err := ocrypto.GetTLSCertificate(clusterCrt)
	assert.Nil(t, err)

	srv := &Server{octeliumC: fakeC.OcteliumC}
	tlsCfg, err := srv.getTLSConfig(ctx)
	assert.Nil(t, err)

	crt, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{})
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, expected.Certificate, crt.Certificate)
	cur, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{})
	assert.Nil(t, err)
	assert.Same(t, crt, cur)

	err = srv.SetClusterCertificate(nil)
	assert.Nil(t, err)
	cur, err = tlsCfg.GetCertificate(&tls.ClientHelloInfo{})
	assert.NotNil(t, err)
	assert.Nil(t, cur)

	err = srv.SetClusterCertificate(clusterCrt)
	assert.Nil(t, err)
	cur, err = tlsCfg.GetCertificate(&tls.ClientHelloInfo{})
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, expected.Certificate, cur.Certificate)
	assert.NotSame(t, crt, cur)
}
