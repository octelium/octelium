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

package vigil

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServer(t *testing.T) {
	ctx := context.Background()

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
	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Service_Spec{
			Mode: corev1.Service_Spec_HTTP,
			Port: uint32(tests.GetPort()),
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: "https://example.com",
					},
				},
			},
		},
	})
	assert.Nil(t, err)

	srv, err := NewServer(ctx, &Opts{
		OcteliumC: fakeC.OcteliumC,
		Service:   svc,
	})
	assert.Nil(t, err, "%+v", err)

	err = srv.server.Run(ctx)
	assert.Nil(t, err, "%+v", err)

	time.Sleep(1 * time.Second)

	svc2 := pbutils.Clone(svc).(*corev1.Service)

	svc2.Spec.Port = 8081
	svc2, err = adminSrv.UpdateService(ctx, svc2)
	assert.Nil(t, err)

	err = srv.svcCtl.FnOnUpdate(ctx, svc2, svc)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

	svc3 := pbutils.Clone(svc2).(*corev1.Service)
	svc3.Spec.GetConfig().GetUpstream().Type = &corev1.Service_Spec_Config_Upstream_Url{
		Url: "postgres://localhost:5432",
	}

	svc3, err = adminSrv.UpdateService(ctx, svc3)
	assert.Nil(t, err)

	err = srv.svcCtl.FnOnUpdate(ctx, svc3, svc2)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

	svc4 := pbutils.Clone(svc3).(*corev1.Service)
	svc4.Spec.GetConfig().GetUpstream().Type = &corev1.Service_Spec_Config_Upstream_Url{
		Url: "ssh://localhost:2022",
	}
	svc4.Spec.Mode = corev1.Service_Spec_SSH

	svc4, err = adminSrv.UpdateService(ctx, svc4)
	assert.Nil(t, err)

	err = srv.svcCtl.FnOnUpdate(ctx, svc4, svc3)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

	svc5 := pbutils.Clone(svc4).(*corev1.Service)
	svc5.Spec.GetConfig().GetUpstream().Type = &corev1.Service_Spec_Config_Upstream_Url{
		Url: "dns://8.8.8.8",
	}

	svc5.Spec.Mode = corev1.Service_Spec_TCP

	svc5, err = adminSrv.UpdateService(ctx, svc5)
	assert.Nil(t, err)

	err = srv.svcCtl.FnOnUpdate(ctx, svc5, svc4)
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

	err = srv.server.Close()
	assert.Nil(t, err)
}

func TestResourceWatchersUpdateHTTPUpstreamAndCredentials(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { cancel(); tst.Destroy() })
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "first:"+r.Header.Get("Authorization"))
	}))
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "second:"+r.Header.Get("Authorization"))
	}))
	t.Cleanup(first.Close)
	t.Cleanup(second.Close)
	adminSrv, err := admin.NewServer(ctx, &admin.Opts{OcteliumC: tst.C.OcteliumC, IsEmbedded: true})
	assert.Nil(t, err)
	secret, err := adminSrv.CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{Name: utilrand.GetRandomStringCanonical(8)},
		Spec:     &corev1.Secret_Spec{},
		Data:     &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: "original-token"}},
	})
	require.Nil(t, err)
	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{Name: utilrand.GetRandomStringCanonical(8)},
		Spec: &corev1.Service_Spec{
			Mode: corev1.Service_Spec_HTTP, Port: uint32(tests.GetPort()), IsAnonymous: true, IsPublic: true,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{Type: &corev1.Service_Spec_Config_Upstream_Url{Url: first.URL}},
				Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
					Auth: &corev1.Service_Spec_Config_HTTP_Auth{Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_{
						Bearer: &corev1.Service_Spec_Config_HTTP_Auth_Bearer{Type: &corev1.Service_Spec_Config_HTTP_Auth_Bearer_FromSecret{FromSecret: secret.Metadata.Name}},
					}},
				}},
			},
		},
	})
	require.Nil(t, err)
	srv, err := NewServer(ctx, &Opts{OcteliumC: tst.C.OcteliumC, Service: svc})
	require.Nil(t, err)
	t.Cleanup(func() { cancel(); srv.server.Close() })
	require.Nil(t, srv.Run(ctx))
	client := &http.Client{Timeout: time.Second}
	t.Cleanup(client.CloseIdleConnections)
	addr := fmt.Sprintf("http://127.0.0.1:%d", ucorev1.ToService(svc).RealPort())
	waitResponse := func(t *testing.T, status int, body string) {
		t.Helper()
		require.Eventually(t, func() bool {
			resp, err := client.Get(addr)
			if err != nil {
				return false
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			return err == nil && resp.StatusCode == status && string(got) == body
		}, 5*time.Second, 20*time.Millisecond, "expected status %d and body %q", status, body)
	}
	waitResponse(t, http.StatusOK, "first:Bearer original-token")
	t.Run("SecretRotation", func(t *testing.T) {
		secret.Data = &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: "rotated-token"}}
		secret, err = adminSrv.UpdateSecret(ctx, secret)
		require.Nil(t, err)
		waitResponse(t, http.StatusOK, "first:Bearer rotated-token")
	})
	t.Run("UpstreamChange", func(t *testing.T) {
		svc.Spec.Config.Upstream.Type = &corev1.Service_Spec_Config_Upstream_Url{Url: second.URL}
		svc, err = adminSrv.UpdateService(ctx, svc)
		require.Nil(t, err)
		waitResponse(t, http.StatusOK, "second:Bearer rotated-token")
	})
	t.Run("UnrelatedService", func(t *testing.T) {
		unrelated := pbutils.Clone(svc).(*corev1.Service)
		unrelated.Metadata.Uid = "other-service"
		unrelated.Spec.IsDisabled = true
		require.Nil(t, srv.svcCtl.OnUpdate(ctx, unrelated, svc))
		assert.Equal(t, svc.Metadata.Uid, srv.vCache.GetService().Metadata.Uid)
		waitResponse(t, http.StatusOK, "second:Bearer rotated-token")
	})
	t.Run("DisableAndEnable", func(t *testing.T) {
		svc.Spec.IsDisabled = true
		svc, err = adminSrv.UpdateService(ctx, svc)
		require.Nil(t, err)
		waitResponse(t, http.StatusServiceUnavailable, "")
		svc.Spec.IsDisabled = false
		svc, err = adminSrv.UpdateService(ctx, svc)
		require.Nil(t, err)
		waitResponse(t, http.StatusOK, "second:Bearer rotated-token")
	})
}

func TestDisabledModes(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { tst.Destroy() })
	adminSrv, err := admin.NewServer(ctx, &admin.Opts{OcteliumC: tst.C.OcteliumC, IsEmbedded: true})
	assert.Nil(t, err)

	for _, tc := range []struct {
		mode   corev1.Service_Spec_Mode
		scheme string
		http   bool
	}{
		{corev1.Service_Spec_HTTP, "http", true},
		{corev1.Service_Spec_WEB, "http", true},
		{corev1.Service_Spec_GRPC, "grpc", true},
		{corev1.Service_Spec_KUBERNETES, "https", true},
		{corev1.Service_Spec_MCP, "http", true},
		{corev1.Service_Spec_LLM, "https", true},
		{corev1.Service_Spec_RDP_WEB, "tcp", true},
		{corev1.Service_Spec_TCP, "tcp", false},
		{corev1.Service_Spec_UDP, "udp", false},
		{corev1.Service_Spec_DNS, "udp", false},
		{corev1.Service_Spec_SSH, "ssh", false},
		{corev1.Service_Spec_POSTGRES, "postgres", false},
		{corev1.Service_Spec_MYSQL, "mysql", false},
		{corev1.Service_Spec_RDP, "tcp", false},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			svc, err := adminSrv.CreateService(ctx, &corev1.Service{
				Metadata: &metav1.Metadata{Name: utilrand.GetRandomStringCanonical(8)},
				Spec: &corev1.Service_Spec{
					Mode: tc.mode, Port: uint32(tests.GetPort()), IsDisabled: true,
					Config: &corev1.Service_Spec_Config{
						Upstream: &corev1.Service_Spec_Config_Upstream{
							Type: &corev1.Service_Spec_Config_Upstream_Url{Url: tc.scheme + "://127.0.0.1:1"},
						},
					},
				},
			})
			require.Nil(t, err)
			srv, err := NewServer(ctx, &Opts{OcteliumC: tst.C.OcteliumC, Service: svc})
			require.Nil(t, err)
			require.Nil(t, srv.server.Run(ctx))
			t.Cleanup(func() { srv.server.Close() })
			addr := fmt.Sprintf("127.0.0.1:%d", ucorev1.ToService(svc).RealPort())

			switch {
			case tc.http:
				client := &http.Client{Timeout: 3 * time.Second}
				resp, err := client.Get("http://" + addr + "/")
				require.Nil(t, err)
				defer resp.Body.Close()
				assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
			case tc.mode == corev1.Service_Spec_DNS:
				req := new(dns.Msg)
				req.SetQuestion("example.com.", dns.TypeA)
				client := &dns.Client{Net: "udp", Timeout: 200 * time.Millisecond}
				require.Eventually(t, func() bool {
					resp, _, err := client.Exchange(req, addr)
					return err == nil && resp.Rcode == dns.RcodeServerFailure
				}, 3*time.Second, 20*time.Millisecond)
			case tc.mode == corev1.Service_Spec_UDP:
				conn, err := net.Dial("udp", addr)
				require.Nil(t, err)
				defer conn.Close()
				require.Nil(t, conn.SetDeadline(time.Now().Add(100*time.Millisecond)))
				_, err = conn.Write([]byte("disabled"))
				require.Nil(t, err)
				_, err = conn.Read(make([]byte, 32))
				require.NotNil(t, err)
				var netErr net.Error
				require.ErrorAs(t, err, &netErr)
				assert.True(t, netErr.Timeout())
			default:
				conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
				require.Nil(t, err)
				defer conn.Close()
				require.Nil(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
				_, err = io.Copy(io.Discard, conn)
				assert.Nil(t, err)
			}
		})
	}
}

func TestCloseBeforeRun(t *testing.T) {
	ctx := t.Context()
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { tst.Destroy() })
	adminSrv, err := admin.NewServer(ctx, &admin.Opts{OcteliumC: tst.C.OcteliumC, IsEmbedded: true})
	assert.Nil(t, err)

	for _, tc := range []struct {
		mode   corev1.Service_Spec_Mode
		scheme string
	}{
		{corev1.Service_Spec_HTTP, "http"},
		{corev1.Service_Spec_RDP_WEB, "tcp"},
		{corev1.Service_Spec_TCP, "tcp"},
		{corev1.Service_Spec_UDP, "udp"},
		{corev1.Service_Spec_DNS, "udp"},
		{corev1.Service_Spec_SSH, "ssh"},
		{corev1.Service_Spec_POSTGRES, "postgres"},
		{corev1.Service_Spec_MYSQL, "mysql"},
		{corev1.Service_Spec_RDP, "tcp"},
		{corev1.Service_Spec_SOCKS5, "socks5"},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			svc, err := adminSrv.CreateService(ctx, &corev1.Service{
				Metadata: &metav1.Metadata{Name: utilrand.GetRandomStringCanonical(8)},
				Spec: &corev1.Service_Spec{
					Mode: tc.mode, Port: uint32(tests.GetPort()),
					Config: &corev1.Service_Spec_Config{
						Upstream: &corev1.Service_Spec_Config_Upstream{
							Type: &corev1.Service_Spec_Config_Upstream_Url{Url: tc.scheme + "://127.0.0.1:1"},
						},
					},
				},
			})
			require.Nil(t, err)
			srv, err := NewServer(ctx, &Opts{OcteliumC: tst.C.OcteliumC, Service: svc})
			require.Nil(t, err)

			svc = srv.vCache.GetService()
			svc.Spec.Mode = corev1.Service_Spec_Mode(1000)
			srv.vCache.SetService(svc)
			assert.NotNil(t, srv.createServer(ctx))
			assert.NotPanics(t, func() {
				srv.server.Close()
				srv.server.Close()
			})
		})
	}
}

func TestServerUpstreamHealthCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { cancel(); tst.Destroy() })

	var healthStatus atomic.Int32
	healthStatus.Store(http.StatusServiceUnavailable)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(int(healthStatus.Load()))
			return
		}
		fmt.Fprint(w, "upstream")
	}))
	t.Cleanup(upstream.Close)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{OcteliumC: tst.C.OcteliumC, IsEmbedded: true})
	assert.Nil(t, err)
	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{Name: utilrand.GetRandomStringCanonical(8)},
		Spec: &corev1.Service_Spec{
			Mode: corev1.Service_Spec_HTTP, Port: uint32(tests.GetPort()), IsAnonymous: true, IsPublic: true,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{Type: &corev1.Service_Spec_Config_Upstream_Url{Url: upstream.URL}},
				Type: &corev1.Service_Spec_Config_Http{Http: &corev1.Service_Spec_Config_HTTP{
					HealthCheck: &corev1.Service_Spec_Config_HTTP_HealthCheck{
						Type: &corev1.Service_Spec_Config_HTTP_HealthCheck_Http{
							Http: &corev1.Service_Spec_Config_HTTP_HealthCheck_HTTP{Path: "/health"},
						},
						Interval: &metav1.Duration{Type: &metav1.Duration_Seconds{Seconds: 1}},
					},
				}},
			},
		},
	})
	require.Nil(t, err)
	srv, err := NewServer(ctx, &Opts{OcteliumC: tst.C.OcteliumC, Service: svc})
	require.Nil(t, err)
	t.Cleanup(func() { cancel(); srv.server.Close(); srv.healthChecker.Close() })
	require.Nil(t, srv.Run(ctx))

	client := &http.Client{Timeout: time.Second}
	t.Cleanup(client.CloseIdleConnections)
	addr := fmt.Sprintf("http://127.0.0.1:%d", ucorev1.ToService(svc).RealPort())
	waitResponse := func(t *testing.T, status int, body string) {
		t.Helper()
		require.Eventually(t, func() bool {
			resp, err := client.Get(addr)
			if err != nil {
				return false
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			return err == nil && resp.StatusCode == status && string(got) == body
		}, 10*time.Second, 20*time.Millisecond, "expected status %d and body %q", status, body)
	}

	waitResponse(t, http.StatusServiceUnavailable, "")

	healthStatus.Store(http.StatusOK)
	waitResponse(t, http.StatusOK, "upstream")

	healthStatus.Store(http.StatusServiceUnavailable)
	waitResponse(t, http.StatusServiceUnavailable, "")

	svc, err = tst.C.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
	require.Nil(t, err)
	svc.Spec.Config.GetHttp().HealthCheck.IsDisabled = true
	_, err = adminSrv.UpdateService(ctx, svc)
	require.Nil(t, err)

	waitResponse(t, http.StatusOK, "upstream")
}
