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
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes"
	"github.com/octelium/octelium/cluster/vigil/vigil/octovigilc"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

type tstK8sAccessLogs struct {
	mu     sync.Mutex
	svcUID string
	logs   []*corev1.AccessLog
}

func (p *tstK8sAccessLogs) Enabled(ctx context.Context, param sdklog.EnabledParameters) bool {
	return true
}

func (p *tstK8sAccessLogs) OnEmit(ctx context.Context, record *sdklog.Record) error {
	logE := &corev1.AccessLog{}
	if err := pbutils.UnmarshalJSON([]byte(record.Body().String()), logE); err != nil {
		return nil
	}

	if logE.GetEntry().GetCommon().GetServiceRef().GetUid() != p.svcUID ||
		logE.GetEntry().GetInfo().GetKubernetes() == nil {
		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.logs = append(p.logs, logE)
	return nil
}

func (p *tstK8sAccessLogs) Shutdown(ctx context.Context) error {
	return nil
}

func (p *tstK8sAccessLogs) ForceFlush(ctx context.Context) error {
	return nil
}

func (p *tstK8sAccessLogs) pop() []*corev1.AccessLog {
	p.mu.Lock()
	defer p.mu.Unlock()
	ret := p.logs
	p.logs = nil
	return ret
}

func (p *tstK8sAccessLogs) waitPop(t *testing.T) []*corev1.AccessLog {
	t.Helper()
	assert.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.logs) > 0
	}, 5*time.Second, 10*time.Millisecond)
	return p.pop()
}

func TestServerK8sUpgradeAccessLog(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	{
		cc, err := fakeC.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)

		cc.Status.Network.ClusterNetwork = &metav1.DualStackNetwork{
			V4: "127.0.0.0/8",
			V6: "::1/128",
		}
		_, err = fakeC.OcteliumC.CoreC().UpdateClusterConfig(ctx, cc)
		assert.Nil(t, err)
	}

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(fakeC.OcteliumC)

	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token-k8s" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		conn, brw, err := http.NewResponseController(w).Hijack()
		if !assert.Nil(t, err) {
			return
		}
		defer conn.Close()

		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n",
			r.Header.Get("Upgrade"))
		assert.Nil(t, brw.Flush())

		io.Copy(conn, brw.Reader)
	}))
	t.Cleanup(upstreamSrv.Close)

	tknSecret, err := adminSrv.CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Secret_Spec{},
		Data: &corev1.Secret_Data{
			Type: &corev1.Secret_Data_Value{
				Value: "token-k8s",
			},
		},
	})
	assert.Nil(t, err)

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			IsPublic: true,
			Port:     uint32(tests.GetPort()),
			Mode:     corev1.Service_Spec_KUBERNETES,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: upstreamSrv.URL,
					},
				},
				Type: &corev1.Service_Spec_Config_Kubernetes_{
					Kubernetes: &corev1.Service_Spec_Config_Kubernetes{
						Type: &corev1.Service_Spec_Config_Kubernetes_BearerToken_{
							BearerToken: &corev1.Service_Spec_Config_Kubernetes_BearerToken{
								Type: &corev1.Service_Spec_Config_Kubernetes_BearerToken_FromSecret{
									FromSecret: tknSecret.Metadata.Name,
								},
							},
						},
					},
				},
			},
			Authorization: &corev1.Service_Spec_Authorization{
				InlinePolicies: []*corev1.InlinePolicy{
					{
						Spec: &corev1.Policy_Spec{
							Rules: []*corev1.Policy_Spec_Rule{
								{
									Effect: corev1.Policy_Spec_Rule_ALLOW,
									Condition: &corev1.Condition{
										Type: &corev1.Condition_Match{
											Match: `ctx.request.kubernetes.namespace == "kube-system"`,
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

	svcV, err := fakeC.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
	assert.Nil(t, err)

	vCache, err := vcache.NewCache(ctx)
	assert.Nil(t, err)
	vCache.SetService(svcV)

	octovigilC, err := octovigilc.NewClient(ctx, &octovigilc.Opts{
		VCache:    vCache,
		OcteliumC: fakeC.OcteliumC,
	})
	assert.Nil(t, err)

	secretMan, err := secretman.New(ctx, fakeC.OcteliumC, vCache)
	assert.Nil(t, err)

	srv, err := New(ctx, &modes.Opts{
		OcteliumC:  fakeC.OcteliumC,
		VCache:     vCache,
		OctovigilC: octovigilC,
		SecretMan:  secretMan,
		LBManager:  loadbalancer.NewLbManager(fakeC.OcteliumC, vCache, secretMan),
	})
	assert.Nil(t, err)
	err = srv.Run(ctx)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		srv.Close()
	})

	usr, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, usrSrv, nil)
	assert.Nil(t, err)
	err = usr.Connect()
	assert.Nil(t, err, "%+v", err)

	usr.Session.Status.Connection = &corev1.Session_Status_Connection{
		Addresses: []*metav1.DualStackNetwork{
			{
				V4: "127.0.0.1/32",
				V6: "::1/128",
			},
		},
		Type:   corev1.Session_Status_Connection_WIREGUARD,
		L3Mode: corev1.Session_Status_Connection_V4,
	}

	usr.Session, err = fakeC.OcteliumC.CoreC().UpdateSession(ctx, usr.Session)
	assert.Nil(t, err)
	usr.Resync()

	srv.octovigilC.GetCache().SetSession(usr.Session)
	usr.Resync()

	time.Sleep(1 * time.Second)

	recorder := &tstK8sAccessLogs{svcUID: svc.Metadata.Uid}
	previous := otel.GetLoggerProvider()
	provider := sdklog.NewLoggerProvider(sdklog.WithProcessor(recorder))
	otel.SetLoggerProvider(provider)
	t.Cleanup(func() {
		otel.SetLoggerProvider(previous)
		assert.Nil(t, provider.Shutdown(context.Background()))
	})

	doUpgrade := func(t *testing.T, method, path, upgrade string) (net.Conn, *bufio.Reader, *http.Response) {
		conn, err := net.Dial("tcp", fmt.Sprintf("localhost:%d", ucorev1.ToService(svcV).RealPort()))
		require.Nil(t, err)
		t.Cleanup(func() {
			conn.Close()
		})

		_, err = fmt.Fprintf(conn,
			"%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: %s\r\nContent-Length: 0\r\n\r\n",
			method, path, upgrade)
		require.Nil(t, err)

		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		require.Nil(t, err)
		return conn, br, resp
	}

	for _, tc := range []struct {
		method  string
		upgrade string
	}{
		{http.MethodGet, "websocket"},
		{http.MethodPost, "SPDY/3.1"},
	} {
		t.Run(tc.upgrade, func(t *testing.T) {
			recorder.pop()

			conn, br, resp := doUpgrade(t, tc.method,
				"/api/v1/namespaces/kube-system/pods/coredns/exec?container=coredns"+
					"&command=%2Fbin%2Fsh&command=-c&command=TOKEN%3Ds3cr3t+curl&stdin=true&tty=true",
				tc.upgrade)
			require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)

			logs := recorder.pop()
			require.Len(t, logs, 1)
			start := logs[0]

			k8sC := start.Entry.Info.GetKubernetes()
			assert.Equal(t, corev1.AccessLog_Entry_Info_Kubernetes_STREAM_START, k8sC.Type)
			assert.Equal(t, uint32(http.StatusSwitchingProtocols), k8sC.Http.Response.Code)
			assert.Equal(t, "exec", k8sC.Subresource)
			assert.Equal(t, "coredns", k8sC.Name)
			assert.Equal(t, "coredns", k8sC.Container)
			assert.Equal(t, "sh", k8sC.Program)
			assert.Equal(t, corev1.AccessLog_Entry_Common_ALLOWED, start.Entry.Common.Status)
			assert.Equal(t, usr.Usr.Metadata.Uid, start.Entry.Common.UserRef.Uid)
			assert.NotEmpty(t, start.Entry.Common.ConnectionID)

			_, err := conn.Write([]byte("ping\n"))
			require.Nil(t, err)
			line, err := br.ReadString('\n')
			require.Nil(t, err)
			assert.Equal(t, "ping\n", line)
			assert.Empty(t, recorder.pop())

			require.Nil(t, conn.Close())

			logs = recorder.waitPop(t)
			require.Len(t, logs, 1)
			end := logs[0]

			k8sC = end.Entry.Info.GetKubernetes()
			assert.Equal(t, corev1.AccessLog_Entry_Info_Kubernetes_STREAM_END, k8sC.Type)
			assert.Equal(t, uint32(http.StatusSwitchingProtocols), k8sC.Http.Response.Code)
			assert.Equal(t, "coredns", k8sC.Container)
			assert.Equal(t, "sh", k8sC.Program)
			assert.Equal(t, start.Entry.Common.ConnectionID, end.Entry.Common.ConnectionID)
		})
	}

	t.Run("Denied", func(t *testing.T) {
		recorder.pop()

		_, _, resp := doUpgrade(t, http.MethodGet,
			"/api/v1/namespaces/team/pods/app/exec?container=app&command=sh", "websocket")
		require.Equal(t, http.StatusForbidden, resp.StatusCode)

		logs := recorder.waitPop(t)
		require.Len(t, logs, 1)

		k8sC := logs[0].Entry.Info.GetKubernetes()
		assert.Equal(t, corev1.AccessLog_Entry_Info_Kubernetes_COMPLETE, k8sC.Type)
		assert.Equal(t, uint32(http.StatusForbidden), k8sC.Http.Response.Code)
		assert.Equal(t, "app", k8sC.Container)
		assert.Equal(t, "sh", k8sC.Program)
		assert.Equal(t, corev1.AccessLog_Entry_Common_DENIED, logs[0].Entry.Common.Status)
		assert.Empty(t, logs[0].Entry.Common.ConnectionID)
	})
}
