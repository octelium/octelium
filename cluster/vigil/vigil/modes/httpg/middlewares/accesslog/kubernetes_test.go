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

package accesslog

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const tstK8sExecPath = "/api/v1/namespaces/kube-system/pods/coredns/exec?" +
	"container=coredns&command=%2Fbin%2Fsh&command=-c&command=TOKEN%3Ds3cr3t+curl&stdin=true&tty=true"

func newTestKubernetesReqCtx(t *testing.T, req *http.Request) *middlewares.RequestContext {
	svc := &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: "k8s.default",
			Uid:  "d3d0d2a2-0000-0000-0000-000000000003",
		},
		Spec: &corev1.Service_Spec{
			Mode: corev1.Service_Spec_KUBERNETES,
		},
		Status: &corev1.Service_Status{
			NamespaceRef: &metav1.ObjectReference{Name: "default"},
		},
	}

	k8sReq, err := httputils.ParseKubernetesRequest(req)
	assert.Nil(t, err)

	return &middlewares.RequestContext{
		CreatedAt:       time.Now(),
		Service:         svc,
		IsAuthenticated: true,
		IsAuthorized:    true,
		DownstreamInfo: &corev1.RequestContext{
			Service: svc,
			Request: &corev1.RequestContext_Request{
				Type: &corev1.RequestContext_Request_Kubernetes_{
					Kubernetes: &corev1.RequestContext_Request_Kubernetes{
						Verb:        k8sReq.Verb,
						ApiPrefix:   k8sReq.APIPrefix,
						ApiGroup:    k8sReq.APIGroup,
						ApiVersion:  k8sReq.APIVersion,
						Namespace:   k8sReq.Namespace,
						Resource:    k8sReq.Resource,
						Subresource: k8sReq.Subresource,
						Name:        k8sReq.Name,
					},
				},
			},
		},
	}
}

func TestGetKubernetesStreamKind(t *testing.T) {
	for _, tc := range []struct {
		name    string
		method  string
		path    string
		headers map[string]string
		kind    streamKind
	}{
		{"ExecWebSocket", http.MethodGet, tstK8sExecPath,
			map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}, streamKindK8sUpgrade},
		{"ExecSPDY", http.MethodPost, tstK8sExecPath,
			map[string]string{"Connection": "Upgrade", "Upgrade": "SPDY/3.1"}, streamKindK8sUpgrade},
		{"Attach", http.MethodPost, "/api/v1/namespaces/team/pods/app/attach?container=app",
			map[string]string{"Connection": "keep-alive, Upgrade", "Upgrade": "SPDY/3.1"}, streamKindK8sUpgrade},
		{"PortForward", http.MethodGet, "/api/v1/namespaces/team/pods/app/portforward",
			map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}, streamKindK8sUpgrade},
		{"WatchWebSocket", http.MethodGet, "/api/v1/pods?watch=true",
			map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}, streamKindK8sUpgrade},
		{"ExecNoUpgrade", http.MethodPost, tstK8sExecPath, nil, streamKindNone},
		{"UpgradeNoConnection", http.MethodPost, tstK8sExecPath,
			map[string]string{"Upgrade": "SPDY/3.1"}, streamKindNone},
		{"ConnectionNoUpgrade", http.MethodPost, tstK8sExecPath,
			map[string]string{"Connection": "Upgrade"}, streamKindNone},
		{"ConfigMapNamedExec", http.MethodGet, "/api/v1/namespaces/team/configmaps/exec", nil, streamKindNone},
		{"Log", http.MethodGet, "/api/v1/namespaces/team/pods/app/log?container=app", nil, streamKindK8sLog},
		{"Follow", http.MethodGet, "/api/v1/namespaces/team/pods?follow=true", nil, streamKindGeneric},
		{"EventStream", http.MethodGet, "/api/v1/pods",
			map[string]string{"Accept": "text/event-stream"}, streamKindNone},
		{"List", http.MethodGet, "/api/v1/pods", nil, streamKindNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}

			assert.Equal(t, tc.kind, detectStreamKind(req, newTestKubernetesReqCtx(t, req)))
		})
	}

	{
		req := httptest.NewRequest(http.MethodGet, "/ws", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		assert.Equal(t, streamKindWS,
			detectStreamKind(req, newTestBodyReqCtx(corev1.Service_Spec_HTTP, nil)))
	}
}

func TestGetKubernetesExecProgram(t *testing.T) {
	for _, tc := range []struct {
		command []string
		program string
	}{
		{nil, ""},
		{[]string{}, ""},
		{[]string{"sh"}, "sh"},
		{[]string{"/bin/sh", "-c", "curl -H 'Authorization: Bearer s3cr3t' https://example.com"}, "sh"},
		{[]string{"/usr/bin/curl -H 'Authorization: Bearer s3cr3t' https://example.com/path"}, "curl"},
		{[]string{"TOKEN=s3cr3t", "curl", "https://example.com"}, "curl"},
		{[]string{"TOKEN=s3cr3t OTHER=s3cr3t /usr/bin/env"}, "env"},
		{[]string{"--token=s3cr3t"}, ""},
		{[]string{"TOKEN=s3cr3t"}, ""},
		{[]string{"", " \t", "ls", "-la"}, "ls"},
		{[]string{`C:\Windows\System32\cmd.exe`, "/c", "dir"}, "cmd.exe"},
		{[]string{"./run.sh"}, "run.sh"},
		{[]string{"/"}, ""},
	} {
		t.Run(strings.Join(tc.command, "|"), func(t *testing.T) {
			assert.Equal(t, tc.program, getKubernetesExecProgram(tc.command))
		})
	}
}

func TestKubernetesAccessLogInfo(t *testing.T) {
	for _, tc := range []struct {
		name        string
		method      string
		path        string
		subresource string
		container   string
		program     string
	}{
		{"Exec", http.MethodPost, tstK8sExecPath, "exec", "coredns", "sh"},
		{"ExecNoContainer", http.MethodPost,
			"/api/v1/namespaces/team/pods/app/exec?command=ls&command=-la", "exec", "", "ls"},
		{"Attach", http.MethodPost,
			"/api/v1/namespaces/team/pods/app/attach?container=app&command=ls", "attach", "app", ""},
		{"Log", http.MethodGet, "/api/v1/namespaces/team/pods/app/log?container=app", "log", "app", ""},
		{"PortForward", http.MethodGet,
			"/api/v1/namespaces/team/pods/app/portforward?ports=5432&container=app", "portforward", "", ""},
		{"OtherResource", http.MethodGet,
			"/api/v1/namespaces/team/services/app/proxy?container=app&command=ls", "proxy", "", ""},
		{"OtherGroup", http.MethodPost,
			"/apis/example.com/v1/namespaces/team/pods/app/exec?container=app&command=ls", "exec", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			reqCtx := newTestKubernetesReqCtx(t, req)
			md := &middleware{}

			for phase, typ := range map[logPhase]corev1.AccessLog_Entry_Info_Kubernetes_Type{
				logPhaseComplete:    corev1.AccessLog_Entry_Info_Kubernetes_COMPLETE,
				logPhaseStreamOpen:  corev1.AccessLog_Entry_Info_Kubernetes_STREAM_START,
				logPhaseStreamClose: corev1.AccessLog_Entry_Info_Kubernetes_STREAM_END,
			} {
				logE := md.getAccessLog(req, newResponseWriter(httptest.NewRecorder(), streamKindK8sUpgrade),
					reqCtx, phase, "", 0)
				require.NotNil(t, logE)

				k8sC := logE.Entry.Info.GetKubernetes()
				require.NotNil(t, k8sC)
				assert.Equal(t, typ, k8sC.Type)
				assert.Equal(t, tc.subresource, k8sC.Subresource)
				assert.Equal(t, tc.container, k8sC.Container)
				assert.Equal(t, tc.program, k8sC.Program)
				assert.Equal(t, req.URL.Path, k8sC.Http.Request.Uri)

				jsn, err := pbutils.MarshalJSON(logE, false)
				require.Nil(t, err)
				assert.NotContains(t, string(jsn), "s3cr3t")
			}
		})
	}

	{
		req := httptest.NewRequest(http.MethodPost, tstK8sExecPath, nil)
		reqCtx := newTestKubernetesReqCtx(t, req)
		reqCtx.DownstreamInfo.Request = nil

		logE := (&middleware{}).getAccessLog(req, newResponseWriter(httptest.NewRecorder(), streamKindNone),
			reqCtx, logPhaseComplete, "", 0)
		require.NotNil(t, logE)
		k8sC := logE.Entry.Info.GetKubernetes()
		require.NotNil(t, k8sC)
		assert.Equal(t, corev1.AccessLog_Entry_Info_Kubernetes_COMPLETE, k8sC.Type)
		assert.Empty(t, k8sC.Resource)
		assert.Empty(t, k8sC.Container)
		assert.Empty(t, k8sC.Program)
	}
}

func TestServeKubernetesUpgrade(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("container") == "denied" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"kind":"Status","code":403}`))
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
	t.Cleanup(upstream.Close)

	upstreamURL, err := url.Parse(upstream.URL)
	require.Nil(t, err)

	mdlwr, err := New(context.Background(), &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstreamURL)
		},
	})
	require.Nil(t, err)

	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mdlwr.ServeHTTP(w, r.WithContext(
			context.WithValue(r.Context(), middlewares.CtxRequestContext, newTestKubernetesReqCtx(t, r))))
	}))
	t.Cleanup(front.Close)

	doUpgrade := func(t *testing.T, method, path, upgrade string) (net.Conn, *bufio.Reader, *http.Response) {
		conn, err := net.Dial("tcp", front.Listener.Addr().String())
		require.Nil(t, err)
		t.Cleanup(func() {
			conn.Close()
		})

		_, err = fmt.Fprintf(conn,
			"%s %s HTTP/1.1\r\nHost: k8s.example.com\r\nConnection: Upgrade\r\nUpgrade: %s\r\nContent-Length: 0\r\n\r\n",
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
			recorder := newAccessLogRecorder(t)

			conn, br, resp := doUpgrade(t, tc.method, tstK8sExecPath, tc.upgrade)
			require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)

			logs := recorder.getRecords(t)
			require.Len(t, logs, 1)
			start := logs[0]

			k8sC := start.Entry.Info.GetKubernetes()
			require.NotNil(t, k8sC)
			assert.Equal(t, corev1.AccessLog_Entry_Info_Kubernetes_STREAM_START, k8sC.Type)
			assert.Equal(t, uint32(http.StatusSwitchingProtocols), k8sC.Http.Response.Code)
			assert.Equal(t, "pods", k8sC.Resource)
			assert.Equal(t, "exec", k8sC.Subresource)
			assert.Equal(t, "kube-system", k8sC.Namespace)
			assert.Equal(t, "coredns", k8sC.Name)
			assert.Equal(t, "coredns", k8sC.Container)
			assert.Equal(t, "sh", k8sC.Program)
			assert.Equal(t, corev1.AccessLog_Entry_Common_ALLOWED, start.Entry.Common.Status)
			assert.NotEmpty(t, start.Entry.Common.ConnectionID)
			assert.Zero(t, start.Entry.Common.Sequence)

			_, err := conn.Write([]byte("ping\n"))
			require.Nil(t, err)
			line, err := br.ReadString('\n')
			require.Nil(t, err)
			assert.Equal(t, "ping\n", line)
			assert.Empty(t, recorder.getRecords(t))

			require.Nil(t, conn.Close())

			assert.Eventually(t, func() bool {
				recorder.mu.Lock()
				defer recorder.mu.Unlock()
				return len(recorder.records) > 0
			}, 5*time.Second, 10*time.Millisecond)

			logs = recorder.getRecords(t)
			require.Len(t, logs, 1)
			end := logs[0]

			k8sC = end.Entry.Info.GetKubernetes()
			require.NotNil(t, k8sC)
			assert.Equal(t, corev1.AccessLog_Entry_Info_Kubernetes_STREAM_END, k8sC.Type)
			assert.Equal(t, uint32(http.StatusSwitchingProtocols), k8sC.Http.Response.Code)
			assert.Equal(t, "coredns", k8sC.Container)
			assert.Equal(t, "sh", k8sC.Program)
			assert.Equal(t, start.Entry.Common.ConnectionID, end.Entry.Common.ConnectionID)
			assert.Equal(t, int64(1), end.Entry.Common.Sequence)
		})
	}

	t.Run("NotUpgraded", func(t *testing.T) {
		recorder := newAccessLogRecorder(t)

		_, _, resp := doUpgrade(t, http.MethodGet,
			"/api/v1/namespaces/kube-system/pods/coredns/exec?container=denied&command=sh", "websocket")
		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.Nil(t, err)
		assert.Equal(t, `{"kind":"Status","code":403}`, string(body))

		assert.Eventually(t, func() bool {
			recorder.mu.Lock()
			defer recorder.mu.Unlock()
			return len(recorder.records) > 0
		}, 5*time.Second, 10*time.Millisecond)

		logs := recorder.getRecords(t)
		require.Len(t, logs, 1)

		k8sC := logs[0].Entry.Info.GetKubernetes()
		require.NotNil(t, k8sC)
		assert.Equal(t, corev1.AccessLog_Entry_Info_Kubernetes_COMPLETE, k8sC.Type)
		assert.Equal(t, uint32(http.StatusForbidden), k8sC.Http.Response.Code)
		assert.Equal(t, "denied", k8sC.Container)
		assert.Equal(t, "sh", k8sC.Program)
		assert.Empty(t, logs[0].Entry.Common.ConnectionID)
	})
}
