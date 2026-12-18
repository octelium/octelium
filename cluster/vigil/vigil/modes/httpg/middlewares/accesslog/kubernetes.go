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
	"net/http"
	"strings"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/otelutils"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"golang.org/x/net/http/httpguts"
)

func getKubernetesStreamKind(req *http.Request) streamKind {
	switch {
	case isUpgradeRequest(req):
		return streamKindK8sUpgrade
	case strings.HasSuffix(req.URL.Path, "/log"):
		return streamKindK8sLog
	}

	switch req.URL.Query().Get("follow") {
	case "true", "1":
		return streamKindGeneric
	default:
		return streamKindNone
	}
}

func isUpgradeRequest(req *http.Request) bool {
	return httpguts.HeaderValuesContainsToken(req.Header["Connection"], "Upgrade") &&
		req.Header.Get("Upgrade") != ""
}

func (m *middleware) serveKubernetesUpgrade(w http.ResponseWriter, req *http.Request,
	reqCtx *middlewares.RequestContext) {
	crw := newResponseWriter(w, streamKindK8sUpgrade)
	crw.isBodyLogged = func() bool {
		return isResponseBodyVisible(reqCtx)
	}

	connID := vutils.GenerateLogID()

	crw.onHijack = func() {
		if reqCtx.DownstreamInfo == nil {
			return
		}
		otelutils.EmitAccessLog(m.getAccessLog(req, crw, reqCtx, logPhaseStreamOpen, connID, 0))
	}

	m.next.ServeHTTP(crw, req)

	if reqCtx.DownstreamInfo == nil {
		return
	}

	if !crw.isHijacked {
		otelutils.EmitAccessLog(m.getAccessLog(req, crw, reqCtx, logPhaseComplete, "", 0))
		return
	}

	otelutils.EmitAccessLog(m.getAccessLog(req, crw, reqCtx, logPhaseStreamClose, connID, 1))
}

func setKubernetesAccessLogInfo(logE *corev1.AccessLog,
	httpC *corev1.AccessLog_Entry_Info_HTTP,
	req *http.Request,
	reqCtx *middlewares.RequestContext,
	phase logPhase) {

	k8sC := &corev1.AccessLog_Entry_Info_Kubernetes{
		Http: httpC,
		Type: getKubernetesLogType(phase),
	}
	logE.Entry.Info.Type = &corev1.AccessLog_Entry_Info_Kubernetes_{
		Kubernetes: k8sC,
	}

	k8sI := reqCtx.DownstreamInfo.Request.GetKubernetes()
	if k8sI == nil {
		return
	}

	k8sC.Verb = k8sI.Verb
	k8sC.ApiGroup = k8sI.ApiGroup
	k8sC.ApiPrefix = k8sI.ApiPrefix
	k8sC.ApiVersion = k8sI.ApiVersion
	k8sC.Namespace = k8sI.Namespace
	k8sC.Resource = k8sI.Resource
	k8sC.Subresource = k8sI.Subresource
	k8sC.Name = k8sI.Name

	if k8sI.ApiGroup != "" || k8sI.Resource != "pods" {
		return
	}

	switch k8sI.Subresource {
	case "exec":
		qry := req.URL.Query()
		k8sC.Container = qry.Get("container")
		k8sC.Program = getKubernetesExecProgram(qry["command"])
	case "attach", "log":
		k8sC.Container = req.URL.Query().Get("container")
	}
}

func getKubernetesLogType(phase logPhase) corev1.AccessLog_Entry_Info_Kubernetes_Type {
	switch phase {
	case logPhaseStreamOpen:
		return corev1.AccessLog_Entry_Info_Kubernetes_STREAM_START
	case logPhaseStreamClose:
		return corev1.AccessLog_Entry_Info_Kubernetes_STREAM_END
	default:
		return corev1.AccessLog_Entry_Info_Kubernetes_COMPLETE
	}
}

func getKubernetesExecProgram(command []string) string {
	for _, arg := range command {
		for word := range strings.FieldsSeq(arg) {
			if strings.Contains(word, "=") {
				continue
			}

			word = strings.TrimRight(word, `/\`)
			if idx := strings.LastIndexAny(word, `/\`); idx >= 0 {
				word = word[idx+1:]
			}

			return word
		}
	}

	return ""
}
