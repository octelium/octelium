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

	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/stretchr/testify/assert"
	"google.golang.org/genproto/googleapis/rpc/code"
)

func TestGetGRPCInfo(t *testing.T) {

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	type tstCase struct {
		path            string
		service         string
		fullServiceName string
		pkg             string
		method          string
	}

	cases := []tstCase{
		{
			path:            "/octelium.api.main.core.v1.MainService/GetUser",
			service:         "MainService",
			fullServiceName: "octelium.api.main.core.v1.MainService",
			pkg:             "octelium.api.main.core.v1",
			method:          "GetUser",
		},
		{
			path:            "/a.b/c",
			service:         "b",
			fullServiceName: "a.b",
			pkg:             "a",
			method:          "c",
		},
	}

	for _, tstCase := range cases {
		res, err := GetGRPCInfo(tstCase.path)
		assert.Nil(t, err)
		assert.Equal(t, tstCase.service, res.Service)
		assert.Equal(t, tstCase.pkg, res.Package)
		assert.Equal(t, tstCase.fullServiceName, res.FullServiceName)
		assert.Equal(t, tstCase.method, res.Method)
	}

	invalids := []string{
		"",
		"/",
		".",
		"/.",
		"/a/b",
		"a/b/c",
		"/a/b/c/",
		"//",
	}
	for _, invalid := range invalids {
		_, err := GetGRPCInfo(invalid)
		assert.NotNil(t, err)
	}
}

func TestGRPCInfoRejectsEmptyComponents(t *testing.T) {
	for _, path := range []string{"/pkg./Method", "/.Service/Method", "/pkg.Service/", "/pkg..Service/Method"} {
		t.Run(path, func(t *testing.T) {
			got, err := GetGRPCInfo(path)
			assert.NotNil(t, err)
			assert.Nil(t, got)
		})
	}
}

func TestGetGRPCStatusCode(t *testing.T) {
	for _, tc := range []struct {
		name       string
		hdr        map[string]string
		statusCode int
		isCanceled bool
		want       code.Code
	}{
		{name: "Header", hdr: map[string]string{"Grpc-Status": "7"}, statusCode: 200, want: code.Code_PERMISSION_DENIED},
		{name: "Trailer", hdr: map[string]string{http.TrailerPrefix + "Grpc-Status": "8"}, statusCode: 200, want: code.Code_RESOURCE_EXHAUSTED},
		{name: "Spaces", hdr: map[string]string{"Grpc-Status": " 0 "}, statusCode: 200, want: code.Code_OK},
		{name: "StatusBeforeCancel", hdr: map[string]string{"Grpc-Status": "0"}, statusCode: 200, isCanceled: true, want: code.Code_OK},
		{name: "StatusBeforeHTTP", hdr: map[string]string{"Grpc-Status": "5"}, statusCode: 502, want: code.Code_NOT_FOUND},
		{name: "Canceled", statusCode: 200, isCanceled: true, want: code.Code_CANCELLED},
		{name: "CanceledUnsent", isCanceled: true, want: code.Code_CANCELLED},
		{name: "Invalid", hdr: map[string]string{"Grpc-Status": "99999999999"}, statusCode: 200, want: code.Code_UNKNOWN},
		{name: "Absent", statusCode: 200, want: code.Code_UNKNOWN},
		{name: "Unsent", want: code.Code_UNKNOWN},
		{name: "BadRequest", statusCode: 400, want: code.Code_INTERNAL},
		{name: "Unauthorized", statusCode: 401, want: code.Code_UNAUTHENTICATED},
		{name: "Forbidden", statusCode: 403, want: code.Code_PERMISSION_DENIED},
		{name: "NotFound", statusCode: 404, want: code.Code_UNIMPLEMENTED},
		{name: "TooManyRequests", statusCode: 429, want: code.Code_UNAVAILABLE},
		{name: "InternalServerError", statusCode: 500, want: code.Code_UNKNOWN},
		{name: "BadGateway", statusCode: 502, want: code.Code_UNAVAILABLE},
		{name: "ServiceUnavailable", statusCode: 503, want: code.Code_UNAVAILABLE},
		{name: "GatewayTimeout", statusCode: 504, want: code.Code_UNAVAILABLE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hdr := http.Header{}
			for k, v := range tc.hdr {
				hdr.Set(k, v)
			}
			assert.Equal(t, tc.want, GetGRPCStatusCode(hdr, tc.statusCode, tc.isCanceled))
		})
	}
}

func TestGetGRPCMessage(t *testing.T) {
	hdr := http.Header{}
	assert.Empty(t, GetGRPCMessage(hdr))
	hdr.Set(http.TrailerPrefix+"Grpc-Message", "trailer")
	assert.Equal(t, "trailer", GetGRPCMessage(hdr))
	hdr.Set("Grpc-Message", "header")
	assert.Equal(t, "header", GetGRPCMessage(hdr))
}
