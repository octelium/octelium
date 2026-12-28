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
	"slices"
	"strconv"
	"strings"

	"github.com/pkg/errors"
	"google.golang.org/genproto/googleapis/rpc/code"
)

type GRPCInfo struct {
	Service         string
	Package         string
	FullServiceName string
	Method          string
}

func GetGRPCInfo(path string) (*GRPCInfo, error) {

	if !strings.HasPrefix(path, "/") {
		return nil, errors.Errorf("gRPC path must start with /")
	}

	ret := &GRPCInfo{}
	slashParts := strings.Split(path, "/")
	if len(slashParts) != 3 {
		return nil, errors.Errorf("Invalid gRPC path")
	}
	ret.FullServiceName = slashParts[1]
	ret.Method = slashParts[2]

	if ret.Method == "" {
		return nil, errors.Errorf("gRPC method name cannot be empty")
	}

	idx := strings.LastIndex(ret.FullServiceName, ".")
	if idx < 0 {
		return nil, errors.Errorf("Invalid full gRPC service name")
	}
	if slices.Contains(strings.Split(ret.FullServiceName, "."), "") {
		return nil, errors.Errorf("gRPC service name cannot have an empty component")
	}

	ret.Package = ret.FullServiceName[:idx]
	ret.Service = ret.FullServiceName[idx+1:]

	return ret, nil
}

func getGRPCTrailer(hdr http.Header, name string) string {
	if ret := hdr.Get(name); ret != "" {
		return ret
	}

	return hdr.Get(http.TrailerPrefix + name)
}

func GetGRPCMessage(hdr http.Header) string {
	return getGRPCTrailer(hdr, "Grpc-Message")
}

func GetGRPCStatusCode(hdr http.Header, httpStatusCode int, isCanceled bool) code.Code {
	raw := strings.TrimSpace(getGRPCTrailer(hdr, "Grpc-Status"))
	if ret, err := strconv.ParseInt(raw, 10, 32); err == nil {
		return code.Code(ret)
	}

	if isCanceled {
		return code.Code_CANCELLED
	}

	switch httpStatusCode {
	case http.StatusBadRequest:
		return code.Code_INTERNAL
	case http.StatusUnauthorized:
		return code.Code_UNAUTHENTICATED
	case http.StatusForbidden:
		return code.Code_PERMISSION_DENIED
	case http.StatusNotFound:
		return code.Code_UNIMPLEMENTED
	case http.StatusTooManyRequests, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return code.Code_UNAVAILABLE
	default:
		return code.Code_UNKNOWN
	}
}
