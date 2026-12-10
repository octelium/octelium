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

package failover

import (
	"bytes"
	"io"
	"net/http"
	"sync/atomic"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/pkg/errors"
)

const (
	defaultMaxBodySize = 4 * 1024 * 1024
	maxBodySize        = 64 * 1024 * 1024
)

type baseRequest struct {
	req        *http.Request
	body       []byte
	isBuffered bool
	isReusable bool
	stream     *streamBody
}

func newBaseRequest(req *http.Request, reqCtx *middlewares.RequestContext) (*baseRequest, error) {
	ret := &baseRequest{
		req: req,
	}

	switch {
	case reqCtx.Body != nil:
		ret.body = reqCtx.Body
		ret.isBuffered = true
		ret.isReusable = true
	case req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0:
		ret.isReusable = true
	case req.ContentLength > 0 && req.ContentLength <= getMaxBodySize(reqCtx.ServiceConfig):
		body, err := io.ReadAll(io.LimitReader(req.Body, req.ContentLength))
		if err != nil {
			return nil, err
		}
		req.Body.Close()

		if int64(len(body)) != req.ContentLength {
			return nil, errors.Errorf("Unexpected request body size")
		}

		ret.body = body
		ret.isBuffered = true
		ret.isReusable = true
	default:
		ret.stream = &streamBody{
			ReadCloser: req.Body,
		}
	}

	return ret, nil
}

func (b *baseRequest) newRequest() *http.Request {
	ret := b.req.Clone(b.req.Context())

	switch {
	case b.stream != nil:
		ret.Body = b.stream
	case b.isBuffered:
		ret.Body = io.NopCloser(bytes.NewReader(b.body))
		ret.ContentLength = int64(len(b.body))
	}

	return ret
}

func (b *baseRequest) isUnread() bool {
	return b.stream == nil || !b.stream.isTouched.Load()
}

type streamBody struct {
	io.ReadCloser
	isTouched atomic.Bool
}

func (b *streamBody) Read(p []byte) (int, error) {
	b.isTouched.Store(true)
	return b.ReadCloser.Read(p)
}

func (b *streamBody) Close() error {
	b.isTouched.Store(true)
	return b.ReadCloser.Close()
}

func getMaxBodySize(cfg *corev1.Service_Spec_Config) int64 {
	bodyCfg := cfg.GetHttp().GetBody()
	if bodyCfg == nil || bodyCfg.MaxRequestSize == 0 {
		return defaultMaxBodySize
	}

	if int64(bodyCfg.MaxRequestSize) > maxBodySize {
		return maxBodySize
	}

	return int64(bodyCfg.MaxRequestSize)
}
