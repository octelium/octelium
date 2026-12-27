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

package preauth

import (
	"context"
	"io"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/octovigilc"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

const (
	maxPreAuthBodySize = 512 * 1024
	preAuthBodyTimeout = 2 * time.Second

	minBodyBufferSize = 8 * 1024

	bodyIdleTimeout    = 30 * time.Second
	bodyDiscardTimeout = 30 * time.Second

	slowBodyInterval = 10 * time.Second
	minSlowBodySize  = 32 * 1024
)

var (
	errBodyTooLarge    = errors.New("The request body is too large")
	errBodyTimeout     = errors.New("The request body is too slow")
	errUnauthenticated = errors.New("The request is unauthenticated")
)

type authenticator interface {
	Authenticate(ctx context.Context, req *octovigilc.AuthenticateAndAuthorizeRequest) (bool, error)
}

type bodyReader struct {
	req         *http.Request
	controller  *http.ResponseController
	limit       int64
	isJSON      bool
	isParsed    bool
	reservation *middlewares.BodyReservation

	authenticate func(ctx context.Context) error

	size          int64
	retainedSize  int64
	startedAt     time.Time
	deadlineSetAt time.Time

	intervalStartedAt time.Time
	intervalSize      int64
}

func (m *middleware) newBodyReader(w http.ResponseWriter, req *http.Request,
	limit int64, isJSON, isParsed bool, source *coctovigilv1.DownstreamRequest_Source) *bodyReader {

	reqCtx := middlewares.GetCtxRequestContext(req.Context())
	isPreAuth := !middlewares.IsAnonymousMode(req) && !hasPreAuthPlugin(reqCtx.Service.Spec.Config)
	now := time.Now()

	return &bodyReader{
		req:         req,
		controller:  http.NewResponseController(w),
		limit:       limit,
		isJSON:      isJSON,
		isParsed:    isParsed,
		reservation: m.bodyMemory.NewReservation(isPreAuth),
		authenticate: func(ctx context.Context) error {
			return m.authenticate(ctx, req, reqCtx.Service, source)
		},
		startedAt:         now,
		intervalStartedAt: now,
	}
}

func (m *middleware) authenticate(ctx context.Context, req *http.Request,
	svc *corev1.Service, source *coctovigilv1.DownstreamRequest_Source) error {

	downstreamReq := &coctovigilv1.DownstreamRequest{
		Source: source,
		Request: &corev1.RequestContext_Request{
			Ip: req.Header.Get(vutils.GetDownstreamIPHeaderCanonical()),
			Type: &corev1.RequestContext_Request_Http{
				Http: &corev1.RequestContext_Request_HTTP{
					Headers:       httputils.GetHeaders(req.Header),
					Host:          req.Host,
					Method:        req.Method,
					Path:          req.URL.Path,
					Uri:           req.URL.RequestURI(),
					Size:          req.ContentLength,
					IsBodyOmitted: true,
				},
			},
		},
	}
	vutils.ReplaceInvalidUTF8(downstreamReq)

	isAuthenticated, err := m.authenticator.Authenticate(ctx, &octovigilc.AuthenticateAndAuthorizeRequest{
		Request: downstreamReq,
		Service: svc,
	})
	if err != nil {
		if ctx.Err() != nil || grpcerr.IsCanceled(err) ||
			grpcerr.IsDeadlineExceeded(err) || grpcerr.IsUnavailable(err) {
			return err
		}

		zap.L().Debug("Could not authenticate before reading the request body", zap.Error(err))
		return nil
	}

	if !isAuthenticated {
		return errUnauthenticated
	}

	return nil
}

func (b *bodyReader) read(ctx context.Context) ([]byte, error) {
	ret, err := b.doRead(ctx)
	if err == nil {
		err = b.setMemoryCost(ctx, ret)
	}
	if err != nil {
		b.reservation.Release()
		if !errors.Is(err, errBodyTimeout) {
			b.discard()
		}
		return nil, err
	}

	if !b.deadlineSetAt.IsZero() {
		b.controller.SetReadDeadline(time.Time{})
	}

	return ret, nil
}

func (b *bodyReader) setMemoryCost(ctx context.Context, body []byte) error {
	b.retainedSize = int64(cap(body))

	if b.isJSON {
		cost := middlewares.GetJSONBodyMemoryCost(body, b.isParsed)
		b.retainedSize = max(b.retainedSize, cost.Retained)
		if err := b.grow(ctx, cost.Peak); err != nil {
			return err
		}
	}

	b.reservation.SetUploaded()

	return nil
}

func (b *bodyReader) setParsed() {
	b.reservation.Shrink(b.retainedSize)
}

func (b *bodyReader) discard() {
	b.controller.SetReadDeadline(time.Now().Add(bodyDiscardTimeout))
	io.Copy(io.Discard, io.LimitReader(b.req.Body, b.limit+1-b.size))
}

func (b *bodyReader) doRead(ctx context.Context) ([]byte, error) {
	if b.req.Body == nil || b.req.Body == http.NoBody || b.req.ContentLength == 0 {
		return []byte{}, nil
	}

	if b.req.ContentLength > b.limit {
		return nil, errBodyTooLarge
	}

	if b.req.ContentLength > maxPreAuthBodySize {
		if err := b.setAuthenticated(ctx); err != nil {
			return nil, err
		}
	}

	var ret []byte

	for {
		if len(ret) == cap(ret) {
			size := b.getNextBufferSize(int64(cap(ret)))
			if err := b.growBuffer(ctx, size); err != nil {
				return nil, err
			}
			ret = append(make([]byte, 0, size), ret...)
		}

		b.setReadDeadline()

		n, err := b.req.Body.Read(ret[len(ret):cap(ret)])
		ret = ret[:len(ret)+n]
		b.size += int64(n)

		if int64(len(ret)) > b.limit {
			return nil, errBodyTooLarge
		}

		if err != nil {
			switch {
			case errors.Is(err, io.EOF):
				return ret, nil
			case errors.Is(err, os.ErrDeadlineExceeded):
				return nil, errBodyTimeout
			default:
				return nil, err
			}
		}

		if len(ret) > maxPreAuthBodySize || time.Since(b.startedAt) > preAuthBodyTimeout {
			if err := b.setAuthenticated(ctx); err != nil {
				return nil, err
			}
		}

		if b.isTooSlow(n) {
			return nil, errBodyTimeout
		}
	}
}

func (b *bodyReader) getNextBufferSize(size int64) int64 {
	ret := min(b.limit+1, max(minBodyBufferSize, 2*size))
	if b.req.ContentLength >= size {
		ret = min(ret, b.req.ContentLength+1)
	}

	return ret
}

func (b *bodyReader) grow(ctx context.Context, size int64) error {
	err := b.reservation.Grow(ctx, size)
	if !errors.Is(err, middlewares.ErrPreAuthBodyMemoryExhausted) {
		return err
	}

	if err := b.setAuthenticated(ctx); err != nil {
		return err
	}

	return b.reservation.Grow(ctx, size)
}

func (b *bodyReader) growBuffer(ctx context.Context, size int64) error {
	size = max(size, b.req.ContentLength+1)
	if size <= maxPreAuthBodySize+1 || b.reservation.IsPreAuth() {
		return b.grow(ctx, size)
	}

	return b.reservation.GrowUpload(ctx, size)
}

func (b *bodyReader) setAuthenticated(ctx context.Context) error {
	if !b.reservation.IsPreAuth() {
		return nil
	}

	if err := b.authenticate(ctx); err != nil {
		return err
	}

	b.reservation.SetAuthenticated()

	return nil
}

func (b *bodyReader) setReadDeadline() {
	now := time.Now()
	if now.Sub(b.deadlineSetAt) < time.Second {
		return
	}

	b.deadlineSetAt = now
	b.controller.SetReadDeadline(now.Add(bodyIdleTimeout))
}

func (b *bodyReader) isTooSlow(n int) bool {
	b.intervalSize += int64(n)

	now := time.Now()
	if now.Sub(b.intervalStartedAt) < slowBodyInterval {
		return false
	}

	isSlow := b.intervalSize < minSlowBodySize
	b.intervalStartedAt = now
	b.intervalSize = 0

	return isSlow && b.reservation.IsUnderPressure()
}

func hasPreAuthPlugin(cfg *corev1.Service_Spec_Config) bool {
	return slices.ContainsFunc(ucorev1.ToServiceConfig(cfg).GetHTTPPlugins(), func(plugin ucorev1.HTTPPlugin) bool {
		return !plugin.GetIsDisabled() &&
			plugin.GetPhase() == corev1.Service_Spec_Config_HTTP_Plugin_PRE_AUTH
	})
}

func writeBodyError(ctx context.Context, w http.ResponseWriter,
	serviceMetrics *metricutils.ServiceMetrics, err error) {
	switch {
	case errors.Is(err, errBodyTooLarge), errors.Is(err, middlewares.ErrBodyMemoryTooLarge):
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	case errors.Is(err, errBodyTimeout):
		w.WriteHeader(http.StatusRequestTimeout)
	case errors.Is(err, middlewares.ErrBodyMemoryExhausted):
		serviceMetrics.AddConnectionRejection(metrics.ConnectionRejectionReasonBodyBudget)
		zap.L().Warn("Could not read the request body", zap.Error(err))
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
	case ctx.Err() != nil, grpcerr.IsCanceled(err):
		w.WriteHeader(http.StatusBadRequest)
	case grpcerr.IsDeadlineExceeded(err), grpcerr.IsUnavailable(err):
		serviceMetrics.AddDecision(metrics.AccessStageRequest, nil, err)
		zap.L().Warn("Could not reach Octovigil to do Authenticate", zap.Error(err))
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		w.WriteHeader(http.StatusInternalServerError)
	}
}
