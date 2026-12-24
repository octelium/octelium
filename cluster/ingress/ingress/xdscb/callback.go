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

package xdscb

import (
	"context"
	"strings"
	"sync"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"go.uber.org/zap"
)

const (
	minRetryInterval     = time.Second
	maxRetryInterval     = 30 * time.Second
	versionCheckInterval = 500 * time.Millisecond

	maxErrorLen = 4096
)

type Callback struct {
	mu         sync.Mutex
	streams    map[int64]*stream
	getVersion func(node, typ string) string
	metrics    *metrics
}

type stream struct {
	ctx       context.Context
	typ       string
	responses map[string]*response
}

type response struct {
	nonce           string
	version         string
	rejectedVersion string
	retryInterval   time.Duration
}

func NewCallback(getVersion func(node, typ string) string) (*Callback, error) {
	metrics, err := newMetrics()
	if err != nil {
		return nil, err
	}

	return &Callback{
		streams:    make(map[int64]*stream),
		getVersion: getVersion,
		metrics:    metrics,
	}, nil
}

func (c *Callback) getStream(id int64) *stream {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.streams[id]
}

func (c *Callback) OnStreamOpen(ctx context.Context, id int64, typ string) error {
	c.mu.Lock()
	c.streams[id] = &stream{
		ctx:       ctx,
		typ:       typ,
		responses: make(map[string]*response),
	}
	c.mu.Unlock()

	c.metrics.addActiveStream(typ, 1)
	zap.L().Info("Envoy xDS stream opened", zap.Int64("id", id), zap.String("type", getTypeName(typ)))

	return nil
}

func (c *Callback) OnDeltaStreamOpen(ctx context.Context, id int64, typ string) error {
	return nil
}

func (c *Callback) OnStreamClosed(id int64, node *corev3.Node) {
	c.mu.Lock()
	s := c.streams[id]
	delete(c.streams, id)
	c.mu.Unlock()

	if s == nil {
		return
	}

	c.metrics.addActiveStream(s.typ, -1)
	zap.L().Info("Envoy xDS stream closed", zap.Int64("id", id), zap.String("type", getTypeName(s.typ)))
}

func (c *Callback) OnDeltaStreamClosed(id int64, node *corev3.Node) {}

func (c *Callback) OnStreamRequest(id int64, req *discovery.DiscoveryRequest) error {
	s := c.getStream(id)
	if s == nil {
		return nil
	}

	resp := s.responses[req.TypeUrl]
	if resp == nil || resp.nonce == "" || resp.nonce != req.ResponseNonce {
		return nil
	}
	resp.nonce = ""

	c.metrics.addResponse(req.TypeUrl, req.ErrorDetail != nil)

	if req.ErrorDetail == nil {
		resp.rejectedVersion = ""
		zap.L().Debug("Envoy accepted the xDS resources", zap.String("type", getTypeName(req.TypeUrl)),
			zap.Strings("resources", req.ResourceNames), zap.String("version", resp.version))
		return nil
	}

	if resp.rejectedVersion == resp.version {
		resp.retryInterval = min(2*resp.retryInterval, maxRetryInterval)
	} else {
		resp.rejectedVersion = resp.version
		resp.retryInterval = minRetryInterval
	}

	zap.L().Error("Envoy rejected the xDS resources", zap.String("type", getTypeName(req.TypeUrl)),
		zap.Strings("resources", req.ResourceNames), zap.String("version", resp.version),
		zap.String("err", getErrorMessage(req)), zap.Duration("retryAfter", resp.retryInterval))

	c.waitRetry(s.ctx, req, resp)

	return nil
}

func (c *Callback) waitRetry(ctx context.Context, req *discovery.DiscoveryRequest, resp *response) {
	timer := time.NewTimer(resp.retryInterval)
	defer timer.Stop()

	ticker := time.NewTicker(versionCheckInterval)
	defer ticker.Stop()

	for c.getVersion(req.Node.GetId(), req.TypeUrl) == resp.version {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case <-ticker.C:
		}
	}
}

func getErrorMessage(req *discovery.DiscoveryRequest) string {
	msg := req.ErrorDetail.GetMessage()
	if strings.Contains(msg, "PRIVATE KEY") {
		return "omitted since it includes a private key"
	}

	if len(msg) > maxErrorLen {
		return strings.ToValidUTF8(msg[:maxErrorLen], "")
	}

	return msg
}

func getTypeName(typ string) string {
	return typ[strings.LastIndex(typ, ".")+1:]
}

func (c *Callback) OnStreamDeltaRequest(id int64, req *discovery.DeltaDiscoveryRequest) error {
	return nil
}
func (c *Callback) OnFetchRequest(ctx context.Context, req *discovery.DiscoveryRequest) error {
	return nil
}
func (c *Callback) OnStreamResponse(ctx context.Context, id int64, req *discovery.DiscoveryRequest, res *discovery.DiscoveryResponse) {
	s := c.getStream(id)
	if s == nil {
		return
	}

	resp := s.responses[res.TypeUrl]
	if resp == nil {
		resp = &response{}
		s.responses[res.TypeUrl] = resp
	}

	resp.nonce = res.Nonce
	resp.version = res.VersionInfo
}
func (c *Callback) OnStreamDeltaResponse(id int64, req *discovery.DeltaDiscoveryRequest, res *discovery.DeltaDiscoveryResponse) {
}

func (c *Callback) OnFetchResponse(*discovery.DiscoveryRequest, *discovery.DiscoveryResponse) {}
