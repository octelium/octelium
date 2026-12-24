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
	"testing"
	"testing/synctest"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type tstVersions struct {
	sync.Mutex
	current string
}

func (v *tstVersions) set(version string) {
	v.Lock()
	defer v.Unlock()
	v.current = version
}

func (v *tstVersions) get(node, typ string) string {
	v.Lock()
	defer v.Unlock()
	if node != "octelium-ingress" || typ != resource.SecretType {
		return ""
	}
	return v.current
}

func newTstCallback(t *testing.T, version string) (*Callback, *tstVersions) {
	t.Helper()
	versions := &tstVersions{current: version}
	c, err := NewCallback(versions.get)
	require.Nil(t, err)
	return c, versions
}

func respond(ctx context.Context, c *Callback, id int64, version, nonce string) {
	c.OnStreamResponse(ctx, id, nil, &discovery.DiscoveryResponse{
		TypeUrl: resource.SecretType, VersionInfo: version, Nonce: nonce,
	})
}

func request(t *testing.T, c *Callback, id int64, nonce, errMsg string) time.Duration {
	t.Helper()
	req := &discovery.DiscoveryRequest{
		Node: &corev3.Node{Id: "octelium-ingress"}, TypeUrl: resource.SecretType,
		ResourceNames: []string{"crt-ns-default"}, ResponseNonce: nonce,
	}
	if errMsg != "" {
		req.ErrorDetail = status.New(codes.InvalidArgument, errMsg).Proto()
	}
	startedAt := time.Now()
	require.Nil(t, c.OnStreamRequest(id, req))
	return time.Since(startedAt)
}

func TestCallbackRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, versions := newTstCallback(t, "v1")
		require.Nil(t, c.OnStreamOpen(t.Context(), 1, resource.SecretType))
		assert.Zero(t, request(t, c, 1, "", ""))
		for _, want := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
			respond(t.Context(), c, 1, "v1", "1")
			assert.Equal(t, want*time.Second, request(t, c, 1, "1", "rejected"))
			assert.Zero(t, request(t, c, 1, "1", "rejected"))
		}

		versions.set("v2")
		respond(t.Context(), c, 1, "v2", "2")
		assert.Zero(t, request(t, c, 1, "1", "rejected"))
		assert.Equal(t, time.Second, request(t, c, 1, "2", "rejected"))
		respond(t.Context(), c, 1, "v2", "3")
		assert.Zero(t, request(t, c, 1, "3", ""))
		respond(t.Context(), c, 1, "v2", "4")
		assert.Equal(t, time.Second, request(t, c, 1, "4", "rejected"))
	})
}

func TestCallbackRetryInterrupted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, versions := newTstCallback(t, "v1")
		ctx, cancel := context.WithCancel(t.Context())
		require.Nil(t, c.OnStreamOpen(ctx, 1, resource.SecretType))
		for range 6 {
			respond(ctx, c, 1, "v1", "1")
			request(t, c, 1, "1", "rejected")
		}

		respond(ctx, c, 1, "v1", "2")
		time.AfterFunc(5250*time.Millisecond, func() { versions.set("v2") })
		assert.Equal(t, 5500*time.Millisecond, request(t, c, 1, "2", "rejected"))

		respond(ctx, c, 1, "v1", "3")
		assert.Zero(t, request(t, c, 1, "3", "rejected"))

		versions.set("v1")
		respond(ctx, c, 1, "v1", "4")
		time.AfterFunc(300*time.Millisecond, cancel)
		assert.Equal(t, 300*time.Millisecond, request(t, c, 1, "4", "rejected"))
	})
}

func TestCallbackStreams(t *testing.T) {
	prevProvider := otel.GetMeterProvider()
	t.Cleanup(func() { otel.SetMeterProvider(prevProvider) })
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	core, logs := observer.New(zap.DebugLevel)
	t.Cleanup(zap.ReplaceGlobals(zap.New(core)))

	synctest.Test(t, func(t *testing.T) {
		c, _ := newTstCallback(t, "v1")
		var wg sync.WaitGroup
		for id := range int64(10) {
			wg.Go(func() {
				assert.Nil(t, c.OnStreamOpen(t.Context(), id, resource.SecretType))
				respond(t.Context(), c, id, "v1", "1")
				errMsg := ""
				if id < 3 {
					errMsg = "rejected"
				}
				request(t, c, id, "1", errMsg)
				if id != 9 {
					c.OnStreamClosed(id, nil)
					c.OnStreamClosed(id, nil)
				}
				respond(t.Context(), c, id+100, "v1", "1")
				assert.Zero(t, request(t, c, id+100, "1", "rejected"))
			})
		}
		wg.Wait()
		assert.Len(t, c.streams, 1)
	})

	var rm metricdata.ResourceMetrics
	require.Nil(t, reader.Collect(t.Context(), &rm))
	responses := make(map[bool]int64)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				typ, _ := dp.Attributes.Value(attribute.Key("type"))
				assert.Equal(t, "Secret", typ.AsString())
				switch m.Name {
				case "xds.stream.active":
					assert.Equal(t, int64(1), dp.Value)
				case "xds.response.total":
					val, _ := dp.Attributes.Value(attribute.Key("error"))
					responses[val.AsBool()] = dp.Value
				default:
					t.Errorf("Unexpected metric: %s", m.Name)
				}
			}
		}
	}
	assert.Equal(t, map[bool]int64{false: 7, true: 3}, responses)

	assert.Equal(t, 10, logs.FilterMessage("Envoy xDS stream opened").Len())
	assert.Equal(t, 9, logs.FilterMessage("Envoy xDS stream closed").Len())
	rejected := logs.FilterMessage("Envoy rejected the xDS resources").All()
	require.Len(t, rejected, 3)
	fields := rejected[0].ContextMap()
	assert.Equal(t, zap.ErrorLevel, rejected[0].Level)
	assert.Equal(t, "Secret", fields["type"])
	assert.Equal(t, []any{"crt-ns-default"}, fields["resources"])
	assert.Equal(t, "v1", fields["version"])
	assert.Equal(t, "rejected", fields["err"])
}

func TestGetErrorMessage(t *testing.T) {
	for _, tc := range []struct{ msg, want string }{
		{"", ""},
		{"Failed to load certificate", "Failed to load certificate"},
		{"invalid: -----BEGIN PRIVATE KEY-----\nc2VjcmV0", "omitted since it includes a private key"},
		{strings.Repeat("a", 2*maxErrorLen) + "-----BEGIN EC PRIVATE KEY-----", "omitted since it includes a private key"},
		{strings.Repeat("a", 2*maxErrorLen), strings.Repeat("a", maxErrorLen)},
		{strings.Repeat("a", maxErrorLen-1) + "é", strings.Repeat("a", maxErrorLen-1)},
	} {
		assert.Equal(t, tc.want, getErrorMessage(&discovery.DiscoveryRequest{ErrorDetail: status.New(codes.InvalidArgument, tc.msg).Proto()}))
	}
}
