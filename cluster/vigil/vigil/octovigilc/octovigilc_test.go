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

package octovigilc

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/ldflags"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

type tstInternalC struct {
	coctovigilv1.InternalServiceClient
	sentBody []byte
}

type tstInternalErrC struct {
	coctovigilv1.InternalServiceClient
	authenticate func(context.Context, *coctovigilv1.AuthenticateAndAuthorizeRequest) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error)
	authorize    func(context.Context, *coctovigilv1.AuthorizeRequest) (*coctovigilv1.AuthorizeResponse, error)
}

func (c *tstInternalErrC) AuthenticateAndAuthorize(ctx context.Context,
	in *coctovigilv1.AuthenticateAndAuthorizeRequest,
	opts ...grpc.CallOption) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
	return c.authenticate(ctx, in)
}

func (c *tstInternalErrC) Authorize(ctx context.Context,
	in *coctovigilv1.AuthorizeRequest,
	opts ...grpc.CallOption) (*coctovigilv1.AuthorizeResponse, error) {
	return c.authorize(ctx, in)
}

func TestNewClientMissingOptions(t *testing.T) {
	for _, opts := range []*Opts{nil, {}} {
		c, err := NewClient(t.Context(), opts)
		assert.NotNil(t, err)
		assert.Nil(t, c)
	}
}

type tstClusterConfigC struct {
	octeliumc.ClientInterface
	cc  *corev1.ClusterConfig
	err error
}

func (c *tstClusterConfigC) CoreV1Utils() octeliumc.CoreV1Utils {
	return c
}

func (c *tstClusterConfigC) GetClusterConfig(ctx context.Context) (*corev1.ClusterConfig, error) {
	return c.cc, c.err
}

func TestNewClientRemote(t *testing.T) {
	testMode := ldflags.TestMode
	ldflags.TestMode = "false"
	t.Cleanup(func() {
		ldflags.TestMode = testMode
	})

	vCache, err := vcache.NewCache(t.Context())
	require.Nil(t, err)
	vCache.SetService(&corev1.Service{Metadata: &metav1.Metadata{Uid: "service"}})

	c, err := NewClient(t.Context(), &Opts{VCache: vCache})
	assert.NotNil(t, err)
	assert.Nil(t, c)

	for _, tc := range []struct {
		name    string
		octC    *tstClusterConfigC
		isErr   bool
		clients []string
	}{
		{"DualStack", &tstClusterConfigC{cc: newTestClusterConfig("10.0.0.0/16", "fd00::/64")}, false, []string{"10.0.0.1", "fd00::1"}},
		{"V4", &tstClusterConfigC{cc: newTestClusterConfig("10.0.0.0/16", "")}, false, []string{"10.0.0.1"}},
		{"NoNetwork", &tstClusterConfigC{cc: &corev1.ClusterConfig{}}, false, nil},
		{"Error", &tstClusterConfigC{err: status.Error(codes.Unavailable, "unavailable")}, true, nil},
		{"InvalidNetwork", &tstClusterConfigC{cc: newTestClusterConfig("invalid", "")}, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewClient(t.Context(), &Opts{OcteliumC: tc.octC, VCache: vCache})
			if tc.isErr {
				assert.NotNil(t, err)
				assert.Nil(t, c)
				return
			}
			require.Nil(t, err)
			assert.False(t, c.isEmbedded)
			assert.NotNil(t, c.remoteC)
			assert.Equal(t, "service", c.svcUID)
			for _, address := range []string{"10.0.0.1", "fd00::1", "192.0.2.1"} {
				assert.Equal(t, slices.Contains(tc.clients, address), c.isAddressFromClient(address), address)
			}
		})
	}
}

func TestRemotePreservesParentDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	want, ok := ctx.Deadline()
	require.True(t, ok)
	internal := &tstInternalErrC{
		authenticate: func(ctx context.Context, req *coctovigilv1.AuthenticateAndAuthorizeRequest) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
			got, ok := ctx.Deadline()
			assert.True(t, ok)
			assert.Equal(t, want, got)
			assert.Nil(t, req.Request.Request)
			return &coctovigilv1.AuthenticateAndAuthorizeResponse{IsAuthorized: true}, nil
		},
		authorize: func(ctx context.Context, req *coctovigilv1.AuthorizeRequest) (*coctovigilv1.AuthorizeResponse, error) {
			got, ok := ctx.Deadline()
			assert.True(t, ok)
			assert.Equal(t, want, got)
			return &coctovigilv1.AuthorizeResponse{IsAuthorized: true}, nil
		},
	}
	c := &Client{svcUID: "service", vCache: newTestVCache(corev1.Service_Spec_HTTP), remoteC: &tstRemoteC{internalC: internal}}
	resp, err := c.AuthenticateAndAuthorize(ctx, &AuthenticateAndAuthorizeRequest{Request: &coctovigilv1.DownstreamRequest{}})
	require.Nil(t, err)
	assert.True(t, resp.IsAuthorized)
	result, err := c.Authorize(ctx, &coctovigilv1.AuthorizeRequest{SessionUID: "session"})
	require.Nil(t, err)
	assert.True(t, result.IsAuthorized)
	assert.Nil(t, c.GetCache())
}

func TestRemoteUnparsedBodyIsPreserved(t *testing.T) {
	body := []byte("non-json payload")
	h := &corev1.RequestContext_Request_HTTP{Body: body}
	internal := &tstInternalErrC{authenticate: func(ctx context.Context, req *coctovigilv1.AuthenticateAndAuthorizeRequest) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
		assert.Equal(t, body, req.Request.Request.GetHttp().Body)
		return &coctovigilv1.AuthenticateAndAuthorizeResponse{RequestContext: &corev1.RequestContext{
			Request: pbutils.Clone(req.Request.Request).(*corev1.RequestContext_Request),
		}}, nil
	}}
	c := &Client{svcUID: "service", vCache: newTestVCache(corev1.Service_Spec_HTTP), remoteC: &tstRemoteC{internalC: internal}}
	resp, err := c.AuthenticateAndAuthorize(t.Context(), &AuthenticateAndAuthorizeRequest{Request: &coctovigilv1.DownstreamRequest{
		Request: &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{Http: h}},
	}})
	require.Nil(t, err)
	assert.Equal(t, body, h.Body)
	assert.Equal(t, body, resp.RequestContext.Request.GetHttp().Body)
}

func TestRemoteBodyRestoredOnError(t *testing.T) {
	for _, tc := range []struct {
		name string
		wrap func(*corev1.RequestContext_Request_HTTP) *corev1.RequestContext_Request
	}{
		{"HTTP", func(h *corev1.RequestContext_Request_HTTP) *corev1.RequestContext_Request {
			return &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{Http: h}}
		}},
		{"Kubernetes", func(h *corev1.RequestContext_Request_HTTP) *corev1.RequestContext_Request {
			return &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Kubernetes_{
				Kubernetes: &corev1.RequestContext_Request_Kubernetes{Http: h},
			}}
		}},
		{"gRPC", func(h *corev1.RequestContext_Request_HTTP) *corev1.RequestContext_Request {
			return &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Grpc{Grpc: &corev1.RequestContext_Request_GRPC{Http: h}}}
		}},
		{"MCP", func(h *corev1.RequestContext_Request_HTTP) *corev1.RequestContext_Request {
			return &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Mcp{Mcp: &corev1.RequestContext_Request_MCP{Http: h}}}
		}},
		{"LLM", func(h *corev1.RequestContext_Request_HTTP) *corev1.RequestContext_Request {
			return &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Llm{Llm: &corev1.RequestContext_Request_LLM{Http: h}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, code := range []codes.Code{codes.Canceled, codes.DeadlineExceeded, codes.Unavailable, codes.Internal, codes.PermissionDenied} {
				body := []byte(`{"key":"value"}`)
				h := &corev1.RequestContext_Request_HTTP{Body: body, BodyMap: pbutils.MapToStructMust(map[string]any{"key": "value"})}
				internal := &tstInternalErrC{authenticate: func(ctx context.Context, in *coctovigilv1.AuthenticateAndAuthorizeRequest) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
					assert.Equal(t, "service", in.ServiceUID)
					assert.Empty(t, ucorev1.GetRequestHTTP(in.Request.Request).Body)
					deadline, ok := ctx.Deadline()
					assert.True(t, ok)
					assert.LessOrEqual(t, time.Until(deadline), requestTimeout)
					return nil, status.Error(code, "unavailable decision")
				}}
				c := &Client{svcUID: "service", vCache: newTestVCache(corev1.Service_Spec_HTTP), remoteC: &tstRemoteC{internalC: internal}}
				resp, err := c.AuthenticateAndAuthorize(t.Context(), &AuthenticateAndAuthorizeRequest{
					Request: &coctovigilv1.DownstreamRequest{Request: tc.wrap(h)},
				})
				assert.Equal(t, code, status.Code(err))
				assert.Nil(t, resp)
				assert.Equal(t, body, h.Body)
				require.NotNil(t, h.BodyMap)
				assert.Equal(t, "value", h.BodyMap.Fields["key"].GetStringValue())
			}
		})
	}
}

func TestRemoteAuthorizeServiceBinding(t *testing.T) {
	request := &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Postgres_{
		Postgres: &corev1.RequestContext_Request_Postgres{},
	}}
	internal := &tstInternalErrC{authorize: func(ctx context.Context, in *coctovigilv1.AuthorizeRequest) (*coctovigilv1.AuthorizeResponse, error) {
		assert.Equal(t, "service", in.ServiceUID)
		assert.Equal(t, "session", in.SessionUID)
		assert.Equal(t, request, in.Request)
		return &coctovigilv1.AuthorizeResponse{IsAuthorized: false}, nil
	}}
	c := &Client{svcUID: "service", vCache: newTestVCache(corev1.Service_Spec_HTTP), remoteC: &tstRemoteC{internalC: internal}}
	resp, err := c.Authorize(t.Context(), &coctovigilv1.AuthorizeRequest{
		ServiceUID: "other-service", SessionUID: "session", Request: request,
	})
	require.Nil(t, err)
	assert.False(t, resp.IsAuthorized)
}

func TestConcurrentRemoteRequests(t *testing.T) {
	internal := &tstInternalErrC{authenticate: func(ctx context.Context, in *coctovigilv1.AuthenticateAndAuthorizeRequest) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
		h := ucorev1.GetRequestHTTP(in.Request.Request)
		assert.Empty(t, h.Body)
		return &coctovigilv1.AuthenticateAndAuthorizeResponse{RequestContext: &corev1.RequestContext{
			Request: pbutils.Clone(in.Request.Request).(*corev1.RequestContext_Request),
		}}, nil
	}}
	c := &Client{svcUID: "service", vCache: newTestVCache(corev1.Service_Spec_HTTP), remoteC: &tstRemoteC{internalC: internal}}
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			body := []byte{byte(i)}
			h := &corev1.RequestContext_Request_HTTP{Body: body, BodyMap: &structpb.Struct{}}
			resp, err := c.AuthenticateAndAuthorize(t.Context(), &AuthenticateAndAuthorizeRequest{
				Request: &coctovigilv1.DownstreamRequest{Request: &corev1.RequestContext_Request{
					Type: &corev1.RequestContext_Request_Http{Http: h},
				}},
			})
			if !assert.Nil(t, err) {
				return
			}
			assert.Equal(t, body, h.Body)
			assert.Equal(t, body, resp.RequestContext.Request.GetHttp().Body)
		})
	}
	wg.Wait()
}

func (c *tstInternalC) AuthenticateAndAuthorize(ctx context.Context,
	in *coctovigilv1.AuthenticateAndAuthorizeRequest,
	opts ...grpc.CallOption) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {

	c.sentBody = ucorev1.GetRequestHTTP(in.Request.GetRequest()).GetBody()

	return &coctovigilv1.AuthenticateAndAuthorizeResponse{
		IsAuthorized: true,
		RequestContext: &corev1.RequestContext{
			Request: pbutils.Clone(in.Request.GetRequest()).(*corev1.RequestContext_Request),
		},
	}, nil
}

type tstRemoteC struct {
	internalC coctovigilv1.InternalServiceClient
}

func (c *tstRemoteC) InternalC() coctovigilv1.InternalServiceClient {
	return c.internalC
}

func newTestVCache(mode corev1.Service_Spec_Mode) *vcache.Cache {
	ret := &vcache.Cache{}
	ret.SetService(&corev1.Service{
		Metadata: &metav1.Metadata{Uid: "service", Name: "svc.ns"},
		Spec:     &corev1.Service_Spec{Mode: mode},
		Status:   &corev1.Service_Status{NamespaceRef: &metav1.ObjectReference{Name: "ns"}},
	})

	return ret
}

func TestRemoteMetrics(t *testing.T) {
	r := metricstest.New(t)

	invoke := func(ctx context.Context, method string) error {
		return metrics.UnaryClientInterceptor()(ctx, method, nil, nil, nil,
			func(ctx context.Context, method string, req, reply any,
				cc *grpc.ClientConn, opts ...grpc.CallOption) error {
				return nil
			})
	}
	internal := &tstInternalErrC{
		authenticate: func(ctx context.Context, req *coctovigilv1.AuthenticateAndAuthorizeRequest) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
			return &coctovigilv1.AuthenticateAndAuthorizeResponse{},
				invoke(ctx, coctovigilv1.InternalService_AuthenticateAndAuthorize_FullMethodName)
		},
		authorize: func(ctx context.Context, req *coctovigilv1.AuthorizeRequest) (*coctovigilv1.AuthorizeResponse, error) {
			return &coctovigilv1.AuthorizeResponse{},
				invoke(ctx, coctovigilv1.InternalService_Authorize_FullMethodName)
		},
	}
	c := &Client{svcUID: "service", remoteC: &tstRemoteC{internalC: internal}}

	for _, mode := range []corev1.Service_Spec_Mode{corev1.Service_Spec_TCP, corev1.Service_Spec_POSTGRES} {
		c.vCache = newTestVCache(mode)
		_, err := c.AuthenticateAndAuthorize(t.Context(), &AuthenticateAndAuthorizeRequest{Request: &coctovigilv1.DownstreamRequest{}})
		require.Nil(t, err)
		_, err = c.Authorize(t.Context(), &coctovigilv1.AuthorizeRequest{SessionUID: "session"})
		require.Nil(t, err)

		points := r.ListPoints(metrics.RPCClientCallDuration.Definition,
			metrics.AttrServiceName.String("svc.ns"),
			metrics.AttrNamespaceName.String("ns"),
			metrics.AttrServiceMode.String(mode.String()))
		require.Len(t, points, 2)
		for _, point := range points {
			assert.Equal(t, uint64(1), point.Count)
		}
	}
}

func TestRequestBodyIsNotSentToOctovigil(t *testing.T) {

	ctx := context.Background()

	body := []byte(`{"model": "gpt"}`)

	newReq := func(bodyMap *structpb.Struct) *AuthenticateAndAuthorizeRequest {
		return &AuthenticateAndAuthorizeRequest{
			Request: &coctovigilv1.DownstreamRequest{
				Request: &corev1.RequestContext_Request{
					Type: &corev1.RequestContext_Request_Http{
						Http: &corev1.RequestContext_Request_HTTP{
							Body:    body,
							BodyMap: bodyMap,
						},
					},
				},
			},
		}
	}

	{
		internalC := &tstInternalC{}
		c := &Client{vCache: newTestVCache(corev1.Service_Spec_HTTP), remoteC: &tstRemoteC{internalC: internalC}}

		req := newReq(pbutils.MapToStructMust(map[string]any{"model": "gpt"}))

		resp, err := c.AuthenticateAndAuthorize(ctx, req)
		assert.Nil(t, err)

		assert.Nil(t, internalC.sentBody)
		assert.Equal(t, body,
			ucorev1.GetRequestHTTP(req.Request.GetRequest()).GetBody())
		assert.Equal(t, body,
			ucorev1.GetRequestHTTP(resp.GetRequestContext().GetRequest()).GetBody())
		assert.NotNil(t,
			ucorev1.GetRequestHTTP(resp.GetRequestContext().GetRequest()).GetBodyMap())
	}

	{
		internalC := &tstInternalC{}
		c := &Client{vCache: newTestVCache(corev1.Service_Spec_HTTP), remoteC: &tstRemoteC{internalC: internalC}}

		req := newReq(nil)

		resp, err := c.AuthenticateAndAuthorize(ctx, req)
		assert.Nil(t, err)

		assert.Equal(t, body, internalC.sentBody)
		assert.Equal(t, body,
			ucorev1.GetRequestHTTP(req.Request.GetRequest()).GetBody())
		assert.Equal(t, body,
			ucorev1.GetRequestHTTP(resp.GetRequestContext().GetRequest()).GetBody())
	}
}

func TestRemoteOmittedRequestContext(t *testing.T) {
	newRequest := func(typ string) *corev1.RequestContext_Request {
		switch typ {
		case "Nil":
			return nil
		case "BodyMap":
			return &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{Http: &corev1.RequestContext_Request_HTTP{
				Path: "/private", Headers: map[string]string{"x-tenant": "tenant"},
				Body: []byte(`{"key":"value"}`), BodyMap: pbutils.MapToStructMust(map[string]any{"key": "value"}),
			}}}
		case "Body":
			return &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{Http: &corev1.RequestContext_Request_HTTP{
				Path: "/private", Body: []byte("raw"),
			}}}
		default:
			return &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Postgres_{
				Postgres: &corev1.RequestContext_Request_Postgres{},
			}}
		}
	}
	newService := func(resourceVersion string) *corev1.Service {
		return &corev1.Service{
			Metadata: &metav1.Metadata{Uid: "service", Name: "service.default", ResourceVersion: resourceVersion},
			Spec: &corev1.Service_Spec{Config: &corev1.Service_Spec_Config{Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "http://" + resourceVersion},
			}}},
		}
	}
	user := &corev1.User{Metadata: &metav1.Metadata{Uid: "user", Name: "user"}}

	for _, typ := range []string{"Nil", "BodyMap", "Body", "Postgres"} {
		for _, resourceVersion := range []string{"None", "", "rv"} {
			for _, octovigil := range []string{"Legacy", "Current", "Stale"} {
				for _, isAuthenticated := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s/%s/%t", typ, resourceVersion, octovigil, isAuthenticated), func(t *testing.T) {
						var svc *corev1.Service
						if resourceVersion != "None" {
							svc = newService(resourceVersion)
						}
						octovigilSvc := newService("rv")
						if octovigil == "Stale" {
							octovigilSvc = newService("stale")
						}

						request := newRequest(typ)
						origRequest := pbutils.Clone(&coctovigilv1.DownstreamRequest{Request: request}).(*coctovigilv1.DownstreamRequest).Request
						origService := pbutils.Clone(&corev1.RequestContext{Service: svc}).(*corev1.RequestContext).Service

						var sent *coctovigilv1.AuthenticateAndAuthorizeRequest
						internal := &tstInternalErrC{authenticate: func(ctx context.Context, in *coctovigilv1.AuthenticateAndAuthorizeRequest) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
							sent = pbutils.Clone(in).(*coctovigilv1.AuthenticateAndAuthorizeRequest)
							ret := &coctovigilv1.AuthenticateAndAuthorizeResponse{}
							if !isAuthenticated {
								return ret, nil
							}
							ret.IsAuthenticated = true
							ret.IsAuthorized = true
							ret.ServiceConfigName = "named"
							ret.RequestContext = &corev1.RequestContext{
								Request: sent.Request.GetRequest(),
								Service: octovigilSvc,
								User:    user,
							}
							if octovigil != "Legacy" {
								if sent.OmitRequest {
									ret.RequestContext.Request = nil
								}
								if sent.ServiceResourceVersion != "" &&
									sent.ServiceResourceVersion == octovigilSvc.Metadata.ResourceVersion {
									ret.RequestContext.Service = nil
								}
							}
							return pbutils.Clone(ret).(*coctovigilv1.AuthenticateAndAuthorizeResponse), nil
						}}
						c := &Client{svcUID: "service", vCache: newTestVCache(corev1.Service_Spec_HTTP), remoteC: &tstRemoteC{internalC: internal}}
						resp, err := c.AuthenticateAndAuthorize(t.Context(), &AuthenticateAndAuthorizeRequest{
							Request: &coctovigilv1.DownstreamRequest{Request: request},
							Service: svc,
						})
						require.Nil(t, err)
						require.NotNil(t, sent)

						assert.True(t, sent.OmitRequest)
						assert.Equal(t, svc.GetMetadata().GetResourceVersion(), sent.ServiceResourceVersion)
						assert.Equal(t, "service", sent.ServiceUID)
						if typ == "BodyMap" {
							assert.Empty(t, sent.Request.Request.GetHttp().Body)
						} else {
							assert.True(t, pbutils.IsEqual(origRequest, sent.Request.GetRequest()))
						}
						assert.True(t, pbutils.IsEqual(origRequest, request))
						assert.True(t, pbutils.IsEqual(origService, svc))

						want := &coctovigilv1.AuthenticateAndAuthorizeResponse{}
						if isAuthenticated {
							want.IsAuthenticated = true
							want.IsAuthorized = true
							want.ServiceConfigName = "named"
							want.RequestContext = &corev1.RequestContext{
								Request: origRequest,
								Service: octovigilSvc,
								User:    user,
							}
						}
						assert.True(t, pbutils.IsEqual(want, resp))

						if !isAuthenticated {
							assert.Nil(t, resp.RequestContext)
							return
						}

						switch {
						case request == nil:
							assert.Nil(t, resp.RequestContext.Request)
						case octovigil == "Legacy":
							assert.NotSame(t, request, resp.RequestContext.Request)
						default:
							assert.Same(t, request, resp.RequestContext.Request)
						}
						if octovigil == "Current" && resourceVersion == "rv" {
							assert.Same(t, svc, resp.RequestContext.Service)
						} else {
							assert.NotSame(t, svc, resp.RequestContext.Service)
						}
					})
				}
			}
		}
	}
}

func TestRemoteAuthenticate(t *testing.T) {
	svc := &corev1.Service{Metadata: &metav1.Metadata{Uid: "service", ResourceVersion: "rv"}, Spec: &corev1.Service_Spec{}}
	request := &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{Http: &corev1.RequestContext_Request_HTTP{
		Path: "/private", IsBodyOmitted: true,
	}}}
	reqCtx := &corev1.RequestContext{User: &corev1.User{Metadata: &metav1.Metadata{Uid: "user"}}}

	for _, tc := range []struct {
		name            string
		resp            *coctovigilv1.AuthenticateAndAuthorizeResponse
		err             error
		isAuthenticated bool
	}{
		{name: "Authenticated", isAuthenticated: true,
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{IsAuthenticated: true, RequestContext: reqCtx}},
		{name: "Unauthenticated", resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{}},
		{name: "LegacyAuthorized", isAuthenticated: true,
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{IsAuthenticated: true, IsAuthorized: true, RequestContext: reqCtx}},
		{name: "LegacyDenied", isAuthenticated: true,
			resp: &coctovigilv1.AuthenticateAndAuthorizeResponse{IsAuthenticated: true, RequestContext: reqCtx,
				AuthorizationDecisionReason: &corev1.AccessLog_Entry_Common_Reason{}}},
		{name: "Unavailable", err: status.Error(codes.Unavailable, "unavailable")},
		{name: "Internal", err: status.Error(codes.Internal, "internal")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent []*coctovigilv1.AuthenticateAndAuthorizeRequest
			internal := &tstInternalErrC{authenticate: func(ctx context.Context, in *coctovigilv1.AuthenticateAndAuthorizeRequest) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
				sent = append(sent, pbutils.Clone(in).(*coctovigilv1.AuthenticateAndAuthorizeRequest))
				if tc.err != nil {
					return nil, tc.err
				}
				return pbutils.Clone(tc.resp).(*coctovigilv1.AuthenticateAndAuthorizeResponse), nil
			}}
			c := &Client{svcUID: "service", vCache: newTestVCache(corev1.Service_Spec_HTTP), remoteC: &tstRemoteC{internalC: internal}}
			req := &AuthenticateAndAuthorizeRequest{
				Request: &coctovigilv1.DownstreamRequest{Request: request},
				Service: svc,
			}

			isAuthenticated, err := c.Authenticate(t.Context(), req)
			assert.Equal(t, tc.err, err)
			assert.Equal(t, tc.isAuthenticated, isAuthenticated)

			_, err = c.AuthenticateAndAuthorize(t.Context(), req)
			assert.Equal(t, tc.err, err)

			require.Len(t, sent, 2)
			assert.True(t, sent[0].AuthenticateOnly)
			assert.False(t, sent[1].AuthenticateOnly)
			for _, itm := range sent {
				assert.True(t, itm.OmitRequest)
				assert.True(t, itm.OmitUnchangedIdentity)
				assert.Equal(t, "service", itm.ServiceUID)
				assert.Equal(t, "rv", itm.ServiceResourceVersion)
				assert.True(t, pbutils.IsEqual(request, itm.Request.Request))
			}
		})
	}
}

func TestEmbeddedRequestContext(t *testing.T) {
	ctx := t.Context()

	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  tst.C.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(tst.C.OcteliumC)

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Service_Spec{
			IsPublic: true,
			Port:     uint32(tests.GetPort()),
			Mode:     corev1.Service_Spec_HTTP,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: "https://example.com",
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
										Type: &corev1.Condition_MatchAny{
											MatchAny: true,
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
	require.Nil(t, err)
	require.NotEmpty(t, svc.Metadata.ResourceVersion)

	vCache, err := vcache.NewCache(ctx)
	require.Nil(t, err)
	vCache.SetService(svc)

	c, err := NewClient(ctx, &Opts{
		OcteliumC: tst.C.OcteliumC,
		VCache:    vCache,
	})
	require.Nil(t, err)

	usr, err := tstuser.NewUserWorkloadClientless(tst.C.OcteliumC, adminSrv, usrSrv, nil)
	require.Nil(t, err)
	require.Nil(t, c.GetCache().SetSession(usr.Session))

	stale := vCache.GetService()
	stale.Metadata.ResourceVersion = vutils.UUIDv7()
	empty := vCache.GetService()
	empty.Metadata.ResourceVersion = ""

	for _, tc := range []struct {
		name   string
		svc    *corev1.Service
		isSame bool
	}{
		{"None", nil, false},
		{"Current", vCache.GetService(), true},
		{"Stale", stale, false},
		{"Empty", empty, false},
	} {
		for _, isAuthenticated := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", tc.name, isAuthenticated), func(t *testing.T) {
				headers := map[string]string{}
				if isAuthenticated {
					headers["x-octelium-auth"] = usr.GetAccessToken().AccessToken
				}
				request := &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{
					Http: &corev1.RequestContext_Request_HTTP{Path: "/", Method: "GET", Headers: headers},
				}}
				resp, err := c.AuthenticateAndAuthorize(ctx, &AuthenticateAndAuthorizeRequest{
					Request: &coctovigilv1.DownstreamRequest{
						Source:  &coctovigilv1.DownstreamRequest_Source{Address: "192.0.2.1", Port: 12345},
						Request: request,
					},
					Service: tc.svc,
				})
				require.Nil(t, err)

				if !isAuthenticated {
					assert.False(t, resp.IsAuthenticated)
					assert.Nil(t, resp.RequestContext)
					return
				}

				assert.True(t, resp.IsAuthenticated)
				assert.True(t, resp.IsAuthorized)
				require.NotNil(t, resp.RequestContext)
				assert.Same(t, request, resp.RequestContext.Request)
				assert.Equal(t, usr.Session.Metadata.Uid, resp.RequestContext.Session.Metadata.Uid)
				if tc.isSame {
					assert.Same(t, tc.svc, resp.RequestContext.Service)
				} else {
					assert.NotSame(t, tc.svc, resp.RequestContext.Service)
					assert.True(t, pbutils.IsEqual(vCache.GetService(), resp.RequestContext.Service))
				}
			})
		}
	}

	vCache.SetService(empty)
	request := &corev1.RequestContext_Request{Type: &corev1.RequestContext_Request_Http{
		Http: &corev1.RequestContext_Request_HTTP{Path: "/", Method: "GET", Headers: map[string]string{
			"x-octelium-auth": usr.GetAccessToken().AccessToken,
		}},
	}}
	resp, err := c.AuthenticateAndAuthorize(ctx, &AuthenticateAndAuthorizeRequest{
		Request: &coctovigilv1.DownstreamRequest{
			Source:  &coctovigilv1.DownstreamRequest_Source{Address: "192.0.2.1", Port: 12345},
			Request: request,
		},
		Service: empty,
	})
	require.Nil(t, err)
	assert.True(t, resp.IsAuthorized)
	require.NotNil(t, resp.RequestContext)
	assert.NotSame(t, empty, resp.RequestContext.Service)
	assert.True(t, pbutils.IsEqual(empty, resp.RequestContext.Service))
}
