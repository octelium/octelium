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
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rratelimitv1"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/middlewares/llm"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type fakeOcteliumC struct {
	octeliumc.ClientInterface
	rateLimitC *fakeRateLimit
}

func (c *fakeOcteliumC) RateLimitC() rratelimitv1.MainServiceClient {
	return c.rateLimitC
}

type fakeRateLimit struct {
	rratelimitv1.MainServiceClient
	entries        map[string]int64
	reserveCount   int
	reconcileCount int
}

func (c *fakeRateLimit) ReserveSlidingWindow(ctx context.Context,
	req *rratelimitv1.ReserveSlidingWindowRequest,
	opts ...grpc.CallOption) (*rratelimitv1.ReserveSlidingWindowResponse, error) {
	c.reserveCount++
	c.entries[string(req.Id)] = req.Amount
	return &rratelimitv1.ReserveSlidingWindowResponse{
		IsAllowed: true,
		Total:     c.sum(),
	}, nil
}

func (c *fakeRateLimit) ReconcileSlidingWindow(ctx context.Context,
	req *rratelimitv1.ReconcileSlidingWindowRequest,
	opts ...grpc.CallOption) (*rratelimitv1.ReconcileSlidingWindowResponse, error) {
	c.reconcileCount++
	if req.Amount > 0 {
		c.entries[string(req.Id)] = req.Amount
	} else {
		delete(c.entries, string(req.Id))
	}
	return &rratelimitv1.ReconcileSlidingWindowResponse{
		Total: c.sum(),
	}, nil
}

func (c *fakeRateLimit) sum() int64 {
	var ret int64
	for _, amount := range c.entries {
		ret += amount
	}
	return ret
}

func TestServeHTTPTokenRateLimit(t *testing.T) {
	ctx := t.Context()
	const body = `{"model":"gpt-4o","max_tokens":100,"messages":[{"role":"user","content":"Hello"}]}`

	newCfg := func(name string, failover *corev1.Service_Spec_Config_HTTP_Failover) *corev1.Service_Spec_Config {
		return &corev1.Service_Spec_Config{
			Name: name,
			Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "https://" + name + ".example.com"},
			},
			Type: &corev1.Service_Spec_Config_Llm{
				Llm: &corev1.Service_Spec_Config_LLM{
					Failover: failover,
					Plugins: []*corev1.Service_Spec_Config_LLM_Plugin{
						{
							Name: "tpm",
							Condition: &corev1.Condition{
								Type: &corev1.Condition_MatchAny{MatchAny: true},
							},
							Type: &corev1.Service_Spec_Config_LLM_Plugin_TokenRateLimit_{
								TokenRateLimit: &corev1.Service_Spec_Config_LLM_Plugin_TokenRateLimit{
									Scope: corev1.Service_Spec_Config_LLM_Plugin_TokenRateLimit_TOTAL,
									Limit: 100000,
									Window: &metav1.Duration{
										Type: &metav1.Duration_Minutes{Minutes: 1},
									},
								},
							},
						},
					},
				},
			},
		}
	}

	svc := &corev1.Service{
		Metadata: &metav1.Metadata{Name: "llm.default", Uid: "d3d0d2a2-0000-0000-0000-000000000003"},
		Spec: &corev1.Service_Spec{
			Mode: corev1.Service_Spec_LLM,
			Config: newCfg("", &corev1.Service_Spec_Config_HTTP_Failover{
				Configs: []string{"backup"},
			}),
			DynamicConfig: &corev1.Service_Spec_DynamicConfig{
				Configs: []*corev1.Service_Spec_Config{newCfg("backup", nil)},
			},
		},
		Status: &corev1.Service_Status{
			NamespaceRef: &metav1.ObjectReference{Name: "default"},
		},
	}

	vCache, err := vcache.NewCache(ctx)
	require.Nil(t, err)
	vCache.SetService(svc)
	svc = vCache.GetServiceReadOnly()

	celEngine, err := celengine.New(ctx, &celengine.Opts{})
	require.Nil(t, err)

	for _, tc := range []struct {
		name        string
		first       *tstResult
		reconciled  int
		isFirstKept bool
	}{
		{
			name:       "status code",
			first:      respond(http.StatusTooManyRequests, "a"),
			reconciled: 2,
		},
		{
			name:       "not sent",
			first:      &tstResult{kind: middlewares.UpstreamOutcomeConnectionError, statusCode: 502},
			reconciled: 2,
		},
		{
			name:       "no upstream",
			first:      &tstResult{kind: middlewares.UpstreamOutcomeNoUpstream},
			reconciled: 2,
		},
		{
			name:        "sent",
			first:       &tstResult{kind: middlewares.UpstreamOutcomeTimeout, statusCode: 504, isSent: true},
			reconciled:  1,
			isFirstKept: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rateLimitC := &fakeRateLimit{entries: make(map[string]int64)}
			var reserved []int64

			h := &tstTerminal{
				results: map[string][]*tstResult{
					"default": {tc.first},
					"backup":  {respond(http.StatusOK, "b")},
				},
				onServe: func(reqCtx *middlewares.RequestContext) {
					reserved = append(reserved, rateLimitC.sum())
				},
			}

			terminal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(w, r)
				reqCtx := middlewares.GetCtxRequestContext(r.Context())
				if reqCtx.UpstreamAttempt.ConfigName == "backup" {
					reqCtx.LLMResponse = &middlewares.LLMResponseInfo{
						UsageSource: middlewares.LLMUsageSourceProvider,
						Usage: httputils.LLMUsage{
							InputTokens:  10,
							OutputTokens: 5,
							TotalTokens:  15,
						},
					}
				}
			})

			trl, err := llm.NewTokenRateLimit(ctx, terminal, celEngine,
				&fakeOcteliumC{rateLimitC: rateLimitC}, svc.Metadata.Uid)
			require.Nil(t, err)

			mdlwr, err := New(ctx, trl, vCache, loadbalancer.NewLbManager(nil, vCache, nil), nil)
			require.Nil(t, err)

			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			llmReq := httputils.ParseLLMRequest(req, corev1.Service_Spec_Config_LLM_OPENAI, []byte(body))
			httpC := &corev1.RequestContext_Request_HTTP{
				Method: http.MethodPost,
				Path:   "/v1/chat/completions",
				Body:   []byte(body),
				Size:   int64(len(body)),
			}
			downstreamReq := &coctovigilv1.DownstreamRequest{
				Request: &corev1.RequestContext_Request{
					Type: &corev1.RequestContext_Request_Llm{
						Llm: middlewares.GetLLMRequestContext(llmReq, httpC),
					},
				},
			}
			reqCtx := &middlewares.RequestContext{
				CreatedAt:         time.Now(),
				Service:           svc,
				ServiceConfig:     svc.Spec.Config,
				AuthResponse:      &coctovigilv1.AuthenticateAndAuthorizeResponse{},
				Body:              []byte(body),
				LLM:               llmReq,
				DownstreamRequest: downstreamReq,
				DownstreamInfo:    &corev1.RequestContext{Request: downstreamReq.Request},
			}
			reqCtx.SetBodyDigest()
			reqCtx.SetReqCtxMap()

			rec := httptest.NewRecorder()
			mdlwr.ServeHTTP(rec, req.WithContext(context.WithValue(ctx, middlewares.CtxRequestContext, reqCtx)))
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Len(t, h.attempts, 2)
			assert.Equal(t, 2, rateLimitC.reserveCount)

			require.Len(t, reserved, 2)
			amount := reserved[0]
			assert.Greater(t, amount, int64(0))

			if tc.isFirstKept {
				assert.Equal(t, 2*amount, reserved[1])
			} else {
				assert.Equal(t, amount, reserved[1])
			}

			reqCtx.RunOnResponse()
			assert.Equal(t, tc.reconciled, rateLimitC.reconcileCount)

			if tc.isFirstKept {
				assert.Equal(t, amount+15, rateLimitC.sum())
			} else {
				assert.Equal(t, int64(15), rateLimitC.sum())
			}
		})
	}
}
