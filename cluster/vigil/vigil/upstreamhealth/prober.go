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

package upstreamhealth

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"slices"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/rscutils"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes/httpg/httputils"
	"github.com/octelium/octelium/cluster/vigil/vigil/mtls"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/pkg/errors"
)

const (
	maxBodySize = 4 * 1024
	userAgent   = "octelium-health-check"
)

func (c *Checker) probe(ctx context.Context, spec *targetSpec) error {
	ctx, cancel := context.WithTimeout(ctx, rscutils.GetHealthCheckTimeout(spec.healthCheck))
	defer cancel()

	upstream, err := loadbalancer.NewURLUpstream(spec.endpoint)
	if err != nil {
		return err
	}

	req, err := c.newRequest(ctx, spec, upstream)
	if err != nil {
		return err
	}

	rt, closeIdle, err := c.newTransport(ctx, spec, upstream, req.URL.Scheme == "https")
	if err != nil {
		return err
	}
	defer closeIdle()

	resp, err := rt.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodySize)); err != nil {
		return err
	}

	if !isExpectedStatusCode(spec.healthCheck, resp.StatusCode) {
		return errors.Errorf("Unexpected health check response status code: %d", resp.StatusCode)
	}

	return nil
}

func (c *Checker) newRequest(ctx context.Context,
	spec *targetSpec, upstream *loadbalancer.Upstream) (*http.Request, error) {
	httpC := spec.healthCheck.GetHttp()
	if httpC == nil {
		return nil, errors.Errorf("Unsupported health check type")
	}

	ref, err := url.ParseRequestURI(httpC.Path)
	if err != nil {
		return nil, err
	}

	u := &url.URL{
		Scheme:   httputils.GetUpstreamScheme(upstream.URL.Scheme, spec.cfg),
		Host:     upstream.URL.Host,
		Path:     ref.Path,
		RawPath:  ref.RawPath,
		RawQuery: ref.RawQuery,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}

	req.Host = c.getHost(spec, upstream)
	req.Header.Set("User-Agent", userAgent)

	svcCfg := ucorev1.ToServiceConfig(spec.cfg)

	if ucorev1.ToService(spec.svc).IsLLM() &&
		svcCfg.GetLLMUpstreamProtocol() == corev1.Service_Spec_Config_LLM_ANTHROPIC {
		req.Header.Set(httputils.AnthropicVersionHeader, httputils.AnthropicDefaultVersion)
	}

	if !httpC.IncludeAuth {
		return req, nil
	}

	authS := svcCfg.GetHTTPAuth()
	if err := httputils.SetUpstreamAuth(ctx, req, c.secretMan, authS); err != nil {
		return nil, err
	}

	if sigv4Cfg := authS.GetSigv4(); sigv4Cfg != nil {
		return httputils.SignSigV4(req, c.secretMan, sigv4Cfg, nil)
	}

	return req, nil
}

func (c *Checker) getHost(spec *targetSpec, upstream *loadbalancer.Upstream) string {
	hostCfg := ucorev1.ToServiceConfig(spec.cfg).GetHTTPHeader().GetHost()

	switch {
	case hostCfg.GetPreserve() && c.domain != "":
		return vutils.GetServicePublicFQDN(spec.svc, c.domain)
	case hostCfg.GetValue() != "":
		return hostCfg.GetValue()
	default:
		return upstream.URL.Host
	}
}

func (c *Checker) newTransport(ctx context.Context, spec *targetSpec,
	upstream *loadbalancer.Upstream, isTLS bool) (http.RoundTripper, func(), error) {
	tlsCfg, err := mtls.GetClientTLSCfg(ctx, spec.svc, spec.cfg, c.secretMan, upstream)
	if err != nil {
		return nil, nil, err
	}

	switch {
	case !ucorev1.ToService(spec.svc).IsUpstreamHTTP2ByConfig(spec.cfg):
		rt := httputils.NewUpstreamTransportHTTP1(tlsCfg)
		return rt, rt.CloseIdleConnections, nil
	case httputils.IsUpstreamH2(spec.svc, spec.cfg):
		rt := httputils.NewUpstreamTransportH2(tlsCfg, isTLS)
		return rt, rt.CloseIdleConnections, nil
	default:
		rt := httputils.NewUpstreamTransportHTTP2TLS(tlsCfg)
		return rt, rt.CloseIdleConnections, nil
	}
}

func isExpectedStatusCode(healthCheck *corev1.Service_Spec_Config_HTTP_HealthCheck, statusCode int) bool {
	if codes := healthCheck.GetHttp().GetExpectedStatusCodes(); len(codes) > 0 {
		return slices.Contains(codes, int32(statusCode))
	}

	return statusCode >= 200 && statusCode < 400
}

func getEndpointLogURL(endpoint *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint) string {
	u, err := url.Parse(endpoint.Url)
	if err != nil {
		return ""
	}

	ret := &url.URL{
		Scheme: u.Scheme,
		Host:   u.Host,
	}

	return ret.String()
}
