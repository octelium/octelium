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
	"net/netip"
	"time"

	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/grpcutils"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/octovigilc"
	"github.com/octelium/octelium/cluster/octovigil/octovigil"
	"github.com/octelium/octelium/cluster/octovigil/octovigil/acache"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/utils/ldflags"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

const requestTimeout = 5 * time.Second

type Client struct {
	embeddedSrv *octovigil.Server
	isEmbedded  bool
	vCache      *vcache.Cache
	svcUID      string

	remoteC    octovigilc.ClientInterface
	identities identityCache
	v4Prefix   *netip.Prefix
	v6Prefix   *netip.Prefix
}

type Opts struct {
	OcteliumC octeliumc.ClientInterface
	VCache    *vcache.Cache
}

func NewClient(ctx context.Context, opts *Opts) (*Client, error) {

	if opts == nil {
		return nil, errors.Errorf("Nil opts")
	}

	if opts.VCache == nil {
		return nil, errors.Errorf("Nil vCache")
	}

	if ldflags.IsTest() {
		if opts.OcteliumC == nil {
			return nil, errors.Errorf("Nil octeliumC")
		}

		zap.L().Debug("Creating an internal Octovigil client")
		srv, err := octovigil.New(ctx, opts.OcteliumC)
		if err != nil {
			return nil, err
		}
		return &Client{
			isEmbedded:  true,
			embeddedSrv: srv,
			vCache:      opts.VCache,
			svcUID:      opts.VCache.GetService().Metadata.Uid,
		}, nil
	}

	zap.L().Debug("Creating a new Octovigil client to a remote server")

	if opts.OcteliumC == nil {
		return nil, errors.Errorf("Nil octeliumC")
	}

	cc, err := opts.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		return nil, err
	}

	client, err := octovigilc.NewClient(ctx)
	if err != nil {
		return nil, err
	}

	ret := &Client{
		vCache:  opts.VCache,
		svcUID:  opts.VCache.GetService().Metadata.Uid,
		remoteC: client,
	}

	if err := ret.setClusterNetwork(cc); err != nil {
		return nil, err
	}

	return ret, nil

}

func (c *Client) AuthenticateAndAuthorize(ctx context.Context, req *AuthenticateAndAuthorizeRequest) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
	return c.doAuthenticateAndAuthorize(ctx, req, false)
}

func (c *Client) Authenticate(ctx context.Context, req *AuthenticateAndAuthorizeRequest) (bool, error) {
	resp, err := c.doAuthenticateAndAuthorize(ctx, req, true)
	if err != nil {
		return false, err
	}

	return resp.IsAuthenticated, nil
}

func (c *Client) doAuthenticateAndAuthorize(ctx context.Context,
	req *AuthenticateAndAuthorizeRequest, authenticateOnly bool) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
	if c.isEmbedded {
		svc := c.vCache.GetService()
		resp, err := c.embeddedSrv.AuthenticateAndAuthorize(ctx, &coctovigilv1.DoAuthenticateAndAuthorizeRequest{
			Service:          svc,
			Request:          req.Request,
			AuthenticateOnly: authenticateOnly,
		})
		if err != nil {
			return nil, err
		}

		if reqCtx := resp.RequestContext; reqCtx != nil &&
			req.Service.GetMetadata().GetResourceVersion() != "" &&
			req.Service.GetMetadata().GetResourceVersion() == svc.GetMetadata().GetResourceVersion() {
			reqCtx.Service = req.Service
		}

		return resp, nil
	} else {
		// zap.L().Debug("Starting a remote AuthenticateAndAuthorize")
		ctx, cancel := c.getRemoteContext(ctx)
		defer cancel()

		body := unsetRequestBody(req.Request.GetRequest())
		defer setRequestBody(req.Request.GetRequest(), body)

		identityKey, accessToken := c.getIdentityCacheKey(req.Request)
		cached := c.identities.get(identityKey, time.Now())

		resp, err := c.remoteC.InternalC().AuthenticateAndAuthorize(ctx, &coctovigilv1.AuthenticateAndAuthorizeRequest{
			ServiceUID:             c.svcUID,
			Request:                req.Request,
			OmitRequest:            true,
			ServiceResourceVersion: req.Service.GetMetadata().GetResourceVersion(),
			OmitUnchangedIdentity:  true,
			IdentityFingerprint:    cached.getFingerprint(),
			AuthenticateOnly:       authenticateOnly,
		})
		if err != nil {
			return nil, err
		}

		if err := c.setIdentity(identityKey, accessToken, cached, resp); err != nil {
			return nil, err
		}

		if reqCtx := resp.GetRequestContext(); reqCtx != nil {
			if reqCtx.Request == nil {
				reqCtx.Request = req.Request.GetRequest()
			}

			if reqCtx.Service == nil {
				reqCtx.Service = req.Service
			}
		}

		setRequestBody(resp.GetRequestContext().GetRequest(), body)

		return resp, nil
	}
}

func (c *Client) Authorize(ctx context.Context, req *coctovigilv1.AuthorizeRequest) (*coctovigilv1.AuthorizeResponse, error) {
	if c.isEmbedded {
		di, err := c.embeddedSrv.GetDownstreamInfo(ctx, req.SessionUID)
		if err != nil {
			if errors.Is(err, acache.SessionNotFound) {
				return nil, grpcutils.Unauthenticated("Session UID not Found")
			}
			return nil, err
		}

		reqCtx := &corev1.RequestContext{
			Service: c.vCache.GetService(),
			Session: di.Session,
			User:    di.User,
			Groups:  di.Groups,
			Device:  di.Device,
			Request: req.Request,
		}

		reqCtx.Namespace, _ = c.embeddedSrv.GetCache().GetNamespace(reqCtx.Service.Status.NamespaceRef.Uid)

		return c.embeddedSrv.DoAuthorize(ctx, reqCtx, nil)
	} else {
		// zap.L().Debug("Starting a remote Authorize")
		ctx, cancel := c.getRemoteContext(ctx)
		defer cancel()

		return c.remoteC.InternalC().Authorize(ctx, &coctovigilv1.AuthorizeRequest{
			ServiceUID: c.svcUID,
			SessionUID: req.SessionUID,
			Request:    req.Request,
		})
	}
}

func (c *Client) getRemoteContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx = metrics.WithRPCClientAttributes(ctx,
		metricutils.GetServiceAttributes(c.vCache.GetServiceReadOnly())...)

	return context.WithTimeout(ctx, requestTimeout)
}

func unsetRequestBody(req *corev1.RequestContext_Request) []byte {
	httpC := ucorev1.GetRequestHTTP(req)
	if httpC == nil || httpC.BodyMap == nil || len(httpC.Body) == 0 {
		return nil
	}

	body := httpC.Body
	httpC.Body = nil

	return body
}

func setRequestBody(req *corev1.RequestContext_Request, body []byte) {
	if len(body) == 0 {
		return
	}

	if httpC := ucorev1.GetRequestHTTP(req); httpC != nil {
		httpC.Body = body
	}
}

type AuthenticateAndAuthorizeRequest struct {
	Request *coctovigilv1.DownstreamRequest
	Service *corev1.Service
}

func (c *Client) GetCache() *acache.Cache {
	if c.isEmbedded {
		return c.embeddedSrv.GetCache()
	}
	return nil
}
