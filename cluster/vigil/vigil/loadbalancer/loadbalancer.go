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

package loadbalancer

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/asaskevich/govalidator"
	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/k8sutils"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/watchers"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/cluster/vigil/vigil/vigilutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

type LBManager struct {
	octeliumC octeliumc.ClientInterface

	cache     *cache
	vCache    *vcache.Cache
	secretMan *secretman.SecretManager
	filter    atomic.Pointer[EndpointFilter]
}

type EndpointFilter interface {
	IsHealthy(configName string, endpoint *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint) bool
}

func NewLbManager(octeliumC octeliumc.ClientInterface,
	vCache *vcache.Cache, secretMan *secretman.SecretManager) *LBManager {
	return &LBManager{
		octeliumC: octeliumC,
		cache:     newCache(),
		vCache:    vCache,
		secretMan: secretMan,
	}
}

type Upstream struct {
	HostPort string
	URL      *url.URL
	Path     string
	IsUser   bool
	SNIHost  string
	Host     string
	Port     int

	IsESSH           bool
	Ed25519PublicKey []byte
	SessionRef       *metav1.ObjectReference
}

var ErrNoUpstream = errors.Errorf("No upstreams found")
var ErrNoHealthyUpstream = errors.Errorf("No healthy upstreams found")
var ErrSessionNotConnected = errors.Wrap(ErrNoUpstream, "The upstream User has no connected Session")

func (l *LBManager) SetEndpointFilter(filter EndpointFilter) {
	l.filter.Store(&filter)
}

func (l *LBManager) getFilter(cfgName string) EndpointFilter {
	if cfgName == "" {
		return nil
	}

	if ret := l.filter.Load(); ret != nil {
		return *ret
	}

	return nil
}

func (u *Upstream) GetPath() string {
	if u == nil {
		return ""
	}

	ret := strings.TrimSuffix(u.Path, "/")
	if ret == "" || ret[0] != '/' {
		return ""
	}

	return ret
}

func (l *LBManager) getUpstreamFromSvc(ctx context.Context,
	svc *corev1.Service, cfg *corev1.Service_Spec_Config, cfgName string) (*Upstream, error) {

	var u *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint
	if ucorev1.ToService(svc).IsManagedService() {
		scheme := getScheme(svc)
		if svc.Status.ManagedService != nil && svc.Status.ManagedService.Port != 0 {
			u = &corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
				Url: fmt.Sprintf("%s://localhost:%d", scheme, svc.Status.ManagedService.Port),
			}
		} else {
			u = &corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
				Url: fmt.Sprintf("%s://localhost:49999", scheme),
			}
		}
	} else if ucorev1.ToService(svc).IsKubernetes() && cfg.GetUpstream() == nil &&
		cfg.GetKubernetes().GetKubeconfig() != nil {
		var err error
		u, err = l.getKubeconfigEndpoint(ctx, cfg.GetKubernetes().GetKubeconfig())
		if err != nil {
			return nil, err
		}
	} else {
		upstrs := ucorev1.ToService(svc).GetAllUpstreamEndpointsByConfig(cfg)
		if len(upstrs) == 0 {
			return nil, ErrNoUpstream
		}

		upstrs = l.getHealthyEndpoints(cfgName, upstrs)
		if len(upstrs) == 0 {
			return nil, ErrNoHealthyUpstream
		}

		u = upstrs[utilrand.GetRandomRangeMath(0, len(upstrs)-1)]
	}

	return l.doGetUpstream(u, svc)
}

func (l *LBManager) isHealthy(cfgName string,
	endpoint *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint) bool {
	filter := l.getFilter(cfgName)
	return filter == nil || filter.IsHealthy(cfgName, endpoint)
}

func (l *LBManager) getHealthyEndpoints(cfgName string,
	endpoints []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint) []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint {
	filter := l.getFilter(cfgName)
	if filter == nil {
		return endpoints
	}

	idx := slices.IndexFunc(endpoints, func(endpoint *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint) bool {
		return !filter.IsHealthy(cfgName, endpoint)
	})
	if idx < 0 {
		return endpoints
	}

	ret := slices.Clone(endpoints[:idx])
	for _, endpoint := range endpoints[idx+1:] {
		if filter.IsHealthy(cfgName, endpoint) {
			ret = append(ret, endpoint)
		}
	}

	return ret
}

func (l *LBManager) getKubeconfigEndpoint(ctx context.Context,
	cfg *corev1.Service_Spec_Config_Kubernetes_Kubeconfig) (*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint, error) {
	if l.secretMan == nil {
		return nil, ErrNoUpstream
	}

	secret, err := l.secretMan.GetByName(ctx, cfg.GetFromSecret())
	if err != nil {
		return nil, err
	}

	kubeconfig, err := k8sutils.UnmarshalKubeConfigFromYAML(ucorev1.ToSecret(secret).GetValueBytes())
	if err != nil {
		return nil, err
	}

	server, err := kubeconfig.GetServer(cfg.Context)
	if err != nil {
		return nil, err
	}

	return &corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
		Url: server,
	}, nil
}

func (l *LBManager) doGetUpstream(
	u *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint,
	svc *corev1.Service) (*Upstream, error) {

	if u.User == "" {
		return NewURLUpstream(u)
	}

	murl, err := url.Parse(u.Url)
	if err != nil {
		return nil, err
	}
	url := &url.URL{
		Scheme: murl.Scheme,
		Host:   murl.Host,
	}

	sess := l.cache.getByUserName(u.User, svc)
	if sess == nil {
		return nil, ErrSessionNotConnected
	}

	upstream := ucorev1.ToService(svc).GetSessionUpstream(ucorev1.ToSession(sess))
	if upstream == nil {
		return nil, ErrSessionNotConnected
	}

	conn := sess.Status.Connection

	if len(conn.Addresses) == 0 {
		zap.L().Warn("Connection has no addrs", zap.Any("sess", sess))
		return nil, ErrSessionNotConnected
	}

	connAddr := umetav1.ToDualStackNetwork(conn.Addresses[0]).ToIP()

	var host string
	switch {
	case ucorev1.ToSession(sess).HasV6():
		host = connAddr.Ipv6
	case ucorev1.ToSession(sess).HasV4():
		host = connAddr.Ipv4
	}

	if host == "" {
		return nil, ErrSessionNotConnected
	}

	port := int(upstream.Port)

	ret := &Upstream{
		HostPort:         net.JoinHostPort(host, fmt.Sprintf("%d", port)),
		Host:             host,
		Port:             port,
		IsUser:           true,
		SNIHost:          getSNIHost(url.Hostname()),
		IsESSH:           ucorev1.ToService(svc).IsESSH(),
		Ed25519PublicKey: conn.Ed25519PublicKey,
		SessionRef:       umetav1.GetObjectReference(sess),
		URL:              url,
		Path:             murl.Path,
	}

	return ret, nil
}

func NewURLUpstream(u *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint) (*Upstream, error) {
	if u.User != "" {
		return nil, errors.Errorf("The upstream endpoint is served by a User")
	}

	murl, err := url.Parse(u.Url)
	if err != nil {
		return nil, err
	}
	url := &url.URL{
		Scheme: murl.Scheme,
		Host:   murl.Host,
	}

	return &Upstream{
		HostPort: net.JoinHostPort(url.Hostname(), fmt.Sprintf("%d", ucorev1.EndpointRealPort(u))),
		Host:     url.Hostname(),
		Port:     ucorev1.EndpointRealPort(u),
		SNIHost:  getSNIHost(url.Hostname()),
		URL:      url,
		Path:     murl.Path,
	}, nil
}

func (l *LBManager) GetUpstream(ctx context.Context, authResp *coctovigilv1.AuthenticateAndAuthorizeResponse) (*Upstream, error) {

	if authResp == nil || authResp.RequestContext == nil || authResp.RequestContext.Service == nil {
		return nil, ErrNoUpstream
	}

	return l.getUpstreamFromSvc(ctx, authResp.RequestContext.Service, vigilutils.GetServiceConfig(ctx, authResp), "")
}

type GetUpstreamRequest struct {
	Service    *corev1.Service
	Config     *corev1.Service_Spec_Config
	ConfigName string
}

func (l *LBManager) GetUpstreamByConfig(ctx context.Context, req *GetUpstreamRequest) (*Upstream, error) {
	if req == nil || req.Service == nil || req.Service.Spec == nil {
		return nil, ErrNoUpstream
	}

	return l.getUpstreamFromSvc(ctx, req.Service, req.Config, req.ConfigName)
}

func (l *LBManager) IsAvailable(req *GetUpstreamRequest) bool {
	if req == nil || req.Service == nil || req.Service.Spec == nil {
		return false
	}

	svc := req.Service
	cfg := req.Config

	if ucorev1.ToService(svc).IsManagedService() {
		return true
	}

	if ucorev1.ToService(svc).IsKubernetes() && cfg.GetUpstream() == nil &&
		cfg.GetKubernetes().GetKubeconfig() != nil {
		return true
	}

	for _, endpoint := range ucorev1.ToService(svc).GetAllUpstreamEndpointsByConfig(cfg) {
		if endpoint.User == "" {
			if l.isHealthy(req.ConfigName, endpoint) {
				return true
			}
			continue
		}

		if _, err := l.doGetUpstream(endpoint, svc); err == nil {
			return true
		}
	}

	return false
}

func getSNIHost(arg string) string {
	if govalidator.IsIP(arg) {
		return ""
	}
	return arg
}

func (c *LBManager) onAdd(ctx context.Context, sess *corev1.Session) error {

	svc := c.vCache.GetServiceReadOnly()

	if ucorev1.ToService(svc).IsServedBySession(ucorev1.ToSession(sess)) {
		c.cache.setSession(sess)
	}

	return nil
}

func (c *LBManager) OnUpdate(ctx context.Context, new, old *corev1.Session) error {

	return c.onSessionUpdate(ctx, new, old)
}

func (c *LBManager) onDelete(ctx context.Context, sess *corev1.Session) error {

	c.cache.deleteSession(sess)

	return nil
}

func (s *LBManager) onSessionUpdate(ctx context.Context, new, old *corev1.Session) error {
	if pbutils.IsEqual(new.Status.Connection, old.Status.Connection) {
		// zap.L().Debug("No need to change lb upstreams", zap.String("sessUID", new.Metadata.Uid))
		return nil
	}

	svc := s.vCache.GetServiceReadOnly()

	switch {
	case ucorev1.ToService(svc).IsServedBySession(ucorev1.ToSession(new)):
		s.cache.setSession(new)
	case !ucorev1.ToService(svc).IsServedBySession(ucorev1.ToSession(new)) &&
		ucorev1.ToService(svc).IsServedBySession(ucorev1.ToSession(old)):
		s.cache.deleteSession(new)
	default:
		// zap.L().Debug("No need to use lbManager for sess update", zap.String("sessUID", new.Metadata.Uid))
	}

	return nil
}

func (s *LBManager) Run(ctx context.Context) error {

	if err := watchers.NewCoreV1(s.octeliumC).Session(ctx, nil,
		s.onAdd, s.onSessionUpdate, s.onDelete); err != nil {
		return err
	}

	return nil
}

func (c *LBManager) SetSession(sess *corev1.Session) {
	svc := c.vCache.GetServiceReadOnly()

	if ucorev1.ToService(svc).IsServedBySession(ucorev1.ToSession(sess)) {
		c.cache.setSession(sess)
	}
}

func (c *LBManager) DeleteSession(sess *corev1.Session) {
	c.cache.deleteSession(sess)
}

func getScheme(l *corev1.Service) string {
	switch l.Spec.Mode {
	case corev1.Service_Spec_HTTP, corev1.Service_Spec_GRPC,
		corev1.Service_Spec_WEB, corev1.Service_Spec_RDP_WEB,
		corev1.Service_Spec_KUBERNETES, corev1.Service_Spec_MCP,
		corev1.Service_Spec_LLM:
		return "http"
	case corev1.Service_Spec_SSH:
		return "ssh"
	case corev1.Service_Spec_UDP, corev1.Service_Spec_DNS:
		return "udp"
	default:
		return "tcp"
	}
}
