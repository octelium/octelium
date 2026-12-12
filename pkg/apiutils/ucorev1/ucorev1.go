// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ucorev1

import (
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/pkg/errors"
	"google.golang.org/protobuf/proto"
)

const (
	KindClusterConfig    = "ClusterConfig"
	KindUser             = "User"
	KindGroup            = "Group"
	KindNamespace        = "Namespace"
	KindService          = "Service"
	KindSession          = "Session"
	KindSecret           = "Secret"
	KindCredential       = "Credential"
	KindDevice           = "Device"
	KindConfig           = "Config"
	KindPolicy           = "Policy"
	KindAuthenticator    = "Authenticator"
	KindIdentityProvider = "IdentityProvider"
	KindRegion           = "Region"
	KindGateway          = "Gateway"
	KindAccessLog        = "AccessLog"
	KindComponentLog     = "ComponentLog"
	KindPolicyTrigger    = "PolicyTrigger"
)

func NewObject(kind string) (umetav1.ResourceObjectI, error) {

	switch kind {
	case KindUser:
		return &corev1.User{}, nil
	case KindGroup:
		return &corev1.Group{}, nil
	case KindNamespace:
		return &corev1.Namespace{}, nil
	case KindService:
		return &corev1.Service{}, nil
	case KindCredential:
		return &corev1.Credential{}, nil
	case KindDevice:
		return &corev1.Device{}, nil
	case KindSession:
		return &corev1.Session{}, nil
	case KindSecret:
		return &corev1.Secret{}, nil
	case KindConfig:
		return &corev1.Config{}, nil
	case KindPolicy:
		return &corev1.Policy{}, nil

	case KindIdentityProvider:
		return &corev1.IdentityProvider{}, nil
	case KindRegion:
		return &corev1.Region{}, nil
	case KindGateway:
		return &corev1.Gateway{}, nil
	case KindClusterConfig:
		return &corev1.ClusterConfig{}, nil
	case KindPolicyTrigger:
		return &corev1.PolicyTrigger{}, nil
	case KindAuthenticator:
		return &corev1.Authenticator{}, nil
	default:
		return nil, errors.Errorf("Invalid kind: %s", kind)
	}
}

func NewObjectListOptions(kind string) (proto.Message, error) {

	switch kind {
	case KindUser:
		return &corev1.ListUserOptions{}, nil
	case KindGroup:
		return &corev1.ListGroupOptions{}, nil
	case KindNamespace:
		return &corev1.ListNamespaceOptions{}, nil
	case KindService:
		return &corev1.ListServiceOptions{}, nil
	case KindCredential:
		return &corev1.ListCredentialOptions{}, nil
	case KindDevice:
		return &corev1.ListDeviceOptions{}, nil
	case KindSession:
		return &corev1.ListSessionOptions{}, nil
	case KindSecret:
		return &corev1.ListSecretOptions{}, nil
	case KindConfig:
		return &corev1.ListConfigOptions{}, nil
	case KindPolicy:
		return &corev1.ListPolicyOptions{}, nil

	case KindIdentityProvider:
		return &corev1.ListIdentityProviderOptions{}, nil
	case KindRegion:
		return &corev1.ListRegionOptions{}, nil
	case KindGateway:
		return &corev1.ListGatewayOptions{}, nil
	case KindAuthenticator:
		return &corev1.ListAuthenticatorOptions{}, nil
	default:
		return nil, errors.Errorf("Invalid kind: %s", kind)
	}
}

func NewObjectList(kind string) (umetav1.ObjectI, error) {

	switch kind {
	case KindUser:
		return &corev1.UserList{}, nil
	case KindGroup:
		return &corev1.GroupList{}, nil
	case KindNamespace:
		return &corev1.NamespaceList{}, nil
	case KindService:
		return &corev1.ServiceList{}, nil
	case KindCredential:
		return &corev1.CredentialList{}, nil
	case KindDevice:
		return &corev1.DeviceList{}, nil
	case KindSession:
		return &corev1.SessionList{}, nil
	case KindSecret:
		return &corev1.SecretList{}, nil
	case KindConfig:
		return &corev1.ConfigList{}, nil
	case KindPolicy:
		return &corev1.PolicyList{}, nil

	case KindIdentityProvider:
		return &corev1.IdentityProviderList{}, nil
	case KindRegion:
		return &corev1.RegionList{}, nil
	case KindGateway:
		return &corev1.GatewayList{}, nil
	case KindPolicyTrigger:
		return &corev1.PolicyTriggerList{}, nil

	case KindAuthenticator:
		return &corev1.AuthenticatorList{}, nil
	default:
		return nil, errors.Errorf("Invalid kind: %s", kind)
	}
}

type ResourceObjectRefG interface {
	*corev1.Service | *corev1.Secret | *corev1.Session | *corev1.Device |
		*corev1.User | *corev1.Group | *corev1.Namespace | *corev1.Config | *corev1.Policy |
		*corev1.IdentityProvider |
		*corev1.Region | *corev1.Gateway |
		*corev1.ClusterConfig | *corev1.PolicyTrigger | *corev1.Credential | *corev1.Authenticator
}

type Session struct {
	*corev1.Session
}

type User struct {
	*corev1.User
}

type Service struct {
	*corev1.Service
}

type ServiceConfig struct {
	*corev1.Service_Spec_Config
}

type Credential struct {
	*corev1.Credential
}

type Secret struct {
	*corev1.Secret
}

type Region struct {
	*corev1.Region
}

type Config struct {
	*corev1.Config
}

type Device struct {
	*corev1.Device
}

func ToService(a *corev1.Service) *Service {
	return &Service{
		Service: a,
	}
}

func ToServiceConfig(a *corev1.Service_Spec_Config) *ServiceConfig {
	return &ServiceConfig{
		Service_Spec_Config: a,
	}
}

func ToSession(a *corev1.Session) *Session {
	return &Session{
		Session: a,
	}
}

func ToUser(a *corev1.User) *User {
	return &User{
		User: a,
	}
}

func ToSecret(a *corev1.Secret) *Secret {
	return &Secret{
		Secret: a,
	}
}

func ToConfig(a *corev1.Config) *Config {
	return &Config{
		Config: a,
	}
}

func ToCredential(a *corev1.Credential) *Credential {
	return &Credential{
		Credential: a,
	}
}

func ToDevice(a *corev1.Device) *Device {
	return &Device{
		Device: a,
	}
}

func ToRegion(a *corev1.Region) *Region {
	return &Region{
		Region: a,
	}
}

func (s *Service) Name() string {
	args := strings.Split(s.Metadata.Name, ".")
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

func (s *ServiceConfig) GetRealName() string {
	if s == nil {
		return ""
	}
	if s.Name == "" {
		return "default"
	}
	return s.Name
}

func (s *ServiceConfig) GetHTTPAuth() *corev1.Service_Spec_Config_HTTP_Auth {
	if s == nil || s.Service_Spec_Config == nil {
		return nil
	}
	if ret := s.GetHttp().GetAuth(); ret != nil {
		return ret
	}
	if ret := s.GetMcp().GetAuth(); ret != nil {
		return ret
	}
	return s.GetLlm().GetAuth()
}

func (s *ServiceConfig) GetHTTPHeader() *corev1.Service_Spec_Config_HTTP_Header {
	if s == nil || s.Service_Spec_Config == nil {
		return nil
	}
	if ret := s.GetHttp().GetHeader(); ret != nil {
		return ret
	}
	if ret := s.GetMcp().GetHeader(); ret != nil {
		return ret
	}
	return s.GetLlm().GetHeader()
}

func (s *ServiceConfig) GetHTTPPath() *corev1.Service_Spec_Config_HTTP_Path {
	if s == nil || s.Service_Spec_Config == nil {
		return nil
	}
	if ret := s.GetHttp().GetPath(); ret != nil {
		return ret
	}
	if ret := s.GetMcp().GetPath(); ret != nil {
		return ret
	}
	return s.GetLlm().GetPath()
}

func (s *ServiceConfig) GetHTTPCors() *corev1.Service_Spec_Config_HTTP_CORS {
	if s == nil || s.Service_Spec_Config == nil {
		return nil
	}
	if ret := s.GetHttp().GetCors(); ret != nil {
		return ret
	}
	if ret := s.GetMcp().GetCors(); ret != nil {
		return ret
	}
	return s.GetLlm().GetCors()
}

type HTTPPlugin interface {
	GetName() string
	GetIsDisabled() bool
	GetPhase() corev1.Service_Spec_Config_HTTP_Plugin_Phase
	GetCondition() *corev1.Condition

	GetExtProc() *corev1.Service_Spec_Config_HTTP_Plugin_ExtProc
	GetLua() *corev1.Service_Spec_Config_HTTP_Plugin_Lua
	GetDirect() *corev1.Service_Spec_Config_HTTP_Plugin_Direct
	GetRateLimit() *corev1.Service_Spec_Config_HTTP_Plugin_RateLimit
	GetJsonSchema() *corev1.Service_Spec_Config_HTTP_Plugin_JSONSchema
	GetPath() *corev1.Service_Spec_Config_HTTP_Plugin_Path
}

func (s *ServiceConfig) GetHTTPPlugins() []HTTPPlugin {
	if s == nil || s.Service_Spec_Config == nil {
		return nil
	}
	if ret := s.GetHttp().GetPlugins(); len(ret) > 0 {
		return toHTTPPlugins(ret)
	}
	if ret := s.GetMcp().GetPlugins(); len(ret) > 0 {
		return toHTTPPlugins(ret)
	}
	return toHTTPPlugins(s.GetLlm().GetPlugins())
}

func toHTTPPlugins[T HTTPPlugin](args []T) []HTTPPlugin {
	if len(args) == 0 {
		return nil
	}
	ret := make([]HTTPPlugin, 0, len(args))
	for _, arg := range args {
		ret = append(ret, arg)
	}
	return ret
}

func (s *ServiceConfig) GetLLMPlugins() []*corev1.Service_Spec_Config_LLM_Plugin {
	if s == nil || s.Service_Spec_Config == nil {
		return nil
	}
	return s.GetLlm().GetPlugins()
}

func (s *ServiceConfig) GetMCPPlugins() []*corev1.Service_Spec_Config_MCP_Plugin {
	if s == nil || s.Service_Spec_Config == nil {
		return nil
	}
	return s.GetMcp().GetPlugins()
}

func (s *ServiceConfig) GetHTTPVisibility() *corev1.Service_Spec_Config_HTTP_Visibility {
	if s == nil || s.Service_Spec_Config == nil {
		return nil
	}
	return s.GetHttp().GetVisibility()
}

func (s *ServiceConfig) GetMCPVisibility() *corev1.Service_Spec_Config_HTTP_Visibility {
	var cfg *corev1.Service_Spec_Config_MCP_Visibility
	if s != nil && s.Service_Spec_Config != nil {
		cfg = s.GetMcp().GetVisibility()
	}

	return &corev1.Service_Spec_Config_HTTP_Visibility{
		EnableRequestBody:     !cfg.GetDisableRequestBody(),
		EnableRequestBodyMap:  !cfg.GetDisableRequestBody(),
		EnableResponseBody:    !cfg.GetDisableResponseBody(),
		EnableResponseBodyMap: !cfg.GetDisableResponseBody(),

		IncludeRequestHeaders:     cfg.GetIncludeRequestHeaders(),
		IncludeResponseHeaders:    cfg.GetIncludeResponseHeaders(),
		IncludeAllRequestHeaders:  cfg.GetIncludeAllRequestHeaders(),
		IncludeAllResponseHeaders: cfg.GetIncludeAllResponseHeaders(),
		ExcludeRequestHeaders:     cfg.GetExcludeRequestHeaders(),
		ExcludeResponseHeaders:    cfg.GetExcludeResponseHeaders(),
	}
}

func (s *ServiceConfig) GetLLM() *corev1.Service_Spec_Config_LLM {
	if s == nil || s.Service_Spec_Config == nil {
		return nil
	}
	return s.GetLlm()
}

func (s *ServiceConfig) GetLLMProtocol() corev1.Service_Spec_Config_LLM_Protocol {
	if s == nil || s.Service_Spec_Config == nil {
		return corev1.Service_Spec_Config_LLM_OPENAI
	}

	switch s.GetLlm().GetProtocol() {
	case corev1.Service_Spec_Config_LLM_ANTHROPIC:
		return corev1.Service_Spec_Config_LLM_ANTHROPIC
	case corev1.Service_Spec_Config_LLM_GEMINI:
		return corev1.Service_Spec_Config_LLM_GEMINI
	case corev1.Service_Spec_Config_LLM_BEDROCK:
		return corev1.Service_Spec_Config_LLM_BEDROCK
	default:
		return corev1.Service_Spec_Config_LLM_OPENAI
	}
}

func (s *ServiceConfig) GetLLMUpstreamProtocol() corev1.Service_Spec_Config_LLM_Protocol {
	if s == nil || s.Service_Spec_Config == nil {
		return corev1.Service_Spec_Config_LLM_OPENAI
	}

	switch s.GetLlm().GetTranslation().GetUpstreamProtocol() {
	case corev1.Service_Spec_Config_LLM_OPENAI:
		return corev1.Service_Spec_Config_LLM_OPENAI
	case corev1.Service_Spec_Config_LLM_ANTHROPIC:
		return corev1.Service_Spec_Config_LLM_ANTHROPIC
	case corev1.Service_Spec_Config_LLM_GEMINI:
		return corev1.Service_Spec_Config_LLM_GEMINI
	case corev1.Service_Spec_Config_LLM_BEDROCK:
		return corev1.Service_Spec_Config_LLM_BEDROCK
	default:
		return s.GetLLMProtocol()
	}
}

func (s *ServiceConfig) IsLLMTranslated() bool {
	return s.GetLLMUpstreamProtocol() != s.GetLLMProtocol()
}

func (s *ServiceConfig) GetLLMVisibility() *corev1.Service_Spec_Config_HTTP_Visibility {
	var cfg *corev1.Service_Spec_Config_LLM_Visibility
	if s != nil && s.Service_Spec_Config != nil {
		cfg = s.GetLlm().GetVisibility()
	}

	return &corev1.Service_Spec_Config_HTTP_Visibility{
		EnableRequestBody:     cfg.GetEnableRequestBody(),
		EnableRequestBodyMap:  cfg.GetEnableRequestBodyMap(),
		EnableResponseBody:    cfg.GetEnableResponseBody(),
		EnableResponseBodyMap: cfg.GetEnableResponseBodyMap(),

		IncludeRequestHeaders:     cfg.GetIncludeRequestHeaders(),
		IncludeResponseHeaders:    cfg.GetIncludeResponseHeaders(),
		IncludeAllRequestHeaders:  cfg.GetIncludeAllRequestHeaders(),
		IncludeAllResponseHeaders: cfg.GetIncludeAllResponseHeaders(),
		ExcludeRequestHeaders:     cfg.GetExcludeRequestHeaders(),
		ExcludeResponseHeaders:    cfg.GetExcludeResponseHeaders(),
	}
}

func GetRequestHTTP(req *corev1.RequestContext_Request) *corev1.RequestContext_Request_HTTP {
	if req == nil {
		return nil
	}

	switch req.Type.(type) {
	case *corev1.RequestContext_Request_Http:
		return req.GetHttp()
	case *corev1.RequestContext_Request_Grpc:
		return req.GetGrpc().GetHttp()
	case *corev1.RequestContext_Request_Kubernetes_:
		return req.GetKubernetes().GetHttp()
	case *corev1.RequestContext_Request_Mcp:
		return req.GetMcp().GetHttp()
	case *corev1.RequestContext_Request_Llm:
		return req.GetLlm().GetHttp()
	default:
		return nil
	}
}

func (s *Service) Namespace() string {
	if s.Status.NamespaceRef != nil {
		return s.Status.NamespaceRef.Name
	}
	return ""
}

func (s *Secret) GetSpecValueStr() string {
	data := s.GetSpec().GetData()
	if data == nil {
		return ""
	}
	switch data.Type.(type) {
	case *corev1.Secret_Spec_Data_Value:
		return data.GetValue()
	case *corev1.Secret_Spec_Data_ValueBytes:
		return string(data.GetValueBytes())
	default:
		return ""
	}
}

func (s *Secret) GetValueStr() string {
	data := s.GetData()
	if data == nil {
		return ""
	}
	switch data.Type.(type) {
	case *corev1.Secret_Data_Value:
		return data.GetValue()
	case *corev1.Secret_Data_ValueBytes:
		return string(data.GetValueBytes())
	default:
		return ""
	}
}

func (s *Secret) GetSpecValueBytes() []byte {
	return []byte(s.GetSpecValueStr())
}

func (s *Secret) GetValueBytes() []byte {
	return []byte(s.GetValueStr())
}

func (s *Session) IsClient() bool {
	return s.Status.Type == corev1.Session_Status_CLIENT
}

func (s *Session) IsClientConnected() bool {
	return s.Status.Type == corev1.Session_Status_CLIENT && s.Status.Connection != nil
}

func (s *Session) IsClientConnectedESSH() bool {
	if !s.IsClientConnected() {
		return false
	}

	return s.Status.Connection.ESSHEnable
}

func (s *Session) IsClientConnectedSOCKS5() bool {
	if !s.IsClientConnected() {
		return false
	}

	return s.Status.Connection.ESOCKS5Enable
}

func (s *Session) HasV4() bool {
	if s == nil || s.Status.Connection == nil {
		return false
	}

	conn := s.Status.Connection

	return conn.L3Mode == corev1.Session_Status_Connection_BOTH ||
		conn.L3Mode == corev1.Session_Status_Connection_V4
}

func (s *Session) HasV6() bool {
	if s == nil || s.Status.Connection == nil {
		return false
	}

	conn := s.Status.Connection

	return conn.L3Mode == corev1.Session_Status_Connection_BOTH ||
		conn.L3Mode == corev1.Session_Status_Connection_V6
}

func (s *Service) IsServedBySession(sess *Session) bool {

	if sess == nil || !sess.IsClientConnected() {
		return false
	}

	return slices.ContainsFunc(sess.Status.Connection.Upstreams,
		func(u *corev1.Session_Status_Connection_Upstream) bool {
			return u.ServiceRef.Uid == s.Metadata.Uid
		})
}

func (s *Service) GetHostUserRef(userName string) (*metav1.ObjectReference, error) {
	err := errors.Errorf("hostUser not found")
	if s == nil || userName == "" {
		return nil, err
	}
	if s.Metadata.SpecLabels == nil {
		return nil, err
	}

	userUID, ok := s.Metadata.SpecLabels[fmt.Sprintf("host-user-%s", userName)]
	if !ok {
		return nil, err
	}

	return &metav1.ObjectReference{
		ApiVersion: APIVersion,
		Kind:       KindUser,
		Uid:        userUID,
		Name:       userName,
	}, nil
}

func (s *Service) GetSessionUpstream(sess *Session) *corev1.Session_Status_Connection_Upstream {

	if !s.IsServedBySession(sess) {
		return nil
	}

	for _, u := range sess.Status.Connection.Upstreams {
		if u.ServiceRef.Uid == s.Metadata.Uid {
			return u
		}
	}

	return nil
}

func (s *Session) IsExpired() bool {
	if !s.Spec.ExpiresAt.IsValid() {
		return false
	}

	return time.Now().After(s.Spec.ExpiresAt.AsTime())
}

func (s *Session) IsValid() bool {

	if s.Spec.State != corev1.Session_Spec_ACTIVE {
		return false
	}

	if s.IsExpired() {
		return false
	}

	if !s.HasValidAccessToken() {
		return false
	}

	return true
}

func (s *Session) HasValidAccessToken() bool {
	if s.Status.Authentication.AccessTokenDuration == nil {
		return true
	}

	return time.Now().Before(s.Status.Authentication.SetAt.AsTime().
		Add(umetav1.ToDuration(s.Status.Authentication.AccessTokenDuration).ToGo()))
}

func (s *Session) HasValidAccessTokenByTokenID(tid string) bool {
	if s.Status.Authentication.TokenID != tid {
		return false
	}
	if s.Status.Authentication.AccessTokenDuration == nil {
		return true
	}

	return time.Now().Before(s.Status.Authentication.SetAt.AsTime().
		Add(umetav1.ToDuration(s.Status.Authentication.AccessTokenDuration).ToGo()))
}

func (s *Session) ShouldRefresh() bool {

	if s.Status.Authentication.AccessTokenDuration == nil {
		return false
	}

	accessTokenDuration := umetav1.ToDuration(s.Status.Authentication.AccessTokenDuration).ToGo()
	return time.Now().After(s.Status.Authentication.SetAt.AsTime().
		Add(accessTokenDuration).Add(-accessTokenDuration / 4))
}

func (s *Session) HasValidRefreshTokenByTokenID(tid string) bool {
	if s.Status.Authentication.TokenID != tid {
		return false
	}
	if s.Status.Authentication.AccessTokenDuration == nil {
		return true
	}

	return time.Now().Before(s.Status.Authentication.SetAt.AsTime().
		Add(umetav1.ToDuration(s.Status.Authentication.RefreshTokenDuration).ToGo()))
}

func (s *Session) HasValidRefreshToken() bool {

	if s.Status.Authentication.RefreshTokenDuration == nil {
		return true
	}

	return time.Now().Before(s.Status.Authentication.SetAt.AsTime().
		Add(umetav1.ToDuration(s.Status.Authentication.RefreshTokenDuration).ToGo()))
}

func (u *User) HasGroupName(arg string) bool {
	return isInList(u.Spec.Groups, arg)
}

func (u *User) HasGroupNameAny(arg []string) bool {
	for _, itm := range arg {
		if isInList(u.getAllGroups(), itm) {
			return true
		}
	}
	return false
}

func (u *User) getAllGroups() []string {
	return u.Spec.Groups
}

func (u *User) HasGroupNameAll(arg []string) bool {
	for _, itm := range arg {
		if !isInList(u.getAllGroups(), itm) {
			return false
		}
	}
	return true
}

func isInList(lst []string, arg string) bool {
	for _, itm := range lst {
		if itm == arg {
			return true
		}
	}
	return false
}

func (s *Service) IsInMyRegion() bool {
	region := os.Getenv("OCTELIUM_REGION_NAME")
	if s.Spec.Region == "" {
		return region == "default"
	}

	return s.Spec.Region == region
}

func getPortFromScheme(arg string) (int, error) {
	if arg == "" {
		return 0, errors.Errorf("Please provide port in the url")
	}
	switch arg {
	case "http", "ws", "h2c":
		return 80, nil
	case "https", "wss":
		return 443, nil
	case "ssh":
		return 22, nil
	case "dns":
		return 53, nil
	case "postgres", "postgresql":
		return 5432, nil
	case "redis":
		return 6379, nil
	case "mysql":
		return 3306, nil
	case "mongodb":
		return 27017, nil
	case "rdp":
		return 3389, nil
	case "amqp":
		return 5672, nil
	case "ftp":
		return 21, nil
	case "dot":
		return 853, nil
	case "socks5":
		return 1080, nil
	default:
		return 0, errors.Errorf("Unknown scheme %s. Please provide port number", arg)
	}
}

func (l *Service) GetAllUpstreamEndpointsByConfig(cfg *corev1.Service_Spec_Config) []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint {
	var ret []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint

	scheme := func() string {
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
	}()

	if cfg != nil && cfg.GetSsh() != nil && cfg.GetSsh().ESSHMode {
		ret = append(ret, &corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
			Url: "ssh://localhost:22022",
		})
		return ret
	}

	if cfg == nil || cfg.GetUpstream() == nil {
		return nil
	}

	upstream := cfg.GetUpstream()

	switch upstream.Type.(type) {
	case *corev1.Service_Spec_Config_Upstream_Url:
		ret = []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
			{
				Url:  upstream.GetUrl(),
				User: upstream.User,
			},
		}
	case *corev1.Service_Spec_Config_Upstream_Loadbalance_:
		ret = upstream.GetLoadbalance().Endpoints
	case *corev1.Service_Spec_Config_Upstream_Container_:

		urlstr := fmt.Sprintf("%s://%s:%d", scheme,
			getSvcK8sUpstreamHostname(l.Service, cfg.Name), cfg.GetUpstream().GetContainer().Port)
		url, _ := url.Parse(urlstr)
		ret = append(ret, &corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint{
			Url: url.String(),
		})

	}

	return ret
}

func (l *Service) GetAllUpstreamEndpoints() []*corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint {
	return l.GetAllUpstreamEndpointsByConfig(l.Spec.Config)
}

func getSvcK8sUpstreamHostname(svc *corev1.Service, name string) string {
	if name == "" {
		name = "default"
	}
	return fmt.Sprintf("upstream-svc-%s-%s",
		strings.ReplaceAll(svc.Metadata.Name, ".", "-"), name)
}

func (l *Service) getFirstURL() *url.URL {

	eps := l.GetAllUpstreamEndpoints()
	if len(eps) == 0 {
		return nil
	}
	ret, _ := url.Parse(eps[0].Url)
	return ret
}

func (l *Service) IsManagedContainer() bool {
	return l.Spec.Config != nil && l.Spec.Config.GetUpstream() != nil &&
		l.Spec.Config.GetUpstream().GetContainer() != nil
}

func (l *Service) IsKubernetes() bool {
	return l.Spec.Mode == corev1.Service_Spec_KUBERNETES
}

func (l *Service) IsESSH() bool {
	return l.Spec.Mode == corev1.Service_Spec_SSH &&
		l.Spec.Config != nil && l.Spec.Config.GetSsh() != nil &&
		l.Spec.Config.GetSsh().ESSHMode
}

func (l *Service) L4Type() corev1.Service_Spec_Mode {

	switch l.Spec.Mode {
	case corev1.Service_Spec_UDP, corev1.Service_Spec_DNS:
		return corev1.Service_Spec_UDP
	default:
		return corev1.Service_Spec_TCP
	}
}

func (l *Service) RealPort() int {
	return int(l.Status.Port)
}

func (l *Service) Addresses() []*corev1.Service_Status_Address {
	if l == nil || l.Service == nil || l.Status == nil {
		return nil
	}

	var ret []*corev1.Service_Status_Address

	for _, addr := range l.Status.Addresses {
		if addr == nil || addr.DualStackIP == nil {
			continue
		}
		if addr.DualStackIP.Ipv4 == "" && addr.DualStackIP.Ipv6 == "" {
			continue
		}
		ret = append(ret, addr)
	}

	return ret
}

func (l *Service) AddressesV4() []string {
	var ret []string

	for _, addr := range l.Addresses() {
		if addr.DualStackIP.Ipv4 != "" {
			ret = append(ret, addr.DualStackIP.Ipv4)
		}
	}

	return ret
}

func (l *Service) AddressesV6() []string {
	var ret []string

	for _, addr := range l.Addresses() {
		if addr.DualStackIP.Ipv6 != "" {
			ret = append(ret, addr.DualStackIP.Ipv6)
		}
	}

	return ret
}

func (l *Service) HasAddresses() bool {
	return len(l.Addresses()) > 0
}

func (l *Service) UpstreamRealPort() int {
	eps := l.GetAllUpstreamEndpoints()
	if len(eps) == 0 {
		return 0
	}
	return epRealPort(eps[0])
}

func EndpointRealPort(l *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint) int {
	return epRealPort(l)
}

func epRealPort(l *corev1.Service_Spec_Config_Upstream_Loadbalance_Endpoint) int {
	u, _ := url.Parse(l.Url)
	if u.Port() == "" {
		p, err := getPortFromScheme(u.Scheme)
		if err != nil {
			return 0
		}
		return p

	} else {
		p, err := strconv.Atoi(u.Port())
		if err != nil {
			return 0
		}
		return p
	}
}

func (l *Service) IsHTTP() bool {

	switch l.Spec.Mode {
	case corev1.Service_Spec_HTTP,
		corev1.Service_Spec_KUBERNETES,
		corev1.Service_Spec_GRPC,
		corev1.Service_Spec_WEB,
		corev1.Service_Spec_RDP_WEB,
		corev1.Service_Spec_MCP,
		corev1.Service_Spec_LLM:
		return true
	default:
		return false
	}
}

func (l *Service) IsMCP() bool {
	if l == nil || l.Service == nil || l.Spec == nil {
		return false
	}
	return l.Spec.Mode == corev1.Service_Spec_MCP
}

func (l *Service) IsLLM() bool {
	if l == nil || l.Service == nil || l.Spec == nil {
		return false
	}
	return l.Spec.Mode == corev1.Service_Spec_LLM
}

func (l *Service) IsManagedService() bool {
	return l.Status.ManagedService != nil
}

func (s *Service) IsListenerHTTP2() bool {
	if s.IsGRPC() {
		return true
	}

	if !s.IsHTTP() {
		return false
	}

	if s.Spec.Config != nil && s.Spec.Config.GetHttp() != nil && s.Spec.Config.GetHttp().ListenHTTP2 {
		return true
	}

	if s.Spec.Config != nil && s.Spec.Config.GetMcp() != nil && s.Spec.Config.GetMcp().ListenHTTP2 {
		return true
	}

	if s.Spec.Config != nil && s.Spec.Config.GetLlm() != nil && s.Spec.Config.GetLlm().ListenHTTP2 {
		return true
	}

	/*
		if s.Spec.IsTLS {
			return true
		}
	*/

	switch s.BackendScheme() {
	case "grpc", "h2c":
		return true
	default:
		return false
	}
}

func (s *Service) IsGRPC() bool {
	return s.Spec.Mode == corev1.Service_Spec_GRPC
}

func (l *Service) GetMode() corev1.Service_Spec_Mode {
	if l.Spec.Mode != corev1.Service_Spec_MODE_UNSET {
		return l.Spec.Mode
	}
	return corev1.Service_Spec_TCP

}

const API = "core"
const Version = "v1"
const APIVersion = "core/v1"

func (s *IdentityProviderList) GetByName(name string) (*corev1.IdentityProvider, error) {
	for _, idp := range s.Items {
		if idp.Metadata.Name == name {
			return idp, nil
		}
	}
	return nil, errors.Errorf("No identity provider exists with name: %s", name)
}

func (s *IdentityProviderList) FilterByNames(lst []string) []*corev1.IdentityProvider {
	var ret []*corev1.IdentityProvider

	isInList := func(name string) (int, bool) {
		for i, itm := range s.Items {
			if itm.Metadata.Name == name {
				return i, true
			}
		}
		return 0, false
	}
	for _, name := range lst {
		idx, ok := isInList(name)
		if ok {
			ret = append(ret, s.Items[idx])
		}
	}

	return ret
}

type IdentityProviderList struct {
	*corev1.IdentityProviderList
}

func ToIdentityProviderList(a *corev1.IdentityProviderList) *IdentityProviderList {
	return &IdentityProviderList{
		IdentityProviderList: a,
	}
}

func (s *IdentityProviderList) GetByUID(uid string) *corev1.IdentityProvider {
	for _, itm := range s.Items {
		if itm.Metadata.Uid == uid {
			return itm
		}
	}
	return nil
}

type ClusterConfig struct {
	*corev1.ClusterConfig
}

func ToClusterConfig(a *corev1.ClusterConfig) *ClusterConfig {
	return &ClusterConfig{
		ClusterConfig: a,
	}
}

func (c *ClusterConfig) GetNetworkMode() corev1.ClusterConfig_Status_NetworkConfig_Mode {
	if c.Status.NetworkConfig == nil {
		return corev1.ClusterConfig_Status_NetworkConfig_DUAL_STACK
	}
	if c.Status.NetworkConfig.Mode == corev1.ClusterConfig_Status_NetworkConfig_MODE_DEFAULT {
		return corev1.ClusterConfig_Status_NetworkConfig_DUAL_STACK
	}

	return c.Status.NetworkConfig.Mode
}

func (i *ClusterConfig) HasV4() bool {
	if i == nil || i.Status == nil || i.Status.NetworkConfig == nil {
		return true
	}
	val := i.Status.NetworkConfig.Mode
	switch val {
	case corev1.ClusterConfig_Status_NetworkConfig_V4_ONLY, corev1.ClusterConfig_Status_NetworkConfig_DUAL_STACK, corev1.ClusterConfig_Status_NetworkConfig_MODE_DEFAULT:
		return true
	default:
		return false
	}
}

func (i *ClusterConfig) HasV6() bool {
	if i == nil || i.Status == nil || i.Status.NetworkConfig == nil {
		return true
	}
	val := i.Status.NetworkConfig.Mode
	switch val {
	case corev1.ClusterConfig_Status_NetworkConfig_V6_ONLY, corev1.ClusterConfig_Status_NetworkConfig_DUAL_STACK, corev1.ClusterConfig_Status_NetworkConfig_MODE_DEFAULT:
		return true
	default:
		return false
	}
}

func (c *ClusterConfig) GetGatewayPortWireGuard() uint32 {
	if c.Status.NetworkConfig == nil || c.Status.NetworkConfig.Wireguard == nil || c.Status.NetworkConfig.Wireguard.GatewayPort == 0 {
		return 53820
	}

	return c.Status.NetworkConfig.Wireguard.GatewayPort
}

func (c *ClusterConfig) GetGatewayPorQUICv0() uint32 {
	if c.Status.NetworkConfig == nil || c.Status.NetworkConfig.Quicv0 == nil || c.Status.NetworkConfig.Quicv0.GatewayPort == 0 {
		return 8443
	}

	return c.Status.NetworkConfig.Quicv0.GatewayPort
}

func (c *ClusterConfig) GetGatewayPortQUICv0() uint32 {
	if c.Status.NetworkConfig == nil || c.Status.NetworkConfig.Quicv0 == nil || c.Status.NetworkConfig.Quicv0.GatewayPort == 0 {
		return 8443
	}

	return c.Status.NetworkConfig.Quicv0.GatewayPort
}

func (c *ClusterConfig) GetDevMTUWireGuard() int {
	if c.Status.NetworkConfig == nil || c.Status.NetworkConfig.Wireguard == nil || c.Status.NetworkConfig.Wireguard.Mtu == 0 {
		return 1280
	}

	return int(c.Status.NetworkConfig.Wireguard.Mtu)
}

func (c *ClusterConfig) GetDevMTUQUIV0() int {
	const defaultValue = 1280
	if c.Status.NetworkConfig == nil || c.Status.NetworkConfig.Quicv0 == nil || c.Status.NetworkConfig.Quicv0.Mtu == 0 {
		return defaultValue
	}

	if c.Status.NetworkConfig.Quicv0.Mtu > defaultValue {
		return defaultValue
	}

	return int(c.Status.NetworkConfig.Quicv0.Mtu)
}

func (c *Secret) SetCertificate(chainPEM, privateKeyPEM string) {
	if c == nil {
		return
	}
	if c.Spec == nil {
		c.Spec = &corev1.Secret_Spec{}
	}
	c.Spec.Data = &corev1.Secret_Spec_Data{
		Type: &corev1.Secret_Spec_Data_Value{
			Value: chainPEM,
		},
	}
	c.Data = &corev1.Secret_Data{
		Type: &corev1.Secret_Data_Value{
			Value: privateKeyPEM,
		},
	}
}

func (c *Secret) GetCertificateChainAndKey() ([]byte, []byte, error) {
	chain := c.GetSpecValueBytes()
	key := c.GetValueBytes()
	if len(chain) == 0 || len(key) == 0 {
		return nil, nil, errors.Errorf("Could not find certificate chain and key")
	}

	return chain, key, nil
}

func (r *Region) IsDefault() bool {
	return r.GetMetadata().GetName() == "default"
}

type Authenticator struct {
	*corev1.Authenticator
}

func ToAuthenticator(a *corev1.Authenticator) *Authenticator {
	return &Authenticator{
		Authenticator: a,
	}
}

func (s *Config) GetValueStr() string {
	if s.Data == nil {
		return ""
	}
	switch s.Data.Type.(type) {
	case *corev1.Config_Data_Value:
		return s.Data.GetValue()
	case *corev1.Config_Data_ValueBytes:
		return string(s.Data.GetValueBytes())
	default:
		return ""
	}
}

func (s *Config) GetValueBytes() []byte {
	return []byte(s.GetValueStr())
}

func (l *Service) BackendSchemeByConfig(cfg *corev1.Service_Spec_Config) string {
	eps := l.GetAllUpstreamEndpointsByConfig(cfg)
	if len(eps) == 0 {
		return "tcp"
	}
	u, err := url.Parse(eps[0].Url)
	if err != nil || u == nil {
		return "tcp"
	}
	return u.Scheme
}

func (l *Service) BackendScheme() string {
	return l.BackendSchemeByConfig(l.Spec.Config)
}

func (s *Service) IsUpstreamHTTP2ByConfig(cfg *corev1.Service_Spec_Config) bool {
	if s.IsGRPC() {
		return true
	}
	if !s.IsHTTP() {
		return false
	}
	if cfg != nil && cfg.GetHttp() != nil && cfg.GetHttp().IsUpstreamHTTP2 {
		return true
	}
	if cfg != nil && cfg.GetMcp() != nil && cfg.GetMcp().IsUpstreamHTTP2 {
		return true
	}
	if cfg != nil && cfg.GetLlm() != nil && cfg.GetLlm().IsUpstreamHTTP2 {
		return true
	}
	switch s.BackendSchemeByConfig(cfg) {
	case "grpc", "h2c":
		return true
	default:
		return false
	}
}

func (s *Service) IsUpstreamHTTP2() bool {
	return s.IsUpstreamHTTP2ByConfig(s.Spec.Config)
}

func (s *Session) HasDeviceProof(binding *corev1.Device_Status_Binding) bool {
	if s.Session == nil || s.Status == nil || s.Status.DeviceProof == nil {
		return false
	}

	switch s.Status.DeviceProof.Type {
	case corev1.Session_Status_DeviceProof_HARDWARE_KEY:
		return true
	case corev1.Session_Status_DeviceProof_PROBE,
		corev1.Session_Status_DeviceProof_VENDOR_SIGNED:
		return binding.GetUid() != "" && s.Status.DeviceProof.BindingUID == binding.GetUid()
	default:
		return false
	}
}

func (s *Session) GetDeviceAssurance(binding *corev1.Device_Status_Binding) corev1.Device_Status_Binding_Assurance {
	if !s.HasDeviceProof(binding) {
		return min(binding.GetAssurance(), corev1.Device_Status_Binding_IDENTIFIER)
	}

	switch s.Status.DeviceProof.Type {
	case corev1.Session_Status_DeviceProof_PROBE:
		return min(binding.GetAssurance(), corev1.Device_Status_Binding_PROVIDER_ID)
	case corev1.Session_Status_DeviceProof_VENDOR_SIGNED:
		return min(binding.GetAssurance(), corev1.Device_Status_Binding_SIGNED)
	default:
		return binding.GetAssurance()
	}
}

func (d *Device) IsPostureUsable(now time.Time) bool {
	if d.Device == nil || d.Status == nil || d.Status.Posture == nil || d.Status.Binding == nil {
		return false
	}

	if d.Status.Binding.State != corev1.Device_Status_Binding_ACCEPTED ||
		d.Status.Binding.Validity != corev1.Device_Status_Binding_VALID {
		return false
	}

	if !d.Status.Posture.ExpiresAt.IsValid() {
		return false
	}

	return now.Before(d.Status.Posture.ExpiresAt.AsTime())
}

func IsRiskUsable(risk *corev1.RiskState, now time.Time) bool {
	if risk == nil || risk.Level == corev1.RiskState_LEVEL_UNSET || !risk.ExpiresAt.IsValid() {
		return false
	}

	return now.Before(risk.ExpiresAt.AsTime())
}

func GetEffectiveUser(usr *corev1.User, now time.Time) *corev1.User {
	if usr.GetStatus().GetRisk() == nil || IsRiskUsable(usr.Status.Risk, now) {
		return usr
	}

	ret := proto.Clone(usr).(*corev1.User)
	ret.Status.Risk = nil

	return ret
}

func GetEffectiveSession(sess *corev1.Session, now time.Time) *corev1.Session {
	if sess.GetStatus().GetRisk() == nil || IsRiskUsable(sess.Status.Risk, now) {
		return sess
	}

	ret := proto.Clone(sess).(*corev1.Session)
	ret.Status.Risk = nil

	return ret
}
