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

package octovigil

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/ccctl"
	"github.com/octelium/octelium/cluster/common/celengine"
	"github.com/octelium/octelium/cluster/common/commoninit"
	"github.com/octelium/octelium/cluster/common/grpcutils"
	"github.com/octelium/octelium/cluster/common/healthcheck"
	"github.com/octelium/octelium/cluster/common/jwkctl"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/octovigilc"
	"github.com/octelium/octelium/cluster/common/oscope"
	"github.com/octelium/octelium/cluster/common/rscutils"
	"github.com/octelium/octelium/cluster/common/spiffec"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/common/watchers"
	"github.com/octelium/octelium/cluster/octovigil/octovigil/acache"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/ldflags"
	"github.com/pkg/errors"
	"go.uber.org/zap"
	"google.golang.org/grpc"

	devicecontroller "github.com/octelium/octelium/cluster/octovigil/octovigil/controllers/devices"
	groupcontroller "github.com/octelium/octelium/cluster/octovigil/octovigil/controllers/groups"
	nscontroller "github.com/octelium/octelium/cluster/octovigil/octovigil/controllers/namespaces"
	policycontroller "github.com/octelium/octelium/cluster/octovigil/octovigil/controllers/policies"
	ptctl "github.com/octelium/octelium/cluster/octovigil/octovigil/controllers/policytemplates"
	svccontroller "github.com/octelium/octelium/cluster/octovigil/octovigil/controllers/services"
	sesscontroller "github.com/octelium/octelium/cluster/octovigil/octovigil/controllers/sessions"
	usercontroller "github.com/octelium/octelium/cluster/octovigil/octovigil/controllers/users"
)

const (
	watchResyncInterval = 10 * time.Minute
	shutdownTimeout     = 5 * time.Second
)

type Server struct {
	octeliumC octeliumc.ClientInterface

	cache  *acache.Cache
	jwkCtl *jwkctl.Controller
	domain string

	v4Prefix *netip.Prefix
	v6Prefix *netip.Prefix

	celEngine *celengine.CELEngine

	grpcSrv          *grpc.Server
	ccCtl            *ccctl.Controller
	policyTriggerCtl *policyTriggerCtl

	coreSrv *admin.Server
}

type policyTriggerCtl struct {
	sync.RWMutex
	ptMap map[string]*corev1.PolicyTrigger
}

func (c *policyTriggerCtl) SetPolicyTrigger(i *corev1.PolicyTrigger) error {
	c.Lock()
	defer c.Unlock()

	c.ptMap[i.Metadata.Uid] = i
	return nil
}

func (c *policyTriggerCtl) DeletePolicyTrigger(i *corev1.PolicyTrigger) error {
	c.Lock()
	defer c.Unlock()

	delete(c.ptMap, i.Metadata.Uid)
	return nil
}

func (c *policyTriggerCtl) getPolicyTriggers() []*corev1.PolicyTrigger {
	c.RLock()
	defer c.RUnlock()

	ret := make([]*corev1.PolicyTrigger, 0, len(c.ptMap))
	for _, pt := range c.ptMap {
		ret = append(ret, pt)
	}

	return ret
}

func New(ctx context.Context, octeliumC octeliumc.ClientInterface) (*Server, error) {

	aCache, err := acache.NewCache()
	if err != nil {
		return nil, err
	}

	coreSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  octeliumC,
		IsEmbedded: true,
	})
	if err != nil {
		return nil, err
	}

	ret := &Server{
		octeliumC: octeliumC,
		cache:     aCache,
		policyTriggerCtl: &policyTriggerCtl{
			ptMap: make(map[string]*corev1.PolicyTrigger),
		},
		coreSrv: coreSrv,
	}

	cc, err := octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		return nil, err
	}
	ret.domain = cc.Status.Domain

	if cc.Status.Network.ClusterNetwork.V4 != "" {
		v4Prefix, err := netip.ParsePrefix(cc.Status.Network.ClusterNetwork.V4)
		if err != nil {
			return nil, err
		}
		ret.v4Prefix = &v4Prefix
	}

	if cc.Status.Network.ClusterNetwork.V6 != "" {
		v6Prefix, err := netip.ParsePrefix(cc.Status.Network.ClusterNetwork.V6)
		if err != nil {
			return nil, err
		}
		ret.v6Prefix = &v6Prefix
	}

	jwkCtl, err := jwkctl.NewJWKController(ctx, octeliumC, &jwkctl.Opts{
		IsVerificationMode: func() bool {
			if ldflags.IsTest() {
				return false
			}
			return true
		}(),
	})
	if err != nil {
		return nil, err
	}

	ret.jwkCtl = jwkCtl

	ret.celEngine, err = celengine.New(ctx, &celengine.Opts{})
	if err != nil {
		return nil, err
	}

	ret.ccCtl, err = ccctl.New(ctx, octeliumC, &ccctl.Opts{})
	if err != nil {
		return nil, err
	}

	return ret, nil
}

type PolicyTriggerCtlI interface {
	SetPolicyTrigger(i *corev1.PolicyTrigger) error
	DeletePolicyTrigger(i *corev1.PolicyTrigger) error
}

func (s *Server) GetPolicyTriggerCtl() PolicyTriggerCtlI {
	return s.policyTriggerCtl
}

func (s *Server) GetCache() *acache.Cache {
	return s.cache
}

func (s *Server) Close() error {
	err := s.cache.Close()
	if s.grpcSrv != nil {
		s.grpcSrv.Stop()
	}
	return err
}

func (s *Server) getReqCtx(di *acache.DownstreamInfo, req *corev1.RequestContext_Request, svc *corev1.Service) *corev1.RequestContext {

	var reqCtx *corev1.RequestContext

	if s.isAnonymousAuthorizationEnabled(svc) {
		reqCtx = &corev1.RequestContext{
			Service: svc,
			Request: req,
		}
	} else {
		now := time.Now()
		reqCtx = &corev1.RequestContext{
			User:    ucorev1.GetEffectiveUser(di.User, now),
			Device:  getEffectiveDevice(di.Device, di.Session, now),
			Service: svc,
			Session: ucorev1.GetEffectiveSession(di.Session, now),
			Groups:  di.Groups,
			Request: req,
		}
	}

	reqCtx.Namespace, _ = s.cache.GetNamespace(svc.Status.NamespaceRef.Uid)

	return reqCtx
}

func getEffectiveDevice(dev *corev1.Device, sess *corev1.Session, now time.Time) *corev1.Device {
	if dev == nil || dev.Status == nil {
		return dev
	}

	assurance := ucorev1.ToSession(sess).GetDeviceAssurance(dev.Status.Binding)
	isCapped := assurance != dev.Status.Binding.GetAssurance()
	isPostureUsable := dev.Status.Posture == nil || ucorev1.ToDevice(dev).IsPostureUsable(now)

	if isPostureUsable && dev.Status.ProbeAttempt == nil && !isCapped {
		return dev
	}

	ret := pbutils.Clone(dev).(*corev1.Device)
	if !isPostureUsable {
		ret.Status.Posture = nil
	}
	ret.Status.ProbeAttempt = nil

	if isCapped {
		ret.Status.Binding.Assurance = assurance
	}

	return ret
}

func (s *Server) getConnectionIdentifier(r *coctovigilv1.DoAuthenticateAndAuthorizeRequest) (string, *jwkctl.AccessTokenClaims, error) {
	if r == nil {
		return "", nil, newUnauthenticatedErr(metrics.SessionValidationFailureReasonAccessTokenMissing, "Nil req")
	}

	if r.Service == nil {
		return "", nil, newUnauthenticatedErr(metrics.SessionValidationFailureReasonAccessTokenMissing, "Nil Service")
	}

	if r.Request == nil {
		return "", nil, newUnauthenticatedErr(metrics.SessionValidationFailureReasonAccessTokenMissing, "Nil DownstreamRequest")
	}

	svc := r.Service

	req := r.Request

	if req.Source != nil && req.Source.Address != "" && s.isAddressFromClient(req.Source.Address) {
		return req.Source.Address, nil, nil
	}

	if svc.Spec.IsPublic {
		if hdr := s.getHTTPHeadersFromReq(req); hdr != nil {
			if tkn, err := s.getAccessTokenFromHTTPHeader(hdr); err == nil {
				claims, err := s.jwkCtl.VerifyAccessToken(tkn)
				switch {
				case errors.Is(err, jwkctl.ErrTokenExpired):
					return "", nil, newUnauthenticatedErr(
						metrics.SessionValidationFailureReasonAccessTokenExpired, err.Error())
				case err != nil:
					return "", nil, newUnauthenticatedErr(
						metrics.SessionValidationFailureReasonAccessTokenInvalid, err.Error())
				}

				return claims.SessionUID, claims, nil
			}
		}
	}

	return "", nil, newUnauthenticatedErr(metrics.SessionValidationFailureReasonAccessTokenMissing,
		"Could not find Connection identifier. This is not client connection and there are no auth headers")
}

func (s *Server) getHTTPHeadersFromReq(req *coctovigilv1.DownstreamRequest) map[string]string {
	if req.Request == nil {
		return nil
	}

	return ucorev1.GetRequestHTTP(req.Request).GetHeaders()
}

func (s *Server) isAddressFromClient(addrStr string) bool {
	addr, err := netip.ParseAddr(addrStr)
	if err != nil {
		return false
	}

	if s.v6Prefix != nil && s.v6Prefix.Contains(addr) {
		return true
	}

	if s.v4Prefix != nil && s.v4Prefix.Contains(addr) {
		return true
	}

	return false
}

func (s *Server) getAccessTokenFromHTTPHeader(hdr map[string]string) (string, error) {
	if hdr == nil {
		return "", errors.Errorf("HTTP request headers do not exist")
	}

	if authHdr, ok := hdr["x-octelium-auth"]; ok && authHdr != "" {
		return authHdr, nil
	}

	if cookieVal, ok := hdr["cookie"]; ok && cookieVal != "" {
		header := http.Header{}
		header.Add("Cookie", cookieVal)
		request := http.Request{Header: header}
		if cookie, err := request.Cookie("octelium_auth"); err == nil && cookie.Value != "" {
			return cookie.Value, nil
		}
	}

	if authHdr, ok := hdr["authorization"]; ok && strings.HasPrefix(authHdr, "Bearer ") {
		return strings.TrimPrefix(authHdr, "Bearer "), nil
	}

	return "", errors.Errorf("Could not find jwt neither in header or cookie")
}

var UnauthenticatedErr = errors.New("Vigil Unauthenticated error")

type unauthenticatedError struct {
	reason  string
	message string
}

func newUnauthenticatedErr(reason, message string) error {
	return &unauthenticatedError{
		reason:  reason,
		message: message,
	}
}

func (e *unauthenticatedError) Error() string {
	return fmt.Sprintf("%s: %s", e.message, UnauthenticatedErr.Error())
}

func (e *unauthenticatedError) Unwrap() error {
	return UnauthenticatedErr
}

var errSessionNotFound = newUnauthenticatedErr(
	metrics.SessionValidationFailureReasonSessionNotFound, "The Session is not found")

func (s *Server) Authenticate(ctx context.Context, req *coctovigilv1.DoAuthenticateAndAuthorizeRequest) (*acache.DownstreamInfo, error) {
	return s.authenticate(ctx, req)
}

func (s *Server) authenticate(ctx context.Context, req *coctovigilv1.DoAuthenticateAndAuthorizeRequest) (*acache.DownstreamInfo, error) {

	sessID, tknClaims, err := s.getConnectionIdentifier(req)
	if err != nil {
		return nil, err
	}

	di, err := s.getDownstreamInfo(ctx, sessID)
	if err != nil {
		if errors.Is(err, acache.SessionNotFound) {
			return nil, errSessionNotFound
		}
		return nil, errors.Errorf("Could not get downstream info from identifier: %+v", err)
	}

	if tknClaims != nil && !isValidTokenClaims(tknClaims, di.Session) {
		di, err = s.getDownstreamInfoFromSessionUID(ctx, tknClaims.SessionUID)
		if err != nil {
			if errors.Is(err, acache.SessionNotFound) {
				return nil, errSessionNotFound
			}
			return nil, errors.Errorf("Could not get downstream info from Session UID: %+v", err)
		}

		if !isValidTokenClaims(tknClaims, di.Session) {
			return nil, newUnauthenticatedErr(
				metrics.SessionValidationFailureReasonAccessTokenReplaced, "Token claims are not valid")
		}
	}

	if ucorev1.ToSession(di.Session).IsExpired() {
		return nil, newUnauthenticatedErr(
			metrics.SessionValidationFailureReasonSessionExpired, "The Session is expired")
	}

	return di, nil
}

func (s *Server) GetDownstreamInfo(ctx context.Context, identifier string) (*acache.DownstreamInfo, error) {
	return s.getDownstreamInfo(ctx, identifier)
}

func isValidTokenClaims(claims *jwkctl.AccessTokenClaims, sess *corev1.Session) bool {
	return claims.SessionUID == sess.Metadata.Uid &&
		sess.Status.Authentication != nil &&
		claims.TokenID == sess.Status.Authentication.TokenID
}

func (s *Server) getDownstreamInfo(ctx context.Context, identifier string) (*acache.DownstreamInfo, error) {
	di, err := s.cache.GetDownstreamInfoBySessionIdentifier(identifier)
	if err != nil {
		if !errors.Is(err, acache.SessionNotFound) || !govalidator.IsUUIDv4(identifier) {
			return nil, err
		}

		return s.getDownstreamInfoFromSessionUID(ctx, identifier)
	}

	if err := s.setDownstreamInfoDependencies(ctx, di); err != nil {
		return nil, err
	}

	return di, nil
}

func (s *Server) getDownstreamInfoFromSessionUID(ctx context.Context, uid string) (*acache.DownstreamInfo, error) {
	sess, err := s.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
	if err != nil {
		if grpcerr.IsNotFound(err) {
			return nil, acache.SessionNotFound
		}
		return nil, err
	}

	di, err := s.cache.GetDownstreamInfo(sess)
	if err != nil {
		return nil, err
	}

	if err := s.setDownstreamInfoDependencies(ctx, di); err != nil {
		return nil, err
	}

	return di, nil
}

func (s *Server) setDownstreamInfoDependencies(ctx context.Context, di *acache.DownstreamInfo) error {
	var err error

	if di.User == nil && di.Session.Status.UserRef != nil {
		di.User, err = s.octeliumC.CoreC().GetUser(ctx,
			&rmetav1.GetOptions{Uid: di.Session.Status.UserRef.Uid})
		if err != nil {
			return err
		}
	}

	if di.Device == nil && di.Session.Status.DeviceRef != nil {
		di.Device, err = s.octeliumC.CoreC().GetDevice(ctx,
			&rmetav1.GetOptions{Uid: di.Session.Status.DeviceRef.Uid})
		if err != nil {
			return err
		}
	}

	if di.User == nil || len(di.Groups) == len(di.User.Spec.Groups) {
		return nil
	}

	di.Groups = nil
	for _, name := range di.User.Spec.Groups {
		grp, err := s.cache.GetGroup(name)
		if err != nil {
			if !s.cache.IsErrNotFound(err) {
				return err
			}

			grp, err = s.octeliumC.CoreC().GetGroup(ctx, &rmetav1.GetOptions{Name: name})
			if err != nil {
				if grpcerr.IsNotFound(err) {
					continue
				}
				return err
			}
		}

		di.Groups = append(di.Groups, grp)
	}

	return nil
}

type AuthenticateAndAuthorizeRequest struct {
	Service *corev1.Service
	Request *coctovigilv1.DownstreamRequest
}

type AuthenticateAndAuthorizeResponse struct {
	IsAuthenticated             bool
	IsAuthorized                bool
	RequestContext              *corev1.RequestContext
	AuthorizationDecisionReason *corev1.AccessLog_Entry_Common_Reason
}

func (s *Server) AuthenticateAndAuthorize(ctx context.Context, req *coctovigilv1.DoAuthenticateAndAuthorizeRequest) (*coctovigilv1.AuthenticateAndAuthorizeResponse, error) {
	if req == nil {
		return nil, grpcutils.InvalidArg("Nil request")
	}
	if req.Service == nil {
		return nil, grpcutils.InvalidArg("Nil Service")
	}
	ret := &coctovigilv1.AuthenticateAndAuthorizeResponse{}
	if req.Request == nil {
		return ret, nil
	}

	if s.isAnonymousAuthorizationEnabled(req.Service) {
		ret.RequestContext = s.getReqCtx(nil, req.Request.Request, req.Service)
	} else {
		downstreamInfo, err := s.authenticate(ctx, req)
		if err != nil {
			zap.L().Debug("Could not authenticate", zap.Error(err))
			var authErr *unauthenticatedError
			if errors.As(err, &authErr) {
				addSessionValidationFailure(ctx, authErr.reason)
				return ret, nil
			}
			return nil, err
		}

		ret.IsAuthenticated = true
		ret.RequestContext = s.getReqCtx(downstreamInfo, req.Request.Request, req.Service)
	}

	if req.AuthenticateOnly {
		return ret, nil
	}

	isAuthorized, reason, err := s.isAuthorized(ctx, ret.RequestContext, req.Additional)
	if err != nil {
		return nil, err
	}

	ret.IsAuthorized = isAuthorized
	ret.AuthorizationDecisionReason = reason

	if isAuthorized {
		if err := s.setServiceConfig(ctx, ret); err != nil {
			zap.L().Warn("Could not setServiceConfig", zap.Error(err))
			addEvaluationFailure(ctx, metrics.EvaluationStageDynamicConfig, err)
			return nil, err
		}
	}

	return ret, nil
}

func (s *Server) setServiceConfig(ctx context.Context, resp *coctovigilv1.AuthenticateAndAuthorizeResponse) error {

	reqCtx := resp.RequestContext
	svc := reqCtx.Service
	if svc.Spec.DynamicConfig == nil || len(svc.Spec.DynamicConfig.Rules) < 1 {
		return nil
	}

	ctx = celengine.WithOPAInputCache(ctx)

	reqCtxMap, err := s.getReqCtxMap(reqCtx)
	if err != nil {
		return err
	}

	inputMap := map[string]any{
		"ctx": reqCtxMap,
	}

	for _, rule := range svc.Spec.DynamicConfig.Rules {
		if isBodyOmitted(reqCtx) && celengine.IsBodyCondition(rule.Condition) {
			return errors.Wrap(errBodyOmitted, "Cannot evaluate the DynamicConfig rule condition")
		}

		isMatch, err := s.celEngine.EvalCondition(ctx, rule.Condition, inputMap)
		if err != nil {
			zap.L().Warn("Could not evalCondition for dynamicConfig rule",
				zap.Any("cond", rule.Condition), zap.Error(err))
			return err
		}
		if isMatch {
			if isBodyOmitted(reqCtx) && (celengine.IsBodyExpression(rule.GetEval()) ||
				celengine.IsBodyExpression(rule.GetOpa())) {
				return errors.Wrap(errBodyOmitted, "Cannot evaluate the DynamicConfig rule")
			}

			switch rule.Type.(type) {
			case *corev1.Service_Spec_DynamicConfig_Rule_ConfigName:
				resp.ServiceConfigName = rule.GetConfigName()
				return nil
			case *corev1.Service_Spec_DynamicConfig_Rule_Eval:
				cfgMap, err := s.celEngine.EvalPolicyMapStrAny(ctx, rule.GetEval(), inputMap)
				if err != nil {
					return err
				}
				cfg := &corev1.Service_Spec_Config{}
				if err := pbutils.UnmarshalFromMap(cfgMap, cfg); err != nil {
					return err
				}
				if err := s.coreSrv.ValidateServiceConfig(ctx, cfg, svc, true); err != nil {
					return err
				}
				resp.Config = rscutils.GetMergedServiceConfig(cfg, svc)
				return nil
			case *corev1.Service_Spec_DynamicConfig_Rule_Opa:
				cfgMap, err := s.celEngine.OPAEvalPolicyMapStrAny(ctx, rule.GetOpa(), inputMap)
				if err != nil {
					return err
				}
				cfg := &corev1.Service_Spec_Config{}
				if err := pbutils.UnmarshalFromMap(cfgMap, cfg); err != nil {
					return err
				}
				if err := s.coreSrv.ValidateServiceConfig(ctx, cfg, svc, true); err != nil {
					return err
				}
				resp.Config = rscutils.GetMergedServiceConfig(cfg, svc)
				return nil
			}
		}
	}

	return nil
}

func (s *Server) DoAuthorize(ctx context.Context,
	req *corev1.RequestContext, additional *coctovigilv1.Authorization) (*coctovigilv1.AuthorizeResponse, error) {
	if err := validateAuthorization(additional); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, grpcutils.InvalidArg("Nil request")
	}

	now := time.Now()

	isAuthorized, reason, err := s.isAuthorized(withEvaluationTest(ctx), &corev1.RequestContext{
		User:      ucorev1.GetEffectiveUser(req.User, now),
		Device:    getEffectiveDevice(req.Device, req.Session, now),
		Service:   req.Service,
		Session:   ucorev1.GetEffectiveSession(req.Session, now),
		Groups:    req.Groups,
		Request:   req.Request,
		Namespace: req.Namespace,
	}, additional)
	if err != nil {
		return nil, err
	}

	return &coctovigilv1.AuthorizeResponse{
		IsAuthorized: isAuthorized,
		Reason:       reason,
	}, nil
}

func (s *Server) isAuthorized(ctx context.Context,
	req *corev1.RequestContext,
	additional *coctovigilv1.Authorization) (_ bool, _ *corev1.AccessLog_Entry_Common_Reason, err error) {
	defer recoverRequest("isAuthorized", &err)

	if req == nil {
		return false, nil, errors.Errorf("Nil request")
	}
	if s.isAnonymousAuthorizationEnabled(req.Service) {
		return s.isAuthorizedAnonymous(ctx, req, additional)
	}

	reason := &corev1.AccessLog_Entry_Common_Reason{}
	if req.User == nil {
		return false, nil, errors.Errorf("Nil User")
	}
	if req.Session == nil {
		return false, nil, errors.Errorf("Nil Session")
	}
	if req.Service == nil {
		return false, nil, errors.Errorf("Nil Service")
	}

	sess := req.Session
	sessI := ucorev1.ToSession(sess)

	switch sess.Spec.State {
	case corev1.Session_Spec_ACTIVE:
	default:
		reason.Type = corev1.AccessLog_Entry_Common_Reason_SESSION_NOT_ACTIVE
		reason.Details = &corev1.AccessLog_Entry_Common_Reason_Details{
			Type: &corev1.AccessLog_Entry_Common_Reason_Details_SessionNotActive_{
				SessionNotActive: &corev1.AccessLog_Entry_Common_Reason_Details_SessionNotActive{
					State: sess.Spec.State,
				},
			},
		}
		return false, reason, nil
	}

	if sessI.IsExpired() {
		reason.Type = corev1.AccessLog_Entry_Common_Reason_SESSION_EXPIRED
		return false, reason, nil
	}

	if !sessI.HasValidAccessToken() {
		reason.Type = corev1.AccessLog_Entry_Common_Reason_ACCESS_TOKEN_EXPIRED
		return false, reason, nil
	}

	if req.Session.Status.IsLocked {
		reason.Type = corev1.AccessLog_Entry_Common_Reason_SESSION_LOCKED
		return false, reason, nil
	}

	if req.User.Status.IsLocked {
		reason.Type = corev1.AccessLog_Entry_Common_Reason_USER_LOCKED
		return false, reason, nil
	}

	switch req.Session.Status.AuthenticatorAction {
	case corev1.Session_Status_AUTHENTICATOR_ACTION_UNSET:
	case corev1.Session_Status_AUTHENTICATION_REQUIRED:
		reason.Type = corev1.AccessLog_Entry_Common_Reason_AUTHENTICATOR_AUTHENTICATION_REQUIRED
		return false, reason, nil
	case corev1.Session_Status_REGISTRATION_REQUIRED:
		reason.Type = corev1.AccessLog_Entry_Common_Reason_AUTHENTICATOR_REGISTRATION_REQUIRED
		return false, reason, nil
	case corev1.Session_Status_AUTHENTICATION_RECOMMENDED,
		corev1.Session_Status_REGISTRATION_RECOMMENDED:
	default:
		return false, reason, errors.Errorf("Unhandled authenticatorAction")
	}

	if req.Device != nil &&
		req.Device.Spec.State != corev1.Device_Spec_ACTIVE {
		reason.Type = corev1.AccessLog_Entry_Common_Reason_DEVICE_NOT_ACTIVE
		return false, reason, nil
	}

	if req.Device != nil && req.Device.Status.IsLocked {
		reason.Type = corev1.AccessLog_Entry_Common_Reason_DEVICE_LOCKED
		return false, reason, nil
	}

	if req.User.Spec.IsDisabled {
		reason.Type = corev1.AccessLog_Entry_Common_Reason_USER_DEACTIVATED
		return false, reason, nil
	}

	if (!req.Service.Spec.IsPublic) && (!ucorev1.ToSession(req.Session).IsClient()) {
		reason.Type = corev1.AccessLog_Entry_Common_Reason_SESSION_CLIENT_TYPE_INVALID
		return false, reason, nil
	}

	if req.Service.Spec.IsPublic && req.Session.Status.Type == corev1.Session_Status_CLIENTLESS {
		if cc := s.ccCtl.Get(); cc != nil && cc.Spec.Ingress != nil && cc.Spec.Ingress.UseForwardedForHeader {
			if hdrs := ucorev1.GetRequestHTTP(req.Request).GetHeaders(); hdrs != nil {
				ipAddr := hdrs[strings.ToLower(vutils.GetDownstreamIPHeaderCanonical())]
				if ipAddr != "" && req.Session.Status.Authentication != nil &&
					req.Session.Status.Authentication.Info != nil &&
					req.Session.Status.Authentication.Info.Downstream != nil &&
					req.Session.Status.Authentication.Info.Downstream.IpAddress != "" {
					if ipAddr != req.Session.Status.Authentication.Info.Downstream.IpAddress {
						reason.Type = corev1.AccessLog_Entry_Common_Reason_SESSION_IP_ADDRESS_MISMATCH
						return false, reason, nil
					}
				}
			}
		}
	}

	if !oscope.IsAuthorizedByScopes(req) {
		reason.Type = corev1.AccessLog_Entry_Common_Reason_SCOPE_UNAUTHORIZED
		return false, reason, nil
	}

	ctx, cancelFn := context.WithTimeout(ctx, 2*time.Second)
	defer cancelFn()

	resp, err := s.getDecision(ctx, &getDecisionReq{
		i:          req,
		additional: additional,
	})
	if err != nil {
		return false, reason, err
	}

	if resp.decision == matchDecisionMATCH_YES {
		return resp.effect == corev1.Policy_Spec_Rule_ALLOW,
			resp.reason, nil
	}

	reason = &corev1.AccessLog_Entry_Common_Reason{
		Type: corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH,
	}
	return false, reason, nil

}

func (s *Server) isAnonymousAuthorizationEnabled(svc *corev1.Service) bool {
	return svc != nil &&
		svc.Spec.IsAnonymous &&
		svc.Spec.Authorization != nil &&
		svc.Spec.Authorization.EnableAnonymous
}

func (s *Server) isAuthorizedAnonymous(ctx context.Context,
	req *corev1.RequestContext, additional *coctovigilv1.Authorization) (bool, *corev1.AccessLog_Entry_Common_Reason, error) {
	ctx, cancelFn := context.WithTimeout(ctx, 2*time.Second)
	defer cancelFn()

	reason := &corev1.AccessLog_Entry_Common_Reason{}

	resp, err := s.getDecision(ctx, &getDecisionReq{
		i:          req,
		additional: additional,
	})
	if err != nil {
		return false, reason, err
	}

	if resp.decision == matchDecisionMATCH_YES {
		return resp.effect == corev1.Policy_Spec_Rule_ALLOW,
			resp.reason, nil
	}

	reason = &corev1.AccessLog_Entry_Common_Reason{
		Type: corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH,
	}

	return resp.effect == corev1.Policy_Spec_Rule_ALLOW, reason, nil
}

func Run(ctx context.Context) error {
	if err := commoninit.Run(ctx, nil); err != nil {
		return err
	}
	zap.L().Debug("Starting running Octovigil")

	octeliumC, err := octeliumc.NewClient(ctx)
	if err != nil {
		return err
	}

	s, err := New(ctx, octeliumC)
	if err != nil {
		return err
	}
	if err := s.run(ctx); err != nil {
		return err
	}

	if err := s.runWatchers(ctx, watchResyncInterval); err != nil {
		return err
	}

	healthcheck.Run(vutils.HealthCheckPortMain)
	zap.L().Info("Octovigil is now running")

	<-ctx.Done()

	zap.L().Debug("Received TERM signal. Shutting down...")
	s.shutdown(shutdownTimeout)

	return nil
}

func (s *Server) shutdown(timeout time.Duration) {
	doneCh := make(chan struct{})
	go func() {
		s.grpcSrv.GracefulStop()
		close(doneCh)
	}()

	select {
	case <-doneCh:
	case <-time.After(timeout):
		zap.L().Warn("Timed out waiting for gRPC server to stop")
	}
}

func (s *Server) runWatchers(ctx context.Context, resyncInterval time.Duration) error {
	watcher := watchers.NewCoreV1(s.octeliumC)
	opts := &watchers.Opts{
		ResyncInterval: resyncInterval,
		RecoverPanics:  true,
	}

	usrCtl := usercontroller.NewController(s.GetCache())
	groupCtl := groupcontroller.NewController(s.GetCache())
	deviceCtl := devicecontroller.NewController(s.GetCache())
	sessCtl := sesscontroller.NewController(s.GetCache())
	svcCtl := svccontroller.NewController(s.GetCache())
	policyCtl := policycontroller.NewController(s.GetCache())

	nsCtl := nscontroller.NewController(s.GetCache())
	ptCtl := ptctl.NewController(s.policyTriggerCtl)

	if err := watcher.User(ctx, opts, usrCtl.OnAdd, usrCtl.OnUpdate, usrCtl.OnDelete); err != nil {
		return err
	}

	if err := watcher.Group(ctx, opts, groupCtl.OnAdd, groupCtl.OnUpdate, groupCtl.OnDelete); err != nil {
		return err
	}

	if err := watcher.Namespace(ctx, opts, nsCtl.OnAdd, nsCtl.OnUpdate, nsCtl.OnDelete); err != nil {
		return err
	}

	if err := watcher.Device(ctx, opts, deviceCtl.OnAdd, deviceCtl.OnUpdate, deviceCtl.OnDelete); err != nil {
		return err
	}

	if err := watcher.Session(ctx, opts, sessCtl.OnAdd, sessCtl.OnUpdate, sessCtl.OnDelete); err != nil {
		return err
	}

	if err := watcher.Service(ctx, opts, svcCtl.OnAdd, svcCtl.OnUpdate, svcCtl.OnDelete); err != nil {
		return err
	}

	if err := watcher.Policy(ctx, opts, policyCtl.OnAdd, policyCtl.OnUpdate, policyCtl.OnDelete); err != nil {
		return err
	}

	return watcher.PolicyTrigger(ctx, opts, ptCtl.OnAdd, ptCtl.OnUpdate, ptCtl.OnDelete)
}

func (s *Server) run(ctx context.Context) error {

	if err := s.ccCtl.Run(ctx); err != nil {
		return err
	}

	if err := s.jwkCtl.Run(ctx); err != nil {
		return err
	}

	cred, err := spiffec.GetGRPCServerCred(ctx, nil)
	if err != nil {
		return err
	}

	s.grpcSrv = s.newGRPCServer(cred)

	lis, err := net.Listen("tcp", fmt.Sprintf(":%d", octovigilc.GetPort()))
	if err != nil {
		return err
	}

	go func() {
		zap.L().Debug("running gRPC server.")
		if err := s.grpcSrv.Serve(lis); err != nil {
			zap.L().Info("gRPC server closed", zap.Error(err))
		}
	}()

	return nil
}

func (s *Server) newGRPCServer(opts ...grpc.ServerOption) *grpc.Server {
	opts = append([]grpc.ServerOption{
		grpc.MaxConcurrentStreams(100 * 1000),
		grpc.MaxRecvMsgSize(33 * 1024 * 1024),
		grpc.MaxSendMsgSize(33 * 1024 * 1024),
		grpc.ChainUnaryInterceptor(unaryRecoverInterceptor),
	}, opts...)
	opts = append(opts, octovigilc.GetServerKeepaliveOpts()...)

	ret := grpc.NewServer(opts...)
	coctovigilv1.RegisterInternalServiceServer(ret, &internalService{
		s: s,
	})

	return ret
}

func (s *Server) Run(ctx context.Context) error {
	return s.run(ctx)
}
