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

package authserver

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/octelium/octelium/apis/main/authv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/apivalidation"
	"github.com/octelium/octelium/cluster/common/grpcutils"
	"github.com/octelium/octelium/cluster/common/urscsrv"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"go.uber.org/zap"
)

const maxAuthenticatorPerUser = 32
const maxAuthenticatorChangeAge = 15 * time.Minute

func (s *server) doCreateAuthenticator(ctx context.Context,
	req *authv1.CreateAuthenticatorRequest) (_ *authv1.Authenticator, retErr error) {
	sess, err := s.getSessionFromGRPCCtx(ctx)
	if err != nil {
		return nil, err
	}

	usr, err := s.getUserFromSession(ctx, sess)
	if err != nil {
		return nil, err
	}

	if err := s.checkSessionValid(sess); err != nil {
		return nil, err
	}

	switch sess.Status.AuthenticatorAction {
	case corev1.Session_Status_AUTHENTICATION_REQUIRED:
		return nil, s.errPermissionDenied("Cannot modify Authenticators")
	}

	cc, err := s.octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		return nil, s.errInternalErr(err)
	}

	switch req.Type {
	case authv1.Authenticator_Status_FIDO:
		if usr.Spec.Type != corev1.User_Spec_HUMAN {
			return nil, s.errPermissionDenied("FIDO Authenticators require a HUMAN User")
		}
		if !sess.Status.IsBrowser {
			return nil, s.errPermissionDenied("FIDO Authenticators require Browser-based Sessions")
		}
	case authv1.Authenticator_Status_TOTP:
		if usr.Spec.Type != corev1.User_Spec_HUMAN {
			return nil, s.errPermissionDenied("TOTP Authenticators require a HUMAN User")
		}
	case authv1.Authenticator_Status_TPM:
		if sess.Status.Type == corev1.Session_Status_CLIENTLESS {
			return nil, s.errPermissionDenied("TPM Authenticators require CLIENT-based Sessions")
		}
	default:
		return nil, s.errInvalidArg("Unknown type")
	}

	defer func() {
		addRegistrationErr(ctx, req.Type.String(), retErr)
	}()

	if err := s.checkAuthenticatorRegistration(ctx, sess, corev1.Authenticator_Status_Type(req.Type)); err != nil {
		return nil, err
	}

	{
		itmList, err := s.octeliumC.CoreC().ListAuthenticator(ctx, urscsrv.FilterByUser(usr))
		if err != nil {
			return nil, err
		}
		if len(itmList.Items) >= maxAuthenticatorPerUser {
			return nil, s.errPermissionDenied("Limit for Authenticators exceeded")
		}

	}

	authenticator := &corev1.Authenticator{
		Metadata: &metav1.Metadata{
			Name: fmt.Sprintf("%s-%s",
				strings.ToLower(req.Type.String()), utilrand.GetRandomStringLowercase(6)),
		},
		Spec: &corev1.Authenticator_Spec{
			DisplayName: req.DisplayName,
			State: func() corev1.Authenticator_Spec_State {
				if usr.Spec.Authentication != nil {
					switch usr.Spec.Authentication.AuthenticatorDefaultState {
					case corev1.Authenticator_Spec_STATE_UNKNOWN:
					default:
						return usr.Spec.Authentication.AuthenticatorDefaultState
					}
				}

				if cc.Spec.Authenticator != nil {
					switch cc.Spec.Authenticator.DefaultState {
					case corev1.Authenticator_Spec_STATE_UNKNOWN:
					default:
						return cc.Spec.Authenticator.DefaultState
					}
				}

				return corev1.Authenticator_Spec_ACTIVE
			}(),
		},
		Status: &corev1.Authenticator_Status{
			UserRef: umetav1.GetObjectReference(usr),
			Type:    corev1.Authenticator_Status_Type(req.Type),
		},
	}

	if err := s.validateAuthenticatorSpec(authenticator); err != nil {
		return nil, err
	}

	authenticator, err = s.octeliumC.CoreC().CreateAuthenticator(ctx, authenticator)
	if err != nil {
		return nil, s.errInternalErr(err)
	}

	return s.toAuthenticator(authenticator), nil
}

func isDeviceBound(authn *corev1.Authenticator) bool {
	return authn.Status.Type == corev1.Authenticator_Status_TPM
}

func isDeviceProof(authn *corev1.Authenticator) bool {
	return isDeviceBound(authn) &&
		authn.Status.IsRegistered &&
		authn.Status.DeviceRef != nil &&
		authn.Spec.State == corev1.Authenticator_Spec_ACTIVE
}

func isRequiredAuthenticator(sess *corev1.Session, authn *corev1.Authenticator) bool {
	return sess.Status.RequiredAuthenticatorRef != nil &&
		sess.Status.RequiredAuthenticatorRef.Uid == authn.Metadata.Uid
}

func isUserAuthenticatorType(typ corev1.Authenticator_Status_Type) bool {
	switch typ {
	case corev1.Authenticator_Status_FIDO, corev1.Authenticator_Status_TOTP:
		return true
	default:
		return false
	}
}

func isActiveUserAuthenticator(authn *corev1.Authenticator) bool {
	return isUserAuthenticatorType(authn.Status.Type) &&
		authn.Status.IsRegistered &&
		authn.Spec.State == corev1.Authenticator_Spec_ACTIVE
}

func hasRecentUserAuthenticator(sess *corev1.Session) bool {
	minSetAt := time.Now().Add(-maxAuthenticatorChangeAge)

	isRecent := func(itm *corev1.Session_Status_Authentication) bool {
		return isUserAuthenticatorType(itm.GetInfo().GetAuthenticator().GetType()) &&
			itm.SetAt.IsValid() && itm.SetAt.AsTime().After(minSetAt)
	}

	return isRecent(sess.Status.Authentication) ||
		slices.ContainsFunc(sess.Status.LastAuthentications, isRecent)
}

func (s *server) needsUserAuthenticator(ctx context.Context, sess *corev1.Session) (bool, error) {
	if hasRecentUserAuthenticator(sess) {
		return false, nil
	}

	itmList, err := s.octeliumC.CoreC().ListAuthenticator(ctx, &rmetav1.ListOptions{
		Filters: []*rmetav1.ListOptions_Filter{
			urscsrv.FilterStatusUserUID(sess.Status.UserRef.Uid),
			urscsrv.FilterFieldBooleanTrue("status.isRegistered"),
		},
	})
	if err != nil {
		return false, err
	}

	return slices.ContainsFunc(itmList.Items, isActiveUserAuthenticator), nil
}

func (s *server) mustAuthenticateBeforeRegistration(ctx context.Context, sess *corev1.Session) bool {
	ret, err := s.needsUserAuthenticator(ctx, sess)
	if err != nil {
		zap.L().Warn("Could not check whether the Session needs an Authenticator authentication",
			zap.String("sess", sess.Metadata.Name), zap.Error(err))
		return false
	}

	return ret
}

func (s *server) checkAuthenticatorRegistration(ctx context.Context,
	sess *corev1.Session, typ corev1.Authenticator_Status_Type) error {
	if !isUserAuthenticatorType(typ) {
		return nil
	}

	needsAuthenticator, err := s.needsUserAuthenticator(ctx, sess)
	if err != nil {
		return s.errInternalErr(err)
	}
	if needsAuthenticator {
		return errUserAuthenticatorRequired()
	}

	return nil
}

func errUserAuthenticatorRequired() error {
	return grpcutils.PermissionDenied(
		"Authenticate with one of your FIDO or TOTP Authenticators first. Use the browser if this Session cannot use them")
}

func (s *server) toAuthenticator(i *corev1.Authenticator) *authv1.Authenticator {
	if i == nil {
		return nil
	}

	return &authv1.Authenticator{
		Metadata: &metav1.Metadata{
			Uid:       i.Metadata.Uid,
			Name:      i.Metadata.Name,
			CreatedAt: i.Metadata.CreatedAt,
		},
		Spec: &authv1.Authenticator_Spec{
			DisplayName: i.Spec.DisplayName,
		},
		Status: &authv1.Authenticator_Status{
			Type:         authv1.Authenticator_Status_Type(i.Status.Type),
			IsRegistered: i.Status.IsRegistered,
			Description:  i.Status.Description,
		},
	}
}

func (s *server) doListAuthenticator(ctx context.Context,
	req *authv1.ListAuthenticatorOptions) (*authv1.AuthenticatorList, error) {
	sess, err := s.getSessionFromGRPCCtx(ctx)
	if err != nil {
		return nil, err
	}

	usr, err := s.getUserFromSession(ctx, sess)
	if err != nil {
		return nil, err
	}

	itmList, err := s.octeliumC.CoreC().ListAuthenticator(ctx, &rmetav1.ListOptions{
		Paginate:     true,
		Page:         req.Page,
		ItemsPerPage: req.ItemsPerPage,
		Filters: []*rmetav1.ListOptions_Filter{
			urscsrv.FilterStatusUserUID(usr.Metadata.Uid),
		},
	})
	if err != nil {
		return nil, s.errInternalErr(err)
	}

	ret := &authv1.AuthenticatorList{
		ApiVersion:       "auth/v1",
		Kind:             "AuthenticatorList",
		ListResponseMeta: itmList.ListResponseMeta,
	}

	for _, itm := range itmList.Items {
		ret.Items = append(ret.Items, s.toAuthenticator(itm))
	}

	return ret, nil
}

func (s *server) doDeleteAuthenticator(ctx context.Context,
	req *metav1.DeleteOptions) (*metav1.OperationResult, error) {
	sess, err := s.getSessionFromGRPCCtx(ctx)
	if err != nil {
		return nil, err
	}

	if _, err := s.getUserFromSession(ctx, sess); err != nil {
		return nil, err
	}

	if err := s.checkSessionValid(sess); err != nil {
		return nil, err
	}

	switch sess.Status.AuthenticatorAction {
	case corev1.Session_Status_AUTHENTICATION_REQUIRED:
		return nil, s.errPermissionDenied("Cannot modify Authenticators")
	}

	if err := apivalidation.CheckDeleteOptions(req, &apivalidation.CheckGetOptionsOpts{}); err != nil {
		return nil, s.errInvalidArgErr(err)
	}

	authn, err := s.getAuthenticator(ctx, &metav1.ObjectReference{
		Uid:  req.Uid,
		Name: req.Name,
	}, sess)
	if err != nil {
		return nil, err
	}

	if isDeviceProof(authn) &&
		(sess.Status.DeviceRef == nil || sess.Status.DeviceRef.Uid != authn.Status.DeviceRef.Uid) {
		return nil, s.errPermissionDenied("This Authenticator can only be deleted from its Device")
	}

	if isRequiredAuthenticator(sess, authn) {
		return nil, grpcutils.FailedPrecondition(
			"This Session requires this Authenticator. Sign in with another Authenticator or ask an administrator to delete it")
	}

	if isActiveUserAuthenticator(authn) && !hasRecentUserAuthenticator(sess) {
		return nil, errUserAuthenticatorRequired()
	}

	_, err = s.octeliumC.CoreC().DeleteAuthenticator(ctx, apivalidation.ObjectToRDeleteOptions(authn))
	if err != nil {
		if !grpcerr.IsNotFound(err) {
			return nil, s.errInternalErr(err)
		}
		return nil, s.errNotFound("Authenticator not found")
	}

	return &metav1.OperationResult{}, nil
}

func (s *server) doGetAuthenticator(ctx context.Context, req *metav1.GetOptions) (*authv1.Authenticator, error) {
	sess, err := s.getSessionFromGRPCCtx(ctx)
	if err != nil {
		return nil, err
	}

	if _, err := s.getUserFromSession(ctx, sess); err != nil {
		return nil, err
	}

	authn, err := s.getAuthenticator(ctx, &metav1.ObjectReference{
		Uid:  req.Uid,
		Name: req.Name,
	}, sess)
	if err != nil {
		return nil, err
	}

	return s.toAuthenticator(authn), nil
}

func (s *server) doGetAvailableAuthenticator(ctx context.Context,
	req *authv1.GetAvailableAuthenticatorRequest) (*authv1.GetAvailableAuthenticatorResponse, error) {
	sess, err := s.getSessionFromGRPCCtx(ctx)
	if err != nil {
		return nil, err
	}

	usr, err := s.getUserFromSession(ctx, sess)
	if err != nil {
		return nil, err
	}

	resp, err := func() (*getAvailableAuthenticatorsResp, error) {
		if req.GetIsStepUp() {
			return s.getStepUpAuthenticators(ctx, sess, usr)
		}
		return s.getAvailableAuthenticators(ctx, sess, usr)
	}()
	if err != nil {
		return nil, s.errInternalErr(err)
	}

	ret := &authv1.GetAvailableAuthenticatorResponse{}

	if resp.MainAuthenticator != nil {
		ret.MainAuthenticator = s.toAuthenticator(resp.MainAuthenticator)
	}

	for _, itm := range resp.AvailableAuthenticators {
		ret.AvailableAuthenticators = append(ret.AvailableAuthenticators, s.toAuthenticator(itm))
	}

	return ret, nil
}

func (s *server) doUpdateAuthenticator(ctx context.Context,
	req *authv1.Authenticator) (*authv1.Authenticator, error) {
	sess, err := s.getSessionFromGRPCCtx(ctx)
	if err != nil {
		return nil, err
	}

	if _, err := s.getUserFromSession(ctx, sess); err != nil {
		return nil, err
	}

	if err := s.checkSessionValid(sess); err != nil {
		return nil, err
	}

	switch sess.Status.AuthenticatorAction {
	case corev1.Session_Status_AUTHENTICATION_REQUIRED:
		return nil, s.errPermissionDenied("Cannot modify Authenticators")
	}

	if err := apivalidation.ValidateMetadata(req.Metadata, &apivalidation.ValidateMetadataOpts{}); err != nil {
		return nil, s.errInvalidArgErr(err)
	}

	authn, err := s.getAuthenticator(ctx, umetav1.GetObjectReference(req), sess)
	if err != nil {
		return nil, err
	}
	if req.Spec == nil {
		return nil, s.errInvalidArg("Nil spec")
	}

	authn.Spec.DisplayName = req.Spec.DisplayName

	if err := s.validateAuthenticatorSpec(authn); err != nil {
		return nil, err
	}

	authn, err = s.octeliumC.CoreC().UpdateAuthenticator(ctx, authn)
	if err != nil {
		if !grpcerr.IsNotFound(err) {
			return nil, s.errInternalErr(err)
		}

		return nil, s.errNotFound("Authenticator not found")
	}

	return s.toAuthenticator(authn), nil
}

func (s *server) validateAuthenticatorSpec(req *corev1.Authenticator) error {

	if req.Spec == nil {
		return s.errInvalidArg("Nil spec")
	}

	if len(req.Spec.DisplayName) > 120 {
		return s.errInvalidArg("displayName is too long")
	}

	if !govalidator.IsASCII(req.Spec.DisplayName) {
		return s.errInvalidArg("Invalid display name")
	}

	return nil
}

type getAvailableAuthenticatorsResp struct {
	MainAuthenticator       *corev1.Authenticator
	AvailableAuthenticators []*corev1.Authenticator
}

func (s *server) getStepUpAuthenticators(ctx context.Context,
	sess *corev1.Session, usr *corev1.User) (*getAvailableAuthenticatorsResp, error) {
	itmList, err := s.octeliumC.CoreC().ListAuthenticator(ctx, &rmetav1.ListOptions{
		Filters: []*rmetav1.ListOptions_Filter{
			urscsrv.FilterStatusUserUID(usr.Metadata.Uid),
			urscsrv.FilterFieldBooleanTrue("status.isRegistered"),
		},
	})
	if err != nil {
		return nil, err
	}

	ret := &getAvailableAuthenticatorsResp{}
	for _, itm := range itmList.Items {
		if canStepUpWithAuthenticator(sess, usr, itm) {
			ret.AvailableAuthenticators = append(ret.AvailableAuthenticators, itm)
		}
	}

	return ret, nil
}

func canStepUpWithAuthenticator(sess *corev1.Session, usr *corev1.User, authn *corev1.Authenticator) bool {
	if usr.Spec.Type != corev1.User_Spec_HUMAN || !isActiveUserAuthenticator(authn) ||
		sess.Status.InitialAuthentication.GetInfo().GetType() == corev1.Session_Status_Authentication_Info_INTERNAL {
		return false
	}

	return sess.Status.IsBrowser ||
		(sess.Status.Type == corev1.Session_Status_CLIENT &&
			authn.Status.Type == corev1.Authenticator_Status_TOTP)
}

func (s *server) getAvailableAuthenticators(ctx context.Context,
	sess *corev1.Session, usr *corev1.User) (*getAvailableAuthenticatorsResp, error) {

	ret := &getAvailableAuthenticatorsResp{}

	if sess == nil || usr == nil {
		return nil, s.errInvalidArg("Session and User must be provided")
	}

	if sess.Status.RequiredAuthenticatorRef != nil {
		authn, err := s.octeliumC.CoreC().GetAuthenticator(ctx,
			apivalidation.ObjectReferenceToRGetOptions(sess.Status.RequiredAuthenticatorRef))
		if err != nil {
			return nil, err
		}

		ret.MainAuthenticator = authn
		ret.AvailableAuthenticators = []*corev1.Authenticator{
			authn,
		}

		return ret, nil
	}

	if sess.Status.InitialAuthentication != nil &&
		sess.Status.InitialAuthentication.Info != nil &&
		sess.Status.InitialAuthentication.Info.GetAuthenticator() != nil &&
		sess.Status.InitialAuthentication.Info.GetAuthenticator().Type == corev1.Authenticator_Status_FIDO {
		authn, err := s.octeliumC.CoreC().GetAuthenticator(ctx,
			apivalidation.ObjectReferenceToRGetOptions(
				sess.Status.InitialAuthentication.Info.GetAuthenticator().AuthenticatorRef))
		if err != nil {
			return nil, err
		}

		ret.MainAuthenticator = authn
		ret.AvailableAuthenticators = []*corev1.Authenticator{
			authn,
		}

		return ret, nil
	}

	itmList, err := s.octeliumC.CoreC().ListAuthenticator(ctx, &rmetav1.ListOptions{
		Filters: []*rmetav1.ListOptions_Filter{
			urscsrv.FilterStatusUserUID(usr.Metadata.Uid),
			urscsrv.FilterFieldBooleanTrue("status.isRegistered"),
		},
	})
	if err != nil {
		return nil, s.errInternalErr(err)
	}

	if sess.Status.Type == corev1.Session_Status_CLIENT && sess.Status.DeviceRef != nil {
		if idx := slices.IndexFunc(itmList.Items, func(itm *corev1.Authenticator) bool {
			return itm.Status.IsRegistered &&
				itm.Status.Type == corev1.Authenticator_Status_TPM &&
				itm.Status.DeviceRef != nil &&
				itm.Status.DeviceRef.Uid == sess.Status.DeviceRef.Uid
		}); idx >= 0 {
			authn := itmList.Items[idx]

			ret.MainAuthenticator = authn
			ret.AvailableAuthenticators = []*corev1.Authenticator{
				authn,
			}

			return ret, nil
		}
	}

	for _, itm := range itmList.Items {
		if !itm.Status.IsRegistered {
			continue
		}

		switch sess.Status.Type {
		case corev1.Session_Status_CLIENT:
			switch itm.Status.Type {
			case corev1.Authenticator_Status_TPM, corev1.Authenticator_Status_TOTP:
			default:
				continue
			}
		case corev1.Session_Status_CLIENTLESS:
			if !sess.Status.IsBrowser {
				continue
			}
			switch itm.Status.Type {
			case corev1.Authenticator_Status_FIDO, corev1.Authenticator_Status_TOTP:
			default:
				continue
			}
		}

		ret.AvailableAuthenticators = append(ret.AvailableAuthenticators, itm)
	}

	return ret, nil
}
