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
	"net/http"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/apivalidation"
	"github.com/octelium/octelium/cluster/common/authevents"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

func (s *server) setInternalError(w http.ResponseWriter, err error) {
	zap.L().Debug("Internal error", zap.Error(err))
	w.WriteHeader(http.StatusInternalServerError)
}

func (s *server) generateAccessToken(sess *corev1.Session) (string, error) {
	if sess == nil {
		return "", errors.Errorf("generateAccessToken: Nil Session")
	}
	return s.jwkCtl.CreateAccessToken(sess)
}

func (s *server) generateRefreshToken(sess *corev1.Session) (string, error) {
	if sess == nil {
		return "", errors.Errorf("generateRefreshToken: Nil Session")
	}
	return s.jwkCtl.CreateRefreshToken(sess)
}

func (s *server) getCredentialFromToken(ctx context.Context, authTokenStr string) (*corev1.Credential, error) {

	claims, err := s.jwkCtl.VerifyCredential(authTokenStr)
	if err != nil {
		return nil, s.errUnauthenticatedErr(err)
	}

	attempt := authevents.GetAttempt(ctx).For(corev1.Session_Status_Authentication_Info_CREDENTIAL)
	attempt.SetVerified()
	attempt.SetCredential(&corev1.Session_Status_Authentication_Info_Credential{
		CredentialRef: &metav1.ObjectReference{
			ApiVersion: ucorev1.APIVersion,
			Kind:       ucorev1.KindCredential,
			Uid:        claims.UID,
		},
	})

	tkn, err := s.octeliumC.CoreC().GetCredential(ctx, &rmetav1.GetOptions{Uid: claims.UID})
	if err != nil {
		if grpcerr.IsNotFound(err) {
			attempt.SetReason(authevents.ReasonRevokedCredential)
			return nil, s.errUnauthenticated("The Credential no longer exists")
		}
		attempt.SetReason(authevents.ReasonInternalError)
		return nil, s.errInternalErr(err)
	}

	attempt.SetCredential(&corev1.Session_Status_Authentication_Info_Credential{
		CredentialRef: umetav1.GetObjectReference(tkn),
		Type:          tkn.Spec.Type,
	})
	attempt.SetUserRef(tkn.Status.UserRef)

	if tkn.Spec.IsDisabled {
		attempt.SetReason(authevents.ReasonRevokedCredential)
		return nil, s.errUnauthenticated("Credential is disabled")
	}

	if tkn.Status.IsLocked {
		attempt.SetReason(authevents.ReasonRevokedCredential)
		return nil, s.errUnauthenticated("Credential is locked")
	}

	if !utils.SecureStringEqual(claims.TokenID, tkn.Status.TokenID) {
		attempt.SetReason(authevents.ReasonRevokedCredential)
		return nil, s.errUnauthenticated("Token name does not match")
	}

	if tkn.Spec.ExpiresAt.IsValid() && time.Now().After(tkn.Spec.ExpiresAt.AsTime()) {
		attempt.SetReason(authevents.ReasonExpiredCredential)
		return nil, s.errUnauthenticated("Authentication token expired")
	}

	if tkn.Spec.MaxAuthentications > 0 && tkn.Status.TotalAuthentications >= tkn.Spec.MaxAuthentications {
		attempt.SetReason(authevents.ReasonExpiredCredential)
		return nil, s.errUnauthenticated("Authentications for this Credential have been exceeded the max ")
	}

	return tkn, nil
}

func (s *server) getSessionFromRefreshToken(ctx context.Context, refreshToken string) (*corev1.Session, error) {
	if refreshToken == "" {
		return nil, s.errUnauthenticated("No refresh token supplied")
	}

	claims, err := s.jwkCtl.VerifyRefreshToken(refreshToken)
	if err != nil {
		return nil, s.errUnauthenticatedErr(err)
	}

	attempt := authevents.GetAttempt(ctx).For(
		corev1.Session_Status_Authentication_Info_REFRESH_TOKEN,
		corev1.Session_Status_Authentication_Info_AUTHENTICATOR)
	attempt.SetVerified()
	attempt.SetSessionRef(&metav1.ObjectReference{
		ApiVersion: ucorev1.APIVersion,
		Kind:       ucorev1.KindSession,
		Uid:        claims.SessionUID,
	})

	sess, err := s.octeliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: claims.SessionUID})
	if err != nil {
		if grpcerr.IsNotFound(err) {
			zap.L().Debug("Could not find Session from refresh token")
			attempt.SetReason(authevents.ReasonRevokedCredential)
			return nil, s.errUnauthenticated("Session no longer exists")
		}
		return nil, s.errInternalErr(err)
	}

	attempt.SetSession(sess)

	if claims.SessionUID != sess.Metadata.Uid {
		attempt.SetReason(authevents.ReasonInvalidCredential)
		return nil, s.errUnauthenticated("Invalid Session UID")
	}

	if sess.Status.Authentication.TokenID != claims.TokenID {
		attempt.SetReason(authevents.ReasonRevokedCredential)
		return nil, s.errUnauthenticated("Invalid Session tokenID")
	}

	if ucorev1.ToSession(sess).IsExpired() {
		attempt.SetReason(authevents.ReasonExpiredCredential)
		return nil, s.errUnauthenticated("Session expired")
	}

	if !ucorev1.ToSession(sess).HasValidRefreshToken() {
		attempt.SetReason(authevents.ReasonExpiredCredential)
		return nil, s.errUnauthenticated("Invalid refresh token")
	}

	switch sess.Spec.State {
	case corev1.Session_Spec_REJECTED:
		attempt.SetReason(authevents.ReasonRevokedCredential)
		return nil, s.errUnauthenticated("Session is rejected")
	}

	if sess.Status.IsLocked {
		attempt.SetReason(authevents.ReasonRevokedCredential)
		return nil, s.errUnauthenticated("Session is locked")
	}

	if err := s.checkRequiredAuthenticatorExists(ctx, sess); err != nil {
		return nil, err
	}

	return sess, nil
}

func (s *server) checkRequiredAuthenticatorExists(ctx context.Context, sess *corev1.Session) error {
	if sess.Status.RequiredAuthenticatorRef == nil {
		return nil
	}

	_, err := s.octeliumC.CoreC().GetAuthenticator(ctx,
		&rmetav1.GetOptions{Uid: sess.Status.RequiredAuthenticatorRef.Uid})
	if err == nil {
		return nil
	}
	if !grpcerr.IsNotFound(err) {
		return s.errInternalErr(err)
	}

	zap.L().Debug("The required Authenticator no longer exists. Removing the Session too",
		zap.String("sess", sess.Metadata.Name),
		zap.String("authn", sess.Status.RequiredAuthenticatorRef.Name))
	if _, err := s.octeliumC.CoreC().DeleteSession(ctx,
		apivalidation.ObjectToRDeleteOptions(sess)); err != nil && !grpcerr.IsNotFound(err) {
		zap.L().Warn("Could not delete the Session of a deleted Authenticator",
			zap.String("sess", sess.Metadata.Name), zap.Error(err))
	}

	authevents.GetAttempt(ctx).SetReason(authevents.ReasonRevokedCredential)
	return s.errUnauthenticated("The required Authenticator no longer exists")
}

const maxAuthenticationsPerHour = 5

func (s *server) needsReAuth(sess *corev1.Session) bool {

	if sess == nil ||
		sess.Status == nil ||
		sess.Status.Authentication == nil ||
		sess.Status.Authentication.AccessTokenDuration == nil ||
		sess.Status.Authentication.SetAt == nil ||
		!sess.Status.Authentication.SetAt.IsValid() {
		return true
	}

	if !ucorev1.ToSession(sess).HasValidAccessToken() {
		return true
	}

	halfLife := umetav1.ToDuration(sess.Status.Authentication.AccessTokenDuration).ToGo() / 2

	return time.Now().After(sess.Status.Authentication.SetAt.AsTime().Add(halfLife))
}

func (s *server) reauthRateLimitExceeded(sess *corev1.Session) bool {
	count := 0

	now := time.Now()

	for _, auth := range sess.Status.LastAuthentications {
		if auth == nil || auth.SetAt == nil || !auth.SetAt.IsValid() ||
			auth.Info.GetAuthenticator().GetMode() ==
				corev1.Session_Status_Authentication_Info_Authenticator_STEP_UP {
			continue
		}

		if auth.SetAt.AsTime().After(now.Add(-time.Hour)) {
			count++
		}
	}

	return count >= maxAuthenticationsPerHour
}

func (s *server) checkReauth(sess *corev1.Session) error {
	if s.needsReAuth(sess) {
		return nil
	}

	if !s.reauthRateLimitExceeded(sess) {
		return nil
	}

	return s.errAlreadyExists("This Session cannot reauthenticate right now")
}
