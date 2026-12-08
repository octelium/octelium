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

package watcher

import (
	"context"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"go.uber.org/zap"
)

type Watcher struct {
	octeliumC octeliumc.ClientInterface
}

func InitWatcher(octeliumC octeliumc.ClientInterface) *Watcher {
	return &Watcher{
		octeliumC: octeliumC,
	}
}

func (w *Watcher) runSessions(ctx context.Context) {
	zap.L().Debug("Starting Session watcher")

	doRun := func() error {
		sessList, err := func() ([]*corev1.Session, error) {
			var ret []*corev1.Session
			var page uint32
			for {
				itmList, err := w.octeliumC.CoreC().ListSession(ctx, &rmetav1.ListOptions{
					Paginate:     true,
					ItemsPerPage: 500,
					Page:         page,
				})
				if err != nil {
					return nil, err
				}

				ret = append(ret, itmList.Items...)
				if itmList.ListResponseMeta == nil || !itmList.ListResponseMeta.HasMore {
					return ret, nil
				}

				page = page + 1
			}
		}()
		if err != nil {
			return err
		}

		for _, sess := range sessList {
			if err := w.doCheckSession(ctx, sess); err != nil {
				zap.L().Warn("Could not doCheckSession", zap.Error(err), zap.Any("sess", sess))
			}
		}
		return nil
	}

	tickerCh := time.NewTicker(5 * time.Minute)
	defer tickerCh.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tickerCh.C:
			if err := doRun(); err != nil {
				zap.L().Error("Could not run Session watcher doFn", zap.Error(err))
			}
		}
	}
}

func (w *Watcher) doCheckSession(ctx context.Context, sess *corev1.Session) error {
	if time.Now().After(sess.Spec.ExpiresAt.AsTime()) {
		zap.L().Debug("Deleting expired Session", zap.Any("sess", sess))
		if _, err := w.octeliumC.CoreC().DeleteSession(ctx,
			&rmetav1.DeleteOptions{Uid: sess.Metadata.Uid}); err == nil {
			return nil
		} else {
			zap.L().Warn("Could not delete expired Session", zap.Any("sess", sess), zap.Error(err))
		}
	}

	if sess.Status.Authentication != nil {
		if expiresAt := sess.Status.Authentication.SetAt.AsTime().
			Add(umetav1.ToDuration(sess.Status.Authentication.RefreshTokenDuration).ToGo()); !expiresAt.IsZero() && time.Now().After(expiresAt) {
			zap.L().Debug("Deleting Session with expired refresh token", zap.Any("sess", sess))
			if _, err := w.octeliumC.CoreC().DeleteSession(ctx,
				&rmetav1.DeleteOptions{Uid: sess.Metadata.Uid}); err != nil {
				zap.L().Warn("Could not delete Session by expired refresh token",
					zap.Any("sess", sess), zap.Error(err))
			}
		}
	}

	return nil
}

func (w *Watcher) runCredentials(ctx context.Context) {

	zap.L().Debug("starting Credential watcher loop")

	doRun := func() error {

		credList, err := func() ([]*corev1.Credential, error) {
			var ret []*corev1.Credential
			var page uint32
			for {
				itmList, err := w.octeliumC.CoreC().ListCredential(ctx, &rmetav1.ListOptions{
					Paginate:     true,
					ItemsPerPage: 500,
					Page:         page,
				})
				if err != nil {
					return nil, err
				}

				ret = append(ret, itmList.Items...)
				if itmList.ListResponseMeta == nil || !itmList.ListResponseMeta.HasMore {
					return ret, nil
				}

				page = page + 1
			}
		}()
		if err != nil {
			return err
		}

		for _, tkn := range credList {
			if tkn.Spec.ExpiresAt.IsValid() && time.Now().After(tkn.Spec.ExpiresAt.AsTime()) {
				zap.L().Debug("Removing expired Credential", zap.Any("cred", tkn))
				if _, err := w.octeliumC.CoreC().DeleteCredential(ctx,
					&rmetav1.DeleteOptions{Uid: tkn.Metadata.Uid}); err != nil {
					zap.L().Warn("Could not delete expired Credential",
						zap.Any("cred", tkn), zap.Error(err))
				}
			}
		}
		return nil
	}

	tickerCh := time.NewTicker(7 * time.Minute)
	defer tickerCh.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tickerCh.C:
			if err := doRun(); err != nil {
				zap.L().Error("Could not run Credential watcher doFn", zap.Error(err))
			}
		}
	}
}

func (w *Watcher) runAuthenticator(ctx context.Context) {
	zap.L().Debug("Starting Authenticator watcher")

	doRun := func() error {
		authnList, err := func() ([]*corev1.Authenticator, error) {
			var ret []*corev1.Authenticator
			var page uint32
			for {
				itmList, err := w.octeliumC.CoreC().ListAuthenticator(ctx, &rmetav1.ListOptions{
					Paginate:     true,
					ItemsPerPage: 500,
					Page:         page,
				})
				if err != nil {
					return nil, err
				}

				ret = append(ret, itmList.Items...)
				if itmList.ListResponseMeta == nil || !itmList.ListResponseMeta.HasMore {
					return ret, nil
				}

				page = page + 1
			}
		}()
		if err != nil {
			return err
		}

		for _, authn := range authnList {
			if err := w.doCheckAuthenticator(ctx, authn); err != nil {
				zap.L().Warn("Could not doCheckAuthenticator", zap.Error(err), zap.Any("authn", authn))
			}
		}
		return nil
	}

	tickerCh := time.NewTicker(15 * time.Minute)
	defer tickerCh.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tickerCh.C:
			if err := doRun(); err != nil {
				zap.L().Error("Could not run Authenticator watcher doFn", zap.Error(err))
			}
		}
	}
}

func (w *Watcher) doCheckAuthenticator(ctx context.Context, authn *corev1.Authenticator) error {
	if !authn.Status.IsRegistered && time.Now().After(authn.Metadata.CreatedAt.AsTime().Add(1*time.Hour)) {
		zap.L().Debug("Cleaning up unregistered Authenticator", zap.Any("authn", authn))
		_, err := w.octeliumC.CoreC().DeleteAuthenticator(ctx, &rmetav1.DeleteOptions{
			Uid: authn.Metadata.Uid,
		})
		if err != nil {
			if !grpcerr.IsNotFound(err) {
				return err
			}
		}
	}

	return nil
}

func (w *Watcher) Run(ctx context.Context) {
	if !vutils.IsDefaultRegion() {
		return
	}

	go w.runSessions(ctx)
	go w.runCredentials(ctx)
	go w.runJWKSecret(ctx)
	go w.runAuthenticator(ctx)
	go w.runIdentityAssertionKeys(ctx)
}
