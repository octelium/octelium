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

package authncontroller

import (
	"context"
	"errors"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/urscsrv"
	"github.com/octelium/octelium/pkg/grpcerr"
)

type Controller struct {
	octeliumC octeliumc.ClientInterface
}

func NewController(
	octeliumC octeliumc.ClientInterface,
) *Controller {
	return &Controller{
		octeliumC: octeliumC,
	}
}

func (c *Controller) OnAdd(ctx context.Context, authn *corev1.Authenticator) error {
	return nil
}

func (c *Controller) OnUpdate(ctx context.Context, new, old *corev1.Authenticator) error {
	return nil
}

func (c *Controller) OnDelete(ctx context.Context, authn *corev1.Authenticator) error {
	sessList, err := c.octeliumC.CoreC().ListSession(ctx, &rmetav1.ListOptions{
		Filters: []*rmetav1.ListOptions_Filter{
			urscsrv.FilterFieldEQValStr("status.requiredAuthenticatorRef.uid", authn.Metadata.Uid),
		},
	})
	if err != nil {
		return err
	}

	var errs []error
	for _, sess := range sessList.Items {
		if _, err := c.octeliumC.CoreC().DeleteSession(ctx,
			&rmetav1.DeleteOptions{Uid: sess.Metadata.Uid}); err != nil && !grpcerr.IsNotFound(err) {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}
