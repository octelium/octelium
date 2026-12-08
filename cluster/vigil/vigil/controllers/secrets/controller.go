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

package certcontroller

import (
	"context"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/identityassertion"
	"github.com/octelium/octelium/cluster/common/vutils"
)

type serverI interface {
	SetClusterCertificate(crt *corev1.Secret) error
}

type secretManI interface {
	Set(secret *corev1.Secret)
	Delete(secret *corev1.Secret)
}

type serviceGetter interface {
	GetService() *corev1.Service
}

type identityAssertionI interface {
	OnAdd(ctx context.Context, secret *corev1.Secret) error
	OnUpdate(ctx context.Context, new, old *corev1.Secret) error
	OnDelete(ctx context.Context, secret *corev1.Secret) error
}

type Controller struct {
	srv                  serverI
	secretMan            secretManI
	serviceGetter        serviceGetter
	identityAssertionCtl identityAssertionI
}

func NewController(
	srv serverI,
	secretMan secretManI,
	serviceGetter serviceGetter,
	identityAssertionCtl identityAssertionI,
) *Controller {
	return &Controller{
		srv:                  srv,
		secretMan:            secretMan,
		serviceGetter:        serviceGetter,
		identityAssertionCtl: identityAssertionCtl,
	}
}

func (c *Controller) OnAdd(ctx context.Context, secret *corev1.Secret) error {

	if identityassertion.IsKeySecret(secret) {
		if c.identityAssertionCtl == nil {
			return nil
		}
		return c.identityAssertionCtl.OnAdd(ctx, secret)
	}

	if c.isReadyClusterCrt(secret) {
		return c.srv.SetClusterCertificate(secret)
	}

	c.secretMan.Set(secret)

	return nil
}

func (c *Controller) OnUpdate(ctx context.Context, new, old *corev1.Secret) error {

	if identityassertion.IsKeySecret(new) {
		if c.identityAssertionCtl == nil {
			return nil
		}
		return c.identityAssertionCtl.OnUpdate(ctx, new, old)
	}

	if c.isReadyClusterCrt(new) {
		return c.srv.SetClusterCertificate(new)
	}

	c.secretMan.Set(new)

	return nil
}

func (c *Controller) OnDelete(ctx context.Context, secret *corev1.Secret) error {

	if identityassertion.IsKeySecret(secret) {
		if c.identityAssertionCtl == nil {
			return nil
		}
		return c.identityAssertionCtl.OnDelete(ctx, secret)
	}
	c.secretMan.Delete(secret)

	if c.isClusterCrt(secret) {
		return c.srv.SetClusterCertificate(nil)
	}

	return nil
}

func (c *Controller) isClusterCrt(crt *corev1.Secret) bool {
	return vutils.IsClusterCertWithNamespace(crt, c.getNamespace())
}

func (c *Controller) isReadyClusterCrt(crt *corev1.Secret) bool {
	return vutils.IsClusterCertAndReadyWithNamespace(crt, c.getNamespace())
}

func (c *Controller) getNamespace() string {
	if c.serviceGetter != nil {
		return c.serviceGetter.GetService().Status.NamespaceRef.Name
	}
	return "default"
}
