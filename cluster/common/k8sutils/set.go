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

package k8sutils

import (
	"context"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"

	"github.com/octelium/octelium/cluster/common/k8sretry"
)

const restartedAtAnnotation = "kubectl.kubernetes.io/restartedAt"

type k8sClient[T runtime.Object] interface {
	Get(ctx context.Context, name string, opts k8smetav1.GetOptions) (T, error)
	Create(ctx context.Context, itm T, opts k8smetav1.CreateOptions) (T, error)
	Update(ctx context.Context, itm T, opts k8smetav1.UpdateOptions) (T, error)
}

func setResource[T interface {
	runtime.Object
	k8smetav1.Object
}](ctx context.Context, c k8sClient[T], itm T, modifyFn func(old, itm T)) (T, error) {
	var ret T
	err := k8sretry.Retry(ctx, defaultRetryBackoff, func(ctx context.Context) error {
		current, err := c.Get(ctx, itm.GetName(), k8smetav1.GetOptions{})
		if k8serr.IsNotFound(err) {
			ret, err = c.Create(ctx, itm, k8smetav1.CreateOptions{})
			if k8serr.IsAlreadyExists(err) {
				return k8serr.NewConflict(schema.GroupResource{}, itm.GetName(), err)
			}
			return err
		}
		if err != nil {
			return err
		}

		updated := current.DeepCopyObject().(T)
		modifyFn(updated, itm)
		if apiequality.Semantic.DeepEqual(current, updated) {
			ret = current
			return nil
		}

		ret, err = c.Update(ctx, updated, k8smetav1.UpdateOptions{})
		if k8serr.IsNotFound(err) {
			return k8serr.NewConflict(schema.GroupResource{}, itm.GetName(), err)
		}
		return err
	})
	return ret, err
}

func SetDeployment(ctx context.Context, c kubernetes.Interface, itm *appsv1.Deployment) (*appsv1.Deployment, error) {
	return setResource(ctx, c.AppsV1().Deployments(itm.Namespace), itm, func(old, itm *appsv1.Deployment) {
		restartedAt, ok := old.Spec.Template.Annotations[restartedAtAnnotation]
		modifyDeployment(old, itm)
		if !ok {
			return
		}
		if old.Spec.Template.Annotations == nil {
			old.Spec.Template.Annotations = make(map[string]string)
		}
		old.Spec.Template.Annotations[restartedAtAnnotation] = restartedAt
	})
}

func SetService(ctx context.Context, c kubernetes.Interface, itm *corev1.Service) (*corev1.Service, error) {
	return setResource(ctx, c.CoreV1().Services(itm.Namespace), itm, modifyService)
}

func SetSecret(ctx context.Context, c kubernetes.Interface, itm *corev1.Secret) (*corev1.Secret, error) {
	return setResource(ctx, c.CoreV1().Secrets(itm.Namespace), itm, modifySecret)
}
