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

package k8ssecretcontroller

import (
	"context"
	"crypto/tls"
	"strings"
	"time"

	"go.uber.org/zap"
	coreinformers "k8s.io/client-go/informers/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"github.com/octelium/octelium/cluster/common/apivalidation"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/nocturne/nocturne/metricutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/grpcerr"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"github.com/pkg/errors"

	k8scorev1 "k8s.io/api/core/v1"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
)

func NewController(
	k8sC kubernetes.Interface,
	octeliumC octeliumc.ClientInterface,
	secretInformer coreinformers.SecretInformer) {

	secretInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{

		AddFunc: func(obj any) {

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			secret, ok := obj.(*k8scorev1.Secret)
			if !ok {
				return
			}

			if err := setCert(ctx, octeliumC, secret); err != nil {
				zap.L().Error("Could not create cluster cert from k8s secret", zap.Error(err))
			}

		},

		UpdateFunc: func(old, new any) {

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			oldSecret, ok := old.(*k8scorev1.Secret)
			if !ok {
				return
			}
			newSecret, ok := new.(*k8scorev1.Secret)
			if !ok {
				return
			}

			if oldSecret.ResourceVersion == newSecret.ResourceVersion {
				return
			}

			if err := setCert(ctx, octeliumC, newSecret); err != nil {
				zap.L().Error("Could not update cluster cert from k8s secret", zap.Error(err))
			}

		},
	})
}

func setCert(ctx context.Context, octeliumC octeliumc.ClientInterface, secret *k8scorev1.Secret) error {

	if secret.Namespace != vutils.K8sNS {
		return nil
	}

	if secret.Name == "cert-cluster" {
		return addResult(ctx, octeliumC, secret, doSetCert)
	}

	if arg, ok := strings.CutPrefix(secret.Name, "cert-ns-"); ok && arg != "" {
		if err := apivalidation.ValidateName(arg, 0, 0); err == nil {
			return addResult(ctx, octeliumC, secret, doSetCertNS)
		}
	}

	return nil
}

func addResult(ctx context.Context, octeliumC octeliumc.ClientInterface, secret *k8scorev1.Secret,
	setFn func(ctx context.Context, octeliumC octeliumc.ClientInterface, secret *k8scorev1.Secret) error) error {
	startedAt := time.Now()
	err := setFn(ctx, octeliumC, secret)
	metricutils.AddReconcileResult(ctx, metricutils.K8sAPIVersion, "Secret", startedAt, err)

	return err
}

func validateCert(ctx context.Context, octeliumC octeliumc.ClientInterface, secret *k8scorev1.Secret) error {
	if _, err := tls.X509KeyPair(secret.Data["tls.crt"], secret.Data["tls.key"]); err != nil {
		return err
	}

	err := utils_cert.ValidateServerCertificate(secret.Data["tls.crt"], secret.Data["tls.key"])
	if err == nil {
		return nil
	}

	cc, ccErr := octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if ccErr != nil {
		return ccErr
	}

	if cc.GetStatus().GetInstallation().GetIngress().GetFrontProxy().GetEnable() {
		return nil
	}

	return err
}

func doSetCert(ctx context.Context, octeliumC octeliumc.ClientInterface, secret *k8scorev1.Secret) error {

	if err := validateCert(ctx, octeliumC, secret); err != nil {
		return errors.Errorf("Could not load TLS certificate: %+v", err)
	}

	crt, err := octeliumC.CoreC().GetSecret(ctx, &rmetav1.GetOptions{Name: vutils.ClusterCertSecretName})
	if err == nil {
		ucorev1.ToSecret(crt).SetCertificate(string(secret.Data["tls.crt"]), string(secret.Data["tls.key"]))

		_, err := octeliumC.CoreC().UpdateSecret(ctx, crt)
		if err != nil {
			return err
		}

		zap.L().Info("Successfully updated Cluster certificate Secret")

		return nil
	}

	if !grpcerr.IsNotFound(err) {
		return err
	}

	if err := doCreateCertSecret(ctx, octeliumC, vutils.ClusterCertSecretName, secret); err != nil {
		return err
	}

	zap.L().Info("Successfully created Cluster certificate Secret")
	return nil
}

func doSetCertNS(ctx context.Context, octeliumC octeliumc.ClientInterface, secret *k8scorev1.Secret) error {

	if err := validateCert(ctx, octeliumC, secret); err != nil {
		return errors.Errorf("Could not load TLS certificate: %+v", err)
	}

	secName := strings.Replace(secret.Name, "cert-ns", "crt-ns", 1)
	crt, err := octeliumC.CoreC().GetSecret(ctx, &rmetav1.GetOptions{Name: secName})
	if err == nil {
		ucorev1.ToSecret(crt).SetCertificate(string(secret.Data["tls.crt"]), string(secret.Data["tls.key"]))
		_, err := octeliumC.CoreC().UpdateSecret(ctx, crt)
		if err != nil {
			return err
		}

		zap.L().Info("Successfully updated Namespace certificate Secret",
			zap.String("ns", strings.TrimPrefix(secName, "crt-ns")))

		return nil
	}

	if !grpcerr.IsNotFound(err) {
		return err
	}

	if err := doCreateCertSecret(ctx, octeliumC, secName, secret); err != nil {
		return err
	}

	zap.L().Info("Successfully created Namespace certificate Secret",
		zap.String("ns", strings.TrimPrefix(secName, "crt-ns")))

	return nil
}

func doCreateCertSecret(ctx context.Context, octeliumC octeliumc.ClientInterface, secName string, secret *k8scorev1.Secret) error {

	nCrt := &corev1.Secret{
		Metadata: &metav1.Metadata{
			Name: secName,
			SystemLabels: map[string]string{
				"octelium-cert": "true",
			},
			IsSystem:       true,
			IsUserHidden:   true,
			IsSystemHidden: true,
		},
		Spec:   &corev1.Secret_Spec{},
		Status: &corev1.Secret_Status{},
	}

	ucorev1.ToSecret(nCrt).SetCertificate(string(secret.Data["tls.crt"]), string(secret.Data["tls.key"]))

	_, err := octeliumC.CoreC().CreateSecret(ctx, nCrt)
	if err != nil {
		return err
	}

	return nil
}
