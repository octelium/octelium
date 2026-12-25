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

package nocturne

import (
	"context"

	"go.uber.org/zap"
	kubeinformers "k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/commoninit"
	"github.com/octelium/octelium/cluster/common/healthcheck"
	"github.com/octelium/octelium/cluster/common/k8sutils"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/common/watchers"
	authncontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/authenticators"
	cccontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/cluster_config"
	devcontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/devices"
	k8ssecretcontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/k8ssecrets"
	k8sservicecontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/k8sservices"
	nodecontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/nodes"
	podcontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/pods"
	svccontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/services"
	sesscontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/sessions"
	usrcontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/users"
	"github.com/octelium/octelium/cluster/nocturne/nocturne/watcher"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
)

func Run(ctx context.Context) error {

	if err := commoninit.Run(ctx, nil); err != nil {
		return err
	}

	k8sC, err := k8sutils.NewClient(ctx, nil)
	if err != nil {
		return err
	}

	octeliumC, err := octeliumc.NewClient(ctx)
	if err != nil {
		return err
	}

	kubeInformerFactory, nodeInformerFactory := newInformerFactories(k8sC)

	region, err := octeliumC.CoreC().GetRegion(ctx, &rmetav1.GetOptions{Name: vutils.GetMyRegionName()})
	if err != nil {
		return err
	}

	watcher.InitWatcher(octeliumC).Run(ctx)

	podCtl := podcontroller.NewController(kubeInformerFactory.Core().V1().Pods(),
		octeliumC,
		umetav1.GetObjectReference(region))
	k8ssecretcontroller.NewController(k8sC, octeliumC, kubeInformerFactory.Core().V1().Secrets())
	k8sservicecontroller.NewController(k8sC, octeliumC, kubeInformerFactory.Core().V1().Services())
	nodeCtl := nodecontroller.NewController(k8sC, octeliumC, nodeInformerFactory.Core().V1().Nodes(),
		umetav1.GetObjectReference(region))

	svcCtl := svccontroller.NewController(octeliumC, k8sC)

	{
		watcher := watchers.NewCoreV1(octeliumC)

		if err := watcher.Service(ctx, nil, svcCtl.OnAdd, svcCtl.OnUpdate, svcCtl.OnDelete); err != nil {
			return err
		}
	}

	stopCh := make(chan struct{})

	kubeInformerFactory.Start(stopCh)
	nodeInformerFactory.Start(stopCh)

	go podCtl.Run(ctx, 2)
	go nodeCtl.Run(ctx)
	go svcCtl.Run(ctx, 8)

	if err := runClusterConfigController(ctx, octeliumC); err != nil {
		return err
	}

	if err := runUserAndDeviceControllers(ctx, octeliumC,
		usrcontroller.NewController(octeliumC), devcontroller.NewController(octeliumC)); err != nil {
		return err
	}

	if err := runAuthenticatorController(ctx, octeliumC, authncontroller.NewController(octeliumC)); err != nil {
		return err
	}

	if err := runSessionController(ctx, octeliumC, sesscontroller.NewController(octeliumC)); err != nil {
		return err
	}

	healthcheck.Run(vutils.HealthCheckPortMain)
	zap.L().Info("Nocturne is now running...")

	<-ctx.Done()
	close(stopCh)

	return nil
}

type resourceController[T any] interface {
	OnAdd(ctx context.Context, itm T) error
	OnUpdate(ctx context.Context, new, old T) error
	OnDelete(ctx context.Context, itm T) error
}

func runClusterConfigController(ctx context.Context, octeliumC octeliumc.ClientInterface) error {
	if !vutils.IsDefaultRegion() {
		return nil
	}

	ctl, err := cccontroller.NewController(ctx, octeliumC)
	if err != nil {
		return err
	}

	return ctl.Run(ctx)
}

func runUserAndDeviceControllers(ctx context.Context, octeliumC octeliumc.ClientInterface,
	usrCtl resourceController[*corev1.User], devCtl resourceController[*corev1.Device]) error {
	if !vutils.IsDefaultRegion() {
		return nil
	}

	watcher := watchers.NewCoreV1(octeliumC)

	if err := watcher.User(ctx, nil, usrCtl.OnAdd, usrCtl.OnUpdate, usrCtl.OnDelete); err != nil {
		return err
	}

	if err := watcher.Device(ctx, nil, devCtl.OnAdd, devCtl.OnUpdate, devCtl.OnDelete); err != nil {
		return err
	}

	return nil
}

func runAuthenticatorController(ctx context.Context,
	octeliumC octeliumc.ClientInterface, ctl resourceController[*corev1.Authenticator]) error {
	if !vutils.IsDefaultRegion() {
		return nil
	}

	return watchers.NewCoreV1(octeliumC).Authenticator(ctx, nil, ctl.OnAdd, ctl.OnUpdate, ctl.OnDelete)
}

type sessionController interface {
	OnAdd(ctx context.Context, sess *corev1.Session) error
	OnUpdate(ctx context.Context, new, old *corev1.Session) error
	OnDelete(ctx context.Context, sess *corev1.Session) error
	Run(ctx context.Context)
}

func runSessionController(ctx context.Context,
	octeliumC octeliumc.ClientInterface, ctl sessionController) error {
	if !vutils.IsDefaultRegion() {
		return nil
	}

	if err := watchers.NewCoreV1(octeliumC).Session(ctx, &watchers.Opts{
		SkipMissedDeletes: true,
	}, ctl.OnAdd, ctl.OnUpdate, ctl.OnDelete); err != nil {
		return err
	}

	go ctl.Run(ctx)

	return nil
}

func newInformerFactories(k8sC kubernetes.Interface) (kubeinformers.SharedInformerFactory, kubeinformers.SharedInformerFactory) {
	return kubeinformers.NewSharedInformerFactoryWithOptions(k8sC, 0, kubeinformers.WithNamespace(vutils.K8sNS)),
		kubeinformers.NewSharedInformerFactory(k8sC, 0)
}
