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
	"slices"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/cclusterv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/upstream"
	"github.com/octelium/octelium/cluster/common/vutils"
	sesscontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/sessions"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8scorev1 "k8s.io/api/core/v1"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes/fake"
)

func TestInformerFactoriesAreNamespaced(t *testing.T) {
	client := fake.NewClientset(
		&k8scorev1.Secret{ObjectMeta: k8smetav1.ObjectMeta{Name: "cert-cluster", Namespace: vutils.K8sNS}},
		&k8scorev1.Secret{ObjectMeta: k8smetav1.ObjectMeta{Name: "vault-unseal", Namespace: "vault"}},
		&k8scorev1.Pod{ObjectMeta: k8smetav1.ObjectMeta{Name: "svc", Namespace: vutils.K8sNS}},
		&k8scorev1.Pod{ObjectMeta: k8smetav1.ObjectMeta{Name: "tenant", Namespace: "tenant"}},
		&k8scorev1.Service{ObjectMeta: k8smetav1.ObjectMeta{Name: "octelium-ingress-dataplane", Namespace: vutils.K8sNS}},
		&k8scorev1.Service{ObjectMeta: k8smetav1.ObjectMeta{Name: "octelium-ingress-dataplane", Namespace: "tenant"}},
		&k8scorev1.Node{ObjectMeta: k8smetav1.ObjectMeta{Name: "node"}},
	)

	kubeInformerFactory, nodeInformerFactory := newInformerFactories(client)
	secretInformer := kubeInformerFactory.Core().V1().Secrets()
	podInformer := kubeInformerFactory.Core().V1().Pods()
	serviceInformer := kubeInformerFactory.Core().V1().Services()
	nodeInformer := nodeInformerFactory.Core().V1().Nodes()
	secretInformer.Informer()
	podInformer.Informer()
	serviceInformer.Informer()
	nodeInformer.Informer()

	stopCh := make(chan struct{})
	t.Cleanup(func() {
		close(stopCh)
		kubeInformerFactory.Shutdown()
		nodeInformerFactory.Shutdown()
	})
	kubeInformerFactory.Start(stopCh)
	nodeInformerFactory.Start(stopCh)
	for _, synced := range kubeInformerFactory.WaitForCacheSync(stopCh) {
		require.True(t, synced)
	}
	for _, synced := range nodeInformerFactory.WaitForCacheSync(stopCh) {
		require.True(t, synced)
	}

	for _, action := range client.Actions() {
		switch action.GetResource().Resource {
		case "nodes":
			assert.Empty(t, action.GetNamespace())
		default:
			assert.Equal(t, vutils.K8sNS, action.GetNamespace(), "%s %s", action.GetVerb(), action.GetResource().Resource)
		}
	}

	secrets, err := secretInformer.Lister().List(labels.Everything())
	require.NoError(t, err)
	require.Len(t, secrets, 1)
	assert.Equal(t, vutils.K8sNS, secrets[0].Namespace)

	pods, err := podInformer.Lister().List(labels.Everything())
	require.NoError(t, err)
	require.Len(t, pods, 1)
	assert.Equal(t, vutils.K8sNS, pods[0].Namespace)

	services, err := serviceInformer.Lister().List(labels.Everything())
	require.NoError(t, err)
	require.Len(t, services, 1)
	assert.Equal(t, vutils.K8sNS, services[0].Namespace)

	nodes, err := nodeInformer.Lister().List(labels.Everything())
	require.NoError(t, err)
	assert.Len(t, nodes, 1)
}

type testSessionController struct {
	*sesscontroller.Controller
	uid       string
	addedCh   chan struct{}
	deletedCh chan error
}

func newTestSessionController(ctl *sesscontroller.Controller, uid string) *testSessionController {
	return &testSessionController{
		Controller: ctl,
		uid:        uid,
		addedCh:    make(chan struct{}, 1),
		deletedCh:  make(chan error, 1),
	}
}

func (c *testSessionController) OnAdd(ctx context.Context, sess *corev1.Session) error {
	err := c.Controller.OnAdd(ctx, sess)
	if sess.Metadata.Uid == c.uid {
		select {
		case c.addedCh <- struct{}{}:
		default:
		}
	}
	return err
}

func (c *testSessionController) OnDelete(ctx context.Context, sess *corev1.Session) error {
	err := c.Controller.OnDelete(ctx, sess)
	if sess.Metadata.Uid == c.uid {
		select {
		case c.deletedCh <- err:
		default:
		}
	}
	return err
}

func TestRunSessionControllerDefaultRegionOnly(t *testing.T) {
	tst, err := tests.Initialize(nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	adminSrv := admin.NewServer(&admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	usrSrv := user.NewServer(fakeC.OcteliumC)

	getActiveIndexes := func() []uint32 {
		cfg, err := fakeC.OcteliumC.CoreC().GetConfig(ctx, &rmetav1.GetOptions{Name: "sys:conn-info"})
		require.NoError(t, err)

		ret := &cclusterv1.ClusterConnInfo{}
		require.NoError(t, pbutils.StructToMessage(cfg.Data.GetAttrs(), ret))
		return ret.ActiveIndexesWG
	}

	connect := func() (*tstuser.User, uint32) {
		usr, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, usrSrv, nil)
		require.NoError(t, err)
		require.NoError(t, usr.Connect())

		indexes := upstream.GetConnectionIndexes(usr.Session)
		require.Len(t, indexes, 1)
		require.Contains(t, getActiveIndexes(), indexes[0].Index)
		return usr, indexes[0].Index
	}

	deleteSession := func(usr *tstuser.User) {
		_, err := fakeC.OcteliumC.CoreC().DeleteSession(ctx, &rmetav1.DeleteOptions{Uid: usr.Session.Metadata.Uid})
		require.NoError(t, err)
	}

	t.Setenv("OCTELIUM_REGION_NAME", "west")

	westUsr, westIdx := connect()
	westCtl := newTestSessionController(sesscontroller.NewController(fakeC.OcteliumC), westUsr.Session.Metadata.Uid)
	require.NoError(t, runSessionController(ctx, fakeC.OcteliumC, westCtl))

	deleteSession(westUsr)

	select {
	case <-westCtl.addedCh:
		require.FailNow(t, "a non-default Region must not watch Sessions")
	case <-westCtl.deletedCh:
		require.FailNow(t, "a non-default Region must not release the addresses of a deleted Session")
	case <-time.After(3 * time.Second):
	}
	assert.Contains(t, getActiveIndexes(), westIdx)

	t.Setenv("OCTELIUM_REGION_NAME", "default")

	defaultUsr, defaultIdx := connect()
	defaultCtl := newTestSessionController(sesscontroller.NewController(fakeC.OcteliumC), defaultUsr.Session.Metadata.Uid)
	require.NoError(t, runSessionController(ctx, fakeC.OcteliumC, defaultCtl))

	select {
	case <-defaultCtl.addedCh:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the default Region did not start watching Sessions")
	}

	deleteSession(defaultUsr)

	select {
	case err := <-defaultCtl.deletedCh:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the default Region did not process the deleted Session")
	}

	active := getActiveIndexes()
	assert.False(t, slices.Contains(active, defaultIdx))
	assert.Contains(t, active, westIdx)
}
