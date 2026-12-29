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
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/upstream"
	"github.com/octelium/octelium/cluster/common/vutils"
	authncontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/authenticators"
	devcontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/devices"
	sesscontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/sessions"
	usrcontroller "github.com/octelium/octelium/cluster/nocturne/nocturne/controllers/users"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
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

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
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

type testSessionWatchClient struct {
	octeliumc.ClientInterface
	rcorev1.ResourceServiceClient
	watchCh  chan context.CancelFunc
	resumeCh chan struct{}
}

func (c *testSessionWatchClient) CoreC() rcorev1.ResourceServiceClient {
	return c
}

func (c *testSessionWatchClient) WatchSession(ctx context.Context, opts *rmetav1.WatchOptions,
	callOpts ...grpc.CallOption) (grpc.ServerStreamingClient[rmetav1.WatchEvent], error) {
	ctx, cancel := context.WithCancel(ctx)
	select {
	case c.watchCh <- cancel:
	case <-ctx.Done():
		cancel()
		return nil, ctx.Err()
	}
	select {
	case <-c.resumeCh:
		return c.ResourceServiceClient.WatchSession(ctx, opts, callOpts...)
	case <-ctx.Done():
		cancel()
		return nil, ctx.Err()
	}
}

type testMissedDeleteSessionController struct {
	*sesscontroller.Controller
	uid       string
	liveUID   string
	addedCh   chan string
	updatedCh chan string
	deletedCh chan string
}

func (c *testMissedDeleteSessionController) OnAdd(ctx context.Context, sess *corev1.Session) error {
	if sess.Metadata.Uid != c.uid && sess.Metadata.Uid != c.liveUID {
		return nil
	}
	err := c.Controller.OnAdd(ctx, sess)
	c.addedCh <- sess.Metadata.Uid
	return err
}

func (c *testMissedDeleteSessionController) OnUpdate(ctx context.Context, new, old *corev1.Session) error {
	if new.Metadata.Uid != c.liveUID {
		return nil
	}
	err := c.Controller.OnUpdate(ctx, new, old)
	if new.Metadata.DisplayName == "updated" {
		c.updatedCh <- new.Metadata.Uid
	}
	return err
}

func (c *testMissedDeleteSessionController) OnDelete(ctx context.Context, sess *corev1.Session) error {
	if sess.Metadata.Uid != c.uid && sess.Metadata.Uid != c.liveUID {
		return nil
	}
	err := c.Controller.OnDelete(ctx, sess)
	c.deletedCh <- sess.Metadata.Uid
	return err
}

func TestRunSessionControllerMissedDelete(t *testing.T) {
	tst, err := tests.Initialize(nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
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
		return usr, indexes[0].Index
	}

	usr, idx := connect()
	liveUsr, liveIdx := connect()
	client := &testSessionWatchClient{
		ClientInterface:       fakeC.OcteliumC,
		ResourceServiceClient: fakeC.OcteliumC.CoreC(),
		watchCh:               make(chan context.CancelFunc),
		resumeCh:              make(chan struct{}),
	}
	ctl := &testMissedDeleteSessionController{
		Controller: sesscontroller.NewController(fakeC.OcteliumC),
		uid:        usr.Session.Metadata.Uid,
		liveUID:    liveUsr.Session.Metadata.Uid,
		addedCh:    make(chan string, 2),
		updatedCh:  make(chan string, 1),
		deletedCh:  make(chan string, 2),
	}

	waitForWatch := func() context.CancelFunc {
		t.Helper()
		select {
		case cancel := <-client.watchCh:
			return cancel
		case <-time.After(10 * time.Second):
			t.Fatal("the Session watch did not start")
			return nil
		}
	}

	waitForEvent := func(ch chan string, event string) string {
		t.Helper()
		select {
		case uid := <-ch:
			return uid
		case <-time.After(10 * time.Second):
			t.Fatalf("the Session %s event was not processed", event)
			return ""
		}
	}

	require.NoError(t, runSessionController(ctx, client, ctl))
	disconnect := waitForWatch()
	client.resumeCh <- struct{}{}
	require.ElementsMatch(t, []string{ctl.uid, ctl.liveUID}, []string{
		waitForEvent(ctl.addedCh, "add"),
		waitForEvent(ctl.addedCh, "add"),
	})

	disconnect()
	stop := waitForWatch()
	defer stop()
	_, err = client.DeleteSession(ctx, &rmetav1.DeleteOptions{Uid: ctl.uid})
	require.NoError(t, err)
	liveUsr.Session.Metadata.DisplayName = "updated"
	_, err = client.UpdateSession(ctx, liveUsr.Session)
	require.NoError(t, err)
	close(client.resumeCh)

	require.Equal(t, ctl.liveUID, waitForEvent(ctl.updatedCh, "update"))
	select {
	case uid := <-ctl.deletedCh:
		t.Fatalf("unexpected Session delete after reconnect: %s", uid)
	case <-time.After(time.Second):
	}
	active := getActiveIndexes()
	assert.Contains(t, active, idx)
	assert.Contains(t, active, liveIdx)

	_, err = client.DeleteSession(ctx, &rmetav1.DeleteOptions{Uid: ctl.liveUID})
	require.NoError(t, err)
	require.Equal(t, ctl.liveUID, waitForEvent(ctl.deletedCh, "delete"))
	active = getActiveIndexes()
	assert.Contains(t, active, idx)
	assert.NotContains(t, active, liveIdx)
}

type testController[T umetav1.ResourceObjectI] struct {
	resourceController[T]
	uid       string
	addedCh   chan struct{}
	deletedCh chan error
}

func newTestController[T umetav1.ResourceObjectI](ctl resourceController[T], uid string) *testController[T] {
	return &testController[T]{
		resourceController: ctl,
		uid:                uid,
		addedCh:            make(chan struct{}, 1),
		deletedCh:          make(chan error, 1),
	}
}

func (c *testController[T]) OnAdd(ctx context.Context, itm T) error {
	err := c.resourceController.OnAdd(ctx, itm)
	if itm.GetMetadata().GetUid() == c.uid {
		select {
		case c.addedCh <- struct{}{}:
		default:
		}
	}
	return err
}

func (c *testController[T]) OnDelete(ctx context.Context, itm T) error {
	err := c.resourceController.OnDelete(ctx, itm)
	if itm.GetMetadata().GetUid() == c.uid {
		select {
		case c.deletedCh <- err:
		default:
		}
	}
	return err
}

func TestRunClusterConfigControllerDefaultRegionOnly(t *testing.T) {
	tst, err := tests.Initialize(nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	octeliumC := tst.C.OcteliumC

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	getPolicies := func() []string {
		pt, err := octeliumC.CoreC().GetPolicyTrigger(ctx, &rmetav1.GetOptions{Name: "cc-global"})
		if grpcerr.IsNotFound(err) {
			return nil
		}
		require.NoError(t, err)
		return pt.Status.Policies
	}

	setPolicies := func(policies ...string) {
		cc, err := octeliumC.CoreV1Utils().GetClusterConfig(ctx)
		require.NoError(t, err)
		cc.Spec.Authorization = &corev1.ClusterConfig_Spec_Authorization{Policies: policies}
		_, err = octeliumC.CoreC().UpdateClusterConfig(ctx, cc)
		require.NoError(t, err)
	}

	setPolicies("first")

	t.Setenv("OCTELIUM_REGION_NAME", "west")
	require.NoError(t, runClusterConfigController(ctx, octeliumC))
	setPolicies("second")
	time.Sleep(3 * time.Second)
	assert.Empty(t, getPolicies(), "a non-default Region must not set the Cluster Policies")

	t.Setenv("OCTELIUM_REGION_NAME", "default")
	require.NoError(t, runClusterConfigController(ctx, octeliumC))
	require.Eventually(t, func() bool {
		return slices.Equal([]string{"second"}, getPolicies())
	}, 10*time.Second, 20*time.Millisecond)

	setPolicies("third")
	require.Eventually(t, func() bool {
		return slices.Equal([]string{"third"}, getPolicies())
	}, 10*time.Second, 20*time.Millisecond)
}

func TestRunUserAndDeviceControllersDefaultRegionOnly(t *testing.T) {
	tst, err := tests.Initialize(nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	coreC := fakeC.OcteliumC.CoreC()

	createUser := func() *corev1.User {
		usr, err := coreC.CreateUser(ctx, tests.GenUser(nil))
		require.NoError(t, err)
		return usr
	}

	createDevice := func(usr *corev1.User) *corev1.Device {
		dev, err := coreC.CreateDevice(ctx, &corev1.Device{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Device_Spec{
				State: corev1.Device_Spec_ACTIVE,
			},
			Status: &corev1.Device_Status{
				UserRef:  umetav1.GetObjectReference(usr),
				OsType:   corev1.Device_Status_LINUX,
				Hostname: utilrand.GetRandomStringLowercase(10),
				Id:       utilrand.GetRandomStringCanonical(12),
			},
		})
		require.NoError(t, err)
		return dev
	}

	createSession := func(usr *corev1.User, dev *corev1.Device) *corev1.Session {
		sess := &corev1.Session{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Session_Spec{
				State:     corev1.Session_Spec_ACTIVE,
				ExpiresAt: pbutils.Timestamp(time.Now().Add(time.Hour)),
			},
			Status: &corev1.Session_Status{
				UserRef: umetav1.GetObjectReference(usr),
				Type:    corev1.Session_Status_CLIENT,
			},
		}
		if dev != nil {
			sess.Status.DeviceRef = umetav1.GetObjectReference(dev)
		}

		sess, err := coreC.CreateSession(ctx, sess)
		require.NoError(t, err)
		return sess
	}

	sessionExists := func(sess *corev1.Session) bool {
		_, err := coreC.GetSession(ctx, &rmetav1.GetOptions{Uid: sess.Metadata.Uid})
		if grpcerr.IsNotFound(err) {
			return false
		}
		require.NoError(t, err)
		return true
	}

	t.Setenv("OCTELIUM_REGION_NAME", "west")

	westUsr := createUser()
	westDev := createDevice(westUsr)
	westSess := createSession(westUsr, westDev)

	westUsrCtl := newTestController(usrcontroller.NewController(fakeC.OcteliumC), westUsr.Metadata.Uid)
	westDevCtl := newTestController(devcontroller.NewController(fakeC.OcteliumC), westDev.Metadata.Uid)
	require.NoError(t, runUserAndDeviceControllers(ctx, fakeC.OcteliumC, westUsrCtl, westDevCtl))

	_, err = coreC.DeleteDevice(ctx, &rmetav1.DeleteOptions{Uid: westDev.Metadata.Uid})
	require.NoError(t, err)
	_, err = coreC.DeleteUser(ctx, &rmetav1.DeleteOptions{Uid: westUsr.Metadata.Uid})
	require.NoError(t, err)

	select {
	case <-westUsrCtl.addedCh:
		require.FailNow(t, "a non-default Region must not watch Users")
	case <-westDevCtl.addedCh:
		require.FailNow(t, "a non-default Region must not watch Devices")
	case <-westUsrCtl.deletedCh:
		require.FailNow(t, "a non-default Region must not cascade a deleted User")
	case <-westDevCtl.deletedCh:
		require.FailNow(t, "a non-default Region must not cascade a deleted Device")
	case <-time.After(3 * time.Second):
	}
	assert.True(t, sessionExists(westSess))

	t.Setenv("OCTELIUM_REGION_NAME", "default")

	usr := createUser()
	dev := createDevice(usr)
	devSess := createSession(usr, dev)
	usrSess := createSession(usr, nil)

	usrCtl := newTestController(usrcontroller.NewController(fakeC.OcteliumC), usr.Metadata.Uid)
	devCtl := newTestController(devcontroller.NewController(fakeC.OcteliumC), dev.Metadata.Uid)
	require.NoError(t, runUserAndDeviceControllers(ctx, fakeC.OcteliumC, usrCtl, devCtl))

	for _, ch := range []chan struct{}{usrCtl.addedCh, devCtl.addedCh} {
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			require.FailNow(t, "the default Region did not start watching Users and Devices")
		}
	}

	_, err = coreC.DeleteDevice(ctx, &rmetav1.DeleteOptions{Uid: dev.Metadata.Uid})
	require.NoError(t, err)

	select {
	case err := <-devCtl.deletedCh:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the default Region did not process the deleted Device")
	}
	assert.False(t, sessionExists(devSess))
	assert.True(t, sessionExists(usrSess))

	_, err = coreC.DeleteUser(ctx, &rmetav1.DeleteOptions{Uid: usr.Metadata.Uid})
	require.NoError(t, err)

	select {
	case err := <-usrCtl.deletedCh:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the default Region did not process the deleted User")
	}
	assert.False(t, sessionExists(usrSess))
	assert.True(t, sessionExists(westSess))
}

func TestRunAuthenticatorControllerDefaultRegionOnly(t *testing.T) {
	tst, err := tests.Initialize(nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	coreC := fakeC.OcteliumC.CoreC()

	usr, err := coreC.CreateUser(ctx, tests.GenUser(nil))
	require.NoError(t, err)

	createAuthenticator := func() (*corev1.Authenticator, *corev1.Session) {
		authn, err := coreC.CreateAuthenticator(ctx, &corev1.Authenticator{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Authenticator_Spec{
				State: corev1.Authenticator_Spec_ACTIVE,
			},
			Status: &corev1.Authenticator_Status{
				UserRef:      umetav1.GetObjectReference(usr),
				Type:         corev1.Authenticator_Status_FIDO,
				IsRegistered: true,
			},
		})
		require.NoError(t, err)

		sess, err := coreC.CreateSession(ctx, &corev1.Session{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Session_Spec{
				State:     corev1.Session_Spec_ACTIVE,
				ExpiresAt: pbutils.Timestamp(time.Now().Add(time.Hour)),
			},
			Status: &corev1.Session_Status{
				UserRef:                  umetav1.GetObjectReference(usr),
				Type:                     corev1.Session_Status_CLIENTLESS,
				IsBrowser:                true,
				RequiredAuthenticatorRef: umetav1.GetObjectReference(authn),
			},
		})
		require.NoError(t, err)

		return authn, sess
	}

	deleteAuthenticator := func(authn *corev1.Authenticator) {
		_, err := coreC.DeleteAuthenticator(ctx, &rmetav1.DeleteOptions{Uid: authn.Metadata.Uid})
		require.NoError(t, err)
	}

	t.Setenv("OCTELIUM_REGION_NAME", "west")

	westAuthn, westSess := createAuthenticator()
	westCtl := newTestController(authncontroller.NewController(fakeC.OcteliumC), westAuthn.Metadata.Uid)
	require.NoError(t, runAuthenticatorController(ctx, fakeC.OcteliumC, westCtl))

	deleteAuthenticator(westAuthn)

	select {
	case <-westCtl.addedCh:
		require.FailNow(t, "a non-default Region must not watch Authenticators")
	case <-westCtl.deletedCh:
		require.FailNow(t, "a non-default Region must not cascade a deleted Authenticator")
	case <-time.After(3 * time.Second):
	}
	_, err = coreC.GetSession(ctx, &rmetav1.GetOptions{Uid: westSess.Metadata.Uid})
	require.NoError(t, err)

	t.Setenv("OCTELIUM_REGION_NAME", "default")

	authn, sess := createAuthenticator()
	ctl := newTestController(authncontroller.NewController(fakeC.OcteliumC), authn.Metadata.Uid)
	require.NoError(t, runAuthenticatorController(ctx, fakeC.OcteliumC, ctl))

	select {
	case <-ctl.addedCh:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the default Region did not start watching Authenticators")
	}

	deleteAuthenticator(authn)

	select {
	case err := <-ctl.deletedCh:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the default Region did not process the deleted Authenticator")
	}
	_, err = coreC.GetSession(ctx, &rmetav1.GetOptions{Uid: sess.Metadata.Uid})
	assert.True(t, grpcerr.IsNotFound(err), "%+v", err)
}
