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

package nodecontroller

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	octeliumcorev1 "github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	kubeinformers "k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	fakek8s "k8s.io/client-go/kubernetes/fake"
)

func runTstController(t *testing.T, k8sC kubernetes.Interface,
	octeliumC octeliumc.ClientInterface, regionRef *metav1.ObjectReference) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	factory := kubeinformers.NewSharedInformerFactory(k8sC, 0)
	c := NewController(k8sC, octeliumC, factory.Core().V1().Nodes(), regionRef)
	factory.Start(ctx.Done())

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		c.Run(ctx)
	}()

	return func() {
		cancel()
		<-doneCh
		factory.Shutdown()
	}
}

func newTstNode(name string) *corev1.Node {
	return &corev1.Node{ObjectMeta: k8smetav1.ObjectMeta{Name: name, UID: types.UID(name + "-uid")}}
}

func newTstGateway(uid, nodeUID string) *octeliumcorev1.Gateway {
	return &octeliumcorev1.Gateway{
		Metadata: &metav1.Metadata{Name: uid, Uid: uid},
		Status:   &octeliumcorev1.Gateway_Status{NodeRef: &metav1.ObjectReference{Name: nodeUID, Uid: nodeUID}},
	}
}

func (c *fakeCoreC) set(listErr error, gateways ...*octeliumcorev1.Gateway) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.listErr = listErr
	c.gateways = gateways
}

func (c *fakeCoreC) getDeleted() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.deleted)
}

func TestResync(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	region, err := fakeC.OcteliumC.CoreC().GetRegion(ctx, &rmetav1.GetOptions{Name: "default"})
	require.Nil(t, err)
	regionRef := umetav1.GetObjectReference(region)

	createGateway := func(node *corev1.Node, regionRef *metav1.ObjectReference) *octeliumcorev1.Gateway {
		gw, err := fakeC.OcteliumC.CoreC().CreateGateway(ctx, &octeliumcorev1.Gateway{
			Metadata: &metav1.Metadata{Name: utilrand.GetRandomStringCanonical(8)},
			Spec:     &octeliumcorev1.Gateway_Spec{},
			Status: &octeliumcorev1.Gateway_Status{
				RegionRef: regionRef,
				NodeRef:   &metav1.ObjectReference{Name: node.Name, Uid: string(node.UID)},
			},
		})
		require.Nil(t, err)
		return gw
	}

	node := newTstNode("node-1")
	gw := createGateway(node, regionRef)
	gwDeleted := createGateway(newTstNode("node-2"), regionRef)
	gwReplaced := createGateway(&corev1.Node{ObjectMeta: k8smetav1.ObjectMeta{Name: "node-1", UID: "old-uid"}}, regionRef)
	gwOtherRegion := createGateway(newTstNode("node-2"), &metav1.ObjectReference{Name: "region-1", Uid: vutils.UUIDv4()})

	defer runTstController(t, fakek8s.NewClientset(node), fakeC.OcteliumC, regionRef)()

	isDeleted := func(gw *octeliumcorev1.Gateway) bool {
		_, err := fakeC.OcteliumC.CoreC().GetGateway(ctx, &rmetav1.GetOptions{Uid: gw.Metadata.Uid})
		if err != nil {
			assert.True(t, grpcerr.IsNotFound(err))
		}
		return err != nil
	}

	require.Eventually(t, func() bool {
		return isDeleted(gwDeleted) && isDeleted(gwReplaced)
	}, 10*time.Second, 20*time.Millisecond)
	assert.False(t, isDeleted(gw))
	assert.False(t, isDeleted(gwOtherRegion))
}

func TestResyncInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		coreC := &fakeCoreC{listErr: errors.New("could not list Gateways")}
		stop := runTstController(t, fakek8s.NewClientset(newTstNode("node-1")),
			&fakeOcteliumC{coreC: coreC}, &metav1.ObjectReference{Uid: "region-uid"})
		defer stop()

		time.Sleep(time.Second)
		synctest.Wait()
		assert.Empty(t, coreC.getDeleted())

		coreC.set(nil, newTstGateway("gw-1", "node-1-uid"), newTstGateway("gw-2", "node-2-uid"))
		time.Sleep(resyncInterval)
		synctest.Wait()
		assert.Equal(t, []string{"gw-2"}, coreC.getDeleted())

		coreC.set(nil, newTstGateway("gw-1", "node-1-uid"), newTstGateway("gw-3", "node-3-uid"))
		time.Sleep(resyncInterval)
		synctest.Wait()
		assert.Equal(t, []string{"gw-2", "gw-3"}, coreC.getDeleted())
	})
}

func TestResyncWaitsForNodes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var isSynced atomic.Bool
		coreC := &fakeCoreC{}
		coreC.set(nil, newTstGateway("gw-1", "node-1-uid"))
		c := &Controller{
			k8sC:       fakek8s.NewClientset(),
			octeliumC:  &fakeOcteliumC{coreC: coreC},
			regionRef:  &metav1.ObjectReference{Uid: "region-uid"},
			nodeLister: (&fakeNodeInformer{}).Lister(),
			nodeSynced: isSynced.Load,
		}
		go c.Run(t.Context())

		time.Sleep(2 * resyncInterval)
		synctest.Wait()
		assert.Empty(t, coreC.getDeleted())

		isSynced.Store(true)
		time.Sleep(time.Second)
		synctest.Wait()
		assert.Equal(t, []string{"gw-1"}, coreC.getDeleted())
	})
}
