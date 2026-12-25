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

package gwutils

import (
	"context"
	"errors"
	"testing"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	k8scorev1 "k8s.io/api/core/v1"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	fakek8s "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

type gwCoreC struct {
	rcorev1.ResourceServiceClient
	gateways   []*corev1.Gateway
	listErr    error
	deleteErrs map[string]error
	listOpts   *rmetav1.ListOptions
	deleted    []string
}

func (c *gwCoreC) ListGateway(ctx context.Context, req *rmetav1.ListOptions, opts ...grpc.CallOption) (*corev1.GatewayList, error) {
	c.listOpts = req
	if c.listErr != nil {
		return nil, c.listErr
	}
	return &corev1.GatewayList{Items: c.gateways}, nil
}

func (c *gwCoreC) DeleteGateway(ctx context.Context, req *rmetav1.DeleteOptions, opts ...grpc.CallOption) (*rmetav1.OperationResult, error) {
	if err := c.deleteErrs[req.Uid]; err != nil {
		return nil, err
	}
	c.deleted = append(c.deleted, req.Uid)
	return &rmetav1.OperationResult{}, nil
}

type gwOcteliumC struct {
	octeliumc.ClientInterface
	c *gwCoreC
}

func (c *gwOcteliumC) CoreC() rcorev1.ResourceServiceClient {
	return c.c
}

func newTestNode(name, uid string) *k8scorev1.Node {
	return &k8scorev1.Node{ObjectMeta: k8smetav1.ObjectMeta{Name: name, UID: types.UID(uid)}}
}

func newTestGateway(uid, nodeName, nodeUID string) *corev1.Gateway {
	return &corev1.Gateway{
		Metadata: &metav1.Metadata{Name: uid, Uid: uid},
		Status: &corev1.Gateway_Status{
			NodeRef: &metav1.ObjectReference{Name: nodeName, Uid: nodeUID},
		},
	}
}

func TestDeleteOrphanedGateways(t *testing.T) {
	regionRef := &metav1.ObjectReference{Name: "default", Uid: "region-uid"}
	errTst := errors.New("injected error")

	{
		known := newTestNode("known", "known-uid")
		k8sC := fakek8s.NewSimpleClientset(known,
			newTestNode("late", "late-uid"), newTestNode("replaced", "replaced-uid-new"))
		coreC := &gwCoreC{gateways: []*corev1.Gateway{
			newTestGateway("gw-known", "known", "known-uid"),
			newTestGateway("gw-late", "late", "late-uid"),
			newTestGateway("gw-replaced", "replaced", "replaced-uid-old"),
			newTestGateway("gw-replacement", "replaced", "replaced-uid-new"),
			newTestGateway("gw-deleted", "deleted", "deleted-uid"),
			{Metadata: &metav1.Metadata{Name: "no-status", Uid: "no-status"}},
			{Metadata: &metav1.Metadata{Name: "no-node", Uid: "no-node"}, Status: &corev1.Gateway_Status{}},
			newTestGateway("no-node-uid", "deleted", ""),
		}}

		require.Nil(t, DeleteOrphanedGateways(t.Context(), &gwOcteliumC{c: coreC}, k8sC, regionRef, []*k8scorev1.Node{known}))
		assert.Equal(t, []string{"gw-replaced", "gw-deleted"}, coreC.deleted)
		require.Len(t, coreC.listOpts.Filters, 1)
		assert.Contains(t, coreC.listOpts.Filters[0].String(), "status.regionRef.uid")
		assert.Contains(t, coreC.listOpts.Filters[0].String(), regionRef.Uid)

		for _, action := range k8sC.Actions() {
			assert.True(t, action.Matches("get", "nodes"))
			assert.NotEqual(t, "known", action.(k8stesting.GetAction).GetName())
		}
	}

	{
		coreC := &gwCoreC{listErr: errTst}
		k8sC := fakek8s.NewSimpleClientset()
		assert.ErrorIs(t, DeleteOrphanedGateways(t.Context(), &gwOcteliumC{c: coreC}, k8sC, regionRef, nil), errTst)
		assert.Empty(t, k8sC.Actions())
	}

	{
		coreC := &gwCoreC{gateways: []*corev1.Gateway{
			newTestGateway("gw-unknown", "unknown", "unknown-uid"),
			newTestGateway("gw-deleted", "deleted", "deleted-uid"),
		}}
		k8sC := fakek8s.NewSimpleClientset()
		k8sC.PrependReactor("get", "nodes", func(action k8stesting.Action) (bool, runtime.Object, error) {
			return action.(k8stesting.GetAction).GetName() == "unknown", nil, errTst
		})
		assert.ErrorIs(t, DeleteOrphanedGateways(t.Context(), &gwOcteliumC{c: coreC}, k8sC, regionRef, nil), errTst)
		assert.Equal(t, []string{"gw-deleted"}, coreC.deleted)
	}

	{
		coreC := &gwCoreC{
			gateways: []*corev1.Gateway{
				newTestGateway("gw-unavailable", "node-1", "uid-1"),
				newTestGateway("gw-gone", "node-2", "uid-2"),
				newTestGateway("gw-deleted", "node-3", "uid-3"),
			},
			deleteErrs: map[string]error{
				"gw-unavailable": status.Error(codes.Unavailable, "unavailable"),
				"gw-gone":        status.Error(codes.NotFound, "not found"),
			},
		}
		err := DeleteOrphanedGateways(t.Context(), &gwOcteliumC{c: coreC}, fakek8s.NewSimpleClientset(), regionRef, nil)
		assert.Equal(t, codes.Unavailable, status.Code(err))
		assert.Equal(t, []string{"gw-deleted"}, coreC.deleted)
	}
}
