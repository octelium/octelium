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

	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/urscsrv"
	"github.com/octelium/octelium/pkg/grpcerr"
	"go.uber.org/zap"
	k8scorev1 "k8s.io/api/core/v1"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
	k8smetav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

func DeleteOrphanedGateways(ctx context.Context,
	octeliumC octeliumc.ClientInterface, k8sC kubernetes.Interface,
	regionRef *metav1.ObjectReference, nodes []*k8scorev1.Node) error {

	gwList, err := octeliumC.CoreC().ListGateway(ctx, &rmetav1.ListOptions{
		Filters: []*rmetav1.ListOptions_Filter{
			urscsrv.FilterFieldEQValStr("status.regionRef.uid", regionRef.Uid),
		},
	})
	if err != nil {
		return err
	}

	nodeUIDs := make(map[string]struct{}, len(nodes))
	for _, node := range nodes {
		nodeUIDs[string(node.UID)] = struct{}{}
	}

	var errs []error

	for _, gw := range gwList.Items {
		nodeRef := gw.GetStatus().GetNodeRef()
		if nodeRef.GetUid() == "" {
			continue
		}

		if _, ok := nodeUIDs[nodeRef.Uid]; ok {
			continue
		}

		isDeleted, err := isNodeDeleted(ctx, k8sC, nodeRef)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !isDeleted {
			continue
		}

		zap.L().Info("Deleting the Gateway of an already deleted node",
			zap.String("gw", gw.Metadata.Name), zap.String("node", nodeRef.Name))

		if _, err := octeliumC.CoreC().DeleteGateway(ctx, &rmetav1.DeleteOptions{
			Uid: gw.Metadata.Uid,
		}); err != nil && !grpcerr.IsNotFound(err) {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func isNodeDeleted(ctx context.Context, k8sC kubernetes.Interface, nodeRef *metav1.ObjectReference) (bool, error) {
	node, err := k8sC.CoreV1().Nodes().Get(ctx, nodeRef.Name, k8smetav1.GetOptions{})
	if err != nil {
		if k8serr.IsNotFound(err) {
			return true, nil
		}
		return false, err
	}

	return string(node.UID) != nodeRef.Uid, nil
}
