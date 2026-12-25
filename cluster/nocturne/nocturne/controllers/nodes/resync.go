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
	"time"

	"github.com/octelium/octelium/cluster/common/gwutils"
	"go.uber.org/zap"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/tools/cache"
)

const (
	resyncInterval = 5 * time.Minute
	resyncTimeout  = 2 * time.Minute
)

func (c *Controller) Run(ctx context.Context) {
	if !cache.WaitForNamedCacheSync("node-controller", ctx.Done(), c.nodeSynced) {
		return
	}

	ticker := time.NewTicker(resyncInterval)
	defer ticker.Stop()

	for {
		if err := c.resync(ctx); err != nil && ctx.Err() == nil {
			zap.L().Warn("Could not resync Gateways", zap.Error(err))
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Controller) resync(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, resyncTimeout)
	defer cancel()

	nodes, err := c.nodeLister.List(labels.Everything())
	if err != nil {
		return err
	}

	return gwutils.DeleteOrphanedGateways(ctx, c.octeliumC, c.k8sC, c.regionRef, nodes)
}
