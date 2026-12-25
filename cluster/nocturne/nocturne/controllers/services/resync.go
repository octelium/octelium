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

package svccontroller

import (
	"context"
	"time"

	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"go.uber.org/zap"
	"google.golang.org/grpc"
)

const (
	resyncInterval    = 10 * time.Minute
	resyncMinInterval = 200 * time.Millisecond
	resyncPageSize    = 100
	resyncMaxPageSize = 32 * 1024 * 1024
)

func (c *Controller) runResync(ctx context.Context) {
	ticker := time.NewTicker(resyncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := c.resync(ctx); err != nil && ctx.Err() == nil {
				zap.L().Warn("Could not resync Services", zap.Error(err))
			}
		}
	}
}

func (c *Controller) resync(ctx context.Context) error {
	svcNames, err := c.listServiceNames(ctx)
	if err != nil {
		return err
	}
	if len(svcNames) == 0 {
		return nil
	}

	ticker := time.NewTicker(max(resyncInterval/time.Duration(len(svcNames)), resyncMinInterval))
	defer ticker.Stop()

	for _, svcName := range svcNames {
		c.queue.Add(svcName)

		for isBusy := true; isBusy; isBusy = c.queue.Len() > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
		}
	}

	return nil
}

func (c *Controller) listServiceNames(ctx context.Context) ([]string, error) {
	var ret []string

	for page := uint32(0); ; page++ {
		itmList, err := c.octeliumC.CoreC().ListService(ctx, &rmetav1.ListOptions{
			Paginate:     true,
			Page:         page,
			ItemsPerPage: resyncPageSize,
		}, grpc.MaxCallRecvMsgSize(resyncMaxPageSize))
		if err != nil {
			return nil, err
		}

		for _, svc := range itmList.Items {
			if ucorev1.ToService(svc).IsInMyRegion() {
				ret = append(ret, svc.Metadata.Name)
			}
		}

		if itmList.ListResponseMeta == nil || !itmList.ListResponseMeta.HasMore {
			return ret, nil
		}
	}
}
