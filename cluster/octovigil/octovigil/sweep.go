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

package octovigil

import (
	"context"
	"time"

	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/grpcerr"
	"go.uber.org/zap"
	"google.golang.org/grpc"
)

const (
	sweepInterval     = 10 * time.Minute
	sweepItemsPerPage = 1000
)

type sweepItemList[T any] interface {
	GetItems() []T
	GetListResponseMeta() *metav1.ListResponseMeta
}

func (s *Server) runSweep(ctx context.Context) {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sweep(ctx)
		}
	}
}

func (s *Server) sweep(ctx context.Context) {
	coreC := s.octeliumC.CoreC()

	for kind, fn := range map[string]func() error{
		ucorev1.KindSession: func() error {
			return doSweep(ctx, s.cache.ListSessions(), coreC.ListSession, coreC.GetSession, s.cache.DeleteSession)
		},
		ucorev1.KindUser: func() error {
			return doSweep(ctx, s.cache.ListUsers(), coreC.ListUser, coreC.GetUser, s.cache.DeleteUser)
		},
		ucorev1.KindDevice: func() error {
			return doSweep(ctx, s.cache.ListDevices(), coreC.ListDevice, coreC.GetDevice, s.cache.DeleteDevice)
		},
		ucorev1.KindGroup: func() error {
			return doSweep(ctx, s.cache.ListGroups(), coreC.ListGroup, coreC.GetGroup, s.cache.DeleteGroup)
		},
		ucorev1.KindPolicy: func() error {
			return doSweep(ctx, s.cache.ListPolicies(), coreC.ListPolicy, coreC.GetPolicy, s.cache.DeletePolicy)
		},
		ucorev1.KindNamespace: func() error {
			return doSweep(ctx, s.cache.ListNamespaces(), coreC.ListNamespace, coreC.GetNamespace, s.cache.DeleteNamespace)
		},
		ucorev1.KindService: func() error {
			return doSweep(ctx, s.cache.ListServices(), coreC.ListService, coreC.GetService, s.cache.DeleteService)
		},
		ucorev1.KindPolicyTrigger: func() error {
			return doSweep(ctx, s.policyTriggerCtl.getPolicyTriggers(),
				coreC.ListPolicyTrigger, coreC.GetPolicyTrigger, s.policyTriggerCtl.DeletePolicyTrigger)
		},
	} {
		if err := fn(); err != nil {
			zap.L().Warn("Could not sweep deleted resources from the cache",
				zap.String("kind", kind), zap.Error(err))
		}
	}
}

func doSweep[T umetav1.ResourceObjectI, L sweepItemList[T]](ctx context.Context, cached []T,
	listFn func(context.Context, *rmetav1.ListOptions, ...grpc.CallOption) (L, error),
	getFn func(context.Context, *rmetav1.GetOptions, ...grpc.CallOption) (T, error),
	deleteFn func(T) error) error {

	if len(cached) == 0 {
		return nil
	}

	uids := make(map[string]struct{})

	for page := uint32(0); ; page++ {
		itmList, err := listFn(ctx, &rmetav1.ListOptions{
			Paginate:     true,
			ItemsPerPage: sweepItemsPerPage,
			Page:         page,
		})
		if err != nil {
			return err
		}

		for _, itm := range itmList.GetItems() {
			uids[itm.GetMetadata().GetUid()] = struct{}{}
		}

		if !itmList.GetListResponseMeta().GetHasMore() {
			break
		}
	}

	for _, itm := range cached {
		uid := itm.GetMetadata().GetUid()
		if _, ok := uids[uid]; ok {
			continue
		}

		if _, err := getFn(ctx, &rmetav1.GetOptions{Uid: uid}); !grpcerr.IsNotFound(err) {
			continue
		}

		zap.L().Info("Removing a deleted resource from the cache",
			zap.String("kind", itm.GetKind()),
			zap.String("uid", uid), zap.String("name", itm.GetMetadata().GetName()))

		if err := deleteFn(itm); err != nil {
			return err
		}
	}

	return nil
}
