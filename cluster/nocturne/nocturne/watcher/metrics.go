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

package watcher

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/urscsrv"
	"go.opentelemetry.io/otel/attribute"
	"go.uber.org/zap"
)

const (
	inventoryInterval = 5 * time.Minute
	inventoryMaxAge   = 3 * inventoryInterval
)

type inventory struct {
	setAt    time.Time
	users    []*inventoryItem
	sessions []*inventoryItem
	devices  []*inventoryItem
}

type inventoryItem struct {
	count int64
	attrs []attribute.KeyValue
}

func (w *Watcher) runInventory(ctx context.Context) {
	tickerCh := time.NewTicker(inventoryInterval)
	defer tickerCh.Stop()

	for ctx.Err() == nil {
		if err := w.setInventory(ctx); err != nil && ctx.Err() == nil {
			zap.L().Warn("Could not count the Users, Sessions and Devices", zap.Error(err))
		}

		select {
		case <-ctx.Done():
			return
		case <-tickerCh.C:
		}
	}
}

func (w *Watcher) setInventory(ctx context.Context) error {
	ret := &inventory{}

	for _, typ := range []corev1.User_Spec_Type{
		corev1.User_Spec_HUMAN,
		corev1.User_Spec_WORKLOAD,
	} {
		itmList, err := w.octeliumC.CoreC().ListUser(ctx, getCountOptions(
			urscsrv.FilterFieldEQValStr("spec.type", typ.String())))
		if err != nil {
			return err
		}

		ret.users = append(ret.users, newInventoryItem(itmList.ListResponseMeta,
			metrics.AttrUserType.String(typ.String())))
	}

	for _, typ := range []corev1.Session_Status_Type{
		corev1.Session_Status_CLIENT,
		corev1.Session_Status_CLIENTLESS,
	} {
		for _, state := range []corev1.Session_Spec_State{
			corev1.Session_Spec_ACTIVE,
			corev1.Session_Spec_PENDING,
			corev1.Session_Spec_REJECTED,
		} {
			itmList, err := w.octeliumC.CoreC().ListSession(ctx, getCountOptions(
				urscsrv.FilterFieldEQValStr("status.type", typ.String()),
				urscsrv.FilterFieldEQValStr("spec.state", state.String())))
			if err != nil {
				return err
			}

			ret.sessions = append(ret.sessions, newInventoryItem(itmList.ListResponseMeta,
				metrics.AttrSessionType.String(typ.String()),
				metrics.AttrSessionState.String(state.String())))
		}
	}

	for _, state := range []corev1.Device_Spec_State{
		corev1.Device_Spec_ACTIVE,
		corev1.Device_Spec_PENDING,
		corev1.Device_Spec_REJECTED,
	} {
		itmList, err := w.octeliumC.CoreC().ListDevice(ctx, getCountOptions(
			urscsrv.FilterFieldEQValStr("spec.state", state.String())))
		if err != nil {
			return err
		}

		ret.devices = append(ret.devices, newInventoryItem(itmList.ListResponseMeta,
			metrics.AttrDeviceState.String(state.String())))
	}

	ret.setAt = time.Now()
	w.inventory.Store(ret)

	return nil
}

func getCountOptions(filters ...*rmetav1.ListOptions_Filter) *rmetav1.ListOptions {
	return &rmetav1.ListOptions{
		Paginate:     true,
		ItemsPerPage: 1,
		Filters:      filters,
	}
}

func newInventoryItem(meta *metav1.ListResponseMeta, attrs ...attribute.KeyValue) *inventoryItem {
	return &inventoryItem{
		count: int64(meta.GetTotalCount()),
		attrs: attrs,
	}
}

func (w *Watcher) observeMetrics() {
	w.sessionSweep.Observe()
	w.credentialSweep.Observe()

	w.observeInventory(metrics.UserCount, func(i *inventory) []*inventoryItem { return i.users })
	w.observeInventory(metrics.SessionCount, func(i *inventory) []*inventoryItem { return i.sessions })
	w.observeInventory(metrics.DeviceCount, func(i *inventory) []*inventoryItem { return i.devices })

	metrics.SigningKeyAge.Observe(func(observe metrics.ObserveFn[float64]) {
		observeKeyAge(observe, &w.accessTokenKeyCreatedAt, metrics.SigningKeyTypeAccessToken)
		observeKeyAge(observe, &w.identityAssertionKeyCreatedAt, metrics.SigningKeyTypeIdentityAssertion)
	})
}

func (w *Watcher) observeInventory(metric *metrics.Observable[int64], getFn func(i *inventory) []*inventoryItem) {
	metric.Observe(func(observe metrics.ObserveFn[int64]) {
		if i := w.inventory.Load(); i != nil && time.Since(i.setAt) < inventoryMaxAge {
			for _, itm := range getFn(i) {
				observe(itm.count, itm.attrs...)
			}
		}
	})
}

func observeKeyAge(observe metrics.ObserveFn[float64], createdAt *atomic.Pointer[time.Time], typ string) {
	if at := createdAt.Load(); at != nil {
		observe(time.Since(*at).Seconds(), metrics.AttrSigningKeyType.String(typ))
	}
}

func setKeyCreatedAt(createdAt *atomic.Pointer[time.Time], secrets []*corev1.Secret) {
	var ret time.Time
	for _, secret := range secrets {
		if at := secret.GetMetadata().GetCreatedAt(); at.IsValid() && at.AsTime().After(ret) {
			ret = at.AsTime()
		}
	}

	if ret.IsZero() {
		createdAt.Store(nil)
		return
	}

	createdAt.Store(&ret)
}
