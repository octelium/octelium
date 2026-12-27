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

package upstream

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/octelium/octelium/apis/cluster/cclusterv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
)

const (
	addressGroupTimeout  = lockWait + lockSectionTimeout
	addressGroupInterval = 100 * time.Millisecond

	allocateIndexMaxAttempts = 10000
)

type AddressManager struct {
	octeliumC octeliumc.ClientInterface

	mu        sync.Mutex
	pending   []*addressOp
	isRunning bool
}

type addressOp struct {
	allocate *addressAllocation
	release  []ConnIndex

	createdAt time.Time
	doneCh    chan struct{}
	err       error
}

type addressAllocation struct {
	typ     corev1.Session_Status_Connection_Type
	subnet  *metav1.DualStackNetwork
	address *metav1.DualStackNetwork
}

func NewAddressManager(octeliumC octeliumc.ClientInterface) *AddressManager {
	return &AddressManager{
		octeliumC: octeliumC,
	}
}

func (m *AddressManager) AddAddress(ctx context.Context,
	sess *corev1.Session, cc *corev1.ClusterConfig) error {

	conn := sess.Status.Connection
	if conn == nil {
		return errors.Errorf("Connection is not set in the Session")
	}

	var subnet *metav1.DualStackNetwork
	switch conn.Type {
	case corev1.Session_Status_Connection_QUICV0:
		subnet = cc.Status.Network.QuicConnSubnet
	case corev1.Session_Status_Connection_WIREGUARD:
		subnet = cc.Status.Network.WgConnSubnet
	default:
		return errors.Errorf("Cannot adding addresses without knowing Connection type")
	}

	allocation := &addressAllocation{
		typ: conn.Type,
		subnet: &metav1.DualStackNetwork{
			V4: subnet.GetV4(),
			V6: subnet.GetV6(),
		},
	}

	if err := m.do(ctx, &addressOp{
		allocate: allocation,
	}); err != nil {
		return err
	}

	conn.Addresses = append(conn.Addresses, allocation.address)

	return nil
}

func (m *AddressManager) RemoveAllAddresses(ctx context.Context, sess *corev1.Session) error {
	if sess.Status.Connection == nil || len(sess.Status.Connection.Addresses) == 0 {
		return nil
	}

	if err := m.do(ctx, &addressOp{
		release: GetConnectionIndexes(sess),
	}); err != nil {
		return err
	}

	sess.Status.Connection.Addresses = nil

	return nil
}

func (m *AddressManager) do(ctx context.Context, op *addressOp) error {
	m.addPending(op)

	select {
	case <-op.doneCh:
		return op.err
	case <-ctx.Done():
		if m.removePending(op) {
			return ctx.Err()
		}
	}

	<-op.doneCh

	return op.err
}

func (m *AddressManager) addPending(op *addressOp) {
	op.doneCh = make(chan struct{})

	m.mu.Lock()
	defer m.mu.Unlock()

	op.createdAt = time.Now()
	m.pending = append(m.pending, op)

	if !m.isRunning {
		m.isRunning = true
		go m.run()
	}
}

func (m *AddressManager) removePending(op *addressOp) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	idx := slices.Index(m.pending, op)
	if idx < 0 {
		return false
	}

	m.pending = slices.Delete(m.pending, idx, idx+1)

	return true
}

func (m *AddressManager) takePending(until time.Time) []*addressOp {
	m.mu.Lock()
	defer m.mu.Unlock()

	idx := slices.IndexFunc(m.pending, func(op *addressOp) bool {
		return op.createdAt.After(until)
	})
	if idx < 0 {
		idx = len(m.pending)
	}

	ret := m.pending[:idx:idx]
	m.pending = append([]*addressOp(nil), m.pending[idx:]...)

	return ret
}

func (m *AddressManager) run() {
	for {
		m.runGroup()

		m.mu.Lock()
		if len(m.pending) == 0 {
			m.isRunning = false
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()

		time.Sleep(addressGroupInterval)
	}
}

func (m *AddressManager) runGroup() {
	ctx, cancel := context.WithTimeout(context.Background(), addressGroupTimeout)
	defer cancel()

	startedAt := time.Now()

	var ops []*addressOp
	err := updateConnInfo(ctx, m.octeliumC, func(connInfo *cclusterv1.ClusterConnInfo) bool {
		ops = m.takePending(time.Now())
		if len(ops) == 0 {
			return false
		}

		applyAddressOps(connInfo, ops)

		return true
	})
	if err != nil && len(ops) == 0 {
		ops = m.takePending(startedAt)
	}

	for _, op := range ops {
		if err != nil {
			op.err = err
		}
		close(op.doneCh)
	}
}

func applyAddressOps(connInfo *cclusterv1.ClusterConnInfo, ops []*addressOp) {
	active := make(map[ConnIndex]bool)
	for _, itm := range getActiveConnIndexes(connInfo) {
		active[itm] = true
	}

	for _, op := range ops {
		for _, itm := range op.release {
			delete(active, itm)
		}

		if op.allocate != nil {
			op.err = op.allocate.set(active)
		}
	}

	connInfo.ActiveIndexesWG = nil
	connInfo.ActiveIndexesQUIC = nil
	for itm := range active {
		switch itm.Type {
		case corev1.Session_Status_Connection_WIREGUARD:
			connInfo.ActiveIndexesWG = append(connInfo.ActiveIndexesWG, itm.Index)
		case corev1.Session_Status_Connection_QUICV0:
			connInfo.ActiveIndexesQUIC = append(connInfo.ActiveIndexesQUIC, itm.Index)
		}
	}

	slices.Sort(connInfo.ActiveIndexesWG)
	slices.Sort(connInfo.ActiveIndexesQUIC)
}

func (a *addressAllocation) set(active map[ConnIndex]bool) error {
	for range allocateIndexMaxAttempts {
		idx, err := utilrand.GetRandomIPIndex()
		if err != nil {
			return err
		}

		connIndex := ConnIndex{
			Type:  a.typ,
			Index: idx,
		}
		if active[connIndex] {
			continue
		}

		connIP, err := vutils.GetDualStackIPByIndex(a.subnet, int(idx))
		if err != nil {
			return err
		}

		active[connIndex] = true
		a.address = getAddressFromIP(connIP)

		return nil
	}

	return errors.Errorf("Could not find conn idx")
}

func getAddressFromIP(connIP *metav1.DualStackIP) *metav1.DualStackNetwork {
	ret := &metav1.DualStackNetwork{}
	if connIP.Ipv4 != "" {
		ret.V4 = fmt.Sprintf("%s/32", connIP.Ipv4)
	}
	if connIP.Ipv6 != "" {
		ret.V6 = fmt.Sprintf("%s/128", connIP.Ipv6)
	}

	return ret
}
