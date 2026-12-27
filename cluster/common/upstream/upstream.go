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
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/octelium/octelium/apis/cluster/cclusterv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rlockv1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

func setConnectionUpstreamsListener(ctx context.Context,
	octeliumC octeliumc.ClientInterface,
	sess *corev1.Session,
	svc *corev1.Service) error {

	conn := sess.Status.Connection
	if conn == nil {
		return errors.Errorf("Connection is not set in the Session")
	}

	upstreamBackend := func() *url.URL {

		eps := ucorev1.ToService(svc).GetAllUpstreamEndpoints()

		for _, b := range eps {
			if b.User != "" {
				if userRef, err := ucorev1.ToService(svc).GetHostUserRef(b.User); err == nil &&
					userRef.Uid == sess.Status.UserRef.Uid {
					u, _ := url.Parse(b.Url)
					return u
				}
			}
		}
		return nil
	}()

	if upstreamBackend == nil {
		return errors.Errorf("Cannot find listener backend for the User: %s", sess.Status.UserRef.Name)
	}

	port := int32(ucorev1.ToService(svc).UpstreamRealPort())

	upstreamListener := &corev1.Session_Status_Connection_Upstream{
		NamespaceRef: svc.Status.NamespaceRef,
		L4Type: func() corev1.Session_Status_Connection_Upstream_L4Type {
			if ucorev1.ToService(svc).L4Type() == corev1.Service_Spec_UDP {
				return corev1.Session_Status_Connection_Upstream_UDP
			} else {
				return corev1.Session_Status_Connection_Upstream_TCP
			}
		}(),
		ServiceRef: umetav1.GetObjectReference(svc),

		Backend: &corev1.Session_Status_Connection_Upstream_Backend{
			Host: upstreamBackend.Hostname(),
			Port: port,
		},

		Mode: func() corev1.Session_Status_Connection_Upstream_Mode {
			if ucorev1.ToService(svc).IsESSH() {
				return corev1.Session_Status_Connection_Upstream_ESSH
			}
			return corev1.Session_Status_Connection_Upstream_DEFAULT
		}(),
	}

	for _, upstream := range conn.Upstreams {
		if upstream.ServiceRef.Uid == svc.Metadata.Uid {
			zap.L().Debug("Upstream for Service already exists", zap.Any("svc", svc), zap.Any("sess", sess))
			upstream.Backend = &corev1.Session_Status_Connection_Upstream_Backend{
				Host: upstreamBackend.Hostname(),
				Port: port,
			}
			return nil
		}
	}

	zap.L().Debug("Adding upstream Service", zap.Any("svc", svc), zap.Any("sess", sess))

	lisPort, err := getListenerPort(sess)
	if err != nil {
		return err
	}

	upstreamListener.Port = int32(lisPort)
	conn.Upstreams = append(conn.Upstreams, upstreamListener)
	return nil
}

func AddAddressToConnection(ctx context.Context,
	octeliumC octeliumc.ClientInterface,
	sess *corev1.Session) error {

	cc, err := octeliumC.CoreV1Utils().GetClusterConfig(ctx)
	if err != nil {
		return err
	}

	return AddAddressToConnectionWithClusterConfig(ctx, octeliumC, sess, cc)
}

func AddAddressToConnectionWithClusterConfig(ctx context.Context,
	octeliumC octeliumc.ClientInterface,
	sess *corev1.Session, cc *corev1.ClusterConfig) error {

	return NewAddressManager(octeliumC).AddAddress(ctx, sess, cc)
}

const (
	lockTTL             = 5 * time.Second
	lockRefreshInterval = 1 * time.Second
	lockRefreshTimeout  = 2 * time.Second
	lockWait            = 10 * time.Second
	lockSectionTimeout  = 15 * time.Second
	unlockTimeout       = 5 * time.Second
)

func getLockKey() []byte {
	return []byte("sys-conn-addr")
}

func getLockTTL() *metav1.Duration {
	return &metav1.Duration{
		Type: &metav1.Duration_Seconds{
			Seconds: uint32(lockTTL / time.Second),
		},
	}
}

func doLock(ctx context.Context, octeliumC octeliumc.ClientInterface) ([]byte, error) {
	res, err := octeliumC.LockC().Lock(ctx, &rlockv1.LockRequest{
		Key: getLockKey(),
		Ttl: getLockTTL(),
		Wait: &metav1.Duration{
			Type: &metav1.Duration_Seconds{
				Seconds: uint32(lockWait / time.Second),
			},
		},
	})
	if err != nil {
		return nil, err
	}

	if !res.Acquired {
		return nil, errors.Errorf("Could not acquire sys-conn lock")
	}

	return res.LeaseID, nil
}

func doUnlock(ctx context.Context, octeliumC octeliumc.ClientInterface, leaseID []byte) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unlockTimeout)
	defer cancel()

	if _, err := octeliumC.LockC().Unlock(ctx, &rlockv1.UnlockRequest{
		Key:     getLockKey(),
		LeaseID: leaseID,
	}); err != nil {
		zap.L().Warn("Could not doUnlock", zap.Error(err))
	}

}

func doRefreshLock(ctx context.Context,
	octeliumC octeliumc.ClientInterface, leaseID []byte) (isHeld bool, err error) {
	defer vutils.RecoverErr(&err)

	ctx, cancel := context.WithTimeout(ctx, lockRefreshTimeout)
	defer cancel()

	res, err := octeliumC.LockC().Refresh(ctx, &rlockv1.RefreshRequest{
		Key:     getLockKey(),
		LeaseID: leaseID,
		Ttl:     getLockTTL(),
	})
	if err != nil {
		return false, err
	}

	return res.Refreshed, nil
}

func startLockRefresh(ctx context.Context,
	octeliumC octeliumc.ClientInterface, leaseID []byte) func() {
	ctx, cancel := context.WithCancel(ctx)

	var wg sync.WaitGroup
	wg.Go(func() {
		runLockRefresh(ctx, octeliumC, leaseID)
	})

	return func() {
		cancel()
		wg.Wait()
	}
}

func runLockRefresh(ctx context.Context,
	octeliumC octeliumc.ClientInterface, leaseID []byte) {
	ticker := time.NewTicker(lockRefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			isHeld, err := doRefreshLock(ctx, octeliumC, leaseID)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				zap.L().Warn("Could not doRefreshLock", zap.Error(err))
				continue
			}
			if !isHeld {
				zap.L().Warn("The sys-conn lock is no longer held")
				return
			}
		}
	}
}

func updateConnInfo(ctx context.Context, octeliumC octeliumc.ClientInterface,
	updateFn func(connInfo *cclusterv1.ClusterConnInfo) bool) (err error) {
	defer vutils.RecoverErr(&err)

	leaseID, err := doLock(ctx, octeliumC)
	if err != nil {
		return err
	}

	defer doUnlock(ctx, octeliumC, leaseID)

	ctx, cancel := context.WithTimeout(ctx, lockSectionTimeout)
	defer cancel()

	stopLockRefresh := startLockRefresh(ctx, octeliumC, leaseID)
	defer stopLockRefresh()

	cfg, err := octeliumC.CoreC().GetConfig(ctx, &rmetav1.GetOptions{Name: "sys:conn-info"})
	if err != nil {
		return err
	}

	connInfo := &cclusterv1.ClusterConnInfo{}
	if err := pbutils.StructToMessage(cfg.Data.GetAttrs(), connInfo); err != nil {
		return err
	}

	if !updateFn(connInfo) {
		return nil
	}

	attrs, err := pbutils.MessageToStruct(connInfo)
	if err != nil {
		return err
	}

	cfg.Data = &corev1.Config_Data{
		Type: &corev1.Config_Data_Attrs{
			Attrs: attrs,
		},
	}

	_, err = octeliumC.CoreC().UpdateConfig(ctx, cfg)
	return err
}

func RemoveAllAddressFromConnection(ctx context.Context, octeliumC octeliumc.ClientInterface,
	sess *corev1.Session) error {
	return NewAddressManager(octeliumC).RemoveAllAddresses(ctx, sess)
}

type ConnIndex struct {
	Type  corev1.Session_Status_Connection_Type
	Index uint32
}

func GetConnectionIndexes(sess *corev1.Session) []ConnIndex {
	if sess.Status == nil || sess.Status.Connection == nil {
		return nil
	}

	var ret []ConnIndex
	for _, addr := range sess.Status.Connection.Addresses {
		ret = append(ret, ConnIndex{
			Type:  sess.Status.Connection.Type,
			Index: uint32(umetav1.ToDualStackIP(umetav1.ToDualStackNetwork(addr).ToIP()).GetIndex()),
		})
	}

	return ret
}

func getActiveConnIndexes(connInfo *cclusterv1.ClusterConnInfo) []ConnIndex {
	var ret []ConnIndex
	for _, idx := range connInfo.ActiveIndexesWG {
		ret = append(ret, ConnIndex{
			Type:  corev1.Session_Status_Connection_WIREGUARD,
			Index: idx,
		})
	}
	for _, idx := range connInfo.ActiveIndexesQUIC {
		ret = append(ret, ConnIndex{
			Type:  corev1.Session_Status_Connection_QUICV0,
			Index: idx,
		})
	}

	return ret
}

func ReleaseConnIndexes(ctx context.Context, octeliumC octeliumc.ClientInterface,
	selectFn func(active []ConnIndex) []ConnIndex) ([]ConnIndex, error) {

	var released []ConnIndex
	if err := updateConnInfo(ctx, octeliumC, func(connInfo *cclusterv1.ClusterConnInfo) bool {
		released = selectFn(getActiveConnIndexes(connInfo))
		for _, itm := range released {
			removeConnIndex(connInfo, itm.Index, itm.Type)
		}

		return len(released) > 0
	}); err != nil {
		return nil, err
	}

	return released, nil
}

func removeConnIndex(network *cclusterv1.ClusterConnInfo, arg uint32, typ corev1.Session_Status_Connection_Type) {

	switch typ {
	case corev1.Session_Status_Connection_WIREGUARD:
		network.ActiveIndexesWG = slices.DeleteFunc(network.ActiveIndexesWG, func(itm uint32) bool {
			return itm == arg
		})
	case corev1.Session_Status_Connection_QUICV0:
		network.ActiveIndexesQUIC = slices.DeleteFunc(network.ActiveIndexesQUIC, func(itm uint32) bool {
			return itm == arg
		})
	}
}

func getListenerPort(sess *corev1.Session) (int, error) {
	conn := sess.Status.Connection
	if conn == nil {
		return 0, errors.Errorf("Connection is not set in the Session")
	}

	if conn.ServiceOptions == nil {
		return 0, errors.Errorf("Nil ServiceOptions of Conn %s. THIS SHOULD NOT HAPPEN", sess.Metadata.Name)
	}

	portStart := int(conn.ServiceOptions.PortStart)

	var isUsed [10000]bool
	for _, itm := range conn.Upstreams {
		if idx := int(itm.Port) - portStart; idx >= 0 && idx < len(isUsed) {
			isUsed[idx] = true
		}
	}

	if idx := slices.Index(isUsed[:], false); idx >= 0 {
		return portStart + idx, nil
	}

	return 0, errors.Errorf("Could not choose port for Session: %s", sess.Metadata.Name)
}
