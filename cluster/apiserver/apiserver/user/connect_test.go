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

package user

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/cluster/cclusterv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rlockv1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/upstream"
	"github.com/octelium/octelium/cluster/common/userctx"
	"github.com/octelium/octelium/cluster/common/wgutils"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/grpcerr"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/octelium/octelium/pkg/utils/wgpsk"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestConnect(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)
	{
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err)

		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
		assert.Nil(t, err)

		usrT.Resync()

		_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
		assert.Nil(t, err)

		_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
		assert.Nil(t, err, "%+v", err)

		usrT.Resync()

		svc1, err := adminSrv.CreateService(ctx, &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{
							Url: "https://example.com",
						},

						User: usrT.Usr.Metadata.Name,
					},
				},
			},
		})
		assert.Nil(t, err)

		svc2, err := adminSrv.CreateService(ctx, &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{
							Url: "https://example.com:8443",
						},

						User: usrT.Usr.Metadata.Name,
					},
				},
			},
		})
		assert.Nil(t, err)

		resp, err := usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ServiceOptions: &userv1.ConnectRequest_Initialize_ServiceOptions{
				ServeAll: true,
			},
		})
		assert.Nil(t, err)

		assert.NotNil(t, resp.GetState())

		assert.Equal(t, 2, len(resp.GetState().ServiceOptions.Services))

		assert.Equal(t, svc1.Metadata.Name, resp.GetState().ServiceOptions.Services[0].Name)
		assert.Equal(t, svc2.Metadata.Name, resp.GetState().ServiceOptions.Services[1].Name)
	}

}

func TestDoInitConnectL3Mode(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	getSess := func(uid string) *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	tcs := []struct {
		req      userv1.ConnectRequest_Initialize_L3Mode
		expected corev1.Session_Status_Connection_L3Mode
		state    userv1.ConnectionState_L3Mode
	}{
		{
			req:      userv1.ConnectRequest_Initialize_BOTH,
			expected: corev1.Session_Status_Connection_BOTH,
			state:    userv1.ConnectionState_BOTH,
		},
		{
			req:      userv1.ConnectRequest_Initialize_V4,
			expected: corev1.Session_Status_Connection_V4,
			state:    userv1.ConnectionState_V4,
		},
		{
			req:      userv1.ConnectRequest_Initialize_V6,
			expected: corev1.Session_Status_Connection_V6,
			state:    userv1.ConnectionState_V6,
		},
	}

	for _, tc := range tcs {
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err, "%+v", err)

		resp, err := usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			L3Mode: tc.req,
		})
		assert.Nil(t, err, "%+v", err)
		assert.NotNil(t, resp.GetState())
		assert.Equal(t, tc.state, resp.GetState().L3Mode)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.Equal(t, tc.expected, sess.Status.Connection.L3Mode)
	}
}

func TestDoInitConnectType(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	getSess := func(uid string) *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	tcs := []struct {
		req      userv1.ConnectRequest_Initialize_ConnectionType
		expected corev1.Session_Status_Connection_Type
	}{
		{
			req:      userv1.ConnectRequest_Initialize_UNSET,
			expected: corev1.Session_Status_Connection_WIREGUARD,
		},
		{
			req:      userv1.ConnectRequest_Initialize_WIREGUARD,
			expected: corev1.Session_Status_Connection_WIREGUARD,
		},
		{
			req:      userv1.ConnectRequest_Initialize_QUICV0,
			expected: corev1.Session_Status_Connection_QUICV0,
		},
	}

	for _, tc := range tcs {
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err, "%+v", err)

		resp, err := usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ConnectionType: tc.req,
		})
		assert.Nil(t, err, "%+v", err)
		assert.True(t, resp.GetState().Mtu > 0)
		assert.NotEmpty(t, resp.GetState().X25519Key)
		assert.NotEmpty(t, resp.GetState().Ed25519Key)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.Equal(t, tc.expected, sess.Status.Connection.Type)
		assert.NotEmpty(t, sess.Status.Connection.X25519PublicKey)
		assert.NotEmpty(t, sess.Status.Connection.Ed25519PublicKey)
	}
}

func TestDoInitConnectWireGuardPresharedKey(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	getSess := func(uid string) *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	seed, err := wgutils.GetPresharedKeySeed(ctx, tst.C.OcteliumC)
	require.NoError(t, err)

	gwID := utilrand.GetRandomStringCanonical(8)

	tcs := []struct {
		name     string
		req      *userv1.ConnectRequest_Initialize
		expected bool
	}{
		{
			name:     "not-requested",
			req:      &userv1.ConnectRequest_Initialize{},
			expected: false,
		},
		{
			name: "requested",
			req: &userv1.ConnectRequest_Initialize{
				WireguardPresharedKey: true,
			},
			expected: true,
		},
		{
			name: "requested-wireguard",
			req: &userv1.ConnectRequest_Initialize{
				ConnectionType:        userv1.ConnectRequest_Initialize_WIREGUARD,
				WireguardPresharedKey: true,
			},
			expected: true,
		},
		{
			name: "requested-quicv0",
			req: &userv1.ConnectRequest_Initialize{
				ConnectionType:        userv1.ConnectRequest_Initialize_QUICV0,
				WireguardPresharedKey: true,
			},
			expected: false,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
				corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			require.NoError(t, err)

			resp, err := usrSrv.DoInitConnect(usrT.Ctx(), tc.req)
			require.NoError(t, err)
			require.NotNil(t, resp.GetState())

			sess := getSess(usrT.Session.Metadata.Uid)
			assert.Equal(t, tc.expected, sess.Status.Connection.WireguardPresharedKey)

			if !tc.expected {
				assert.Empty(t, resp.GetState().WireguardPresharedKeyRoot)
				return
			}

			privK, err := wgtypes.NewKey(resp.GetState().X25519Key)
			require.NoError(t, err)
			pubK := privK.PublicKey()
			assert.Equal(t, pubK[:], sess.Status.Connection.X25519PublicKey)

			root, err := wgutils.DerivePresharedKeyRoot(seed, sess.Metadata.Uid, sess.Status.Connection.X25519PublicKey)
			require.NoError(t, err)
			assert.Equal(t, root, resp.GetState().WireguardPresharedKeyRoot)

			clientKey, err := wgpsk.DerivePresharedKey(resp.GetState().WireguardPresharedKeyRoot, gwID)
			require.NoError(t, err)
			gwKey, err := wgutils.GetSessionPresharedKey(seed, sess, gwID)
			require.NoError(t, err)
			assert.Equal(t, gwKey, clientKey)
		})
	}

	t.Run("reconnect", func(t *testing.T) {
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		require.NoError(t, err)

		resp1, err := usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			WireguardPresharedKey: true,
		})
		require.NoError(t, err)
		usrT.Resync()

		resp2, err := usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			WireguardPresharedKey: true,
		})
		require.NoError(t, err)

		assert.Len(t, resp1.GetState().WireguardPresharedKeyRoot, 32)
		assert.Len(t, resp2.GetState().WireguardPresharedKeyRoot, 32)
		assert.NotEqual(t, resp1.GetState().WireguardPresharedKeyRoot, resp2.GetState().WireguardPresharedKeyRoot)
	})

	t.Run("missing-seed", func(t *testing.T) {
		sec, err := tst.C.OcteliumC.CoreC().GetSecret(ctx, &rmetav1.GetOptions{
			Name: wgutils.PresharedKeySeedSecretName,
		})
		require.NoError(t, err)
		_, err = tst.C.OcteliumC.CoreC().DeleteSecret(ctx, &rmetav1.DeleteOptions{
			Uid: sec.Metadata.Uid,
		})
		require.NoError(t, err)

		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		require.NoError(t, err)

		resp, err := usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			WireguardPresharedKey: true,
		})
		require.NoError(t, err)
		assert.Empty(t, resp.GetState().WireguardPresharedKeyRoot)
		assert.NotEmpty(t, resp.GetState().X25519Key)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.True(t, sess.Status.IsConnected)
		assert.False(t, sess.Status.Connection.WireguardPresharedKey)
	})
}

type presharedKeyFallbackCore struct {
	rcorev1.ResourceServiceClient
	seedErr   error
	seed      *corev1.Secret
	seedReads int
}

func (c *presharedKeyFallbackCore) GetSecret(ctx context.Context, req *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Secret, error) {
	if req.Name == wgutils.PresharedKeySeedSecretName {
		c.seedReads++
		if c.seedErr != nil {
			return nil, c.seedErr
		}
		if c.seed != nil {
			return c.seed, nil
		}
	}
	return c.ResourceServiceClient.GetSecret(ctx, req, opts...)
}

type presharedKeyFallbackClient struct {
	octeliumc.ClientInterface
	core *presharedKeyFallbackCore
}

func (c *presharedKeyFallbackClient) CoreC() rcorev1.ResourceServiceClient {
	return c.core
}

func TestDoInitConnectPresharedKeyFallbackAndRecovery(t *testing.T) {
	tst, err := tests.Initialize(nil)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, tst.Destroy()) })
	s, adminS := newFakeServers(tst.C)
	usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminS, s, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	require.NoError(t, err)
	seed, err := wgutils.GetPresharedKeySeed(t.Context(), tst.C.OcteliumC)
	require.NoError(t, err)
	core := &presharedKeyFallbackCore{ResourceServiceClient: tst.C.OcteliumC.CoreC()}
	s.octeliumC = &presharedKeyFallbackClient{ClientInterface: tst.C.OcteliumC, core: core}
	var previousKey, previousRoot []byte
	for _, tc := range []struct {
		name      string
		request   bool
		tunnel    userv1.ConnectRequest_Initialize_ConnectionType
		seedErr   error
		seed      *corev1.Secret
		reads     int
		protected bool
	}{
		{name: "protected", request: true, reads: 1, protected: true},
		{name: "legacy-does-not-read-seed", seedErr: status.Error(codes.Unavailable, "seed unavailable")},
		{name: "protected-again", request: true, reads: 1, protected: true},
		{
			name: "quic-does-not-read-seed", request: true,
			tunnel: userv1.ConnectRequest_Initialize_QUICV0, seedErr: status.Error(codes.Unavailable, "seed unavailable"),
		},
		{name: "unavailable-seed", request: true, reads: 1, seedErr: status.Error(codes.Unavailable, "seed unavailable")},
		{name: "forbidden-seed", request: true, reads: 1, seedErr: status.Error(codes.PermissionDenied, "seed forbidden")},
		{
			name: "invalid-seed", request: true, reads: 1,
			seed: &corev1.Secret{Data: &corev1.Secret_Data{Type: &corev1.Secret_Data_ValueBytes{ValueBytes: []byte{1}}}},
		},
		{name: "recovered", request: true, reads: 1, protected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core.seedErr, core.seed, core.seedReads = tc.seedErr, tc.seed, 0
			resp, err := s.DoInitConnect(usr.Ctx(), &userv1.ConnectRequest_Initialize{
				WireguardPresharedKey: tc.request, ConnectionType: tc.tunnel,
			})
			require.NoError(t, err)
			require.NotNil(t, resp.GetState())
			assert.Equal(t, tc.reads, core.seedReads)
			stored, err := tst.C.OcteliumC.CoreC().GetSession(t.Context(), &rmetav1.GetOptions{Uid: usr.Session.Metadata.Uid})
			require.NoError(t, err)
			require.True(t, stored.Status.IsConnected)
			require.NotNil(t, stored.Status.Connection)
			assert.Equal(t, tc.protected, stored.Status.Connection.WireguardPresharedKey)
			private, err := wgtypes.NewKey(resp.GetState().X25519Key)
			require.NoError(t, err)
			public := private.PublicKey()
			assert.Equal(t, public[:], stored.Status.Connection.X25519PublicKey)
			assert.NotEqual(t, previousKey, public[:])
			previousKey = public[:]
			if tc.protected {
				root, err := wgutils.DerivePresharedKeyRoot(seed, stored.Metadata.Uid, public[:])
				require.NoError(t, err)
				require.Equal(t, root, resp.GetState().WireguardPresharedKeyRoot)
				assert.NotEqual(t, previousRoot, root)
				previousRoot = root
			} else {
				assert.Empty(t, resp.GetState().WireguardPresharedKeyRoot)
			}
			usr.Resync()
		})
	}
}

func TestDoInitConnectEmbeddedServers(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	getSess := func(uid string) *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	newUsr := func() *tstuser.User {
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err, "%+v", err)
		return usrT
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ESSHEnable: true,
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.True(t, sess.Status.Connection.ESSHEnable)
		assert.Equal(t, int32(22022), sess.Status.Connection.ESSHPort)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ESSHEnable: true,
			ESSHPort:   2222,
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.Equal(t, int32(2222), sess.Status.Connection.ESSHPort)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ESSHPort: 2222,
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.False(t, sess.Status.Connection.ESSHEnable)
		assert.Equal(t, int32(0), sess.Status.Connection.ESSHPort)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ESSHEnable: true,
			ESSHPort:   70000,
		})
		assert.NotNil(t, err)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ESOCKS5Enable: true,
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.True(t, sess.Status.Connection.ESOCKS5Enable)
		assert.Equal(t, int32(1080), sess.Status.Connection.ESOCKS5Port)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ESOCKS5Enable: true,
			ESOCKS5Port:   1085,
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.Equal(t, int32(1085), sess.Status.Connection.ESOCKS5Port)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ESOCKS5Enable: true,
			ESOCKS5Port:   70000,
		})
		assert.NotNil(t, err)
	}
}

func TestDoInitConnectServiceOptions(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	getSess := func(uid string) *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	newUsr := func() *tstuser.User {
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err, "%+v", err)
		return usrT
	}

	newHostedSvc := func(user string) *corev1.Service {
		svc, err := adminSrv.CreateService(ctx, &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						User: user,
						Type: &corev1.Service_Spec_Config_Upstream_Url{
							Url: "https://example.com",
						},
					},
				},
			},
		})
		assert.Nil(t, err, "%+v", err)
		return svc
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ServiceOptions: &userv1.ConnectRequest_Initialize_ServiceOptions{
				ServeAll: true,
			},
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.True(t, sess.Status.Connection.ServiceOptions.ServeAll)
		assert.Equal(t, int32(23000), sess.Status.Connection.ServiceOptions.PortStart)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ServiceOptions: &userv1.ConnectRequest_Initialize_ServiceOptions{
				ServeAll:  true,
				PortStart: 25000,
			},
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.Equal(t, int32(25000), sess.Status.Connection.ServiceOptions.PortStart)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ServiceOptions: &userv1.ConnectRequest_Initialize_ServiceOptions{
				PortStart: 70000,
			},
		})
		assert.NotNil(t, err)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.Nil(t, sess.Status.Connection.ServiceOptions)
	}

	{
		usrT := newUsr()
		var svcs []*userv1.ConnectRequest_Initialize_ServiceOptions_Service
		for i := 0; i < 257; i++ {
			svcs = append(svcs, &userv1.ConnectRequest_Initialize_ServiceOptions_Service{
				Name: utilrand.GetRandomStringCanonical(8),
			})
		}

		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ServiceOptions: &userv1.ConnectRequest_Initialize_ServiceOptions{
				Services: svcs,
			},
		})
		assert.NotNil(t, err)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ServiceOptions: &userv1.ConnectRequest_Initialize_ServiceOptions{
				Services: []*userv1.ConnectRequest_Initialize_ServiceOptions_Service{
					{Name: utilrand.GetRandomStringCanonical(8)},
				},
			},
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.Equal(t, 0, len(sess.Status.Connection.ServiceOptions.RequestedServices))
	}

	{
		usrT := newUsr()
		svc1 := newHostedSvc(usrT.Usr.Metadata.Name)
		newHostedSvc(usrT.Usr.Metadata.Name)

		resp, err := usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ServiceOptions: &userv1.ConnectRequest_Initialize_ServiceOptions{
				Services: []*userv1.ConnectRequest_Initialize_ServiceOptions_Service{
					{Name: svc1.Metadata.Name},
				},
			},
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.Equal(t, 1, len(sess.Status.Connection.ServiceOptions.RequestedServices))
		assert.Equal(t, svc1.Metadata.Uid,
			sess.Status.Connection.ServiceOptions.RequestedServices[0].ServiceRef.Uid)

		assert.NotNil(t, resp.GetState().ServiceOptions)
		assert.Equal(t, 1, len(resp.GetState().ServiceOptions.Services))
		assert.Equal(t, svc1.Metadata.Name, resp.GetState().ServiceOptions.Services[0].Name)
	}

	{
		usrT := newUsr()
		svc1 := newHostedSvc(usrT.Usr.Metadata.Name)
		svc2 := newHostedSvc(usrT.Usr.Metadata.Name)

		resp, err := usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ServiceOptions: &userv1.ConnectRequest_Initialize_ServiceOptions{
				ServeAll: true,
			},
		})
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 2, len(resp.GetState().ServiceOptions.Services))

		names := []string{}
		for _, itm := range resp.GetState().ServiceOptions.Services {
			names = append(names, itm.Name)
			assert.True(t, itm.Port > 0)
		}
		assert.Contains(t, names, svc1.Metadata.Name)
		assert.Contains(t, names, svc2.Metadata.Name)
	}
}

func TestDoInitConnectPublishedServices(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	getSess := func(uid string) *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	newUsr := func() *tstuser.User {
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err, "%+v", err)
		return usrT
	}

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(8),
		},
		Spec: &corev1.Service_Spec{
			Mode: corev1.Service_Spec_HTTP,
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: "https://example.com",
					},
				},
			},
		},
	})
	assert.Nil(t, err, "%+v", err)

	invalids := []*userv1.ConnectRequest_Initialize_PublishedService{
		{
			Name: svc.Metadata.Name,
			Port: 0,
		},
		{
			Name: svc.Metadata.Name,
			Port: 70000,
		},
		{
			Name:    svc.Metadata.Name,
			Port:    8080,
			Address: "not-an-ip",
		},
	}

	for _, published := range invalids {
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			PublishedServices: []*userv1.ConnectRequest_Initialize_PublishedService{published},
		})
		assert.NotNil(t, err, "%+v", published)
	}

	{
		usrT := newUsr()
		var published []*userv1.ConnectRequest_Initialize_PublishedService
		for i := 0; i < 129; i++ {
			published = append(published, &userv1.ConnectRequest_Initialize_PublishedService{
				Name: svc.Metadata.Name,
				Port: 8080,
			})
		}

		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			PublishedServices: published,
		})
		assert.NotNil(t, err)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			PublishedServices: []*userv1.ConnectRequest_Initialize_PublishedService{
				{
					Name: utilrand.GetRandomStringCanonical(8),
					Port: 8080,
				},
			},
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.Equal(t, 0, len(sess.Status.Connection.PublishedServices))
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			PublishedServices: []*userv1.ConnectRequest_Initialize_PublishedService{
				{
					Name: svc.Metadata.Name,
					Port: 8080,
				},
			},
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.Equal(t, 1, len(sess.Status.Connection.PublishedServices))
		assert.Equal(t, int32(8080), sess.Status.Connection.PublishedServices[0].Port)
		assert.Equal(t, "localhost", sess.Status.Connection.PublishedServices[0].Address)
		assert.Equal(t, svc.Metadata.Uid, sess.Status.Connection.PublishedServices[0].ServiceRef.Uid)
	}

	{
		usrT := newUsr()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			PublishedServices: []*userv1.ConnectRequest_Initialize_PublishedService{
				{
					Name:    svc.Metadata.Name,
					Port:    9090,
					Address: "10.0.0.5",
				},
			},
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.Equal(t, "10.0.0.5", sess.Status.Connection.PublishedServices[0].Address)
	}
}

func TestDoInitConnectMissingPublishedServicesPreserveOtherConnections(t *testing.T) {
	ctx := context.Background()
	tst, err := tests.Initialize(nil)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, tst.Destroy()) })
	usrSrv, adminSrv := newFakeServers(tst.C)
	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{Name: utilrand.GetRandomStringCanonical(8)},
		Spec: &corev1.Service_Spec{
			Mode: corev1.Service_Spec_HTTP,
			Config: &corev1.Service_Spec_Config{Upstream: &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{Url: "https://example.com"},
			}},
		},
	})
	require.NoError(t, err)
	newUser := func() *tstuser.User {
		usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		require.NoError(t, err)
		return usr
	}
	getSession := func(usr *tstuser.User) *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: usr.Session.Metadata.Uid})
		require.NoError(t, err)
		return sess
	}
	existing := newUser()
	_, err = usrSrv.DoInitConnect(existing.Ctx(), &userv1.ConnectRequest_Initialize{
		PublishedServices: []*userv1.ConnectRequest_Initialize_PublishedService{{Name: svc.Metadata.Name, Port: 8080}},
	})
	require.NoError(t, err)
	existingConnection := pbutils.MarshalMust(getSession(existing).Status.Connection)
	missing := utilrand.GetRandomStringCanonical(8)
	for _, tc := range []struct {
		name      string
		published []*userv1.ConnectRequest_Initialize_PublishedService
		expected  int
	}{
		{
			name: "legacy-request-with-missing-and-existing-services",
			published: []*userv1.ConnectRequest_Initialize_PublishedService{
				{Name: missing, Port: 8081},
				{Name: svc.Metadata.Name, Port: 9090, Address: "127.0.0.1"},
				{Name: missing + ".default", Port: 8082},
			},
			expected: 1,
		},
		{
			name:      "legacy-request-with-only-missing-services",
			published: []*userv1.ConnectRequest_Initialize_PublishedService{{Name: missing, Port: 8081}},
		},
		{
			name:      "new-client-filters-missing-services",
			published: []*userv1.ConnectRequest_Initialize_PublishedService{{Name: svc.Metadata.Name, Port: 9090, Address: "127.0.0.1"}},
			expected:  1,
		},
		{
			name: "new-client-filters-all-missing-services",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			usr := newUser()
			_, err := usrSrv.GetService(usr.Ctx(), &metav1.GetOptions{Name: missing})
			assert.Equal(t, codes.NotFound, status.Code(err))
			resp, err := usrSrv.DoInitConnect(usr.Ctx(), &userv1.ConnectRequest_Initialize{PublishedServices: tc.published})
			require.NoError(t, err)
			require.NotNil(t, resp.GetState())
			sess := getSession(usr)
			assert.True(t, sess.Status.IsConnected)
			require.Len(t, sess.Status.Connection.PublishedServices, tc.expected)
			if tc.expected > 0 {
				published := sess.Status.Connection.PublishedServices[0]
				assert.Equal(t, svc.Metadata.Uid, published.ServiceRef.Uid)
				assert.Equal(t, int32(9090), published.Port)
				assert.Equal(t, "127.0.0.1", published.Address)
			}
			unchanged := getSession(existing)
			assert.True(t, unchanged.Status.IsConnected)
			assert.Equal(t, existingConnection, pbutils.MarshalMust(unchanged.Status.Connection))
		})
	}
}

func TestDoInitConnectSessionStatus(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	assert.Nil(t, err, "%+v", err)

	getSess := func() *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx,
			&rmetav1.GetOptions{Uid: usrT.Session.Metadata.Uid})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	{
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			IgnoreDNS: true,
		})
		assert.Nil(t, err, "%+v", err)

		sess := getSess()
		assert.True(t, sess.Status.IsConnected)
		assert.True(t, sess.Status.Connection.IgnoreDNS)
		assert.NotNil(t, sess.Status.Connection.StartedAt)
		assert.Equal(t, uint32(1), sess.Status.TotalConnections)
		assert.True(t, len(sess.Status.Connection.Addresses) > 0)
	}

	{
		usrT.Resync()
		_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
		assert.Nil(t, err, "%+v", err)

		usrT.Resync()
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
		assert.Nil(t, err, "%+v", err)

		sess := getSess()
		assert.Equal(t, uint32(2), sess.Status.TotalConnections)
		assert.False(t, sess.Status.Connection.IgnoreDNS)
	}
}

func TestCheckIfCanConnect(t *testing.T) {
	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	{
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err, "%+v", err)

		i, err := userctx.GetUserCtx(usrT.Ctx())
		assert.Nil(t, err, "%+v", err)
		assert.Nil(t, checkIfCanConnect(i))
	}

	{
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
		assert.Nil(t, err, "%+v", err)

		i, err := userctx.GetUserCtx(usrT.Ctx())
		assert.Nil(t, err, "%+v", err)
		assert.NotNil(t, checkIfCanConnect(i))
	}

	{
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_WORKLOAD, corev1.Session_Status_CLIENT)
		assert.Nil(t, err, "%+v", err)

		i, err := userctx.GetUserCtx(usrT.Ctx())
		assert.Nil(t, err, "%+v", err)
		assert.Nil(t, checkIfCanConnect(i))
	}
}

func TestDisconnectStatus(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	assert.Nil(t, err, "%+v", err)

	getSess := func() *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx,
			&rmetav1.GetOptions{Uid: usrT.Session.Metadata.Uid})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	{
		usrT.Resync()
		_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
		assert.Nil(t, err, "%+v", err)

		sess := getSess()
		assert.False(t, sess.Status.IsConnected)
		assert.Nil(t, sess.Status.Connection)
		assert.Equal(t, 0, len(sess.Status.LastConnections))
	}

	{
		_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
		assert.Nil(t, err, "%+v", err)

		usrT.Resync()
		_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
		assert.Nil(t, err, "%+v", err)

		sess := getSess()
		assert.False(t, sess.Status.IsConnected)
		assert.Nil(t, sess.Status.Connection)
		assert.Equal(t, 1, len(sess.Status.LastConnections))
		assert.NotNil(t, sess.Status.LastConnections[0].StartedAt)
		assert.NotNil(t, sess.Status.LastConnections[0].EndedAt)
	}

	{
		usrT.Resync()
		_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
		assert.Nil(t, err, "%+v", err)

		sess := getSess()
		assert.Equal(t, 1, len(sess.Status.LastConnections))
	}

	{
		for i := 0; i < 3; i++ {
			usrT.Resync()
			_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
			assert.Nil(t, err, "%+v", err)

			usrT.Resync()
			_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
			assert.Nil(t, err, "%+v", err)
		}

		sess := getSess()
		assert.Equal(t, 4, len(sess.Status.LastConnections))
		assert.Equal(t, uint32(4), sess.Status.TotalConnections)
	}
}

func TestDisconnectInvalidSessionType(t *testing.T) {
	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENTLESS)
	assert.Nil(t, err, "%+v", err)

	_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
	assert.NotNil(t, err)
}

func TestDisconnectRemovedSession(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	assert.Nil(t, err, "%+v", err)

	_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
	assert.Nil(t, err, "%+v", err)

	usrT.Resync()

	_, err = tst.C.OcteliumC.CoreC().DeleteSession(ctx, &rmetav1.DeleteOptions{
		Uid: usrT.Session.Metadata.Uid,
	})
	assert.Nil(t, err, "%+v", err)

	_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
	assert.NotNil(t, err)
}

func TestDoDisconnectConnection(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	assert.Nil(t, err, "%+v", err)

	getSess := func() *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{
			Uid: usrT.Session.Metadata.Uid,
		})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	_, oldConn, err := usrSrv.doInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
	assert.Nil(t, err, "%+v", err)
	assert.NotNil(t, oldConn)

	usrT.Resync()
	oldCtx, err := userctx.GetUserCtx(usrT.Ctx())
	assert.Nil(t, err, "%+v", err)

	_, err = usrSrv.doDisconnect(usrT.Ctx(), oldCtx)
	assert.Nil(t, err, "%+v", err)

	usrT.Resync()
	_, newConn, err := usrSrv.doInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
	assert.Nil(t, err, "%+v", err)
	assert.NotNil(t, newConn)
	assert.False(t, isSameConnection(oldConn, newConn))

	resourceVersion := getSess().Metadata.ResourceVersion

	_, err = usrSrv.doDisconnectConnection(ctx, oldCtx, oldConn)
	assert.Nil(t, err, "%+v", err)

	sess := getSess()
	assert.True(t, sess.Status.IsConnected)
	assert.NotNil(t, sess.Status.Connection)
	assert.True(t, isSameConnection(sess.Status.Connection, newConn))
	assert.Equal(t, resourceVersion, sess.Metadata.ResourceVersion)

	usrT.Resync()
	newCtx, err := userctx.GetUserCtx(usrT.Ctx())
	assert.Nil(t, err, "%+v", err)

	_, err = usrSrv.doDisconnectConnection(ctx, newCtx, newConn)
	assert.Nil(t, err, "%+v", err)

	sess = getSess()
	assert.False(t, sess.Status.IsConnected)
	assert.Nil(t, sess.Status.Connection)
}

type failingCoreC struct {
	rcorev1.ResourceServiceClient

	mu               sync.Mutex
	updateSessionErr error
	updateSessionFn  func(in *corev1.Session)
	updatedSessionFn func()
	getSessionFn     func() error
	getServiceFn     func() error
	listServiceFn    func(in *rmetav1.ListOptions) error
	updateConfigs    int
}

func (c *failingCoreC) getUpdateConfigs() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.updateConfigs
}

func (c *failingCoreC) UpdateConfig(ctx context.Context,
	in *corev1.Config, opts ...grpc.CallOption) (*corev1.Config, error) {
	c.mu.Lock()
	c.updateConfigs++
	c.mu.Unlock()

	return c.ResourceServiceClient.UpdateConfig(ctx, in, opts...)
}

func (c *failingCoreC) setUpdateSessionFn(fn func(in *corev1.Session)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.updateSessionFn = fn
}

func (c *failingCoreC) setUpdatedSessionFn(fn func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.updatedSessionFn = fn
}

func (c *failingCoreC) setGetSessionFn(fn func() error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.getSessionFn = fn
}

func (c *failingCoreC) GetSession(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Session, error) {
	c.mu.Lock()
	fn := c.getSessionFn
	c.mu.Unlock()
	if fn != nil {
		if err := fn(); err != nil {
			return nil, err
		}
	}

	return c.ResourceServiceClient.GetSession(ctx, in, opts...)
}

func (c *failingCoreC) setErrs(updateSessionErr, getServiceErr error) {
	c.setHooks(updateSessionErr, func() error {
		return getServiceErr
	})
}

func (c *failingCoreC) setHooks(updateSessionErr error, getServiceFn func() error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.updateSessionErr = updateSessionErr
	c.getServiceFn = getServiceFn
}

func (c *failingCoreC) UpdateSession(ctx context.Context,
	in *corev1.Session, opts ...grpc.CallOption) (*corev1.Session, error) {
	c.mu.Lock()
	err := c.updateSessionErr
	fn := c.updateSessionFn
	updatedFn := c.updatedSessionFn
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}

	if fn != nil {
		fn(in)
	}

	ret, err := c.ResourceServiceClient.UpdateSession(ctx, in, opts...)
	if err == nil && updatedFn != nil {
		updatedFn()
		if err := ctx.Err(); err != nil {
			return nil, status.FromContextError(err).Err()
		}
	}

	return ret, err
}

func (c *failingCoreC) GetService(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Service, error) {
	c.mu.Lock()
	fn := c.getServiceFn
	c.mu.Unlock()
	if fn != nil && in.Name == "dns.octelium" {
		if err := fn(); err != nil {
			return nil, err
		}
	}

	return c.ResourceServiceClient.GetService(ctx, in, opts...)
}

func (c *failingCoreC) setListServiceFn(fn func(in *rmetav1.ListOptions) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.listServiceFn = fn
}

func (c *failingCoreC) ListService(ctx context.Context,
	in *rmetav1.ListOptions, opts ...grpc.CallOption) (*corev1.ServiceList, error) {
	c.mu.Lock()
	fn := c.listServiceFn
	c.mu.Unlock()
	if fn != nil {
		if err := fn(in); err != nil {
			return nil, err
		}
	}

	return c.ResourceServiceClient.ListService(ctx, in, opts...)
}

type failingOcteliumC struct {
	octeliumc.ClientInterface
	coreC *failingCoreC
	lockC rlockv1.MainServiceClient
}

func (c *failingOcteliumC) CoreC() rcorev1.ResourceServiceClient {
	return c.coreC
}

func (c *failingOcteliumC) LockC() rlockv1.MainServiceClient {
	if c.lockC != nil {
		return c.lockC
	}

	return c.ClientInterface.LockC()
}

func TestDoInitConnectReleaseAddresses(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	coreC := &failingCoreC{
		ResourceServiceClient: tst.C.OcteliumC.CoreC(),
	}
	octeliumC := &failingOcteliumC{
		ClientInterface: tst.C.OcteliumC,
		coreC:           coreC,
	}

	usrSrv := NewServer(octeliumC)
	_, adminSrv := newFakeServers(tst.C)

	getActiveIndexes := func() []uint32 {
		cfg, err := tst.C.OcteliumC.CoreC().GetConfig(ctx, &rmetav1.GetOptions{Name: "sys:conn-info"})
		assert.Nil(t, err, "%+v", err)

		ret := &cclusterv1.ClusterConnInfo{}
		err = pbutils.StructToMessage(cfg.Data.GetAttrs(), ret)
		assert.Nil(t, err, "%+v", err)
		return append(ret.ActiveIndexesWG, ret.ActiveIndexesQUIC...)
	}

	tcs := []struct {
		name             string
		updateSessionErr error
		getServiceErr    error
		isReleased       bool
	}{
		{
			name:             "resource-changed",
			updateSessionErr: status.Error(codes.OutOfRange, "changed"),
			isReleased:       true,
		},
		{
			name:             "not-found",
			updateSessionErr: status.Error(codes.NotFound, "removed"),
			isReleased:       true,
		},
		{
			name:          "connection-state",
			getServiceErr: status.Error(codes.Internal, "internal"),
			isReleased:    true,
		},
		{
			name:             "unavailable",
			updateSessionErr: status.Error(codes.Unavailable, "unavailable"),
			isReleased:       false,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
				corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			assert.Nil(t, err, "%+v", err)

			before := getActiveIndexes()

			coreC.setErrs(tc.updateSessionErr, tc.getServiceErr)
			_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
			coreC.setErrs(nil, nil)
			assert.NotNil(t, err)

			after := getActiveIndexes()
			if tc.isReleased {
				assert.ElementsMatch(t, before, after)
			} else {
				assert.Equal(t, len(before)+1, len(after))
			}

			sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx,
				&rmetav1.GetOptions{Uid: usrT.Session.Metadata.Uid})
			assert.Nil(t, err, "%+v", err)
			assert.False(t, sess.Status.IsConnected)
			assert.Nil(t, sess.Status.Connection)
		})
	}

	{
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err, "%+v", err)

		before := getActiveIndexes()

		_, conn, err := usrSrv.doInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 1, len(conn.Addresses))
		assert.Equal(t, len(before)+1, len(getActiveIndexes()))
	}
}

func TestDoInitConnectHostedServices(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	require.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	t.Cleanup(zap.ReplaceGlobals(zap.NewNop()))

	coreC := &failingCoreC{
		ResourceServiceClient: tst.C.OcteliumC.CoreC(),
	}
	usrSrv := NewServer(&failingOcteliumC{
		ClientInterface: tst.C.OcteliumC,
		coreC:           coreC,
	})
	_, adminSrv := newFakeServers(tst.C)

	newUsr := func() *tstuser.User {
		ret, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		require.Nil(t, err, "%+v", err)
		return ret
	}

	newSvcs := func(usr *tstuser.User, count, size int) []*corev1.Service {
		svc, err := adminSrv.CreateService(ctx, &corev1.Service{
			Metadata: &metav1.Metadata{
				Name: utilrand.GetRandomStringCanonical(8),
			},
			Spec: &corev1.Service_Spec{
				Mode: corev1.Service_Spec_HTTP,
				Config: &corev1.Service_Spec_Config{
					Upstream: &corev1.Service_Spec_Config_Upstream{
						Type: &corev1.Service_Spec_Config_Upstream_Url{
							Url: "https://example.com",
						},
						User: usr.Usr.Metadata.Name,
					},
				},
			},
		})
		require.Nil(t, err, "%+v", err)

		first, err := tst.C.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
		require.Nil(t, err, "%+v", err)

		ret := []*corev1.Service{first}
		for i := 1; i < count; i++ {
			req := pbutils.Clone(first).(*corev1.Service)
			req.Metadata = &metav1.Metadata{
				Name:        fmt.Sprintf("%s-%d.default", usr.Usr.Metadata.Name, i),
				SpecLabels:  first.Metadata.SpecLabels,
				Description: strings.Repeat("a", size),
			}
			svc, err := tst.C.OcteliumC.CoreC().CreateService(ctx, req)
			require.Nil(t, err, "%+v", err)
			ret = append(ret, svc)
		}
		return ret
	}

	deleteSvcs := func(svcs []*corev1.Service) error {
		for _, svc := range svcs {
			if _, err := tst.C.OcteliumC.CoreC().DeleteService(ctx,
				&rmetav1.DeleteOptions{Uid: svc.Metadata.Uid}); err != nil {
				return err
			}
		}
		return nil
	}

	connect := func(usr *tstuser.User, svcs ...*corev1.Service) ([]*userv1.HostedService, error) {
		opts := &userv1.ConnectRequest_Initialize_ServiceOptions{
			ServeAll: len(svcs) == 0,
		}
		for _, svc := range svcs {
			opts.Services = append(opts.Services, &userv1.ConnectRequest_Initialize_ServiceOptions_Service{
				Name: svc.Metadata.Name,
			})
		}

		resp, err := usrSrv.DoInitConnect(usr.Ctx(), &userv1.ConnectRequest_Initialize{
			ServiceOptions: opts,
		})
		return resp.GetState().GetServiceOptions().GetServices(), err
	}

	getPages := func() func() []uint32 {
		var ret []uint32
		coreC.setListServiceFn(func(in *rmetav1.ListOptions) error {
			ret = append(ret, in.Page)
			return nil
		})
		return func() []uint32 {
			coreC.setListServiceFn(nil)
			return ret
		}
	}

	requireHosted := func(t *testing.T, usr *tstuser.User,
		hosted []*userv1.HostedService, svcs []*corev1.Service) {
		t.Helper()

		usr.Resync()
		require.True(t, usr.Session.Status.IsConnected)
		upstreams := usr.Session.Status.Connection.Upstreams
		require.Equal(t, len(svcs), len(hosted))
		require.Equal(t, len(svcs), len(upstreams))
		for i, svc := range svcs {
			require.Equal(t, svc.Metadata.Name, hosted[i].Name)
			require.Equal(t, uint32(23000+i), hosted[i].Port)
			require.Equal(t, svc.Metadata.Uid, upstreams[i].ServiceRef.Uid)
			require.Equal(t, int32(23000+i), upstreams[i].Port)
		}
	}

	disconnect := func(t *testing.T, usr *tstuser.User) {
		t.Helper()
		_, err := usrSrv.Disconnect(usr.Ctx(), &userv1.DisconnectRequest{})
		require.Nil(t, err, "%+v", err)
		usr.Resync()
	}

	usr := newUsr()
	svcs := newSvcs(usr, 2*hostedServicesPageSize+1, 5000)

	otherUsr := newUsr()
	otherSvcs := newSvcs(otherUsr, 6, 1024*1024)

	t.Run("pages", func(t *testing.T) {
		pages := getPages()
		hosted, err := connect(usr)
		require.Nil(t, err, "%+v", err)
		assert.Equal(t, []uint32{0, 1, 2}, pages())
		requireHosted(t, usr, hosted, svcs)
		disconnect(t, usr)
	})

	t.Run("requested", func(t *testing.T) {
		requested := []*corev1.Service{svcs[0], svcs[hostedServicesPageSize], svcs[len(svcs)-1]}
		hosted, err := connect(usr, requested...)
		require.Nil(t, err, "%+v", err)
		requireHosted(t, usr, hosted, requested)
		disconnect(t, usr)
	})

	t.Run("large-page", func(t *testing.T) {
		pages := getPages()
		hosted, err := connect(otherUsr)
		require.Nil(t, err, "%+v", err)
		assert.Equal(t, []uint32{0}, pages())
		requireHosted(t, otherUsr, hosted, otherSvcs)
		disconnect(t, otherUsr)
	})

	for _, tc := range []struct {
		name string
		page uint32
		code codes.Code
	}{
		{name: "first-page-error", page: 0, code: codes.Internal},
		{name: "first-page-not-found", page: 0, code: codes.NotFound},
		{name: "later-page-error", page: 1, code: codes.Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := getTestReliabilityActiveIndexes(t, tst)
			coreC.setListServiceFn(func(in *rmetav1.ListOptions) error {
				if in.Page == tc.page {
					return status.Error(tc.code, "failed")
				}
				return nil
			})
			_, err := connect(usr)
			coreC.setListServiceFn(nil)
			assert.Equal(t, tc.code, status.Code(err))
			assert.ElementsMatch(t, before, getTestReliabilityActiveIndexes(t, tst))

			usr.Resync()
			assert.False(t, usr.Session.Status.IsConnected)
			assert.Nil(t, usr.Session.Status.Connection)
		})
	}

	t.Run("full-last-page", func(t *testing.T) {
		require.Nil(t, deleteSvcs(svcs[2*hostedServicesPageSize:]))
		svcs = svcs[:2*hostedServicesPageSize]

		pages := getPages()
		hosted, err := connect(usr)
		require.Nil(t, err, "%+v", err)
		assert.Equal(t, []uint32{0, 1}, pages())
		requireHosted(t, usr, hosted, svcs)
		disconnect(t, usr)
	})

	t.Run("removed-page", func(t *testing.T) {
		coreC.setListServiceFn(func(in *rmetav1.ListOptions) error {
			if in.Page == 1 {
				return deleteSvcs(svcs[hostedServicesPageSize:])
			}
			return nil
		})
		hosted, err := connect(usr)
		coreC.setListServiceFn(nil)
		require.Nil(t, err, "%+v", err)
		requireHosted(t, usr, hosted, svcs[:hostedServicesPageSize])
		disconnect(t, usr)
	})
}

func TestDoInitConnectConflict(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	coreC := &failingCoreC{
		ResourceServiceClient: tst.C.OcteliumC.CoreC(),
	}
	octeliumC := &failingOcteliumC{
		ClientInterface: tst.C.OcteliumC,
		coreC:           coreC,
	}

	usrSrv := NewServer(octeliumC)
	otherSrv, adminSrv := newFakeServers(tst.C)

	newUsr := func(t *testing.T) *tstuser.User {
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		require.Nil(t, err, "%+v", err)
		return usrT
	}

	getSess := func(t *testing.T, usrT *tstuser.User) *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx,
			&rmetav1.GetOptions{Uid: usrT.Session.Metadata.Uid})
		require.Nil(t, err, "%+v", err)
		return sess
	}

	updateSess := func(t *testing.T, usrT *tstuser.User, fn func(sess *corev1.Session)) {
		sess := getSess(t, usrT)
		fn(sess)
		_, err := tst.C.OcteliumC.CoreC().UpdateSession(ctx, sess)
		require.Nil(t, err, "%+v", err)
	}

	authenticate := func(sess *corev1.Session) {
		sess.Status.TotalAuthentications = sess.Status.TotalAuthentications + 1
	}

	connect := func(usrT *tstuser.User, fn func(in *corev1.Session, attempt int)) (
		*userv1.ConnectResponse, *corev1.Session_Status_Connection, int, error) {
		var attempts int
		coreC.setUpdateSessionFn(func(in *corev1.Session) {
			attempts++
			fn(in, attempts)
		})
		defer coreC.setUpdateSessionFn(nil)

		connState, conn, err := usrSrv.doInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{
			ESSHEnable: true,
		})
		return connState, conn, attempts, err
	}

	requireConnected := func(t *testing.T, usrT *tstuser.User,
		connState *userv1.ConnectResponse, conn *corev1.Session_Status_Connection, before []uint32) {
		sess := getSess(t, usrT)
		assert.True(t, sess.Status.IsConnected)
		assert.True(t, pbutils.IsEqual(conn, sess.Status.Connection))
		assert.True(t, sess.Status.Connection.ESSHEnable)
		assert.Equal(t, uint32(1), sess.Status.TotalConnections)
		require.Equal(t, 1, len(connState.GetState().Addresses))
		assert.True(t, pbutils.IsEqual(connState.GetState().Addresses[0], sess.Status.Connection.Addresses[0]))

		after := getTestReliabilityActiveIndexes(t, tst)
		assert.Equal(t, len(before)+1, len(after))
		assert.Contains(t, after, upstream.GetConnectionIndexes(sess)[0].Index)
	}

	t.Run("transient", func(t *testing.T) {
		usrT := newUsr(t)
		before := getTestReliabilityActiveIndexes(t, tst)
		totalAuthentications := getSess(t, usrT).Status.TotalAuthentications

		connState, conn, attempts, err := connect(usrT, func(in *corev1.Session, attempt int) {
			if attempt < connectMaxAttempts {
				updateSess(t, usrT, authenticate)
			}
		})
		require.Nil(t, err, "%+v", err)
		assert.Equal(t, connectMaxAttempts, attempts)

		requireConnected(t, usrT, connState, conn, before)
		assert.Equal(t, totalAuthentications+uint32(connectMaxAttempts-1),
			getSess(t, usrT).Status.TotalAuthentications)
	})

	t.Run("persistent", func(t *testing.T) {
		usrT := newUsr(t)
		before := getTestReliabilityActiveIndexes(t, tst)

		_, _, attempts, err := connect(usrT, func(in *corev1.Session, attempt int) {
			updateSess(t, usrT, authenticate)
		})
		assert.True(t, grpcerr.IsResourceChanged(err), "%+v", err)
		assert.Equal(t, connectMaxAttempts, attempts)

		sess := getSess(t, usrT)
		assert.False(t, sess.Status.IsConnected)
		assert.Nil(t, sess.Status.Connection)
		assert.Equal(t, uint32(0), sess.Status.TotalConnections)
		assert.ElementsMatch(t, before, getTestReliabilityActiveIndexes(t, tst))
	})

	t.Run("already-stored", func(t *testing.T) {
		usrT := newUsr(t)
		before := getTestReliabilityActiveIndexes(t, tst)

		connState, conn, attempts, err := connect(usrT, func(in *corev1.Session, attempt int) {
			_, err := tst.C.OcteliumC.CoreC().UpdateSession(ctx, in)
			assert.Nil(t, err, "%+v", err)
			updateSess(t, usrT, authenticate)
		})
		require.Nil(t, err, "%+v", err)
		assert.Equal(t, 1, attempts)

		requireConnected(t, usrT, connState, conn, before)
	})

	t.Run("already-stored-in-last-attempt", func(t *testing.T) {
		usrT := newUsr(t)
		before := getTestReliabilityActiveIndexes(t, tst)

		connState, conn, attempts, err := connect(usrT, func(in *corev1.Session, attempt int) {
			if attempt < connectMaxAttempts {
				updateSess(t, usrT, authenticate)
				return
			}

			_, err := tst.C.OcteliumC.CoreC().UpdateSession(ctx, in)
			assert.Nil(t, err, "%+v", err)
		})
		require.Nil(t, err, "%+v", err)
		assert.Equal(t, connectMaxAttempts, attempts)

		requireConnected(t, usrT, connState, conn, before)
	})

	t.Run("already-stored-then-disconnected", func(t *testing.T) {
		usrT := newUsr(t)
		before := getTestReliabilityActiveIndexes(t, tst)

		_, _, attempts, err := connect(usrT, func(in *corev1.Session, attempt int) {
			_, err := tst.C.OcteliumC.CoreC().UpdateSession(ctx, in)
			assert.Nil(t, err, "%+v", err)
			_, err = otherSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
			assert.Nil(t, err, "%+v", err)
		})
		assert.True(t, grpcerr.IsResourceChanged(err), "%+v", err)
		assert.Equal(t, 1, attempts)

		sess := getSess(t, usrT)
		assert.False(t, sess.Status.IsConnected)
		assert.Nil(t, sess.Status.Connection)
		assert.Equal(t, 1, len(sess.Status.LastConnections))
		assert.ElementsMatch(t, before, getTestReliabilityActiveIndexes(t, tst))
	})

	t.Run("already-stored-and-unavailable", func(t *testing.T) {
		usrT := newUsr(t)
		before := getTestReliabilityActiveIndexes(t, tst)

		_, _, attempts, err := connect(usrT, func(in *corev1.Session, attempt int) {
			_, err := tst.C.OcteliumC.CoreC().UpdateSession(ctx, in)
			assert.Nil(t, err, "%+v", err)
			coreC.setGetSessionFn(func() error {
				return status.Error(codes.Unavailable, "unavailable")
			})
		})
		coreC.setGetSessionFn(nil)
		assert.Equal(t, codes.Internal, status.Code(err), "%+v", err)
		assert.Equal(t, 1, attempts)

		sess := getSess(t, usrT)
		require.True(t, sess.Status.IsConnected)
		after := getTestReliabilityActiveIndexes(t, tst)
		assert.Equal(t, len(before)+1, len(after))
		assert.Contains(t, after, upstream.GetConnectionIndexes(sess)[0].Index)

		_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
		assert.Nil(t, err, "%+v", err)
		assert.ElementsMatch(t, before, getTestReliabilityActiveIndexes(t, tst))
	})

	t.Run("takeover", func(t *testing.T) {
		usrT := newUsr(t)
		before := getTestReliabilityActiveIndexes(t, tst)

		var newConn *corev1.Session_Status_Connection
		_, _, attempts, err := connect(usrT, func(in *corev1.Session, attempt int) {
			var err error
			_, newConn, err = otherSrv.doInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
			assert.Nil(t, err, "%+v", err)
		})
		assert.True(t, grpcerr.IsResourceChanged(err), "%+v", err)
		assert.Equal(t, 1, attempts)

		sess := getSess(t, usrT)
		assert.True(t, sess.Status.IsConnected)
		assert.True(t, pbutils.IsEqual(newConn, sess.Status.Connection))
		assert.Equal(t, uint32(1), sess.Status.TotalConnections)

		after := getTestReliabilityActiveIndexes(t, tst)
		assert.Equal(t, len(before)+1, len(after))
		assert.Contains(t, after, upstream.GetConnectionIndexes(sess)[0].Index)
	})

	t.Run("removed", func(t *testing.T) {
		usrT := newUsr(t)
		before := getTestReliabilityActiveIndexes(t, tst)

		_, _, attempts, err := connect(usrT, func(in *corev1.Session, attempt int) {
			updateSess(t, usrT, authenticate)
			coreC.setGetSessionFn(func() error {
				_, err := tst.C.OcteliumC.CoreC().DeleteSession(ctx, &rmetav1.DeleteOptions{
					Uid: usrT.Session.Metadata.Uid,
				})
				assert.Nil(t, err, "%+v", err)
				return nil
			})
		})
		coreC.setGetSessionFn(nil)
		assert.True(t, grpcerr.IsNotFound(err), "%+v", err)
		assert.Equal(t, 1, attempts)
		assert.ElementsMatch(t, before, getTestReliabilityActiveIndexes(t, tst))
	})

	for _, tc := range []struct {
		name string
		fn   func(sess *corev1.Session)
	}{
		{
			name: "rejected",
			fn: func(sess *corev1.Session) {
				sess.Spec.State = corev1.Session_Spec_REJECTED
			},
		},
		{
			name: "expires-earlier",
			fn: func(sess *corev1.Session) {
				sess.Spec.ExpiresAt = pbutils.Now()
			},
		},
		{
			name: "policy",
			fn: func(sess *corev1.Session) {
				sess.Spec.Authorization = &corev1.Session_Spec_Authorization{
					Policies: []string{"deny-all"},
				}
			},
		},
		{
			name: "locked",
			fn: func(sess *corev1.Session) {
				sess.Status.IsLocked = true
			},
		},
		{
			name: "authentication-required",
			fn: func(sess *corev1.Session) {
				sess.Status.AuthenticatorAction = corev1.Session_Status_AUTHENTICATION_REQUIRED
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			usrT := newUsr(t)
			before := getTestReliabilityActiveIndexes(t, tst)

			_, _, attempts, err := connect(usrT, func(in *corev1.Session, attempt int) {
				if attempt < 2 {
					updateSess(t, usrT, authenticate)
					return
				}
				updateSess(t, usrT, tc.fn)
			})
			assert.True(t, grpcerr.IsResourceChanged(err), "%+v", err)
			assert.Equal(t, 2, attempts)

			sess := getSess(t, usrT)
			assert.False(t, sess.Status.IsConnected)
			assert.Nil(t, sess.Status.Connection)
			assert.Equal(t, uint32(0), sess.Status.TotalConnections)
			assert.ElementsMatch(t, before, getTestReliabilityActiveIndexes(t, tst))
		})
	}

	t.Run("stream", func(t *testing.T) {
		usrT := newUsr(t)
		before := getTestReliabilityActiveIndexes(t, tst)

		var attempts int
		coreC.setUpdateSessionFn(func(in *corev1.Session) {
			attempts++
			if attempts < 3 {
				updateSess(t, usrT, authenticate)
			}
		})
		conn := startTestReliabilityConnect(t, usrSrv, usrT.Ctx())
		coreC.setUpdateSessionFn(nil)
		assert.Equal(t, 3, attempts)

		sess := getSess(t, usrT)
		assert.True(t, sess.Status.IsConnected)
		assert.Equal(t, len(before)+1, len(getTestReliabilityActiveIndexes(t, tst)))

		isActive, err := usrSrv.setConnectionLastSeen(ctx, usrT.Session.Metadata.Uid, sess.Status.Connection)
		assert.Nil(t, err, "%+v", err)
		assert.True(t, isActive)

		conn.stop(t)
		sess = getSess(t, usrT)
		assert.False(t, sess.Status.IsConnected)
		assert.Equal(t, 1, len(sess.Status.LastConnections))
		assert.ElementsMatch(t, before, getTestReliabilityActiveIndexes(t, tst))
	})
}

func TestDoInitConnectCanceledContext(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	coreC := &failingCoreC{
		ResourceServiceClient: tst.C.OcteliumC.CoreC(),
	}
	octeliumC := &failingOcteliumC{
		ClientInterface: tst.C.OcteliumC,
		coreC:           coreC,
	}

	usrSrv := NewServer(octeliumC)
	_, adminSrv := newFakeServers(tst.C)

	usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	assert.Nil(t, err, "%+v", err)

	reqCtx, cancel := context.WithCancel(usrT.Ctx())
	defer cancel()

	coreC.setHooks(nil, func() error {
		cancel()
		return status.Error(codes.Canceled, "canceled")
	})
	_, err = usrSrv.DoInitConnect(reqCtx, &userv1.ConnectRequest_Initialize{})
	coreC.setErrs(nil, nil)
	assert.NotNil(t, err)
	assert.NotNil(t, reqCtx.Err())

	cfg, err := tst.C.OcteliumC.CoreC().GetConfig(ctx, &rmetav1.GetOptions{Name: "sys:conn-info"})
	assert.Nil(t, err, "%+v", err)

	connInfo := &cclusterv1.ClusterConnInfo{}
	err = pbutils.StructToMessage(cfg.Data.GetAttrs(), connInfo)
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, 0, len(connInfo.ActiveIndexesWG))
}

func TestDisconnectReleaseAddresses(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	coreC := &failingCoreC{
		ResourceServiceClient: tst.C.OcteliumC.CoreC(),
	}
	octeliumC := &failingOcteliumC{
		ClientInterface: tst.C.OcteliumC,
		coreC:           coreC,
	}

	usrSrv := NewServer(octeliumC)
	_, adminSrv := newFakeServers(tst.C)

	getActiveIndexes := func() []uint32 {
		cfg, err := tst.C.OcteliumC.CoreC().GetConfig(ctx, &rmetav1.GetOptions{Name: "sys:conn-info"})
		assert.Nil(t, err, "%+v", err)

		ret := &cclusterv1.ClusterConnInfo{}
		err = pbutils.StructToMessage(cfg.Data.GetAttrs(), ret)
		assert.Nil(t, err, "%+v", err)
		return append(ret.ActiveIndexesWG, ret.ActiveIndexesQUIC...)
	}

	getSess := func(uid string) *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	assert.Nil(t, err, "%+v", err)

	_, err = usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, 1, len(getActiveIndexes()))

	{
		usrT.Resync()
		coreC.setErrs(status.Error(codes.OutOfRange, "changed"), nil)
		_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
		coreC.setErrs(nil, nil)
		assert.NotNil(t, err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.True(t, sess.Status.IsConnected)
		assert.Equal(t, 1, len(sess.Status.Connection.Addresses))
		assert.Equal(t, 1, len(getActiveIndexes()))
	}

	{
		usrT.Resync()
		reqCtx, cancel := context.WithCancel(usrT.Ctx())
		_, err = usrSrv.Disconnect(reqCtx, &userv1.DisconnectRequest{})
		cancel()
		assert.Nil(t, err, "%+v", err)

		sess := getSess(usrT.Session.Metadata.Uid)
		assert.False(t, sess.Status.IsConnected)
		assert.Nil(t, sess.Status.Connection)
		assert.Equal(t, 0, len(getActiveIndexes()))
	}
}

func TestDisconnectCanceledContext(t *testing.T) {
	c := newTstSetupLimit(t, 2, time.Minute)

	for _, tc := range []struct {
		name string
		fn   func(ctx context.Context) error
	}{
		{
			name: "disconnect",
			fn: func(ctx context.Context) error {
				_, err := c.s.Disconnect(ctx, &userv1.DisconnectRequest{})
				return err
			},
		},
		{
			name: "connect",
			fn: func(ctx context.Context) error {
				err := <-c.connect(ctx).done
				assert.NotNil(t, err)
				return nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			usr := c.newUser(t)
			conn := c.connect(usr.Ctx())
			requireTstSetupState(t, conn)
			usr.Resync()
			assert.Equal(t, 1, len(getTestReliabilityActiveIndexes(t, c.tst)))

			ctx, cancel := context.WithCancel(usr.Ctx())
			defer cancel()
			c.coreC.setUpdatedSessionFn(cancel)
			defer c.coreC.setUpdatedSessionFn(nil)
			assert.Nil(t, tc.fn(ctx))

			usr.Resync()
			assert.False(t, usr.Session.Status.IsConnected)
			assert.Nil(t, usr.Session.Status.Connection)
			assert.Equal(t, 0, len(getTestReliabilityActiveIndexes(t, c.tst)))
			requireTstSetupLimiterIdle(t, c.s.setupLimiter)
			conn.stop(t)
		})
	}
}

func TestDoDisconnectConnectionConflict(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	coreC := &failingCoreC{
		ResourceServiceClient: tst.C.OcteliumC.CoreC(),
	}
	octeliumC := &failingOcteliumC{
		ClientInterface: tst.C.OcteliumC,
		coreC:           coreC,
	}

	usrSrv := NewServer(octeliumC)
	otherSrv, adminSrv := newFakeServers(tst.C)

	getActiveIndexes := func() []uint32 {
		cfg, err := tst.C.OcteliumC.CoreC().GetConfig(ctx, &rmetav1.GetOptions{Name: "sys:conn-info"})
		assert.Nil(t, err, "%+v", err)

		ret := &cclusterv1.ClusterConnInfo{}
		err = pbutils.StructToMessage(cfg.Data.GetAttrs(), ret)
		assert.Nil(t, err, "%+v", err)
		return append(ret.ActiveIndexesWG, ret.ActiveIndexesQUIC...)
	}

	getSess := func(uid string) *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx, &rmetav1.GetOptions{Uid: uid})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	touchSess := func(uid string) {
		sess := getSess(uid)
		sess.Status.TotalAuthentications = sess.Status.TotalAuthentications + 1
		_, err := tst.C.OcteliumC.CoreC().UpdateSession(ctx, sess)
		assert.Nil(t, err, "%+v", err)
	}

	connect := func() (*tstuser.User, *userctx.UserCtx, *corev1.Session_Status_Connection) {
		usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
			corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
		assert.Nil(t, err, "%+v", err)

		_, conn, err := usrSrv.doInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
		assert.Nil(t, err, "%+v", err)

		usrT.Resync()
		i, err := userctx.GetUserCtx(usrT.Ctx())
		assert.Nil(t, err, "%+v", err)

		return usrT, i, conn
	}

	t.Run("transient", func(t *testing.T) {
		usrT, i, conn := connect()
		uid := usrT.Session.Metadata.Uid
		totalAuthentications := getSess(uid).Status.TotalAuthentications
		assert.Equal(t, 1, len(getActiveIndexes()))

		var updates int
		coreC.setUpdateSessionFn(func(in *corev1.Session) {
			updates++
			if updates < disconnectMaxAttempts {
				touchSess(in.Metadata.Uid)
			}
		})
		_, err := usrSrv.doDisconnectConnection(ctx, i, conn)
		coreC.setUpdateSessionFn(nil)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, disconnectMaxAttempts, updates)

		sess := getSess(uid)
		assert.False(t, sess.Status.IsConnected)
		assert.Nil(t, sess.Status.Connection)
		assert.Equal(t, 1, len(sess.Status.LastConnections))
		assert.Equal(t, totalAuthentications+uint32(disconnectMaxAttempts-1), sess.Status.TotalAuthentications)
		assert.Equal(t, 0, len(getActiveIndexes()))
	})

	t.Run("persistent", func(t *testing.T) {
		usrT, i, conn := connect()
		uid := usrT.Session.Metadata.Uid

		var updates int
		coreC.setUpdateSessionFn(func(in *corev1.Session) {
			updates++
			touchSess(in.Metadata.Uid)
		})
		_, err := usrSrv.doDisconnectConnection(ctx, i, conn)
		coreC.setUpdateSessionFn(nil)
		assert.NotNil(t, err)
		assert.True(t, grpcerr.IsResourceChanged(err), "%+v", err)
		assert.Equal(t, disconnectMaxAttempts, updates)

		sess := getSess(uid)
		assert.True(t, sess.Status.IsConnected)
		assert.True(t, isSameConnection(sess.Status.Connection, conn))
		assert.Equal(t, 1, len(getActiveIndexes()))

		_, err = usrSrv.doDisconnectConnection(ctx, i, conn)
		assert.Nil(t, err, "%+v", err)
		assert.False(t, getSess(uid).Status.IsConnected)
		assert.Equal(t, 0, len(getActiveIndexes()))
	})

	t.Run("takeover", func(t *testing.T) {
		usrT, i, oldConn := connect()
		uid := usrT.Session.Metadata.Uid

		var newConn *corev1.Session_Status_Connection
		var updates int
		coreC.setUpdateSessionFn(func(in *corev1.Session) {
			updates++
			if updates > 1 {
				return
			}

			_, err := otherSrv.doDisconnect(usrT.Ctx(), i)
			assert.Nil(t, err, "%+v", err)

			_, newConn, err = otherSrv.doInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
			assert.Nil(t, err, "%+v", err)
		})
		_, err := usrSrv.doDisconnectConnection(ctx, i, oldConn)
		coreC.setUpdateSessionFn(nil)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, 1, updates)

		sess := getSess(uid)
		assert.True(t, sess.Status.IsConnected)
		assert.True(t, isSameConnection(sess.Status.Connection, newConn))
		assert.Equal(t, 1, len(sess.Status.LastConnections))
		assert.Equal(t, 1, len(getActiveIndexes()))
	})
}

func TestGetNextLastSeenUpdateInterval(t *testing.T) {
	assert.Equal(t, lastSeenRetryInterval, getNextLastSeenUpdateInterval(errors.New("err")))

	for range 100 {
		interval := getNextLastSeenUpdateInterval(nil)
		assert.True(t, interval >= lastSeenUpdateInterval)
		assert.True(t, interval <= lastSeenUpdateInterval+lastSeenUpdateJitter)
	}

	assert.True(t, lastSeenRetryInterval < lastSeenUpdateInterval)
}

type fakeInitializeStream struct {
	grpc.ServerStream
	ctx   context.Context
	msgCh chan *userv1.ConnectRequest
	errCh chan error
}

func newFakeInitializeStream(ctx context.Context) *fakeInitializeStream {
	return &fakeInitializeStream{
		ctx:   ctx,
		msgCh: make(chan *userv1.ConnectRequest, 1),
		errCh: make(chan error, 1),
	}
}

func (s *fakeInitializeStream) Context() context.Context {
	return s.ctx
}

func (s *fakeInitializeStream) Send(msg *userv1.ConnectResponse) error {
	return nil
}

func (s *fakeInitializeStream) Recv() (*userv1.ConnectRequest, error) {
	select {
	case msg := <-s.msgCh:
		return msg, nil
	case err := <-s.errCh:
		return nil, err
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func TestRecvConnectInitialize(t *testing.T) {

	{
		stream := newFakeInitializeStream(context.Background())
		stream.msgCh <- &userv1.ConnectRequest{
			Type: &userv1.ConnectRequest_Initialize_{
				Initialize: &userv1.ConnectRequest_Initialize{
					L3Mode: userv1.ConnectRequest_Initialize_V6,
				},
			},
		}

		msg, err := recvConnectInitialize(stream, time.Second)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, userv1.ConnectRequest_Initialize_V6, msg.GetInitialize().L3Mode)
	}

	{
		stream := newFakeInitializeStream(context.Background())

		go func() {
			time.Sleep(50 * time.Millisecond)
			stream.msgCh <- &userv1.ConnectRequest{
				Type: &userv1.ConnectRequest_Initialize_{
					Initialize: &userv1.ConnectRequest_Initialize{},
				},
			}
		}()

		msg, err := recvConnectInitialize(stream, 5*time.Second)
		assert.Nil(t, err, "%+v", err)
		assert.NotNil(t, msg.GetInitialize())
	}

	{
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stream := newFakeInitializeStream(ctx)

		startedAt := time.Now()
		_, err := recvConnectInitialize(stream, 100*time.Millisecond)
		assert.NotNil(t, err)
		assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
		assert.True(t, time.Since(startedAt) < 5*time.Second)
	}

	{
		ctx, cancel := context.WithCancel(context.Background())
		stream := newFakeInitializeStream(ctx)

		go func() {
			time.Sleep(50 * time.Millisecond)
			cancel()
		}()

		_, err := recvConnectInitialize(stream, time.Minute)
		assert.NotNil(t, err)
		assert.Equal(t, codes.Canceled, status.Code(err))
	}

	{
		stream := newFakeInitializeStream(context.Background())
		stream.errCh <- io.EOF

		_, err := recvConnectInitialize(stream, time.Minute)
		assert.NotNil(t, err)
	}
}

func TestGetLastSeenUpdateInterval(t *testing.T) {
	intervals := make(map[time.Duration]bool)
	for range 1000 {
		interval := getLastSeenUpdateInterval()
		assert.True(t, interval >= lastSeenUpdateInterval)
		assert.True(t, interval <= lastSeenUpdateInterval+lastSeenUpdateJitter)
		intervals[interval] = true
	}

	assert.True(t, len(intervals) > 1)
}

func TestSetConnectionLastSeen(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	usrSrv, adminSrv := newFakeServers(tst.C)

	usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	assert.Nil(t, err, "%+v", err)

	getSess := func() *corev1.Session {
		sess, err := tst.C.OcteliumC.CoreC().GetSession(ctx,
			&rmetav1.GetOptions{Uid: usrT.Session.Metadata.Uid})
		assert.Nil(t, err, "%+v", err)
		return sess
	}

	_, oldConn, err := usrSrv.doInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
	assert.Nil(t, err, "%+v", err)
	assert.Nil(t, getSess().Status.Connection.LastSeenAt)

	isActive, err := usrSrv.setConnectionLastSeen(ctx, usrT.Session.Metadata.Uid, oldConn)
	assert.Nil(t, err, "%+v", err)
	assert.True(t, isActive)
	assert.NotNil(t, getSess().Status.Connection.LastSeenAt)

	usrT.Resync()
	_, err = usrSrv.Disconnect(usrT.Ctx(), &userv1.DisconnectRequest{})
	assert.Nil(t, err, "%+v", err)

	isActive, err = usrSrv.setConnectionLastSeen(ctx, usrT.Session.Metadata.Uid, oldConn)
	assert.Nil(t, err, "%+v", err)
	assert.False(t, isActive)

	usrT.Resync()
	_, newConn, err := usrSrv.doInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
	assert.Nil(t, err, "%+v", err)

	resourceVersion := getSess().Metadata.ResourceVersion

	isActive, err = usrSrv.setConnectionLastSeen(ctx, usrT.Session.Metadata.Uid, oldConn)
	assert.Nil(t, err, "%+v", err)
	assert.False(t, isActive)
	assert.Equal(t, resourceVersion, getSess().Metadata.ResourceVersion)

	isActive, err = usrSrv.setConnectionLastSeen(ctx, usrT.Session.Metadata.Uid, newConn)
	assert.Nil(t, err, "%+v", err)
	assert.True(t, isActive)
	assert.NotEqual(t, resourceVersion, getSess().Metadata.ResourceVersion)

	_, err = tst.C.OcteliumC.CoreC().DeleteSession(ctx, &rmetav1.DeleteOptions{
		Uid: usrT.Session.Metadata.Uid,
	})
	assert.Nil(t, err, "%+v", err)

	isActive, err = usrSrv.setConnectionLastSeen(ctx, usrT.Session.Metadata.Uid, newConn)
	assert.Nil(t, err, "%+v", err)
	assert.False(t, isActive)
}

type countingCoreV1Utils struct {
	octeliumc.CoreV1Utils

	mu                    sync.Mutex
	getClusterConfigCalls int
}

func (c *countingCoreV1Utils) GetClusterConfig(ctx context.Context) (*corev1.ClusterConfig, error) {
	c.mu.Lock()
	c.getClusterConfigCalls++
	c.mu.Unlock()

	return c.CoreV1Utils.GetClusterConfig(ctx)
}

type countingOcteliumC struct {
	octeliumc.ClientInterface
	utils *countingCoreV1Utils
}

func (c *countingOcteliumC) CoreV1Utils() octeliumc.CoreV1Utils {
	return c.utils
}

func TestDoInitConnectGetClusterConfig(t *testing.T) {
	tst, err := tests.Initialize(nil)
	assert.Nil(t, err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	utils := &countingCoreV1Utils{
		CoreV1Utils: tst.C.OcteliumC.CoreV1Utils(),
	}

	usrSrv := NewServer(&countingOcteliumC{
		ClientInterface: tst.C.OcteliumC,
		utils:           utils,
	})
	_, adminSrv := newFakeServers(tst.C)

	usrT, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminSrv, usrSrv, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	assert.Nil(t, err, "%+v", err)

	resp, err := usrSrv.DoInitConnect(usrT.Ctx(), &userv1.ConnectRequest_Initialize{})
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, 1, len(resp.GetState().Addresses))
	assert.NotNil(t, resp.GetState().Dns)

	utils.mu.Lock()
	defer utils.mu.Unlock()
	assert.Equal(t, 1, utils.getClusterConfigCalls)
}

type tstConnectStream struct {
	*fakeConnectStream
	requests chan *userv1.ConnectRequest
	sendErr  error
}

func (s *tstConnectStream) Recv() (*userv1.ConnectRequest, error) {
	select {
	case req, ok := <-s.requests:
		if !ok {
			return nil, io.EOF
		}
		return req, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (s *tstConnectStream) Send(msg *userv1.ConnectResponse) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	return s.fakeConnectStream.Send(msg)
}

func TestConnectInvalidFirstMessage(t *testing.T) {
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { tst.Destroy() })
	s := NewServer(nil)
	stream := &tstConnectStream{fakeConnectStream: newFakeConnectStream(), requests: make(chan *userv1.ConnectRequest, 2)}
	assert.NotNil(t, s.Connect(stream))
	stream.ctx = context.WithValue(t.Context(), "octelium-user-ctx", &userctx.UserCtx{Session: &corev1.Session{Status: &corev1.Session_Status{Type: corev1.Session_Status_CLIENTLESS}}})
	assert.Equal(t, codes.InvalidArgument, status.Code(s.Connect(stream)))
	stream.ctx = context.WithValue(t.Context(), "octelium-user-ctx", &userctx.UserCtx{Session: &corev1.Session{Status: &corev1.Session_Status{Type: corev1.Session_Status_CLIENT}}})
	for _, req := range []*userv1.ConnectRequest{{}, {Type: &userv1.ConnectRequest_KeepAlive_{KeepAlive: &userv1.ConnectRequest_KeepAlive{}}}} {
		stream.requests <- req
		assert.Equal(t, codes.InvalidArgument, status.Code(s.Connect(stream)))
	}
}

func TestConnectStreamLifecycle(t *testing.T) {
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { tst.Destroy() })
	s, adminS := newFakeServers(tst.C)
	for _, mode := range []string{"EOF", "Canceled", "Displaced", "SendError"} {
		t.Run(mode, func(t *testing.T) {
			usr, err := tstuser.NewUserWithType(tst.C.OcteliumC, adminS, s, nil, corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
			require.Nil(t, err)
			ctx, cancel := context.WithCancel(usr.Ctx())
			defer cancel()
			stream := &tstConnectStream{fakeConnectStream: newFakeConnectStream(), requests: make(chan *userv1.ConnectRequest, 2)}
			stream.ctx = ctx
			stream.requests <- &userv1.ConnectRequest{Type: &userv1.ConnectRequest_Initialize_{Initialize: &userv1.ConnectRequest_Initialize{}}}
			if mode == "SendError" {
				stream.sendErr = fmt.Errorf("send failed")
				assert.Equal(t, codes.Internal, status.Code(s.Connect(stream)))
			} else {
				done := make(chan error, 1)
				go func() { done <- s.Connect(stream) }()
				select {
				case msg := <-stream.sent:
					require.NotNil(t, msg.GetState())
				case err := <-done:
					require.FailNow(t, "connection ended before sending its state", "%+v", err)
				case <-time.After(5 * time.Second):
					require.FailNow(t, "connection did not send its state")
				}
				switch mode {
				case "EOF":
					stream.requests <- &userv1.ConnectRequest{Type: &userv1.ConnectRequest_KeepAlive_{KeepAlive: &userv1.ConnectRequest_KeepAlive{}}}
					close(stream.requests)
				case "Canceled":
					cancel()
				case "Displaced":
					require.Eventually(t, func() bool {
						s.connServer.RLock()
						cs := s.connServer.connectedSessMap[usr.Session.Metadata.Uid]
						s.connServer.RUnlock()
						if cs == nil {
							return false
						}
						cs.cancel()
						return true
					}, 5*time.Second, time.Millisecond)
				}
				select {
				case err := <-done:
					assert.Nil(t, err)
				case <-time.After(5 * time.Second):
					require.FailNow(t, "connection did not exit")
				}
			}
			stored, err := s.octeliumC.CoreC().GetSession(t.Context(), &rmetav1.GetOptions{Uid: usr.Session.Metadata.Uid})
			require.Nil(t, err)
			assert.False(t, stored.Status.IsConnected)
			assert.Nil(t, stored.Status.Connection)
			s.connServer.RLock()
			assert.NotContains(t, s.connServer.connectedSessMap, usr.Session.Metadata.Uid)
			s.connServer.RUnlock()
		})
	}
}
