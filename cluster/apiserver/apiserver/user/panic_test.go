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
	"sync"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/userv1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type tstPanicC struct {
	octeliumc.ClientInterface
	rcorev1.ResourceServiceClient

	mu     sync.Mutex
	method string
	count  int
}

func (c *tstPanicC) setMethod(method string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.method = method
	c.count = 0
}

func (c *tstPanicC) getCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

func (c *tstPanicC) check(method string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.method != method {
		return
	}

	c.count++
	var gw *corev1.Gateway
	gw.Status.Id = method
}

func (c *tstPanicC) CoreC() rcorev1.ResourceServiceClient {
	return c
}

func (c *tstPanicC) CoreV1Utils() octeliumc.CoreV1Utils {
	return &tstPanicCoreV1Utils{c: c}
}

type tstPanicCoreV1Utils struct {
	c *tstPanicC
}

func (u *tstPanicCoreV1Utils) GetClusterConfig(ctx context.Context) (*corev1.ClusterConfig, error) {
	u.c.check("GetClusterConfig")
	return u.c.ClientInterface.CoreV1Utils().GetClusterConfig(ctx)
}

func (c *tstPanicC) GetSession(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Session, error) {
	c.check("GetSession")
	return c.ResourceServiceClient.GetSession(ctx, in, opts...)
}

func (c *tstPanicC) UpdateSession(ctx context.Context,
	in *corev1.Session, opts ...grpc.CallOption) (*corev1.Session, error) {
	c.check("UpdateSession")
	return c.ResourceServiceClient.UpdateSession(ctx, in, opts...)
}

func (c *tstPanicC) GetService(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Service, error) {
	c.check("GetService")
	return c.ResourceServiceClient.GetService(ctx, in, opts...)
}

func (c *tstPanicC) ListService(ctx context.Context,
	in *rmetav1.ListOptions, opts ...grpc.CallOption) (*corev1.ServiceList, error) {
	c.check("ListService")
	return c.ResourceServiceClient.ListService(ctx, in, opts...)
}

func (c *tstPanicC) ListGateway(ctx context.Context,
	in *rmetav1.ListOptions, opts ...grpc.CallOption) (*corev1.GatewayList, error) {
	c.check("ListGateway")
	return c.ResourceServiceClient.ListGateway(ctx, in, opts...)
}

func (c *tstPanicC) GetSecret(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Secret, error) {
	c.check("GetSecret")
	return c.ResourceServiceClient.GetSecret(ctx, in, opts...)
}

func (c *tstPanicC) GetConfig(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Config, error) {
	c.check("GetConfig")
	return c.ResourceServiceClient.GetConfig(ctx, in, opts...)
}

func (c *tstPanicC) UpdateConfig(ctx context.Context,
	in *corev1.Config, opts ...grpc.CallOption) (*corev1.Config, error) {
	c.check("UpdateConfig")
	return c.ResourceServiceClient.UpdateConfig(ctx, in, opts...)
}

type tstPanicStream struct {
	*tstConnectStream
	recvFn func()
	sendFn func(msg *userv1.ConnectResponse)
}

func (s *tstPanicStream) Recv() (*userv1.ConnectRequest, error) {
	if s.recvFn != nil {
		s.recvFn()
	}
	return s.tstConnectStream.Recv()
}

func (s *tstPanicStream) Send(msg *userv1.ConnectResponse) error {
	if s.sendFn != nil {
		s.sendFn(msg)
	}
	return s.tstConnectStream.Send(msg)
}

type tstPanic struct {
	tst    *tests.T
	s      *Server
	adminS *admin.Server
	c      *tstPanicC
}

func newTstPanic(t *testing.T) *tstPanic {
	t.Helper()
	tst, err := tests.Initialize(nil)
	require.Nil(t, err)
	t.Cleanup(func() { tst.Destroy() })

	c := &tstPanicC{
		ClientInterface:       tst.C.OcteliumC,
		ResourceServiceClient: tst.C.OcteliumC.CoreC(),
	}
	_, adminS := newFakeServers(tst.C)

	return &tstPanic{
		tst:    tst,
		s:      NewServer(c),
		adminS: adminS,
		c:      c,
	}
}

func (c *tstPanic) newUser(t *testing.T) *tstuser.User {
	t.Helper()
	usr, err := tstuser.NewUserWithType(c.tst.C.OcteliumC, c.adminS, c.s, nil,
		corev1.User_Spec_HUMAN, corev1.Session_Status_CLIENT)
	require.Nil(t, err, "%+v", err)
	return usr
}

func (c *tstPanic) newStream(ctx context.Context) *tstPanicStream {
	ret := &tstPanicStream{
		tstConnectStream: &tstConnectStream{
			fakeConnectStream: newFakeConnectStream(),
			requests:          make(chan *userv1.ConnectRequest, 2),
		},
	}
	ret.ctx = ctx
	ret.requests <- &userv1.ConnectRequest{
		Type: &userv1.ConnectRequest_Initialize_{
			Initialize: &userv1.ConnectRequest_Initialize{
				ServiceOptions: &userv1.ConnectRequest_Initialize_ServiceOptions{
					ServeAll: true,
				},
			},
		},
	}
	return ret
}

func (c *tstPanic) connect(stream userv1.MainService_ConnectServer) (err error) {
	defer vutils.RecoverErr(&err)
	return c.s.Connect(stream)
}

func (c *tstPanic) requireDisconnected(t *testing.T, usr *tstuser.User) {
	t.Helper()
	usr.Resync()
	assert.False(t, usr.Session.Status.IsConnected)
	assert.Nil(t, usr.Session.Status.Connection)
	assert.Equal(t, 0, len(c.s.setupLimiter.slots))

	c.s.connServer.RLock()
	defer c.s.connServer.RUnlock()
	assert.NotContains(t, c.s.connServer.connectedSessMap, usr.Session.Metadata.Uid)
}

func requireTstBroadcast(t *testing.T, s *Server, conn *testReliabilityConnectStream) {
	t.Helper()
	require.Nil(t, s.connServer.BroadcastMessage(&userv1.ConnectResponse{
		Event: &userv1.ConnectResponse_DeleteGateway_{
			DeleteGateway: &userv1.ConnectResponse_DeleteGateway{Id: "gw"},
		},
	}))
	select {
	case msg := <-conn.stream.sent:
		assert.Equal(t, "gw", msg.GetDeleteGateway().GetId())
	case err := <-conn.done:
		require.FailNow(t, "the connection ended", "%+v", err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the connection did not receive the message")
	}
}

func TestConnectSetupPanic(t *testing.T) {
	c := newTstPanic(t)
	other := startTestReliabilityConnect(t, c.s, c.newUser(t).Ctx())
	usr := c.newUser(t)

	for _, tc := range []struct {
		method   string
		isLeaked bool
	}{
		{method: "GetSession"},
		{method: "GetClusterConfig"},
		{method: "GetConfig"},
		{method: "UpdateConfig"},
		{method: "ListService"},
		{method: "GetService"},
		{method: "ListGateway"},
		{method: "UpdateSession", isLeaked: true},
	} {
		t.Run(tc.method, func(t *testing.T) {
			before := getTestReliabilityActiveIndexes(t, c.tst)

			c.c.setMethod(tc.method)
			for range 3 {
				err := c.connect(c.newStream(usr.Ctx()))
				assert.NotNil(t, err)
				assert.NotEqual(t, codes.InvalidArgument, status.Code(err))
			}
			assert.Equal(t, 3, c.c.getCount())
			c.c.setMethod("")

			c.requireDisconnected(t, usr)

			after := getTestReliabilityActiveIndexes(t, c.tst)
			if tc.isLeaked {
				assert.Equal(t, len(before)+3, len(after))
			} else {
				assert.ElementsMatch(t, before, after)
			}

			requireTstBroadcast(t, c.s, other)

			conn := startTestReliabilityConnect(t, c.s, usr.Ctx())
			assert.Equal(t, len(after)+1, len(getTestReliabilityActiveIndexes(t, c.tst)))
			conn.stop(t)
			assert.ElementsMatch(t, after, getTestReliabilityActiveIndexes(t, c.tst))
		})
	}

	other.stop(t)
}

func TestConnectSetupPanicSSHCA(t *testing.T) {
	c := newTstPanic(t)
	usr := c.newUser(t)

	c.c.setMethod("GetSecret")
	conn := startTestReliabilityConnect(t, c.s, usr.Ctx())
	assert.Equal(t, 1, c.c.getCount())
	assert.Equal(t, 0, len(conn.state.GetState().ServiceConfigs))
	conn.stop(t)

	c.c.setMethod("")
	conn = startTestReliabilityConnect(t, c.s, usr.Ctx())
	assert.Equal(t, 1, len(conn.state.GetState().ServiceConfigs))
	conn.stop(t)
}

func TestConnectStreamPanic(t *testing.T) {
	c := newTstPanic(t)
	other := startTestReliabilityConnect(t, c.s, c.newUser(t).Ctx())

	doPanic := func() {
		var gw *corev1.Gateway
		gw.Status.Id = "id"
	}

	for _, tc := range []struct {
		name        string
		set         func(stream *tstPanicStream)
		isConnected bool
		isErr       bool
	}{
		{
			name: "initialize",
			set: func(stream *tstPanicStream) {
				stream.recvFn = doPanic
			},
			isErr: true,
		},
		{
			name: "state",
			set: func(stream *tstPanicStream) {
				stream.sendFn = func(msg *userv1.ConnectResponse) {
					doPanic()
				}
			},
			isErr: true,
		},
		{
			name: "recv",
			set: func(stream *tstPanicStream) {
				count := 0
				stream.recvFn = func() {
					count++
					if count == 3 {
						doPanic()
					}
				}
			},
			isConnected: true,
		},
		{
			name: "send",
			set: func(stream *tstPanicStream) {
				stream.sendFn = func(msg *userv1.ConnectResponse) {
					if msg.GetState() == nil {
						doPanic()
					}
				}
			},
			isConnected: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			usr := c.newUser(t)
			before := getTestReliabilityActiveIndexes(t, c.tst)

			ctx, cancel := context.WithCancel(usr.Ctx())
			defer cancel()
			stream := c.newStream(ctx)
			tc.set(stream)

			doneCh := make(chan error, 1)
			go func() { doneCh <- c.connect(stream) }()

			if tc.isConnected {
				select {
				case msg := <-stream.sent:
					require.NotNil(t, msg.GetState())
				case <-time.After(10 * time.Second):
					require.FailNow(t, "the connection did not send its state")
				}

				require.Eventually(t, func() bool {
					c.s.connServer.RLock()
					defer c.s.connServer.RUnlock()
					return c.s.connServer.connectedSessMap[usr.Session.Metadata.Uid] != nil
				}, 5*time.Second, time.Millisecond)

				requireTstBroadcast(t, c.s, other)
				stream.requests <- &userv1.ConnectRequest{
					Type: &userv1.ConnectRequest_KeepAlive_{
						KeepAlive: &userv1.ConnectRequest_KeepAlive{},
					},
				}
			}

			select {
			case err := <-doneCh:
				assert.Equal(t, tc.isErr, err != nil, "%+v", err)
			case <-time.After(10 * time.Second):
				require.FailNow(t, "the connection did not exit")
			}

			c.requireDisconnected(t, usr)
			assert.ElementsMatch(t, before, getTestReliabilityActiveIndexes(t, c.tst))
			requireTstBroadcast(t, c.s, other)

			conn := startTestReliabilityConnect(t, c.s, usr.Ctx())
			conn.stop(t)
		})
	}

	other.stop(t)
}

func TestConnServerSendPanic(t *testing.T) {
	s := NewServer(nil)
	bad := tstConnectedSession(t, "bad", 16)
	bad.stream = &tstSendStream{send: func(msg *userv1.ConnectResponse) error {
		panic("failed")
	}}

	sentCh := make(chan *userv1.ConnectResponse, 16)
	good := tstConnectedSession(t, "good", 16)
	good.stream = &tstSendStream{send: func(msg *userv1.ConnectResponse) error {
		sentCh <- msg
		return nil
	}}

	s.connServer.connectedSessMap["bad"] = bad
	s.connServer.connectedSessMap["good"] = good

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		bad.runSendLoop()
	}()
	go good.runSendLoop()

	for range 3 {
		require.Nil(t, s.connServer.BroadcastMessage(&userv1.ConnectResponse{}))
		select {
		case <-sentCh:
		case <-time.After(5 * time.Second):
			require.FailNow(t, "the message was not sent")
		}
	}

	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the send loop did not exit")
	}
	assert.ErrorIs(t, bad.ctx.Err(), context.Canceled)
	assert.Nil(t, good.ctx.Err())
}
