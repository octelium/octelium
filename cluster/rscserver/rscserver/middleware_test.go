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

package rscserver

import (
	"testing"

	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/cluster/common/redisutils"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"net"

	"context"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/octelium/octelium/apis/cluster/csecretmanv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestGetRequestInfo(t *testing.T) {
	type validEntry struct {
		arg      string
		expected *regexResult
	}

	valids := []validEntry{
		{
			arg: "/octelium.api.rsc.core.v1.ResourceService/GetService",
			expected: &regexResult{
				api:     "core",
				version: "v1",
				verb:    "Get",
				kind:    "Service",
			},
		},
		{
			arg: "/octelium.api.rsc.core.v1.ResourceService/UpdateService",
			expected: &regexResult{
				api:     "core",
				version: "v1",
				verb:    "Update",
				kind:    "Service",
			},
		},
		{
			arg: "/octelium.api.rsc.core.v1.ResourceService/DeleteService",
			expected: &regexResult{
				api:     "core",
				version: "v1",
				verb:    "Delete",
				kind:    "Service",
			},
		},
		{
			arg: "/octelium.api.rsc.core.v1.ResourceService/WatchClusterConfig",
			expected: &regexResult{
				api:     "core",
				version: "v1",
				verb:    "Watch",
				kind:    "ClusterConfig",
			},
		},
	}

	for _, valid := range valids {
		res, err := getRequestInfo(valid.arg)
		assert.Nil(t, err)
		assert.Equal(t, res, valid.expected)
	}

	invalids := []string{
		"",
		utilrand.GetRandomString(6),
		utilrand.GetRandomString(60),
		"/octelium.api.rsc.cluster2.v1.ResourceService/WatchClusterConfig",
		"/octelium.api.rsc.core.v1.ResourceService/InvokeService",
		"/octelium.api.rsc.core.v1.ResourceService/UpdateService/",
		"/octelium.internal.core.v1.ResourceService/UpdateService",
		"/octelium.api.rsc.v1.ResourceService/UpdateService",
	}

	for _, invalid := range invalids {
		_, err := getRequestInfo(invalid)
		assert.NotNil(t, err)
	}
}

const (
	eventTypeCreate = "create"
	eventTypeUpdate = "update"
	eventTypeDelete = "delete"
)

type fakeStream struct {
	ctx context.Context

	mu   sync.Mutex
	msgs []*rmetav1.WatchEvent
}

func newFakeStream(ctx context.Context) *fakeStream {
	return &fakeStream{
		ctx: ctx,
	}
}

func (s *fakeStream) SetHeader(metadata.MD) error {
	return nil
}

func (s *fakeStream) SendHeader(metadata.MD) error {
	return nil
}

func (s *fakeStream) SetTrailer(metadata.MD) {
}

func (s *fakeStream) Context() context.Context {
	return s.ctx
}

func (s *fakeStream) SendMsg(m any) error {
	ev, ok := m.(*rmetav1.WatchEvent)
	if !ok {
		return io.ErrUnexpectedEOF
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs = append(s.msgs, ev)

	return nil
}

func (s *fakeStream) RecvMsg(m any) error {
	return io.EOF
}

func (s *fakeStream) getMsgs() []*rmetav1.WatchEvent {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]*rmetav1.WatchEvent{}, s.msgs...)
}

func (s *fakeStream) find(typ, uid string, newObj func() proto.Message) *rmetav1.WatchEvent {
	for _, ev := range s.getMsgs() {
		if getEventType(ev) != typ {
			continue
		}
		if getEventItemUID(ev, newObj()) == uid {
			return ev
		}
	}

	return nil
}

func (s *fakeStream) waitFor(typ, uid string,
	newObj func() proto.Message, d time.Duration) *rmetav1.WatchEvent {

	deadline := time.Now().Add(d)

	for {
		if ev := s.find(typ, uid, newObj); ev != nil {
			return ev
		}

		if !time.Now().Before(deadline) {
			return nil
		}

		time.Sleep(50 * time.Millisecond)
	}
}

func (s *fakeStream) getKinds() map[string]bool {
	ret := make(map[string]bool)

	for _, ev := range s.getMsgs() {
		ret[ev.GetEvent().Kind] = true
	}

	return ret
}

func getEventType(ev *rmetav1.WatchEvent) string {
	switch {
	case ev.GetEvent().GetCreate() != nil:
		return eventTypeCreate
	case ev.GetEvent().GetUpdate() != nil:
		return eventTypeUpdate
	case ev.GetEvent().GetDelete() != nil:
		return eventTypeDelete
	default:
		return ""
	}
}

func getEventItemUID(ev *rmetav1.WatchEvent, obj proto.Message) string {
	var err error

	switch {
	case ev.GetEvent().GetCreate() != nil:
		err = ev.GetEvent().GetCreate().GetItem().UnmarshalTo(obj)
	case ev.GetEvent().GetUpdate() != nil:
		err = ev.GetEvent().GetUpdate().GetNewItem().UnmarshalTo(obj)
	case ev.GetEvent().GetDelete() != nil:
		err = ev.GetEvent().GetDelete().GetItem().UnmarshalTo(obj)
	default:
		return ""
	}

	if err != nil {
		return ""
	}

	rsc, ok := obj.(umetav1.ResourceObjectI)
	if !ok {
		return ""
	}

	return rsc.GetMetadata().Uid
}

func newUserMsg() proto.Message {
	return &corev1.User{}
}

func newGroupMsg() proto.Message {
	return &corev1.Group{}
}

func newServiceMsg() proto.Message {
	return &corev1.Service{}
}

func newPolicyMsg() proto.Message {
	return &corev1.Policy{}
}

func TestWatchInitialAndLive(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	api := "core"
	version := "v1"
	kind := ucorev1.KindUser

	assert.Nil(t, srv.eventHub.Start(ctx))
	defer srv.eventHub.Stop()

	var initialUIDs []string

	for range 5 {
		obj := newTestResource(kind)
		obj.GetMetadata().Name = utilrand.GetRandomStringLowercase(8)
		out, err := srv.doCreate(ctx, obj, api, version, kind)
		assert.Nil(t, err)
		initialUIDs = append(initialUIDs, out.GetMetadata().Uid)
	}

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	stream := newFakeStream(streamCtx)

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.doHandleStreamRequest(&rmetav1.WatchOptions{}, stream, api, version, kind)
	}()

	for _, uid := range initialUIDs {
		assert.NotNil(t, stream.waitFor(eventTypeCreate, uid, newUserMsg, 30*time.Second), uid)
	}

	liveObj := newTestResource(kind)
	liveObj.GetMetadata().Name = utilrand.GetRandomStringLowercase(8)
	liveOut, err := srv.doCreate(ctx, liveObj, api, version, kind)
	assert.Nil(t, err)

	liveUID := liveOut.GetMetadata().Uid

	assert.NotNil(t, stream.waitFor(eventTypeCreate, liveUID, newUserMsg, 30*time.Second))

	liveOut.GetMetadata().Labels = map[string]string{
		"key": "val",
	}
	updated, _, err := srv.doUpdate(ctx, liveOut, api, version, kind)
	assert.Nil(t, err)
	assert.Equal(t, liveUID, updated.GetMetadata().Uid)

	updateEv := stream.waitFor(eventTypeUpdate, liveUID, newUserMsg, 30*time.Second)
	assert.NotNil(t, updateEv)

	oldItem := &corev1.User{}
	assert.Nil(t, updateEv.GetEvent().GetUpdate().GetOldItem().UnmarshalTo(oldItem))
	assert.Equal(t, liveUID, oldItem.Metadata.Uid)

	_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{
		Uid: liveUID,
	}, api, version, kind)
	assert.Nil(t, err)

	assert.NotNil(t, stream.waitFor(eventTypeDelete, liveUID, newUserMsg, 30*time.Second))

	for _, ev := range stream.getMsgs() {
		assert.Equal(t, kind, ev.GetEvent().Kind)
		assert.Equal(t, vutils.GetApiVersion(api, version), ev.GetEvent().ApiVersion)
	}

	cancelStream()

	select {
	case err := <-errCh:
		assert.Nil(t, err)
	case <-time.After(10 * time.Second):
		assert.True(t, false)
	}
}

func TestWatchSkipInitial(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	api := "core"
	version := "v1"
	kind := ucorev1.KindGroup

	assert.Nil(t, srv.eventHub.Start(ctx))
	defer srv.eventHub.Stop()

	var preUIDs []string

	for range 3 {
		obj := newTestResource(kind)
		obj.GetMetadata().Name = utilrand.GetRandomStringLowercase(8)
		out, err := srv.doCreate(ctx, obj, api, version, kind)
		assert.Nil(t, err)
		preUIDs = append(preUIDs, out.GetMetadata().Uid)
	}

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	stream := newFakeStream(streamCtx)

	go func() {
		srv.doHandleStreamRequest(&rmetav1.WatchOptions{
			SkipInitial: true,
		}, stream, api, version, kind)
	}()

	time.Sleep(3 * time.Second)

	for _, uid := range preUIDs {
		assert.Nil(t, stream.find(eventTypeCreate, uid, newGroupMsg), uid)
	}

	obj := newTestResource(kind)
	obj.GetMetadata().Name = utilrand.GetRandomStringLowercase(8)
	out, err := srv.doCreate(ctx, obj, api, version, kind)
	assert.Nil(t, err)

	assert.NotNil(t, stream.waitFor(eventTypeCreate,
		out.GetMetadata().Uid, newGroupMsg, 30*time.Second))

	for _, uid := range preUIDs {
		assert.Nil(t, stream.find(eventTypeCreate, uid, newGroupMsg), uid)
	}
}

func TestWatchKindIsolation(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	api := "core"
	version := "v1"

	assert.Nil(t, srv.eventHub.Start(ctx))
	defer srv.eventHub.Stop()

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	usrStream := newFakeStream(streamCtx)
	svcStream := newFakeStream(streamCtx)

	go func() {
		srv.doHandleStreamRequest(&rmetav1.WatchOptions{
			SkipInitial: true,
		}, usrStream, api, version, ucorev1.KindUser)
	}()

	go func() {
		srv.doHandleStreamRequest(&rmetav1.WatchOptions{
			SkipInitial: true,
		}, svcStream, api, version, ucorev1.KindService)
	}()

	time.Sleep(3 * time.Second)

	svcObj := newTestResource(ucorev1.KindService)
	svcObj.GetMetadata().Name = utilrand.GetRandomStringLowercase(8)
	svcOut, err := srv.doCreate(ctx, svcObj, api, version, ucorev1.KindService)
	assert.Nil(t, err)

	svcUID := svcOut.GetMetadata().Uid

	assert.NotNil(t, svcStream.waitFor(eventTypeCreate, svcUID, newServiceMsg, 30*time.Second))

	usrObj := newTestResource(ucorev1.KindUser)
	usrObj.GetMetadata().Name = utilrand.GetRandomStringLowercase(8)
	usrOut, err := srv.doCreate(ctx, usrObj, api, version, ucorev1.KindUser)
	assert.Nil(t, err)

	usrUID := usrOut.GetMetadata().Uid

	assert.NotNil(t, usrStream.waitFor(eventTypeCreate, usrUID, newUserMsg, 30*time.Second))

	assert.Nil(t, usrStream.find(eventTypeCreate, svcUID, newServiceMsg))
	assert.Nil(t, svcStream.find(eventTypeCreate, usrUID, newUserMsg))

	usrKinds := usrStream.getKinds()
	assert.True(t, usrKinds[ucorev1.KindUser])
	assert.False(t, usrKinds[ucorev1.KindService])

	svcKinds := svcStream.getKinds()
	assert.True(t, svcKinds[ucorev1.KindService])
	assert.False(t, svcKinds[ucorev1.KindUser])
}

func TestWatchNoPreSubscriptionReplay(t *testing.T) {

	tst, err := initTest()
	assert.Nil(t, err)

	ctx := context.Background()

	srv, err := NewServer(ctx, nil)
	assert.Nil(t, err)

	t.Cleanup(func() {
		tst.Destroy()
	})

	api := "core"
	version := "v1"
	kind := ucorev1.KindPolicy

	assert.Nil(t, srv.eventHub.Start(ctx))
	defer srv.eventHub.Stop()

	var preUIDs []string

	for range 4 {
		obj := newTestResource(kind)
		obj.GetMetadata().Name = utilrand.GetRandomStringLowercase(8)
		out, err := srv.doCreate(ctx, obj, api, version, kind)
		assert.Nil(t, err)
		preUIDs = append(preUIDs, out.GetMetadata().Uid)
	}

	for _, uid := range preUIDs {
		_, err := srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: uid}, api, version, kind)
		assert.Nil(t, err)
	}

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	stream := newFakeStream(streamCtx)

	go func() {
		srv.doHandleStreamRequest(&rmetav1.WatchOptions{}, stream, api, version, kind)
	}()

	obj := newTestResource(kind)
	obj.GetMetadata().Name = utilrand.GetRandomStringLowercase(8)
	out, err := srv.doCreate(ctx, obj, api, version, kind)
	assert.Nil(t, err)

	assert.NotNil(t, stream.waitFor(eventTypeCreate,
		out.GetMetadata().Uid, newPolicyMsg, 30*time.Second))

	for _, uid := range preUIDs {
		assert.Nil(t, stream.find(eventTypeDelete, uid, newPolicyMsg), uid)
		assert.Nil(t, stream.find(eventTypeCreate, uid, newPolicyMsg), uid)
	}
}

func TestWatchSubscriberOverflowAborts(t *testing.T) {
	ctx := context.Background()

	redisC := redisutils.NewClient()

	h := newEventHub(redisC)
	assert.Nil(t, h.Start(ctx))
	defer h.Stop()

	api := "core"
	version := "v1"
	kind := newTestKind()
	streamKey := getRscStreamKey(api, version, kind)

	t.Cleanup(func() {
		redisC.Del(context.Background(), streamKey)
	})

	sub, err := h.subscribe(ctx, api, version, kind)
	assert.Nil(t, err)

	for i := range watchQueueSize + 100 {
		h.dispatch(streamKey, fmt.Sprintf("%d-1", i+1),
			newTestWatchEvent(api, version, kind, "flood"))
	}

	assert.True(t, waitForDone(sub, 5*time.Second))
	assert.False(t, h.hasSubscribers(streamKey))
}

func TestResourceGRPC(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx, cancelContext := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancelContext()
	gs := grpc.NewServer(grpc.ChainUnaryInterceptor(srv.handleUnaryRequest), grpc.ChainStreamInterceptor(srv.handleStreamRequest))
	rcorev1.RegisterResourceServiceServer(gs, &rcorev1.UnimplementedResourceServiceServer{})
	lis := bufconn.Listen(1024 * 1024)
	t.Cleanup(gs.Stop)
	t.Cleanup(func() { lis.Close() })
	go gs.Serve(lis)
	conn, err := grpc.NewClient("passthrough:///rscserver", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }))
	require.Nil(t, err)
	t.Cleanup(func() { conn.Close() })
	client := rcorev1.NewResourceServiceClient(conn)
	require.Nil(t, srv.eventHub.Start(ctx))

	_, err = client.GetUser(ctx, &rmetav1.GetOptions{})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = client.ListUser(ctx, &rmetav1.ListOptions{
		Filters: []*rmetav1.ListOptions_Filter{
			{
				Field: "spec.bad'; DROP TABLE octelium_resources",
				Value: structpb.NewStringValue("x"),
				Op:    rmetav1.ListOptions_Filter_OP_EQ,
			},
		},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	created, err := client.CreateUser(ctx, &corev1.User{Metadata: &metav1.Metadata{Name: "grpc-user"}})
	require.Nil(t, err)
	got, err := client.GetUser(ctx, &rmetav1.GetOptions{Uid: created.Metadata.Uid})
	require.Nil(t, err)
	assert.True(t, proto.Equal(created, got))
	list, err := client.ListUser(ctx, &rmetav1.ListOptions{Paginate: true, ItemsPerPage: 1})
	require.Nil(t, err)
	require.Len(t, list.Items, 1)
	assert.True(t, proto.Equal(created, list.Items[0]))
	assert.Equal(t, uint32(1), list.ListResponseMeta.TotalCount)

	watchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	watch, err := client.WatchUser(watchCtx, &rmetav1.WatchOptions{})
	require.Nil(t, err)
	recv := func() *rmetav1.WatchEvent {
		for {
			ev, err := watch.Recv()
			require.Nil(t, err)
			if getEventItemUID(ev, &corev1.User{}) == created.Metadata.Uid {
				return ev
			}
		}
	}
	ev := recv()
	assert.Equal(t, eventTypeCreate, getEventType(ev))
	assert.Equal(t, created.Metadata.Uid, getEventItemUID(ev, &corev1.User{}))

	_, err = client.CreateUser(ctx, &corev1.User{Metadata: &metav1.Metadata{Name: "grpc-unrelated-user"}})
	require.Nil(t, err)

	got.Metadata.DisplayName = "updated"
	updated, err := client.UpdateUser(ctx, got)
	require.Nil(t, err)
	ev = recv()
	require.NotNil(t, ev.GetEvent().GetUpdate())
	old := &corev1.User{}
	require.Nil(t, ev.GetEvent().GetUpdate().OldItem.UnmarshalTo(old))
	assert.True(t, proto.Equal(created, old))
	assert.Equal(t, updated.Metadata.Uid, getEventItemUID(ev, &corev1.User{}))

	deleted, err := client.DeleteUser(ctx, &rmetav1.DeleteOptions{Uid: created.Metadata.Uid})
	require.Nil(t, err)
	ev = recv()
	require.Equal(t, eventTypeDelete, getEventType(ev))
	actual := &corev1.User{}
	require.Nil(t, ev.GetEvent().GetDelete().Item.UnmarshalTo(actual))
	assert.NotNil(t, deleted)
	assert.Equal(t, updated.Metadata.Uid, actual.Metadata.Uid)
	assert.Equal(t, updated.Metadata.ResourceVersion, actual.Metadata.LastResourceVersion)
	assert.NotEqual(t, updated.Metadata.ResourceVersion, actual.Metadata.ResourceVersion)
	cancel()
	_, err = watch.Recv()
	assert.Equal(t, codes.Canceled, status.Code(err))

	_, err = client.GetUser(ctx, &rmetav1.GetOptions{Uid: created.Metadata.Uid})
	assert.Equal(t, codes.NotFound, status.Code(err))
	_, err = client.UpdateUser(ctx, updated)
	assert.Equal(t, codes.NotFound, status.Code(err))
}

type testWatchStream struct {
	*fakeStream
	send func(any) error
	recv func(any) error
}

func (s *testWatchStream) SendMsg(msg any) error {
	if s.send != nil {
		return s.send(msg)
	}
	return s.fakeStream.SendMsg(msg)
}

func (s *testWatchStream) RecvMsg(msg any) error {
	if s.recv != nil {
		return s.recv(msg)
	}
	return s.fakeStream.RecvMsg(msg)
}

func TestResourceInterceptorRouting(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	called := 0
	handler := func(context.Context, any) (any, error) { called++; return "response", io.ErrUnexpectedEOF }
	for _, method := range []string{"/other.Service/Method", "/octelium.api.rsc.core.v1.ResourceService/WatchUser"} {
		ret, err := srv.handleUnaryRequest(ctx, "request", &grpc.UnaryServerInfo{FullMethod: method}, handler)
		assert.Equal(t, "response", ret)
		assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	}
	assert.Equal(t, 2, called)

	streamHandler := func(any, grpc.ServerStream) error { called++; return io.ErrUnexpectedEOF }
	for _, method := range []string{"/other.Service/Watch", "/octelium.api.rsc.core.v1.ResourceService/GetUser"} {
		err := srv.handleStreamRequest(nil, newFakeStream(ctx), &grpc.StreamServerInfo{FullMethod: method}, streamHandler)
		assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	}
	assert.Equal(t, 4, called)
	method := &grpc.StreamServerInfo{FullMethod: "/octelium.api.rsc.core.v1.ResourceService/WatchUser"}
	err := srv.handleStreamRequest(nil, newFakeStream(ctx), method, streamHandler)
	assert.ErrorIs(t, err, io.EOF)
	assert.Equal(t, 4, called)

	stream := &testWatchStream{fakeStream: newFakeStream(ctx), recv: func(msg any) error {
		msg.(*rmetav1.WatchOptions).SkipInitial = true
		return nil
	}}
	err = srv.handleStreamRequest(nil, stream, method, streamHandler)
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestWatchInitialPaging(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	var uids []string
	for i := range watchInitialItemsPerPag + 3 {
		obj, err := srv.doCreate(ctx, &corev1.User{Metadata: &metav1.Metadata{Name: fmt.Sprintf("paging-%04d", i)}}, "core", "v1", ucorev1.KindUser)
		require.Nil(t, err)
		uids = append(uids, obj.GetMetadata().Uid)
	}
	sub, err := srv.eventHub.subscribe(ctx, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	defer srv.eventHub.unsubscribe(sub)
	stream := newFakeStream(ctx)
	require.Nil(t, srv.sendInitialState(ctx, sub, stream, &rmetav1.WatchOptions{}, "core", "v1", ucorev1.KindUser))
	var actual []string
	for _, ev := range stream.getMsgs() {
		actual = append(actual, getEventItemUID(ev, &corev1.User{}))
	}
	assert.Equal(t, uids, actual)
}

func getInitialStateTypes(stream *fakeStream) []string {
	var ret []string
	for _, ev := range stream.getMsgs() {
		if ev.InitialState != nil {
			ret = append(ret, ev.InitialState.Type.String())
			continue
		}
		ret = append(ret, getEventType(ev))
	}
	return ret
}

func TestWatchInitialStateMarkers(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	srv.opts.NewResourceObject = func(string, string, string) (umetav1.ResourceObjectI, error) {
		return &corev1.User{}, nil
	}
	require.Nil(t, srv.eventHub.Start(ctx))
	const api, version = ucorev1.API, ucorev1.Version
	kind, emptyKind := newTestKind(), newTestKind()
	t.Cleanup(func() {
		srv.redisC.Del(context.Background(), getRscStreamKey(api, version, kind))
	})

	watch := func(req *rmetav1.WatchOptions, kind string) *fakeStream {
		streamCtx, cancel := context.WithCancel(ctx)
		t.Cleanup(cancel)
		stream := newFakeStream(streamCtx)
		go srv.doHandleStreamRequest(req, stream, api, version, kind)
		return stream
	}
	assertTypes := func(stream *fakeStream, expected ...string) {
		t.Helper()
		assert.Eventually(t, func() bool {
			return len(getInitialStateTypes(stream)) >= len(expected)
		}, 30*time.Second, 20*time.Millisecond)
		time.Sleep(200 * time.Millisecond)
		assert.Equal(t, expected, getInitialStateTypes(stream))
	}
	markers := &rmetav1.WatchOptions{InitialStateMarkers: true}

	assertTypes(watch(markers, emptyKind), "TYPE_START")

	for i := range 2 {
		_, err := srv.doCreate(ctx, newTestUser(fmt.Sprintf("markers-%d", i)), api, version, kind)
		require.Nil(t, err)
	}

	assertTypes(watch(markers, emptyKind), "TYPE_START", "TYPE_END")
	assertTypes(watch(&rmetav1.WatchOptions{}, kind), eventTypeCreate, eventTypeCreate)

	stream := watch(markers, kind)
	assertTypes(stream, "TYPE_START", eventTypeCreate, eventTypeCreate, "TYPE_END")
	for _, ev := range stream.getMsgs() {
		assert.Empty(t, ev.Id)
		assert.Equal(t, ev.InitialState == nil, ev.Event != nil)
		assert.Empty(t, ev.GetInitialState().GetSkippedUIDs())
	}

	skipped := watch(&rmetav1.WatchOptions{InitialStateMarkers: true, SkipInitial: true}, kind)
	last := watch(&rmetav1.WatchOptions{InitialStateMarkers: true, AfterID: watchAfterIDLast}, kind)
	assert.Eventually(t, func() bool {
		return len(last.getMsgs()) == 1
	}, 30*time.Second, 20*time.Millisecond)
	assert.Nil(t, last.getMsgs()[0].InitialState)
	assertTypes(skipped)
	after := watch(&rmetav1.WatchOptions{InitialStateMarkers: true, AfterID: last.getMsgs()[0].Id}, kind)

	_, err := srv.doCreate(ctx, newTestUser("markers-live"), api, version, kind)
	require.Nil(t, err)
	assertTypes(stream, "TYPE_START", eventTypeCreate, eventTypeCreate, "TYPE_END", eventTypeCreate)
	assertTypes(skipped, eventTypeCreate)
	assertTypes(after, eventTypeCreate)
	assert.NotEmpty(t, stream.getMsgs()[4].Id)
}

func TestWatchInitialStateSkipped(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version = ucorev1.API, ucorev1.Version

	snapshot := func(kind string, isMarked bool) ([]string, []string) {
		t.Helper()
		sub, err := srv.eventHub.subscribe(ctx, api, version, kind)
		require.Nil(t, err)
		defer srv.eventHub.unsubscribe(sub)
		stream := newFakeStream(ctx)
		require.Nil(t, srv.sendInitialState(ctx, sub, stream,
			&rmetav1.WatchOptions{InitialStateMarkers: isMarked}, api, version, kind))
		var skippedUIDs []string
		for _, ev := range stream.getMsgs() {
			skippedUIDs = append(skippedUIDs, ev.GetInitialState().GetSkippedUIDs()...)
		}
		return getInitialStateTypes(stream), skippedUIDs
	}

	var isHidden atomic.Bool
	var uids []string
	for i := range watchInitialItemsPerPag + 2 {
		obj, err := srv.doCreate(ctx, newTestUser(fmt.Sprintf("skipped-%04d", i)), api, version, ucorev1.KindUser)
		require.Nil(t, err)
		uids = append(uids, obj.GetMetadata().Uid)
	}
	hidden := []string{uids[0], uids[watchInitialItemsPerPag], uids[watchInitialItemsPerPag+1]}
	srv.opts.PostList = func(_ context.Context, itmList *ObjectList, _, _, _ string) error {
		if isHidden.Load() {
			itmList.Items = slices.DeleteFunc(itmList.Items, func(itm umetav1.ResourceObjectI) bool {
				return slices.Contains(hidden, itm.GetMetadata().Uid)
			})
		}
		return nil
	}

	types, skippedUIDs := snapshot(ucorev1.KindUser, true)
	assert.Len(t, types, watchInitialItemsPerPag+4)
	assert.Empty(t, skippedUIDs)

	isHidden.Store(true)
	types, skippedUIDs = snapshot(ucorev1.KindUser, true)
	assert.Equal(t, hidden, skippedUIDs)
	assert.Len(t, types, watchInitialItemsPerPag+3)
	assert.Equal(t, []string{"TYPE_SKIP", "TYPE_SKIP", "TYPE_END"}, types[watchInitialItemsPerPag:])
	types, skippedUIDs = snapshot(ucorev1.KindUser, false)
	assert.Empty(t, skippedUIDs)
	assert.Len(t, types, watchInitialItemsPerPag-1)

	backend := newTstSecretMan(t)
	srv.hasSecretManager = true
	srv.secretmanC = &testSecretManClient{
		get: backend.GetSecret, set: backend.SetSecret, delete: backend.DeleteSecret,
		list: func(ctx context.Context, req *csecretmanv1.ListSecretRequest) (*csecretmanv1.ListSecretResponse, error) {
			req.SecretRefs = req.SecretRefs[1:]
			return backend.ListSecret(ctx, req)
		},
	}
	var secretUIDs []string
	for i := range 2 {
		secret, err := srv.doCreate(ctx, newTstSecret(fmt.Sprintf("skipped-%d", i)), api, version, ucorev1.KindSecret)
		require.Nil(t, err)
		secretUIDs = append(secretUIDs, secret.GetMetadata().Uid)
	}
	types, skippedUIDs = snapshot(ucorev1.KindSecret, true)
	assert.Equal(t, []string{"TYPE_START", eventTypeCreate, "TYPE_SKIP", "TYPE_END"}, types)
	assert.Equal(t, secretUIDs[:1], skippedUIDs)
}

func TestWatchInitialStateMarkerErrors(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser
	req := &rmetav1.WatchOptions{InitialStateMarkers: true}
	_, err := srv.doCreate(ctx, newTestUser("marker-errors"), api, version, kind)
	require.Nil(t, err)

	for _, typ := range []rmetav1.WatchEvent_InitialState_Type{
		rmetav1.WatchEvent_InitialState_TYPE_START,
		rmetav1.WatchEvent_InitialState_TYPE_SKIP,
		rmetav1.WatchEvent_InitialState_TYPE_END,
	} {
		sub, err := srv.eventHub.subscribe(ctx, api, version, kind)
		require.Nil(t, err)
		srv.opts.PostList = func(_ context.Context, itmList *ObjectList, _, _, _ string) error {
			itmList.Items = nil
			return nil
		}
		stream := &testWatchStream{fakeStream: newFakeStream(ctx), send: func(msg any) error {
			if msg.(*rmetav1.WatchEvent).GetInitialState().GetType() == typ {
				return io.ErrUnexpectedEOF
			}
			return nil
		}}
		assert.ErrorIs(t, srv.sendInitialState(ctx, sub, stream, req, api, version, kind), io.ErrUnexpectedEOF, typ)
		srv.eventHub.unsubscribe(sub)
	}

	hasResources, err := srv.hasResources(ctx)
	assert.Nil(t, err)
	assert.True(t, hasResources)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = srv.hasResources(canceled)
	assert.NotNil(t, err)

	_, err = srv.db.ExecContext(ctx, "TRUNCATE octelium_resources")
	require.Nil(t, err)
	hasResources, err = srv.hasResources(ctx)
	assert.Nil(t, err)
	assert.False(t, hasResources)

	_, err = srv.db.ExecContext(ctx, "ALTER TABLE octelium_resources RENAME TO octelium_resources_renamed")
	require.Nil(t, err)
	_, err = srv.hasResources(ctx)
	assert.Equal(t, codes.Internal, status.Code(err), "%+v", err)
}

func TestWatchInitialErrors(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	_, err := srv.doCreate(ctx, &corev1.User{Metadata: &metav1.Metadata{Name: "watch-errors"}}, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	sub, err := srv.eventHub.subscribe(ctx, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	defer srv.eventHub.unsubscribe(sub)
	stream := &testWatchStream{fakeStream: newFakeStream(ctx), send: func(any) error { return io.ErrUnexpectedEOF }}
	assert.ErrorIs(t, srv.sendInitialState(ctx, sub, stream, &rmetav1.WatchOptions{}, "core", "v1", ucorev1.KindUser), io.ErrUnexpectedEOF)
	assert.ErrorIs(t, srv.doHandleStreamRequest(&rmetav1.WatchOptions{}, stream, "core", "v1", ucorev1.KindUser), io.ErrUnexpectedEOF)

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	assert.Nil(t, srv.sendInitialState(canceled, sub, newFakeStream(canceled), &rmetav1.WatchOptions{}, "core", "v1", ucorev1.KindUser))
	sub.cancel()
	assert.ErrorIs(t, srv.sendInitialState(ctx, sub, newFakeStream(ctx), &rmetav1.WatchOptions{}, "core", "v1", ucorev1.KindUser), errWatchSubscriberClosed)

	sub, err = srv.eventHub.subscribe(ctx, "core", "v1", ucorev1.KindUser)
	require.Nil(t, err)
	defer srv.eventHub.unsubscribe(sub)
	srv.opts.PostList = func(context.Context, *ObjectList, string, string, string) error { return io.ErrUnexpectedEOF }
	assert.ErrorIs(t, srv.sendInitialState(ctx, sub, newFakeStream(ctx), &rmetav1.WatchOptions{}, "core", "v1", ucorev1.KindUser), io.ErrUnexpectedEOF)
}

func waitForMsgs(stream *fakeStream, count int, d time.Duration) []*rmetav1.WatchEvent {
	deadline := time.Now().Add(d)
	for {
		msgs := stream.getMsgs()
		if len(msgs) >= count || !time.Now().Before(deadline) {
			return msgs
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestWatchAfterID(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	require.Nil(t, srv.eventHub.Start(ctx))
	api, version, kind := "core", "v1", newTestKind()
	streamKey := getRscStreamKey(api, version, kind)
	t.Cleanup(func() {
		srv.redisC.Del(context.Background(), streamKey)
	})

	var expected []string
	for i := range watchAfterIDPageSize*2 + 10 {
		name := fmt.Sprintf("pre-%04d", i)
		require.Nil(t, srv.publishMessage(ctx, api, version, kind, newTestWatchEvent(api, version, kind, name)))
		if i > 4 {
			expected = append(expected, name)
		}
	}

	entries, err := srv.redisC.XRange(ctx, streamKey, "-", "+").Result()
	require.Nil(t, err)
	require.Len(t, entries, watchAfterIDPageSize*2+10)

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream := newFakeStream(streamCtx)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.doHandleStreamRequest(&rmetav1.WatchOptions{AfterID: entries[4].ID}, stream, api, version, kind)
	}()

	for i := range 50 {
		name := fmt.Sprintf("live-%04d", i)
		require.Nil(t, srv.publishMessage(ctx, api, version, kind, newTestWatchEvent(api, version, kind, name)))
		expected = append(expected, name)
	}

	msgs := waitForMsgs(stream, len(expected), 30*time.Second)
	require.Len(t, msgs, len(expected))

	var actual []string
	lastID := entries[4].ID
	for i, ev := range msgs {
		actual = append(actual, getEventName(ev))
		assert.True(t, isValidStreamID(ev.Id), ev.Id)
		assert.Equal(t, 1, compareStreamIDs(ev.Id, lastID))
		if i+5 < len(entries) {
			assert.Equal(t, entries[i+5].ID, ev.Id)
		}
		lastID = ev.Id
	}
	assert.Equal(t, expected, actual)

	time.Sleep(500 * time.Millisecond)
	assert.Len(t, stream.getMsgs(), len(expected))

	cancel()
	select {
	case err := <-errCh:
		assert.Nil(t, err)
	case <-time.After(10 * time.Second):
		assert.True(t, false)
	}
}

func TestWatchAfterIDLastEntry(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	require.Nil(t, srv.eventHub.Start(ctx))
	api, version, kind := "core", "v1", newTestKind()
	streamKey := getRscStreamKey(api, version, kind)
	t.Cleanup(func() {
		srv.redisC.Del(context.Background(), streamKey)
	})

	for i := range 3 {
		require.Nil(t, srv.publishMessage(ctx, api, version, kind, newTestWatchEvent(api, version, kind, fmt.Sprintf("pre-%d", i))))
	}
	lastID, err := srv.eventHub.getLastID(ctx, streamKey)
	require.Nil(t, err)

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream := newFakeStream(streamCtx)
	go srv.doHandleStreamRequest(&rmetav1.WatchOptions{AfterID: lastID}, stream, api, version, kind)

	time.Sleep(time.Second)
	assert.Empty(t, stream.getMsgs())

	require.Nil(t, srv.publishMessage(ctx, api, version, kind, newTestWatchEvent(api, version, kind, "live")))
	msgs := waitForMsgs(stream, 1, 30*time.Second)
	require.Len(t, msgs, 1)
	assert.Equal(t, "live", getEventName(msgs[0]))
	assert.Equal(t, 1, compareStreamIDs(msgs[0].Id, lastID))
}

func TestWatchAfterIDErrors(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	require.Nil(t, srv.eventHub.Start(ctx))
	api, version, kind := "core", "v1", newTestKind()
	streamKey := getRscStreamKey(api, version, kind)
	t.Cleanup(func() {
		srv.redisC.Del(context.Background(), streamKey)
	})

	doWatch := func(afterID string) error {
		streamCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return srv.doHandleStreamRequest(&rmetav1.WatchOptions{AfterID: afterID}, newFakeStream(streamCtx), api, version, kind)
	}

	for _, afterID := range []string{"abc", "123", "-", "1-", "-1", "1-a", "1.5-1"} {
		assert.Equal(t, codes.InvalidArgument, status.Code(doWatch(afterID)), afterID)
	}

	assert.Equal(t, codes.OutOfRange, status.Code(doWatch("1-1")))

	for i := range 6 {
		require.Nil(t, srv.publishMessage(ctx, api, version, kind, newTestWatchEvent(api, version, kind, fmt.Sprintf("pre-%d", i))))
	}
	entries, err := srv.redisC.XRange(ctx, streamKey, "-", "+").Result()
	require.Nil(t, err)
	require.Len(t, entries, 6)

	ms, _, err := parseStreamID(entries[5].ID)
	require.Nil(t, err)
	assert.Equal(t, codes.OutOfRange, status.Code(doWatch("1-1")))
	assert.Equal(t, codes.OutOfRange, status.Code(doWatch(fmt.Sprintf("%d-0", ms+1000))))
	assert.Nil(t, doWatch(entries[0].ID))

	require.Nil(t, srv.redisC.XTrimMinID(ctx, streamKey, entries[3].ID).Err())
	assert.Equal(t, codes.OutOfRange, status.Code(doWatch(entries[0].ID)))
	assert.Equal(t, codes.OutOfRange, status.Code(doWatch(entries[2].ID)))
	assert.Nil(t, doWatch(entries[3].ID))

	require.Nil(t, srv.redisC.Del(ctx, streamKey).Err())
	require.Nil(t, srv.publishMessage(ctx, api, version, kind, newTestWatchEvent(api, version, kind, "reset")))
	assert.Equal(t, codes.OutOfRange, status.Code(doWatch(entries[3].ID)))
}

func TestWatchSkipSecretData(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	require.Nil(t, srv.eventHub.Start(ctx))
	api, version, kind := "core", "v1", ucorev1.KindSecret
	newSecretMsg := func() proto.Message {
		return &corev1.Secret{}
	}
	createSecret := func(name string) umetav1.ResourceObjectI {
		ret, err := srv.doCreate(ctx, &corev1.Secret{
			Metadata: &metav1.Metadata{Name: name},
			Spec:     &corev1.Secret_Spec{},
			Status:   &corev1.Secret_Status{},
			Data:     &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: "private"}},
		}, api, version, kind)
		require.Nil(t, err)
		return ret
	}

	createSecret(utilrand.GetRandomStringLowercase(8))
	anchorID, err := srv.eventHub.getLastID(ctx, getRscStreamKey(api, version, kind))
	require.Nil(t, err)

	deleted := createSecret(utilrand.GetRandomStringLowercase(8))
	_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: deleted.GetMetadata().Uid}, api, version, kind)
	require.Nil(t, err)
	kept := createSecret(utilrand.GetRandomStringLowercase(8))

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	{
		stream := newFakeStream(streamCtx)
		go srv.doHandleStreamRequest(&rmetav1.WatchOptions{AfterID: anchorID, SkipSecretData: true}, stream, api, version, kind)

		for _, ev := range []*rmetav1.WatchEvent{
			stream.waitFor(eventTypeCreate, deleted.GetMetadata().Uid, newSecretMsg, 30*time.Second),
			stream.waitFor(eventTypeDelete, deleted.GetMetadata().Uid, newSecretMsg, 30*time.Second),
			stream.waitFor(eventTypeCreate, kept.GetMetadata().Uid, newSecretMsg, 30*time.Second),
		} {
			require.NotNil(t, ev)
			assert.True(t, isValidStreamID(ev.Id))
			item := &corev1.Secret{}
			if ev.GetEvent().GetCreate() != nil {
				require.Nil(t, ev.GetEvent().GetCreate().GetItem().UnmarshalTo(item))
			} else {
				require.Nil(t, ev.GetEvent().GetDelete().GetItem().UnmarshalTo(item))
			}
			assert.Nil(t, item.Data)
		}
	}

	{
		stream := newFakeStream(streamCtx)
		go srv.doHandleStreamRequest(&rmetav1.WatchOptions{AfterID: anchorID}, stream, api, version, kind)

		ev := stream.waitFor(eventTypeCreate, kept.GetMetadata().Uid, newSecretMsg, 30*time.Second)
		require.NotNil(t, ev)
		item := &corev1.Secret{}
		require.Nil(t, ev.GetEvent().GetCreate().GetItem().UnmarshalTo(item))
		assert.Equal(t, "private", item.Data.GetValue())
		assert.NotNil(t, stream.find(eventTypeDelete, deleted.GetMetadata().Uid, newSecretMsg))
		assert.Nil(t, stream.find(eventTypeCreate, deleted.GetMetadata().Uid, newSecretMsg))
	}

	live := createSecret(utilrand.GetRandomStringLowercase(8))
	{
		stream := newFakeStream(streamCtx)
		go srv.doHandleStreamRequest(&rmetav1.WatchOptions{SkipInitial: true, SkipSecretData: true}, stream, api, version, kind)
		time.Sleep(time.Second)
		updated := pbutils.Clone(live).(*corev1.Secret)
		updated.Metadata.Labels = map[string]string{"key": "val"}
		_, _, err := srv.doUpdate(ctx, updated, api, version, kind)
		require.Nil(t, err)
		ev := stream.waitFor(eventTypeUpdate, live.GetMetadata().Uid, newSecretMsg, 30*time.Second)
		require.NotNil(t, ev)
		assert.True(t, isValidStreamID(ev.Id))
		item := &corev1.Secret{}
		require.Nil(t, ev.GetEvent().GetUpdate().GetNewItem().UnmarshalTo(item))
		assert.Nil(t, item.Data)
		assert.Equal(t, "val", item.Metadata.Labels["key"])
	}
}

func TestIsValidStreamID(t *testing.T) {
	for _, arg := range []string{"0-0", "1-1", "1700000000000-7", "18446744073709551615-18446744073709551615"} {
		assert.True(t, isValidStreamID(arg), arg)
	}
	for _, arg := range []string{"", "1", "1-", "-1", "a-1", "1-a", "1-1-1", "18446744073709551616-1", " 1-1"} {
		assert.False(t, isValidStreamID(arg), arg)
	}
}

func TestWatchAfterIDLast(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	require.Nil(t, srv.eventHub.Start(ctx))
	api, version, kind := "core", "v1", newTestKind()
	streamKey := getRscStreamKey(api, version, kind)
	t.Cleanup(func() {
		srv.redisC.Del(context.Background(), streamKey)
	})

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	{
		stream := newFakeStream(streamCtx)
		go srv.doHandleStreamRequest(&rmetav1.WatchOptions{AfterID: "$"}, stream, api, version, kind)
		time.Sleep(time.Second)
		assert.Empty(t, stream.getMsgs())
		require.Nil(t, srv.publishMessage(ctx, api, version, kind, newTestWatchEvent(api, version, kind, "first")))
		msgs := waitForMsgs(stream, 1, 30*time.Second)
		require.Len(t, msgs, 1)
		assert.Equal(t, "first", getEventName(msgs[0]))
	}

	for i := range 3 {
		require.Nil(t, srv.publishMessage(ctx, api, version, kind, newTestWatchEvent(api, version, kind, fmt.Sprintf("pre-%d", i))))
	}
	lastID, err := srv.eventHub.getLastID(ctx, streamKey)
	require.Nil(t, err)

	stream := newFakeStream(streamCtx)
	go srv.doHandleStreamRequest(&rmetav1.WatchOptions{AfterID: "$", SkipInitial: true}, stream, api, version, kind)

	msgs := waitForMsgs(stream, 1, 30*time.Second)
	require.Len(t, msgs, 1)
	assert.Equal(t, lastID, msgs[0].Id)
	assert.Nil(t, msgs[0].Event)

	require.Nil(t, srv.publishMessage(ctx, api, version, kind, newTestWatchEvent(api, version, kind, "live")))
	msgs = waitForMsgs(stream, 2, 30*time.Second)
	require.Len(t, msgs, 2)
	assert.Equal(t, "live", getEventName(msgs[1]))
	assert.Equal(t, 1, compareStreamIDs(msgs[1].Id, lastID))

	resumed := newFakeStream(streamCtx)
	go srv.doHandleStreamRequest(&rmetav1.WatchOptions{AfterID: msgs[0].Id}, resumed, api, version, kind)
	resumedMsgs := waitForMsgs(resumed, 1, 30*time.Second)
	require.Len(t, resumedMsgs, 1)
	assert.Equal(t, msgs[1].Id, resumedMsgs[0].Id)
}
