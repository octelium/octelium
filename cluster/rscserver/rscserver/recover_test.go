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
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/redisutils"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/pkg/errors"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

func setTstLogs(t *testing.T) *observer.ObservedLogs {
	t.Helper()

	core, logs := observer.New(zap.ErrorLevel)
	t.Cleanup(zap.ReplaceGlobals(zap.New(core)))

	return logs
}

func requireTstPanicErr(t *testing.T, err error) {
	t.Helper()

	require.Equal(t, codes.Internal, status.Code(err), "%+v", err)
	require.Equal(t, "Internal error", status.Convert(err).Message())
}

func newTstResourceClient(t *testing.T, srv *Server) rcorev1.ResourceServiceClient {
	t.Helper()

	gs := grpc.NewServer(grpc.ChainUnaryInterceptor(srv.handleUnaryRequest),
		grpc.ChainStreamInterceptor(srv.handleStreamRequest))
	rcorev1.RegisterResourceServiceServer(gs, &rcorev1.UnimplementedResourceServiceServer{})

	lis := bufconn.Listen(1024 * 1024)
	t.Cleanup(gs.Stop)
	go gs.Serve(lis)

	conn, err := grpc.NewClient("passthrough:///rscserver",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return lis.Dial()
		}))
	require.Nil(t, err)
	t.Cleanup(func() {
		conn.Close()
	})

	return rcorev1.NewResourceServiceClient(conn)
}

type tstWatchStream interface {
	Recv() (*rmetav1.WatchEvent, error)
}

type tstWatch struct {
	evCh  chan *rmetav1.WatchEvent
	errCh chan error
}

func newTstWatch(t *testing.T, stream tstWatchStream, err error) *tstWatch {
	t.Helper()
	require.Nil(t, err)

	ret := &tstWatch{
		evCh:  make(chan *rmetav1.WatchEvent, 100),
		errCh: make(chan error, 1),
	}

	go func() {
		for {
			ev, err := stream.Recv()
			if err != nil {
				ret.errCh <- err
				return
			}
			ret.evCh <- ev
		}
	}()

	for {
		ev := ret.recv(t)
		if ev.GetInitialState().GetType() == rmetav1.WatchEvent_InitialState_TYPE_END {
			return ret
		}
	}
}

func (w *tstWatch) recv(t *testing.T) *rmetav1.WatchEvent {
	t.Helper()

	select {
	case ev := <-w.evCh:
		return ev
	case err := <-w.errCh:
		require.FailNow(t, "The Watch ended", "%+v", err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "No Watch event")
	}

	return nil
}

func (w *tstWatch) requireCreated(t *testing.T, uid string, obj proto.Message) {
	t.Helper()

	for {
		ev := w.recv(t)
		if getEventType(ev) == eventTypeCreate && getEventItemUID(ev, obj) == uid {
			return
		}
	}
}

func (w *tstWatch) requireClosed(t *testing.T) {
	t.Helper()

	select {
	case err := <-w.errCh:
		require.Equal(t, codes.Aborted, status.Code(err), "%+v", err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "The Watch is still open")
	}
}

func TestOnPanic(t *testing.T) {
	calls := 0
	run := func(arg any) (err error) {
		defer vutils.RecoverErr(&err)
		defer onPanic(func() {
			calls++
		})

		if arg != nil {
			panic(arg)
		}

		return nil
	}

	assert.Nil(t, run(nil))
	assert.Equal(t, 0, calls)

	assert.Contains(t, run("failed").Error(), "failed")
	assert.Equal(t, 1, calls)

	assert.Contains(t, run(errors.New("an error")).Error(), "an error")
	assert.Equal(t, 2, calls)
}

func TestRequestPanic(t *testing.T) {
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser

	type hooks struct {
		postGet, postList, preCreate, postCreate, preUpdate, postUpdate, preDelete, postDelete bool
	}

	for _, tc := range []struct {
		name        string
		hooks       hooks
		op          string
		isCommitted bool
		isWatch     bool
	}{
		{
			name:  "get",
			hooks: hooks{postGet: true},
			op:    "get",
		},
		{
			name:  "list",
			hooks: hooks{postList: true},
			op:    "list",
		},
		{
			name:    "watch",
			hooks:   hooks{postList: true},
			op:      "watch",
			isWatch: true,
		},
		{
			name:  "create-before-commit",
			hooks: hooks{preCreate: true},
			op:    "create",
		},
		{
			name:        "create-after-commit",
			hooks:       hooks{postCreate: true},
			op:          "create",
			isCommitted: true,
		},
		{
			name:  "update-before-commit",
			hooks: hooks{preUpdate: true},
			op:    "update",
		},
		{
			name:        "update-after-commit",
			hooks:       hooks{postUpdate: true},
			op:          "update",
			isCommitted: true,
		},
		{
			name:  "delete-before-commit",
			hooks: hooks{preDelete: true},
			op:    "delete",
		},
		{
			name:        "delete-after-commit",
			hooks:       hooks{postDelete: true},
			op:          "delete",
			isCommitted: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var isPanicking atomic.Bool
			doPanic := func(isEnabled bool) error {
				if isEnabled && isPanicking.Load() {
					var usr *corev1.User
					usr.Metadata = nil
				}
				return nil
			}

			r := metricstest.New(t)
			srv := newTestServer(t, &Opts{
				PostGet: func(context.Context, umetav1.ResourceObjectI, string, string, string) error {
					return doPanic(tc.hooks.postGet)
				},
				PostList: func(context.Context, *ObjectList, string, string, string) error {
					return doPanic(tc.hooks.postList)
				},
				PreCreate: func(context.Context, umetav1.ResourceObjectI, string, string, string) error {
					return doPanic(tc.hooks.preCreate)
				},
				PostCreate: func(context.Context, umetav1.ResourceObjectI, string, string, string) error {
					return doPanic(tc.hooks.postCreate)
				},
				PreUpdate: func(context.Context, umetav1.ResourceObjectI, umetav1.ResourceObjectI, string, string, string) error {
					return doPanic(tc.hooks.preUpdate)
				},
				PostUpdate: func(context.Context, umetav1.ResourceObjectI, umetav1.ResourceObjectI, string, string, string) error {
					return doPanic(tc.hooks.postUpdate)
				},
				PreDelete: func(context.Context, umetav1.ResourceObjectI, string, string, string) error {
					return doPanic(tc.hooks.preDelete)
				},
				PostDelete: func(context.Context, umetav1.ResourceObjectI, string, string, string) error {
					return doPanic(tc.hooks.postDelete)
				},
			})
			logs := setTstLogs(t)
			ctx := t.Context()
			require.Nil(t, srv.eventHub.Start(ctx))
			client := newTstResourceClient(t, srv)
			watchOpts := &rmetav1.WatchOptions{InitialStateMarkers: true}

			usr, err := client.CreateUser(ctx, newTestUser("usr"))
			require.Nil(t, err)
			_, err = client.CreateGroup(ctx, &corev1.Group{
				Metadata: &metav1.Metadata{Name: "grp"},
			})
			require.Nil(t, err)

			usrStream, err := client.WatchUser(ctx, watchOpts)
			usrWatch := newTstWatch(t, usrStream, err)
			grpStream, err := client.WatchGroup(ctx, watchOpts)
			grpWatch := newTstWatch(t, grpStream, err)

			isPanicking.Store(true)
			switch tc.op {
			case "get":
				_, err = client.GetUser(ctx, &rmetav1.GetOptions{Uid: usr.Metadata.Uid})
			case "list":
				_, err = client.ListUser(ctx, &rmetav1.ListOptions{})
			case "watch":
				var stream tstWatchStream
				stream, err = client.WatchUser(ctx, watchOpts)
				for err == nil {
					_, err = stream.Recv()
				}
			case "create":
				_, err = client.CreateUser(ctx, newTestUser("usr-new"))
			case "update":
				req := pbutils.Clone(usr).(*corev1.User)
				req.Metadata.DisplayName = "changed"
				_, err = client.UpdateUser(ctx, req)
			case "delete":
				_, err = client.DeleteUser(ctx, &rmetav1.DeleteOptions{Uid: usr.Metadata.Uid})
			}
			requireTstPanicErr(t, err)
			isPanicking.Store(false)

			entries := logs.FilterMessage("Recovered from a panic in a gRPC handler").All()
			require.Len(t, entries, 1)
			fields := entries[0].ContextMap()
			assert.Contains(t, strings.ToLower(fields["method"].(string)), "/"+tc.op+"user")
			assert.Contains(t, fmt.Sprint(fields["panic"]), "nil pointer dereference")
			assert.Contains(t, fields["stack"], "TestRequestPanic")

			assert.Equal(t, 1.0, r.GetValue(metrics.PanicRecoveries.Definition))

			if !tc.isWatch {
				assert.Equal(t, 1.0, r.GetValue(metrics.ResourceOperations.Definition,
					metrics.AttrResourceAPIVersion.String(ucorev1.APIVersion),
					metrics.AttrResourceKind.String(kind),
					metrics.AttrOperation.String(strings.ToUpper(tc.op)),
					metrics.AttrOutcome.String(metrics.OutcomeFailure)))
			}

			assert.Equal(t, map[bool]float64{
				true:  1,
				false: 0,
			}[tc.isCommitted], r.GetValue(metrics.ResourceEventSubscriberClosures.Definition,
				metrics.AttrReason.String(metrics.ResourceEventSubscriberClosureReasonOther)))

			_, isCached, err := srv.doGetCache(ctx,
				&rmetav1.GetOptions{Uid: usr.Metadata.Uid}, api, version, kind)
			require.Nil(t, err)
			assert.Equal(t, !tc.isCommitted || tc.op == "create", isCached)

			lst, err := client.ListUser(ctx, &rmetav1.ListOptions{})
			require.Nil(t, err)
			hasChanged := len(lst.Items) != 1 || lst.Items[0].Metadata.DisplayName == "changed"
			assert.Equal(t, tc.isCommitted, hasChanged)

			if tc.isCommitted {
				usrWatch.requireClosed(t)
			} else {
				created, err := client.CreateUser(ctx, newTestUser("usr-live"))
				require.Nil(t, err)
				usrWatch.requireCreated(t, created.Metadata.Uid, newUserMsg())
			}

			created, err := client.CreateGroup(ctx, &corev1.Group{
				Metadata: &metav1.Metadata{Name: "grp-live"},
			})
			require.Nil(t, err)
			grpWatch.requireCreated(t, created.Metadata.Uid, newGroupMsg())

			assert.Eventually(t, func() bool {
				srv.eventHub.mu.RLock()
				defer srv.eventHub.mu.RUnlock()
				return len(srv.eventHub.subs[getRscStreamKey(api, version, kind)]) == map[bool]int{
					true:  0,
					false: 1,
				}[tc.isCommitted]
			}, 10*time.Second, 10*time.Millisecond)
			requireNoDBSlots(t, srv.dbLimiter)
		})
	}
}

func TestInterceptorHandlerPanic(t *testing.T) {
	srv := newTestServer(t, nil)
	logs := setTstLogs(t)
	ctx := t.Context()

	methods := []string{
		"/other.Service/Method",
		"/octelium.api.rsc.core.v1.ResourceService/WatchUser",
		"/octelium.api.rsc.core.v1.ResourceService/GetUser",
	}

	for _, method := range methods[:2] {
		resp, err := srv.handleUnaryRequest(ctx, "request", &grpc.UnaryServerInfo{FullMethod: method},
			func(context.Context, any) (any, error) {
				panic(status.Error(codes.NotFound, "private"))
			})
		assert.Nil(t, resp)
		requireTstPanicErr(t, err)
	}

	resp, err := srv.handleUnaryRequest(ctx, "invalid", &grpc.UnaryServerInfo{FullMethod: methods[2]}, nil)
	assert.Nil(t, resp)
	requireTstPanicErr(t, err)

	for _, method := range []string{methods[0], methods[2]} {
		requireTstPanicErr(t, srv.handleStreamRequest(nil, newFakeStream(ctx),
			&grpc.StreamServerInfo{FullMethod: method}, func(any, grpc.ServerStream) error {
				panic("private")
			}))
	}

	requireTstPanicErr(t, srv.handleStreamRequest(nil, &testWatchStream{
		fakeStream: newFakeStream(ctx),
		recv: func(any) error {
			panic("private")
		},
	}, &grpc.StreamServerInfo{FullMethod: methods[1]}, nil))

	assert.Equal(t, 6, logs.FilterMessage("Recovered from a panic in a gRPC handler").Len())
}

func TestDBWritePanic(t *testing.T) {
	const api, version = ucorev1.API, ucorev1.Version

	for _, tc := range []struct {
		name             string
		tag              string
		hasSecretManager bool
	}{
		{
			name: "create",
			tag:  "INSERT 0 1",
		},
		{
			name: "update",
			tag:  "UPDATE 1",
		},
		{
			name: "delete",
			tag:  "DELETE 1",
		},
		{
			name:             "update-tx",
			tag:              "UPDATE 1",
			hasSecretManager: true,
		},
		{
			name:             "update-tx-commit",
			tag:              "COMMIT",
			hasSecretManager: true,
		},
		{
			name:             "update-tx-lock",
			tag:              "SELECT 1",
			hasSecretManager: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxy := newTstDBProxy(t)
			var srv *Server
			if tc.hasSecretManager {
				srv, _, _ = newTstVersionedSecretManServer(t)
			} else {
				srv = newTestServer(t, nil)
			}
			logs := setTstLogs(t)
			ctx := t.Context()
			require.Nil(t, srv.eventHub.Start(ctx))

			kind := ucorev1.KindUser
			newObj := func(name string) umetav1.ResourceObjectI {
				return newTestUser(name)
			}
			if tc.hasSecretManager {
				kind = ucorev1.KindSecret
				newObj = func(name string) umetav1.ResourceObjectI {
					return newTstSecret(name)
				}
			}

			var objs []umetav1.ResourceObjectI
			for i := range 4 {
				obj, err := srv.doCreate(ctx, newObj(fmt.Sprintf("obj-%d", i)), api, version, kind)
				require.Nil(t, err)
				objs = append(objs, obj)
			}

			sub, err := srv.eventHub.subscribe(ctx, api, version, kind)
			require.Nil(t, err)

			srv.db.SetMaxIdleConns(1)

			call := func(verb string, req any) (any, error) {
				ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()

				return srv.handleUnaryRequest(ctx, req, &grpc.UnaryServerInfo{
					FullMethod: fmt.Sprintf("/octelium.api.rsc.core.v1.ResourceService/%s%s", verb, kind),
				}, nil)
			}

			if tc.tag == "SELECT 1" {
				old := objs[0]
				proxy.setCorruptResponse(tc.tag)
				require.Panics(t, func() {
					srv.lockResourceVersion(ctx, old, old.GetMetadata().ResourceVersion, api, version, kind)
				})
				requireNoDBSlots(t, srv.dbLimiter)
				return
			}

			proxy.setCorruptResponse(tc.tag)
			switch tc.tag {
			case "INSERT 0 1":
				_, err = call("Create", newObj("obj-new"))
			case "DELETE 1":
				_, err = call("Delete", &rmetav1.DeleteOptions{Uid: objs[0].GetMetadata().Uid})
			default:
				req := pbutils.Clone(objs[0]).(umetav1.ResourceObjectI)
				req.GetMetadata().DisplayName = "changed"
				_, err = call("Update", req)
			}
			requireTstPanicErr(t, err)
			require.Equal(t, 1, logs.FilterMessage("Recovered from a panic in a gRPC handler").Len())
			assert.Contains(t, fmt.Sprint(logs.All()[0].ContextMap()["panic"]), "invalid message format")

			assert.True(t, waitForDone(sub, 5*time.Second))
			requireNoDBSlots(t, srv.dbLimiter)

			for i := range 8 {
				uid := objs[1+i%3].GetMetadata().Uid
				got, err := call("Get", &rmetav1.GetOptions{Uid: uid})
				require.Nil(t, err, "%+v", err)
				assert.Equal(t, uid, got.(umetav1.ResourceObjectI).GetMetadata().Uid)

				_, err = call("Create", newObj(fmt.Sprintf("obj-after-%d", i)))
				require.Nil(t, err, "%+v", err)
			}
		})
	}
}

func TestDBReadPanic(t *testing.T) {
	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser

	usr, err := srv.doCreate(ctx, newTestUser("usr"), api, version, kind)
	require.Nil(t, err)
	opts := &rmetav1.GetOptions{Uid: usr.GetMetadata().Uid}

	for name, fn := range map[string]func(){
		"get": func() {
			srv.doGet(ctx, opts, api, version, kind)
		},
		"exists": func() {
			srv.doExistsByUID(ctx, opts.Uid)
		},
		"list": func() {
			srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
		},
		"list-after-id": func() {
			srv.doListAfterID(ctx, api, version, kind, 0, 500)
		},
		"has-resources": func() {
			srv.hasResources(ctx)
		},
	} {
		t.Run(name, func(t *testing.T) {
			proxy.setCorruptResponse("SELECT 1")
			require.Panics(t, fn)
			requireNoDBSlots(t, srv.dbLimiter)

			got, err := srv.doGet(ctx, opts, api, version, kind)
			require.Nil(t, err)
			assert.True(t, pbutils.IsEqual(usr, got))
		})
	}
}

type tstPanicHook struct {
	fn func(cmd redis.Cmder) bool
}

func (h *tstPanicHook) DialHook(next redis.DialHook) redis.DialHook {
	return next
}

func (h *tstPanicHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if h.fn(cmd) {
			panic("redis")
		}
		return err
	}
}

func (h *tstPanicHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func TestEventHubReaderPanic(t *testing.T) {
	for _, cmdName := range []string{"xread", "client"} {
		t.Run(cmdName, func(t *testing.T) {
			setTstLogs(t)
			ctx := t.Context()

			redisC := redisutils.NewClient()
			t.Cleanup(func() {
				redisC.Close()
			})

			kinds := []string{newTestKind(), newTestKind()}
			t.Cleanup(func() {
				for _, kind := range kinds {
					redisC.Del(context.Background(), getRscStreamKey("core", "v1", kind))
				}
			})

			var isPanicking atomic.Bool
			var panics atomic.Int64
			redisC.AddHook(&tstPanicHook{
				fn: func(cmd redis.Cmder) bool {
					if cmd.Name() != cmdName || !isPanicking.Load() {
						return false
					}
					panics.Add(1)
					return true
				},
			})

			h := newEventHub(redisC)
			require.Nil(t, h.Start(ctx))
			t.Cleanup(h.Stop)
			srv := &Server{redisC: redisC}

			isPanicking.Store(true)
			for range 5 {
				for _, kind := range kinds {
					sub, err := h.subscribe(ctx, "core", "v1", kind)
					require.Nil(t, err)
					require.Nil(t, srv.publishMessage(ctx, "core", "v1", kind,
						newTestWatchEvent("core", "v1", kind, "panic")))
					require.True(t, waitForDone(sub, 10*time.Second))
				}
			}
			require.GreaterOrEqual(t, panics.Load(), int64(5))
			isPanicking.Store(false)

			assert.Eventually(t, func() bool {
				stats := redisC.PoolStats()
				return stats.TotalConns == stats.IdleConns
			}, 10*time.Second, 10*time.Millisecond)

			for _, kind := range kinds {
				sub, err := h.subscribe(ctx, "core", "v1", kind)
				require.Nil(t, err)
				require.Nil(t, srv.publishMessage(ctx, "core", "v1", kind,
					newTestWatchEvent("core", "v1", kind, "live")))
				assert.Equal(t, "live", getEventName(waitForEvent(sub, 15*time.Second)))
				assert.False(t, waitForDone(sub, 100*time.Millisecond))
			}
		})
	}
}

func TestEventHubMessagePanic(t *testing.T) {
	logs := setTstLogs(t)
	ctx := t.Context()

	redisC := redisutils.NewClient()
	t.Cleanup(func() {
		redisC.Close()
	})

	h := newEventHub(redisC)
	require.Nil(t, h.Start(ctx))
	t.Cleanup(h.Stop)

	kinds := []string{newTestKind(), newTestKind()}
	t.Cleanup(func() {
		for _, kind := range kinds {
			redisC.Del(context.Background(), getRscStreamKey("core", "v1", kind))
		}
	})

	var subs []*eventSubscriber
	for _, kind := range kinds {
		sub, err := h.subscribe(ctx, "core", "v1", kind)
		require.Nil(t, err)
		subs = append(subs, sub)
	}

	streamKey := getRscStreamKey("core", "v1", kinds[0])
	h.mu.Lock()
	h.subs[streamKey][&eventSubscriber{
		streamKey: streamKey,
		barrierID: streamIDZero,
		cancel:    func() {},
	}] = struct{}{}
	h.mu.Unlock()

	srv := &Server{redisC: redisC}
	require.Nil(t, srv.publishMessage(ctx, "core", "v1", kinds[0],
		newTestWatchEvent("core", "v1", kinds[0], "panic")))

	require.True(t, waitForDone(subs[0], 15*time.Second))
	assert.False(t, h.hasSubscribers(streamKey))
	assert.Equal(t, 1, logs.FilterMessage("Recovered from a panic").Len())

	require.Nil(t, srv.publishMessage(ctx, "core", "v1", kinds[1],
		newTestWatchEvent("core", "v1", kinds[1], "live")))
	assert.Equal(t, "live", getEventName(waitForEvent(subs[1], 15*time.Second)))
	assert.False(t, waitForDone(subs[1], 100*time.Millisecond))

	sub, err := h.subscribe(ctx, "core", "v1", kinds[0])
	require.Nil(t, err)
	require.Nil(t, srv.publishMessage(ctx, "core", "v1", kinds[0],
		newTestWatchEvent("core", "v1", kinds[0], "live")))
	assert.Equal(t, "live", getEventName(waitForEvent(sub, 15*time.Second)))
}

func TestEventHubCheckGapsPanic(t *testing.T) {
	setTstLogs(t)
	ctx := t.Context()

	redisC := redisutils.NewClient()
	t.Cleanup(func() {
		redisC.Close()
	})

	h := newEventHub(redisC)
	srv := &Server{redisC: redisC}

	var subs []*eventSubscriber
	var streamKeys []string
	for range 5 {
		kind := newTestKind()
		streamKey := getRscStreamKey("core", "v1", kind)
		streamKeys = append(streamKeys, streamKey)
		t.Cleanup(func() {
			redisC.Del(context.Background(), streamKey)
		})

		require.Nil(t, srv.publishMessage(ctx, "core", "v1", kind,
			newTestWatchEvent("core", "v1", kind, "first")))
		sub, err := h.subscribe(ctx, "core", "v1", kind)
		require.Nil(t, err)
		subs = append(subs, sub)
		require.Nil(t, redisC.Del(ctx, streamKey).Err())
	}

	var isPanicking atomic.Bool
	isPanicking.Store(true)
	redisC.AddHook(&tstPanicHook{
		fn: func(cmd redis.Cmder) bool {
			return isPanicking.Load() && slices.Contains(cmd.Args(), any(streamKeys[0]))
		},
	})

	require.NotPanics(t, func() {
		h.checkGaps(ctx)
	})
	assert.False(t, waitForDone(subs[0], 100*time.Millisecond))
	for _, sub := range subs[1:] {
		assert.True(t, waitForDone(sub, time.Second))
	}

	isPanicking.Store(false)
	h.checkGaps(ctx)
	assert.True(t, waitForDone(subs[0], time.Second))
}

func TestRunSecretManagerErr(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()

	_, err := srv.CreateResource(ctx, &corev1.ClusterConfig{
		Metadata: &metav1.Metadata{Name: "default"},
		Spec:     &corev1.ClusterConfig_Spec{},
		Status: &corev1.ClusterConfig_Status{
			SecretManager: &corev1.ClusterConfig_Status_SecretManager{
				Address: "invalid\x7f",
			},
		},
	}, ucorev1.API, ucorev1.Version, ucorev1.KindClusterConfig)
	require.Nil(t, err)

	err = srv.Run(ctx)
	require.NotNil(t, err)
	assert.Contains(t, err.Error(), "secret manager")
	assert.Nil(t, srv.grpcSrv)
}
