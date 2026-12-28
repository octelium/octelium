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
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lib/pq"
	"github.com/lib/pq/pqerror"
	"github.com/octelium/octelium/apis/cluster/csecretmanv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/apis/rsc/rpubsubv1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/metrics/metricstest"
	"github.com/octelium/octelium/cluster/common/redisutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func TestResourceOperationMetrics(t *testing.T) {
	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	client := newTstResourceClient(t, srv)
	ctx := t.Context()

	getUser := func(usr *corev1.User) *corev1.User {
		ret := pbutils.Clone(usr).(*corev1.User)
		ret.Metadata.DisplayName = utilrand.GetRandomStringCanonical(8)
		return ret
	}

	usr, err := client.CreateUser(ctx, newTestUser("usr"))
	require.Nil(t, err)
	stale := getUser(usr)
	usr, err = client.UpdateUser(ctx, getUser(usr))
	require.Nil(t, err)

	for _, tc := range []struct {
		name      string
		operation string
		outcome   string
		code      codes.Code
		fn        func(ctx context.Context) error
	}{
		{
			name:      "get",
			operation: "GET",
			outcome:   metrics.OutcomeSuccess,
			fn: func(ctx context.Context) error {
				_, err := client.GetUser(ctx, &rmetav1.GetOptions{Uid: usr.Metadata.Uid})
				return err
			},
		},
		{
			name:      "get-not-found",
			operation: "GET",
			outcome:   metrics.OutcomeRejected,
			code:      codes.NotFound,
			fn: func(ctx context.Context) error {
				_, err := client.GetUser(ctx, &rmetav1.GetOptions{Name: "none"})
				return err
			},
		},
		{
			name:      "get-invalid",
			operation: "GET",
			outcome:   metrics.OutcomeRejected,
			code:      codes.InvalidArgument,
			fn: func(ctx context.Context) error {
				_, err := client.GetUser(ctx, &rmetav1.GetOptions{})
				return err
			},
		},
		{
			name:      "list",
			operation: "LIST",
			outcome:   metrics.OutcomeSuccess,
			fn: func(ctx context.Context) error {
				_, err := client.ListUser(ctx, &rmetav1.ListOptions{})
				return err
			},
		},
		{
			name:      "create",
			operation: "CREATE",
			outcome:   metrics.OutcomeSuccess,
			fn: func(ctx context.Context) error {
				_, err := client.CreateUser(ctx, newTestUser("usr-new"))
				return err
			},
		},
		{
			name:      "create-exists",
			operation: "CREATE",
			outcome:   metrics.OutcomeRejected,
			code:      codes.AlreadyExists,
			fn: func(ctx context.Context) error {
				_, err := client.CreateUser(ctx, newTestUser("usr"))
				return err
			},
		},
		{
			name:      "update-changed",
			operation: "UPDATE",
			outcome:   metrics.OutcomeRejected,
			code:      codes.OutOfRange,
			fn: func(ctx context.Context) error {
				_, err := client.UpdateUser(ctx, stale)
				return err
			},
		},
		{
			name:      "update",
			operation: "UPDATE",
			outcome:   metrics.OutcomeSuccess,
			fn: func(ctx context.Context) error {
				_, err := client.UpdateUser(ctx, getUser(usr))
				return err
			},
		},
		{
			name:      "delete",
			operation: "DELETE",
			outcome:   metrics.OutcomeSuccess,
			fn: func(ctx context.Context) error {
				_, err := client.DeleteUser(ctx, &rmetav1.DeleteOptions{Uid: usr.Metadata.Uid})
				return err
			},
		},
		{
			name:      "unavailable",
			operation: "LIST",
			outcome:   metrics.OutcomeFailure,
			code:      codes.Unavailable,
			fn: func(ctx context.Context) error {
				proxy.stop()
				defer proxy.start(t)
				_, err := client.ListUser(ctx, &rmetav1.ListOptions{})
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)

			require.Equal(t, tc.code, status.Code(tc.fn(ctx)))

			points := r.ListPoints(metrics.ResourceOperations.Definition)
			require.Len(t, points, 1)
			assert.Equal(t, 1.0, points[0].Value)
			assert.Equal(t, attribute.NewSet(
				metrics.AttrResourceAPIVersion.String("core/v1"),
				metrics.AttrResourceKind.String("User"),
				metrics.AttrOperation.String(tc.operation),
				metrics.AttrOutcome.String(tc.outcome),
			), points[0].Attributes)

			points = r.ListPoints(metrics.ResourceOperationDuration.Definition)
			require.Len(t, points, 1)
			assert.Equal(t, uint64(1), points[0].Count)
			assert.Equal(t, attribute.NewSet(metrics.AttrOperation.String(tc.operation)), points[0].Attributes)
		})
	}
}

func TestGetOperationOutcome(t *testing.T) {
	ctx := t.Context()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	expiredCtx, cancel := context.WithTimeout(ctx, -time.Second)
	defer cancel()

	for _, tc := range []struct {
		ctx  context.Context
		err  error
		want string
	}{
		{ctx, nil, metrics.OutcomeSuccess},
		{canceledCtx, nil, metrics.OutcomeSuccess},
		{ctx, status.Error(codes.InvalidArgument, ""), metrics.OutcomeRejected},
		{ctx, status.Error(codes.NotFound, ""), metrics.OutcomeRejected},
		{ctx, status.Error(codes.AlreadyExists, ""), metrics.OutcomeRejected},
		{ctx, status.Error(codes.OutOfRange, ""), metrics.OutcomeRejected},
		{ctx, status.Error(codes.Unavailable, ""), metrics.OutcomeFailure},
		{ctx, status.Error(codes.Internal, ""), metrics.OutcomeFailure},
		{ctx, errors.New("unknown"), metrics.OutcomeFailure},
		{expiredCtx, status.Error(codes.DeadlineExceeded, ""), metrics.OutcomeFailure},
		{canceledCtx, status.Error(codes.Canceled, ""), metrics.OutcomeCancelled},
		{canceledCtx, status.Error(codes.Internal, ""), metrics.OutcomeCancelled},
	} {
		assert.Equal(t, tc.want, getOperationOutcome(tc.ctx, tc.err), "%+v", tc.err)
	}
}

func TestStorageConnectionWaitMetrics(t *testing.T) {
	for _, op := range tstDBOps {
		t.Run(string(op), func(t *testing.T) {
			r := metricstest.New(t)
			operationAttr := metrics.AttrOperation.String(string(op))

			synctest.Test(t, func(t *testing.T) {
				l := newDBLimiter(4)

				var releases []func()
				for range cap(l.slots[op][0]) {
					release, err := l.acquire(t.Context(), op)
					require.Nil(t, err)
					releases = append(releases, release)
				}

				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				_, err := l.acquire(ctx, op)
				require.Equal(t, codes.DeadlineExceeded, status.Code(err))

				time.AfterFunc(3*time.Second, releases[0])
				release, err := l.acquire(t.Context(), op)
				require.Nil(t, err)
				releases[0] = release

				if op != dbOpWatch {
					_, err = l.acquire(t.Context(), op)
					require.Equal(t, codes.Unavailable, status.Code(err))
				}

				for _, release := range releases {
					release()
				}
			})

			def := metrics.StorageConnectionWaitDuration.Definition
			if op == dbOpWatch {
				assert.Equal(t, 5.0, r.GetValue(def, operationAttr))
				assert.Empty(t, r.ListPoints(metrics.StorageConnectionTimeouts.Definition))
				return
			}

			assert.Equal(t, 5+dbConnWaitTimeout.Seconds(), r.GetValue(def, operationAttr))
			assert.Equal(t, 1.0, r.GetValue(metrics.StorageConnectionTimeouts.Definition, operationAttr))
		})
	}
}

func TestObserveMetrics(t *testing.T) {
	r := metricstest.New(t)
	srv := newTestServer(t, nil)
	ctx := t.Context()
	srv.observeMetrics()

	assert.Equal(t, 0.0, r.GetValue(metrics.StorageConnectionActive.Definition))
	assert.Equal(t, 32.0, r.GetValue(metrics.StorageConnectionLimit.Definition))
	assert.Len(t, r.ListPoints(metrics.ResourceEventSubscriberActive.Definition), 1)
	assert.Equal(t, 0.0, r.GetValue(metrics.ResourceEventSubscriberActive.Definition))

	conn, err := srv.db.Conn(ctx)
	require.Nil(t, err)
	assert.Equal(t, 1.0, r.GetValue(metrics.StorageConnectionActive.Definition))
	require.Nil(t, conn.Close())
	assert.Equal(t, 0.0, r.GetValue(metrics.StorageConnectionActive.Definition))

	var subs []*eventSubscriber
	for _, kind := range []string{ucorev1.KindUser, ucorev1.KindUser, ucorev1.KindGroup} {
		sub, err := srv.eventHub.subscribe(ctx, ucorev1.API, ucorev1.Version, kind)
		require.Nil(t, err)
		subs = append(subs, sub)
	}
	assert.Equal(t, 3.0, r.GetValue(metrics.ResourceEventSubscriberActive.Definition))
	for _, sub := range subs {
		srv.eventHub.unsubscribe(sub)
	}
	assert.Equal(t, 0.0, r.GetValue(metrics.ResourceEventSubscriberActive.Definition))
	assert.Empty(t, r.ListPoints(metrics.ResourceEventSubscriberClosures.Definition))
}

func TestSecretManagerMetrics(t *testing.T) {
	t.Setenv("OCTELIUM_ENABLE_SPIFFE_CSI", "false")
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", "")

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.Nil(t, err)
	secretManSrv := grpc.NewServer()
	csecretmanv1.RegisterMainServiceServer(secretManSrv, newTstSecretMan(t))
	go secretManSrv.Serve(lis)
	t.Cleanup(secretManSrv.Stop)

	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	ctx := t.Context()
	def := metrics.SecretManagerEnabled.Definition

	setSecretManager := func() *metricstest.Reader {
		srv.hasSecretManager, srv.isSecretManagerUnknown = false, false
		r := metricstest.New(t)
		require.Nil(t, srv.setSecretManager(ctx))
		srv.observeMetrics()
		return r
	}

	assert.Empty(t, setSecretManager().ListPoints(def))

	proxy.stop()
	r := setSecretManager()
	assert.Len(t, r.ListPoints(def), 1)
	assert.Equal(t, 0.0, r.GetValue(def))
	proxy.start(t)

	cc := &corev1.ClusterConfig{
		Metadata: &metav1.Metadata{Name: "default"},
		Spec:     &corev1.ClusterConfig_Spec{},
		Status:   &corev1.ClusterConfig_Status{},
	}
	ccI, err := srv.CreateResource(ctx, cc, ucorev1.API, ucorev1.Version, ucorev1.KindClusterConfig)
	require.Nil(t, err)
	assert.Empty(t, setSecretManager().ListPoints(def))

	cc = ccI.(*corev1.ClusterConfig)
	cc.Status.SecretManager = &corev1.ClusterConfig_Status_SecretManager{
		Address: lis.Addr().String(),
	}
	_, _, err = srv.doUpdate(ctx, cc, ucorev1.API, ucorev1.Version, ucorev1.KindClusterConfig)
	require.Nil(t, err)
	r = setSecretManager()
	assert.Equal(t, 1.0, r.GetValue(def))

	_, err = srv.CreateResource(ctx, newTstSecret("secret"), ucorev1.API, ucorev1.Version, ucorev1.KindSecret)
	require.Nil(t, err)
	assert.Equal(t, 1, r.GetCount(metrics.RPCClientCallDuration.Definition,
		metrics.AttrRPCMethod.String("octelium.api.cluster.secretman.v1.MainService/SetSecret"),
		metrics.AttrRPCStatusCode.String("OK")))
}

func TestPostgresOperationMetrics(t *testing.T) {
	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindSecret

	secretMan := make(map[string][]byte)
	srv.secretmanC = &testSecretManClient{
		get: func(_ context.Context, req *csecretmanv1.GetSecretRequest) (*csecretmanv1.GetSecretResponse, error) {
			return &csecretmanv1.GetSecretResponse{Data: secretMan[req.SecretRef.Uid]}, nil
		},
		set: func(_ context.Context, req *csecretmanv1.SetSecretRequest) (*csecretmanv1.SetSecretResponse, error) {
			secretMan[req.SecretRef.Uid] = req.Data
			return &csecretmanv1.SetSecretResponse{}, nil
		},
		delete: func(context.Context, *csecretmanv1.DeleteSecretRequest) (*csecretmanv1.DeleteSecretResponse, error) {
			return &csecretmanv1.DeleteSecretResponse{}, nil
		},
	}
	srv.hasSecretManager = true

	var secret umetav1.ResourceObjectI

	for _, tc := range []struct {
		name string
		fn   func(ctx context.Context) error
		want map[string]int
	}{
		{
			name: "create",
			fn: func(ctx context.Context) (err error) {
				secret, err = srv.doCreate(ctx, newTstSecret("secret"), api, version, kind)
				return err
			},
			want: map[string]int{"SELECT": 2, "INSERT": 1},
		},
		{
			name: "update",
			fn: func(ctx context.Context) (err error) {
				secret, _, err = srv.doUpdate(ctx,
					newTstSecretUpdate(secret.(*corev1.Secret), "changed"), api, version, kind)
				return err
			},
			want: map[string]int{"SELECT": 3, "UPDATE": 1, "COMMIT": 1},
		},
		{
			name: "initial-state",
			fn: func(ctx context.Context) error {
				_, _, _, _, err := srv.doListAfterID(ctx, api, version, ucorev1.KindUser, 0, 10)
				return err
			},
			want: map[string]int{"SELECT": 1},
		},
		{
			name: "has-resources",
			fn: func(ctx context.Context) error {
				_, err := srv.hasResources(ctx)
				return err
			},
			want: map[string]int{"SELECT": 1},
		},
		{
			name: "exists",
			fn: func(ctx context.Context) error {
				_, err := srv.doExistsByUID(ctx, secret.GetMetadata().Uid)
				return err
			},
			want: map[string]int{"SELECT": 1},
		},
		{
			name: "list",
			fn: func(ctx context.Context) error {
				_, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, api, version, ucorev1.KindUser)
				return err
			},
			want: map[string]int{"SELECT": 1},
		},
		{
			name: "delete",
			fn: func(ctx context.Context) error {
				_, err := srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: secret.GetMetadata().Uid}, api, version, kind)
				return err
			},
			want: map[string]int{"SELECT": 1, "DELETE": 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)
			require.Nil(t, tc.fn(ctx))

			got := make(map[string]int)
			for _, point := range r.ListPoints(metrics.DBClientOperationDuration.Definition,
				metrics.AttrDBSystemName.String("postgresql")) {
				assert.Equal(t, 2, point.Attributes.Len())
				name, _ := point.Attributes.Value(metrics.AttrDBOperationName)
				got[name.AsString()] = int(point.Count)
			}
			assert.Equal(t, tc.want, got)
		})
	}

	const insertQuery = "INSERT INTO octelium_resources (uid, created_at) VALUES ('uid', now()), ('uid', now())"

	t.Run("duplicate", func(t *testing.T) {
		r := metricstest.New(t)
		_, err := srv.doExec(ctx, insertQuery)
		require.NotNil(t, err)
		requireTstDBError(t, r, "postgresql", "INSERT", "23505", "23505")
	})

	t.Run("canceled", func(t *testing.T) {
		r := metricstest.New(t)
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		time.AfterFunc(100*time.Millisecond, cancel)
		_, err := srv.doExec(ctx, "SELECT pg_sleep(5)")
		require.Equal(t, codes.Canceled, status.Code(err))
		points := r.ListPoints(metrics.DBClientOperationDuration.Definition,
			metrics.AttrDBOperationName.String("SELECT"), metrics.AttrErrorType.String("canceled"))
		require.Len(t, points, 1)
		assert.InDelta(t, 0.1, points[0].Value, 0.5)
	})

	proxy.stop()
	defer proxy.start(t)

	for name, fn := range map[string]func() error{
		"SELECT": func() error {
			_, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
			return err
		},
		"INSERT": func() error {
			_, err := srv.doExec(ctx, insertQuery)
			return err
		},
	} {
		t.Run("connection-"+name, func(t *testing.T) {
			r := metricstest.New(t)
			require.Equal(t, codes.Unavailable, status.Code(fn()))
			requireTstDBError(t, r, "postgresql", name, "", "connection")
		})
	}

	t.Run("connection-transaction", func(t *testing.T) {
		r := metricstest.New(t)
		_, err := srv.lockResourceVersion(ctx, secret, "", api, version, kind)
		require.Equal(t, codes.Unavailable, status.Code(err))
		requireTstDBError(t, r, "postgresql", "SELECT", "", "connection")
	})
}

func requireTstDBError(t *testing.T, r *metricstest.Reader, system, name, statusCode, errorType string) {
	t.Helper()

	want := []attribute.KeyValue{
		metrics.AttrDBSystemName.String(system),
		metrics.AttrDBOperationName.String(name),
		metrics.AttrErrorType.String(errorType),
	}
	if statusCode != "" {
		want = append(want, metrics.AttrDBResponseStatusCode.String(statusCode))
	}

	points := r.ListPoints(metrics.DBClientOperationDuration.Definition, metrics.AttrDBSystemName.String(system))
	require.Len(t, points, 1)
	assert.Equal(t, uint64(1), points[0].Count)
	assert.Equal(t, attribute.NewSet(want...), points[0].Attributes)
}

func TestRedisOperationMetrics(t *testing.T) {
	ctx := t.Context()

	redisC := redisutils.NewClient()
	redisC.AddHook(redisMetricsHook{})
	t.Cleanup(func() {
		redisC.Close()
	})
	require.Nil(t, redisC.Ping(ctx).Err())

	key := "octelium:test:" + utilrand.GetRandomStringCanonical(16)
	t.Cleanup(func() {
		redisutils.NewClient().Del(context.Background(), key)
	})

	for _, tc := range []struct {
		name string
		fn   func() error
		err  string
	}{
		{
			name: "GET",
			fn: func() error {
				return redisC.Get(ctx, key).Err()
			},
		},
		{
			name: "SET",
			fn: func() error {
				return redisC.Set(ctx, key, "value", time.Minute).Err()
			},
		},
		{
			name: "XADD",
			fn: func() error {
				return redisC.XAdd(ctx, &redis.XAddArgs{Stream: key, Values: map[string]any{"d": "v"}}).Err()
			},
			err: "WRONGTYPE",
		},
		{
			name: "PIPELINE GET",
			fn: func() error {
				pipe := redisC.Pipeline()
				pipe.Get(ctx, key)
				pipe.Get(ctx, key)
				_, err := pipe.Exec(ctx)
				return err
			},
		},
		{
			name: "PIPELINE",
			fn: func() error {
				pipe := redisC.Pipeline()
				pipe.Get(ctx, key)
				pipe.Expire(ctx, key, time.Minute)
				_, err := pipe.Exec(ctx)
				return err
			},
		},
		{
			name: "MULTI GET",
			fn: func() error {
				pipe := redisC.TxPipeline()
				pipe.Get(ctx, key)
				_, err := pipe.Exec(ctx)
				return err
			},
		},
		{
			name: "MULTI",
			fn: func() error {
				pipe := redisC.TxPipeline()
				pipe.Get(ctx, key)
				pipe.Expire(ctx, key, time.Minute)
				_, err := pipe.Exec(ctx)
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)
			err := tc.fn()

			if tc.err != "" {
				require.NotNil(t, err)
				requireTstDBError(t, r, "redis", tc.name, tc.err, tc.err)
				return
			}

			if err != nil {
				require.Equal(t, redis.Nil, err)
			}

			points := r.ListPoints(metrics.DBClientOperationDuration.Definition)
			require.Len(t, points, 1)
			assert.Equal(t, uint64(1), points[0].Count)
			assert.Equal(t, attribute.NewSet(
				metrics.AttrDBSystemName.String("redis"),
				metrics.AttrDBOperationName.String(tc.name),
			), points[0].Attributes)
		})
	}

	t.Run("blocking-read", func(t *testing.T) {
		r := metricstest.New(t)
		conn := redisC.Conn()
		defer conn.Close()

		require.Equal(t, redis.Nil, conn.XRead(ctx, &redis.XReadArgs{
			Streams: []string{key + ":stream", "$"},
			Block:   100 * time.Millisecond,
		}).Err())
		assert.Empty(t, r.ListPoints(metrics.DBClientOperationDuration.Definition))
	})

	t.Run("connection", func(t *testing.T) {
		r := metricstest.New(t)
		redisC := newUnreachableRedisClient()
		defer redisC.Close()
		redisC.AddHook(redisMetricsHook{})

		require.NotNil(t, redisC.Get(ctx, key).Err())
		requireTstDBError(t, r, "redis", "GET", "", "connection")
	})
}

func TestDBOperationErrors(t *testing.T) {
	ctx := t.Context()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	expiredCtx, cancel := context.WithTimeout(ctx, -time.Second)
	defer cancel()

	for _, tc := range []struct {
		name       string
		ctx        context.Context
		err        error
		statusCode string
		errorType  string
	}{
		{"none", ctx, nil, "", ""},
		{"no-rows", ctx, sql.ErrNoRows, "", ""},
		{"sqlstate", ctx, &pq.Error{Code: pqerror.TooManyConnections}, "53300", "53300"},
		{"sqlstate-wrapped", ctx, fmt.Errorf("failed: %w", &pq.Error{Code: "08P01"}), "08P01", "08P01"},
		{"canceled", canceledCtx, driver.ErrBadConn, "", "canceled"},
		{"canceled-query", canceledCtx, &pq.Error{Code: pqerror.QueryCanceled}, "57014", "canceled"},
		{"deadline", expiredCtx, driver.ErrBadConn, "", "timeout"},
		{"deadline-err", ctx, context.DeadlineExceeded, "", "timeout"},
		{"net-timeout", ctx, &net.DNSError{IsTimeout: true}, "", "timeout"},
		{"pool-timeout", ctx, redis.ErrPoolTimeout, "", "timeout"},
		{"net", ctx, &net.OpError{Op: "dial", Err: io.ErrClosedPipe}, "", "connection"},
		{"bad-conn", ctx, driver.ErrBadConn, "", "connection"},
		{"eof", ctx, io.EOF, "", "connection"},
		{"other", ctx, errors.New("private value"), "", "_OTHER"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)
			recordPostgresOperation(tc.ctx, time.Now(), "SELECT 1", tc.err)

			if tc.errorType == "" {
				assert.Equal(t, 1, r.GetCount(metrics.DBClientOperationDuration.Definition))
				assert.Equal(t, 2, r.ListPoints(metrics.DBClientOperationDuration.Definition)[0].Attributes.Len())
				return
			}
			requireTstDBError(t, r, "postgresql", "SELECT", tc.statusCode, tc.errorType)
		})
	}
}

type tstRedisErr string

func (e tstRedisErr) Error() string {
	return string(e)
}

func (e tstRedisErr) RedisError() {}

func TestRedisErrorPrefix(t *testing.T) {
	for _, tc := range []struct {
		msg        string
		statusCode string
		errorType  string
	}{
		{"ERR unknown command", "ERR", "ERR"},
		{"READONLY You can't write against a read only replica.", "READONLY", "READONLY"},
		{"octelium-private-index: no such index", "", "_OTHER"},
		{"Private value", "", "_OTHER"},
	} {
		r := metricstest.New(t)
		recordRedisOperation(t.Context(), time.Now(), "GET", tstRedisErr(tc.msg))
		requireTstDBError(t, r, "redis", "GET", tc.statusCode, tc.errorType)
	}
}

func TestEventMetrics(t *testing.T) {
	ctx := t.Context()
	const api, version = "core", "v1"

	redisC := redisutils.NewClient()
	t.Cleanup(func() {
		redisC.Close()
	})

	for _, tc := range []struct {
		reason string
		fn     func(t *testing.T, h *eventHub, kind string)
	}{
		{
			reason: metrics.ResourceEventSubscriberClosureReasonQueueFull,
			fn: func(t *testing.T, h *eventHub, kind string) {
				for i := range watchQueueSize + 10 {
					h.dispatch(getRscStreamKey(api, version, kind), fmt.Sprintf("1-%d", i+1),
						newTestWatchEvent(api, version, kind, "ev"))
				}
			},
		},
		{
			reason: metrics.ResourceEventSubscriberClosureReasonGap,
			fn: func(t *testing.T, h *eventHub, kind string) {
				h.setCursor(getRscStreamKey(api, version, kind), "1-1")
				h.checkGaps(ctx)
				h.checkGaps(ctx)
			},
		},
		{
			reason: metrics.ResourceEventSubscriberClosureReasonGap,
			fn: func(t *testing.T, h *eventHub, kind string) {
				h.setCursor(getRscStreamKey(api, version, kind), "1-1")
				require.Nil(t, (&Server{redisC: redisC}).publishMessage(ctx, api, version, kind,
					newTestWatchEvent(api, version, kind, "ev")))
				h.checkGaps(ctx)
			},
		},
		{
			reason: metrics.ResourceEventSubscriberClosureReasonPublishFailure,
			fn: func(t *testing.T, h *eventHub, kind string) {
				srv := &Server{redisC: newUnreachableRedisClient(), eventHub: h}
				require.NotNil(t, srv.publishWatchEvent(ctx, api, version, kind,
					newTestWatchEvent(api, version, kind, "ev")))
			},
		},
		{
			reason: metrics.ResourceEventSubscriberClosureReasonOther,
			fn: func(t *testing.T, h *eventHub, kind string) {
				require.Nil(t, redisC.XAdd(ctx, &redis.XAddArgs{
					Stream: getRscStreamKey(api, version, kind),
					Values: map[string]any{rscStreamFieldData: "invalid"},
				}).Err())
				require.Nil(t, h.doRead(ctx))
			},
		},
		{
			fn: func(t *testing.T, h *eventHub, kind string) {
				h.Stop()
			},
		},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			kind := newTestKind()
			t.Cleanup(func() {
				redisC.Del(context.Background(), getRscStreamKey(api, version, kind))
			})

			r := metricstest.New(t)
			h := newEventHub(redisC)

			var subs []*eventSubscriber
			for range 2 {
				sub, err := h.subscribe(ctx, api, version, kind)
				require.Nil(t, err)
				subs = append(subs, sub)
			}

			tc.fn(t, h, kind)

			for _, sub := range subs {
				require.True(t, waitForDone(sub, 2*time.Second))
				h.unsubscribe(sub)
			}

			points := r.ListPoints(metrics.ResourceEventSubscriberClosures.Definition)
			if tc.reason == "" {
				assert.Empty(t, points)
				return
			}

			attrs := []attribute.KeyValue{
				metrics.AttrResourceAPIVersion.String("core/v1"),
				metrics.AttrResourceKind.String(kind),
			}

			require.Len(t, points, 1)
			assert.Equal(t, 2.0, points[0].Value)
			assert.Equal(t, attribute.NewSet(append(attrs, metrics.AttrReason.String(tc.reason))...),
				points[0].Attributes)

			points = r.ListPoints(metrics.ResourceEventPublishFailures.Definition)
			if tc.reason != metrics.ResourceEventSubscriberClosureReasonPublishFailure {
				assert.Empty(t, points)
				return
			}
			require.Len(t, points, 1)
			assert.Equal(t, 1.0, points[0].Value)
			assert.Equal(t, attribute.NewSet(attrs...), points[0].Attributes)
		})
	}
}

func TestShutdown(t *testing.T) {
	t.Setenv("OCTELIUM_ENABLE_SPIFFE_CSI", "false")
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", "")

	for _, tc := range []struct {
		name   string
		isHung bool
	}{
		{name: "running-call"},
		{name: "hung-call", isHung: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metricstest.New(t)

			startedCh := make(chan struct{})
			continueCh := make(chan struct{})
			t.Cleanup(func() {
				select {
				case <-continueCh:
				default:
					close(continueCh)
				}
			})

			srv := newTestServer(t, &Opts{
				PostCreate: func(_ context.Context, req umetav1.ResourceObjectI, _, _, _ string) error {
					if req.GetMetadata().Name == "running" {
						close(startedCh)
						<-continueCh
					}
					return nil
				},
			})
			t.Setenv("OCTELIUM_TEST_RSCSERVER_PORT", "0")

			runCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			require.Nil(t, srv.Run(runCtx))

			ctx, cancelCalls := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancelCalls()
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.grpcLis.Addr().(*net.TCPAddr).Port))
			conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
			require.Nil(t, err)
			defer conn.Close()
			client := rcorev1.NewResourceServiceClient(conn)

			_, err = client.CreateUser(ctx, newTestUser("usr"))
			require.Nil(t, err)

			usrStream, err := client.WatchUser(ctx, &rmetav1.WatchOptions{InitialStateMarkers: true})
			usrWatch := newTstWatch(t, usrStream, err)

			topic := []byte("octelium-test-" + utilrand.GetRandomStringCanonical(16))
			t.Cleanup(func() {
				redisutils.NewClient().Del(context.Background(), srv.pubSubSrv.getTopicKey(topic))
			})
			subscription, err := rpubsubv1.NewMainServiceClient(conn).Subscribe(ctx, &rpubsubv1.SubscribeRequest{
				Topic: topic,
				Group: []byte("group"),
			})
			require.Nil(t, err)
			_, err = subscription.Recv()
			require.Nil(t, err)

			errCh := make(chan error, 1)
			go func() {
				_, err := client.CreateUser(ctx, newTestUser("running"))
				errCh <- err
			}()
			<-startedCh

			cancel()
			usr, err := client.CreateUser(ctx, newTestUser("after-signal"))
			require.Nil(t, err)
			usrWatch.requireCreated(t, usr.Metadata.Uid, newUserMsg())

			doneCh := make(chan struct{})
			startedAt := time.Now()
			go func() {
				srv.Shutdown()
				close(doneCh)
			}()

			select {
			case err := <-usrWatch.errCh:
				assert.Equal(t, codes.Unavailable, status.Code(err), "%+v", err)
			case <-time.After(2 * time.Second):
				require.FailNow(t, "The Watch is still open")
			}
			assert.Empty(t, r.ListPoints(metrics.ResourceEventSubscriberClosures.Definition))

			_, err = subscription.Recv()
			assert.Equal(t, codes.Unavailable, status.Code(err), "%+v", err)
			assert.Less(t, time.Since(startedAt), 2*time.Second)

			assert.Equal(t, codes.Unavailable, status.Code(srv.doHandleStreamRequest(&rmetav1.WatchOptions{},
				newFakeStream(ctx), ucorev1.API, ucorev1.Version, ucorev1.KindUser)))
			assert.Equal(t, 0, srv.eventHub.countSubscribers())

			select {
			case <-doneCh:
				require.FailNow(t, "The running call was not awaited")
			case <-time.After(500 * time.Millisecond):
			}

			if tc.isHung {
				<-doneCh
				assert.InDelta(t, shutdownTimeout.Seconds(), time.Since(startedAt).Seconds(), 1)
				return
			}

			lastID, err := srv.eventHub.getLastID(ctx, getRscStreamKey(ucorev1.API, ucorev1.Version, ucorev1.KindUser))
			require.Nil(t, err)
			close(continueCh)
			require.Nil(t, <-errCh)
			<-doneCh
			assert.Less(t, time.Since(startedAt), shutdownTimeout)

			curID, err := srv.eventHub.getLastID(ctx, getRscStreamKey(ucorev1.API, ucorev1.Version, ucorev1.KindUser))
			require.Nil(t, err)
			assert.Equal(t, 1, compareStreamIDs(curID, lastID))

			_, err = client.GetUser(ctx, &rmetav1.GetOptions{Uid: usr.Metadata.Uid})
			assert.Equal(t, codes.Unavailable, status.Code(err))
		})
	}
}

func BenchmarkResourceGet(b *testing.B) {
	metricstest.New(b)
	ctx := b.Context()
	i := &regexResult{api: "core", version: "v1", verb: "Get", kind: "User"}

	b.Run("Operation", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			recordOperation(ctx, time.Now(), i, nil)
		}
	})

	b.Run("Redis", func(b *testing.B) {
		b.ReportAllocs()
		cmd := redis.NewStringCmd(ctx, "get", "key")
		process := redisMetricsHook{}.ProcessHook(func(context.Context, redis.Cmder) error {
			return nil
		})
		for b.Loop() {
			process(ctx, cmd)
		}
	})
}
