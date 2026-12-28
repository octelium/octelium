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
	"bytes"
	"context"
	"database/sql/driver"
	"fmt"
	"io"
	"maps"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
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
	"github.com/octelium/octelium/cluster/common/octeliumc/middlewares"
	"github.com/octelium/octelium/cluster/common/postgresutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/ldflags"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type tstDBProxy struct {
	mu          sync.Mutex
	addr        string
	lis         net.Listener
	conns       map[net.Conn]struct{}
	frozen      map[net.Conn]struct{}
	loseResp    []byte
	corruptResp []byte
}

func newTstDBProxy(t *testing.T) *tstDBProxy {
	t.Helper()

	ret := &tstDBProxy{
		addr:   "127.0.0.1:0",
		conns:  make(map[net.Conn]struct{}),
		frozen: make(map[net.Conn]struct{}),
	}
	ret.start(t)
	t.Cleanup(ret.stop)

	_, port, err := net.SplitHostPort(ret.addr)
	require.Nil(t, err)
	t.Setenv("OCTELIUM_POSTGRES_PORT", port)

	return ret
}

func (p *tstDBProxy) start(t *testing.T) {
	t.Helper()

	lis, err := net.Listen("tcp", p.addr)
	require.Nil(t, err)

	p.mu.Lock()
	p.lis = lis
	p.addr = lis.Addr().String()
	p.mu.Unlock()

	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go p.serve(conn)
		}
	}()
}

func (p *tstDBProxy) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.lis.Close()
	for conn := range p.conns {
		conn.Close()
	}
	clear(p.conns)
	clear(p.frozen)
}

func (p *tstDBProxy) freeze() {
	p.mu.Lock()
	defer p.mu.Unlock()

	maps.Copy(p.frozen, p.conns)
}

func (p *tstDBProxy) isFrozen(conn net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	_, ok := p.frozen[conn]
	return ok
}

func (p *tstDBProxy) setLoseResponse(arg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.loseResp = []byte(arg)
}

func (p *tstDBProxy) takeLoseResponse(data []byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.loseResp) == 0 || !bytes.Contains(data, p.loseResp) {
		return false
	}
	p.loseResp = nil
	return true
}

func (p *tstDBProxy) setCorruptResponse(tag string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.corruptResp = append([]byte(tag), 0)
}

func (p *tstDBProxy) corrupt(data []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.corruptResp) == 0 {
		return
	}

	idx := bytes.Index(data, p.corruptResp)
	if idx < 0 {
		return
	}

	data[idx+len(p.corruptResp)-1] = 'x'
	p.corruptResp = nil
}

func (p *tstDBProxy) serve(conn net.Conn) {
	defer conn.Close()

	upstream, err := net.Dial("tcp", "localhost:5432")
	if err != nil {
		return
	}
	defer upstream.Close()

	p.mu.Lock()
	p.conns[conn] = struct{}{}
	p.mu.Unlock()

	loseCh := make(chan struct{}, 1)

	go func() {
		defer conn.Close()
		buf := make([]byte, 64*1024)
		for {
			n, err := upstream.Read(buf)
			if err != nil {
				return
			}
			select {
			case <-loseCh:
				return
			default:
			}
			p.corrupt(buf[:n])
			if _, err := conn.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	buf := make([]byte, 64*1024)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		if p.isFrozen(conn) {
			continue
		}
		if p.takeLoseResponse(buf[:n]) {
			loseCh <- struct{}{}
		}
		if _, err := upstream.Write(buf[:n]); err != nil {
			return
		}
	}
}

func newTstSecret(name string) *corev1.Secret {
	return &corev1.Secret{
		Metadata: &metav1.Metadata{Name: name},
		Spec:     &corev1.Secret_Spec{},
		Status:   &corev1.Secret_Status{},
		Data:     &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: "private"}},
	}
}

func TestDBUnavailable(t *testing.T) {
	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser

	usr, err := srv.doCreate(ctx, newTestUser("db-unavailable"), api, version, kind)
	require.Nil(t, err)
	secret, err := srv.doCreate(ctx, newTstSecret("db-unavailable"), api, version, ucorev1.KindSecret)
	require.Nil(t, err)

	getUser := func() umetav1.ResourceObjectI {
		ret := pbutils.Clone(usr).(*corev1.User)
		ret.Metadata.DisplayName = utilrand.GetRandomStringCanonical(8)
		return ret
	}

	proxy.stop()

	for range 2 {
		for name, fn := range map[string]func() error{
			"get": func() error {
				_, err := srv.doGet(ctx, &rmetav1.GetOptions{Uid: usr.GetMetadata().Uid}, api, version, kind)
				return err
			},
			"list": func() error {
				_, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
				return err
			},
			"list-page": func() error {
				_, _, err := srv.doList(ctx, &rmetav1.ListOptions{Paginate: true, Page: 1}, api, version, kind)
				return err
			},
			"create": func() error {
				_, err := srv.doCreate(ctx, newTestUser("db-unavailable-2"), api, version, kind)
				return err
			},
			"update": func() error {
				_, _, err := srv.doUpdate(ctx, getUser(), api, version, kind)
				return err
			},
			"delete": func() error {
				_, err := srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: usr.GetMetadata().Uid}, api, version, kind)
				return err
			},
			"exec": func() error {
				_, err := srv.doExec(ctx, "DELETE FROM octelium_resources")
				return err
			},
			"lock": func() error {
				_, err := srv.lockResourceVersion(ctx, secret,
					secret.GetMetadata().ResourceVersion, api, version, ucorev1.KindSecret)
				return err
			},
		} {
			t.Run(name, func(t *testing.T) {
				err := fn()
				assert.Equal(t, codes.Unavailable, status.Code(err), "%+v", err)
				assert.NotContains(t, err.Error(), "127.0.0.1")
			})
		}
	}

	sub, err := srv.eventHub.subscribe(ctx, api, version, kind)
	require.Nil(t, err)
	defer srv.eventHub.unsubscribe(sub)
	assert.Equal(t, codes.Internal, status.Code(
		srv.sendInitialState(ctx, sub, newFakeStream(ctx), &rmetav1.WatchOptions{}, api, version, kind)))
	_, err = srv.getSecretWatchEvent(ctx, newSecretWatchEvent(eventTypeCreate, withoutSecretData(secret)),
		api, version, ucorev1.KindSecret)
	assert.Equal(t, codes.Internal, status.Code(err))

	{
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		_, err := srv.doGet(ctx, &rmetav1.GetOptions{Uid: usr.GetMetadata().Uid}, api, version, kind)
		assert.Equal(t, codes.Canceled, status.Code(err))
		_, err = srv.doExec(ctx, "DELETE FROM octelium_resources")
		assert.Equal(t, codes.Canceled, status.Code(err))
	}

	proxy.start(t)

	items, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
	require.Nil(t, err)
	require.Len(t, items, 1)
	assert.True(t, pbutils.IsEqual(usr, items[0]))
	usr, _, err = srv.doUpdate(ctx, getUser(), api, version, kind)
	require.Nil(t, err)
	_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: usr.GetMetadata().Uid}, api, version, kind)
	require.Nil(t, err)
}

func TestDBConnectTimeout(t *testing.T) {
	t.Setenv("PGCONNECT_TIMEOUT", "1")
	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser
	usr, err := srv.doCreate(ctx, newTestUser("db-timeout"), api, version, kind)
	require.Nil(t, err)

	proxy.stop()
	lis, err := net.Listen("tcp", proxy.addr)
	require.Nil(t, err)

	startedAt := time.Now()
	_, err = srv.doGet(ctx, &rmetav1.GetOptions{Uid: usr.GetMetadata().Uid}, api, version, kind)
	assert.Equal(t, codes.Unavailable, status.Code(err), "%+v", err)
	_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: usr.GetMetadata().Uid}, api, version, kind)
	assert.Equal(t, codes.Unavailable, status.Code(err), "%+v", err)
	assert.Less(t, time.Since(startedAt), 10*time.Second)

	require.Nil(t, lis.Close())
	proxy.start(t)
	_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Uid: usr.GetMetadata().Uid}, api, version, kind)
	assert.Nil(t, err, "%+v", err)
}

func TestDBStaleConnections(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser
	srv.db.SetMaxIdleConns(10)

	usr, err := srv.doCreate(ctx, newTestUser("db-stale"), api, version, kind)
	require.Nil(t, err)

	db, err := postgresutils.NewDB()
	require.Nil(t, err)
	t.Cleanup(func() { db.Close() })

	terminateIdle := func() {
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				_, err := srv.db.ExecContext(ctx, "SELECT pg_sleep(0.2)")
				assert.Nil(t, err)
			})
		}
		wg.Wait()
		require.Greater(t, srv.db.Stats().Idle, 3)

		_, err := db.ExecContext(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
			WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'`)
		require.Nil(t, err)
		require.Eventually(t, func() bool {
			var count int
			err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
				WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'`).Scan(&count)
			return err == nil && count == 0
		}, 10*time.Second, 20*time.Millisecond)
	}

	terminateIdle()
	res, err := srv.doExec(ctx, fmt.Sprintf("UPDATE octelium_resources SET resource = resource WHERE uid = '%s'",
		usr.GetMetadata().Uid))
	require.Nil(t, err, "%+v", err)
	count, err := res.RowsAffected()
	require.Nil(t, err)
	assert.Equal(t, int64(1), count)

	terminateIdle()
	_, err = srv.doCreate(ctx, newTestUser("db-stale-2"), api, version, kind)
	assert.Nil(t, err, "%+v", err)
}

func TestDBLostWriteResponse(t *testing.T) {
	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser

	proxy.setLoseResponse("INSERT INTO")
	_, err := srv.doCreate(ctx, newTestUser("db-lost"), api, version, kind)
	assert.Equal(t, codes.Internal, status.Code(err), "%+v", err)
	var usr umetav1.ResourceObjectI
	require.Eventually(t, func() bool {
		usr, err = srv.doGet(ctx, &rmetav1.GetOptions{Name: "db-lost"}, api, version, kind)
		return err == nil
	}, 10*time.Second, 20*time.Millisecond)

	proxy.setLoseResponse("UPDATE")
	req := pbutils.Clone(usr).(*corev1.User)
	req.Metadata.DisplayName = "updated"
	_, _, err = srv.doUpdate(ctx, req, api, version, kind)
	assert.Equal(t, codes.Internal, status.Code(err), "%+v", err)

	proxy.setLoseResponse("DELETE FROM")
	_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Name: "db-lost"}, api, version, kind)
	assert.Equal(t, codes.Internal, status.Code(err), "%+v", err)

	proxy.setLoseResponse("SELECT")
	_, _, err = srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
	assert.Nil(t, err, "%+v", err)
}

func TestDBSecretUpdateLostResponse(t *testing.T) {
	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	backend := newTstSecretMan(t)
	srv.hasSecretManager = true
	srv.secretmanC = &testSecretManClient{
		get: backend.GetSecret, set: backend.SetSecret, list: backend.ListSecret, delete: backend.DeleteSecret,
	}
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindSecret

	secret, err := srv.doCreate(ctx, newTstSecret("db-secret"), api, version, kind)
	require.Nil(t, err)

	getReq := func() *corev1.Secret {
		ret := pbutils.Clone(secret).(*corev1.Secret)
		ret.Data = &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: utilrand.GetRandomStringCanonical(16)}}
		return ret
	}

	proxy.setLoseResponse(`UPDATE "octelium_resources"`)
	_, _, err = srv.doUpdate(ctx, getReq(), api, version, kind)
	assert.Equal(t, codes.Unavailable, status.Code(err), "%+v", err)

	req := getReq()
	updated, _, err := srv.doUpdate(ctx, req, api, version, kind)
	require.Nil(t, err, "%+v", err)
	assert.Equal(t, req.Data.GetValue(), updated.(*corev1.Secret).Data.GetValue())
	secret = updated

	proxy.setLoseResponse("COMMIT")
	_, _, err = srv.doUpdate(ctx, getReq(), api, version, kind)
	assert.Equal(t, codes.Internal, status.Code(err), "%+v", err)
}

func TestDBSecretAfterCommit(t *testing.T) {
	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	backend := newTstSecretMan(t)
	var onGet func()
	srv.hasSecretManager = true
	srv.secretmanC = &testSecretManClient{
		get: func(ctx context.Context, req *csecretmanv1.GetSecretRequest) (*csecretmanv1.GetSecretResponse, error) {
			if onGet != nil {
				return nil, status.Error(codes.Unavailable, "unavailable")
			}
			return backend.GetSecret(ctx, req)
		},
		set: backend.SetSecret, list: backend.ListSecret,
		delete: func(ctx context.Context, req *csecretmanv1.DeleteSecretRequest) (*csecretmanv1.DeleteSecretResponse, error) {
			ret, err := backend.DeleteSecret(ctx, req)
			proxy.stop()
			return ret, err
		},
	}
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindSecret

	_, err := srv.doCreate(ctx, newTstSecret("db-secret"), api, version, kind)
	require.Nil(t, err)

	onGet = func() {}
	_, err = srv.doCreate(ctx, newTstSecret("db-secret-2"), api, version, kind)
	assert.Equal(t, codes.Internal, status.Code(err), "%+v", err)
	onGet = nil
	_, err = srv.doGet(ctx, &rmetav1.GetOptions{Name: "db-secret-2"}, api, version, kind)
	assert.Nil(t, err, "%+v", err)

	_, err = srv.doDelete(ctx, &rmetav1.DeleteOptions{Name: "db-secret"}, api, version, kind)
	assert.Equal(t, codes.Internal, status.Code(err), "%+v", err)

	proxy.start(t)
}

func TestDBReadOnly(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser
	srv.db.SetMaxIdleConns(1)
	srv.db.SetMaxOpenConns(1)

	_, err := srv.db.ExecContext(ctx, "SET default_transaction_read_only = on")
	require.Nil(t, err)
	_, err = srv.doCreate(ctx, newTestUser("db-read-only"), api, version, kind)
	assert.Equal(t, codes.Unavailable, status.Code(err), "%+v", err)

	_, err = srv.doCreate(ctx, newTestUser("db-read-only"), api, version, kind)
	assert.Nil(t, err, "%+v", err)
}

func TestDBSerializationFailure(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser
	usr, err := srv.doCreate(ctx, newTestUser("db-serialization"), api, version, kind)
	require.Nil(t, err)

	srv.db.SetMaxIdleConns(1)
	srv.db.SetMaxOpenConns(1)
	_, err = srv.db.ExecContext(ctx, "SET default_transaction_isolation = 'repeatable read'")
	require.Nil(t, err)

	db, err := postgresutils.NewDB()
	require.Nil(t, err)
	t.Cleanup(func() { db.Close() })
	tx, err := db.BeginTx(ctx, nil)
	require.Nil(t, err)
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, fmt.Sprintf(`UPDATE octelium_resources
		SET resource = jsonb_set(resource, '{metadata,resourceVersion}', '"changed"') WHERE uid = '%s'`, usr.GetMetadata().Uid))
	require.Nil(t, err)

	req := pbutils.Clone(usr).(*corev1.User)
	req.Metadata.DisplayName = "updated"
	errCh := make(chan error, 1)
	go func() {
		_, _, err := srv.doUpdate(ctx, pbutils.Clone(req).(*corev1.User), api, version, kind)
		errCh <- err
	}()
	require.Eventually(t, func() bool {
		var count int
		err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&count)
		return err == nil && count == 1
	}, 10*time.Second, 20*time.Millisecond)
	require.Nil(t, tx.Commit())

	err = <-errCh
	assert.Equal(t, codes.Unavailable, status.Code(err), "%+v", err)
	_, _, err = srv.doUpdate(ctx, req, api, version, kind)
	assert.Equal(t, codes.OutOfRange, status.Code(err), "%+v", err)
}

func TestDBClientRetry(t *testing.T) {
	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	ctx := t.Context()

	previous := ldflags.TestMode
	ldflags.TestMode = "false"
	interceptors := middlewares.GetUnaryInterceptors()
	ldflags.TestMode = previous

	s := grpc.NewServer(grpc.UnaryInterceptor(srv.handleUnaryRequest))
	rcorev1.RegisterResourceServiceServer(s, &struct {
		rcorev1.UnimplementedResourceServiceServer
	}{})
	lis := bufconn.Listen(1024 * 1024)
	go s.Serve(lis)
	t.Cleanup(s.Stop)

	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithChainUnaryInterceptor(interceptors...))
	require.Nil(t, err)
	t.Cleanup(func() { conn.Close() })
	coreC := rcorev1.NewResourceServiceClient(conn)

	usr, err := coreC.CreateUser(ctx, newTestUser("db-retry"))
	require.Nil(t, err)
	usr2, err := coreC.CreateUser(ctx, newTestUser("db-retry-2"))
	require.Nil(t, err)

	proxy.stop()
	startedAt := time.Now()

	var wg sync.WaitGroup
	wg.Go(func() {
		_, err := coreC.GetUser(ctx, &rmetav1.GetOptions{Uid: usr.Metadata.Uid})
		assert.Nil(t, err, "%+v", err)
	})
	wg.Go(func() {
		_, err := coreC.ListUser(ctx, &rmetav1.ListOptions{})
		assert.Nil(t, err, "%+v", err)
	})
	wg.Go(func() {
		_, err := coreC.CreateUser(ctx, newTestUser("db-retry-3"))
		assert.Nil(t, err, "%+v", err)
	})
	wg.Go(func() {
		req := pbutils.Clone(usr).(*corev1.User)
		req.Metadata.DisplayName = "updated"
		_, err := coreC.UpdateUser(ctx, req)
		assert.Nil(t, err, "%+v", err)
	})
	wg.Go(func() {
		_, err := coreC.DeleteUser(ctx, &rmetav1.DeleteOptions{Uid: usr2.Metadata.Uid})
		assert.Nil(t, err, "%+v", err)
	})
	time.Sleep(2500 * time.Millisecond)
	proxy.start(t)
	wg.Wait()
	assert.Greater(t, time.Since(startedAt), 2*time.Second)
}

func TestGetDBErr(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		err   error
		read  codes.Code
		write codes.Code
	}{
		{driver.ErrBadConn, codes.Unavailable, codes.Internal},
		{io.EOF, codes.Unavailable, codes.Internal},
		{&net.OpError{Op: "read", Err: io.ErrClosedPipe}, codes.Unavailable, codes.Internal},
		{&pq.Error{Code: "08P01"}, codes.Unavailable, codes.Internal},
		{&pq.Error{Code: pqerror.TRSerializationFailure}, codes.Unavailable, codes.Unavailable},
		{&pq.Error{Code: pqerror.TRDeadlockDetected}, codes.Unavailable, codes.Unavailable},
		{&pq.Error{Code: pqerror.TRStatementCompletionUnknown}, codes.Internal, codes.Internal},
		{&pq.Error{Code: pqerror.UndefinedTable, Message: "private"}, codes.Internal, codes.Internal},
		{fmt.Errorf("private"), codes.Internal, codes.Internal},
	} {
		err := getDBErr(ctx, tc.err)
		assert.Equal(t, tc.read, status.Code(err), "%+v", tc.err)
		assert.NotContains(t, err.Error(), "private")
		err = getDBWriteErr(ctx, tc.err)
		assert.Equal(t, tc.write, status.Code(err), "%+v", tc.err)
		assert.NotContains(t, err.Error(), "private")
	}

	ctx, cancel := context.WithCancel(ctx)
	cancel()
	assert.Equal(t, codes.Canceled, status.Code(getDBErr(ctx, driver.ErrBadConn)))
	assert.Equal(t, codes.Canceled, status.Code(getDBWriteErr(ctx, driver.ErrBadConn)))
}

var tstDBOps = []dbOp{dbOpGet, dbOpList, dbOpWrite, dbOpSecretUpdate, dbOpWatch}

func requireNoDBSlots(t *testing.T, l *dbLimiter) {
	t.Helper()
	for _, op := range tstDBOps {
		for _, slot := range l.slots[op] {
			require.Len(t, slot, 0, "op: %s", op)
		}
	}
}

func TestDBLimiter(t *testing.T) {
	limits := map[dbOp]int{
		dbOpGet:          32,
		dbOpList:         16,
		dbOpWrite:        16,
		dbOpSecretUpdate: 8,
		dbOpWatch:        8,
	}

	for _, op := range tstDBOps {
		synctest.Test(t, func(t *testing.T) {
			l := newDBLimiter(32)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var releases []func()
			for range limits[op] {
				release, err := l.acquire(ctx, op)
				require.Nil(t, err)
				releases = append(releases, release)
			}

			for _, other := range tstDBOps {
				if op == dbOpGet || other == op {
					continue
				}
				release, err := l.acquire(ctx, other)
				require.Nil(t, err)
				release()
			}

			acquired := make(chan int, 3)
			for i := range 3 {
				go func() {
					release, err := l.acquire(ctx, op)
					assert.Nil(t, err)
					acquired <- i
					release()
				}()
				synctest.Wait()
			}
			require.Len(t, acquired, 0)

			releases[0]()
			releases[0]()
			synctest.Wait()
			require.Len(t, acquired, 3)
			for i := range 3 {
				assert.Equal(t, i, <-acquired)
			}

			release, err := l.acquire(ctx, op)
			require.Nil(t, err)
			releases[0] = release

			errCh := make(chan error, 1)
			go func() {
				_, err := l.acquire(ctx, op)
				errCh <- err
			}()
			time.Sleep(dbConnWaitTimeout + time.Second)
			synctest.Wait()
			if op == dbOpWatch {
				require.Len(t, errCh, 0)
				cancel()
				assert.Equal(t, codes.Canceled, status.Code(<-errCh))
			} else {
				require.Len(t, errCh, 1)
				assert.Equal(t, codes.Unavailable, status.Code(<-errCh))

				go func() {
					_, err := l.acquire(ctx, op)
					errCh <- err
				}()
				synctest.Wait()
				cancel()
				assert.Equal(t, codes.Canceled, status.Code(<-errCh))
			}

			for _, release := range releases {
				release()
			}
			requireNoDBSlots(t, l)
		})
	}
}

func TestDBLimiterMaxHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newDBLimiter(32)
		ctx := t.Context()

		var releases []func()
		for range 32 {
			release, err := l.acquire(ctx, dbOpGet)
			require.Nil(t, err)
			releases = append(releases, release)
		}

		time.Sleep(dbConnMaxHold - time.Second)
		synctest.Wait()
		require.Len(t, l.slots[dbOpGet][0], 32)

		time.Sleep(2 * time.Second)
		synctest.Wait()
		requireNoDBSlots(t, l)

		release, err := l.acquire(ctx, dbOpGet)
		require.Nil(t, err)
		for _, release := range releases {
			release()
		}
		require.Len(t, l.slots[dbOpGet][0], 1)
		release()
		requireNoDBSlots(t, l)
	})
}

func TestDBMaxConns(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser

	assert.Equal(t, max(minRedisPoolSize, 10*runtime.GOMAXPROCS(0)), srv.redisC.Options().PoolSize)

	var users []umetav1.ResourceObjectI
	for i := range 40 {
		usr, err := srv.doCreate(ctx, newTestUser(fmt.Sprintf("db-max-%d", i)), api, version, kind)
		require.Nil(t, err)
		users = append(users, usr)
	}

	run := func(count int) (int, int) {
		var maxOpen, maxInUse int
		doneCh := make(chan struct{})
		var monitor sync.WaitGroup
		monitor.Go(func() {
			for {
				stats := srv.db.Stats()
				maxOpen = max(maxOpen, stats.OpenConnections)
				maxInUse = max(maxInUse, stats.InUse)
				select {
				case <-doneCh:
					return
				case <-time.After(time.Millisecond):
				}
			}
		})

		var wg sync.WaitGroup
		for i, usr := range users {
			wg.Go(func() {
				for range count {
					req := pbutils.Clone(users[i]).(*corev1.User)
					req.Metadata.DisplayName = utilrand.GetRandomStringCanonical(8)
					updated, _, err := srv.doUpdate(ctx, req, api, version, kind)
					if !assert.Nil(t, err, "%+v", err) {
						return
					}
					users[i] = updated
				}
			})
			for range 3 {
				wg.Go(func() {
					for range count {
						_, err := srv.doGet(ctx, &rmetav1.GetOptions{Name: usr.GetMetadata().Name}, api, version, kind)
						assert.Nil(t, err, "%+v", err)
						items, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
						assert.Nil(t, err, "%+v", err)
						assert.Len(t, items, len(users))
						items, _, _, _, err = srv.doListAfterID(ctx, api, version, kind, 0, 500)
						assert.Nil(t, err, "%+v", err)
						assert.Len(t, items, len(users))
					}
				})
			}
		}
		wg.Wait()
		close(doneCh)
		monitor.Wait()
		requireNoDBSlots(t, srv.dbLimiter)

		return maxOpen, maxInUse
	}

	maxOpen, maxInUse := run(5)
	assert.LessOrEqual(t, maxInUse, dbMaxConns)
	assert.LessOrEqual(t, maxOpen, dbMaxConns)

	srv.db.SetConnMaxLifetime(10 * time.Millisecond)
	run(2)
}

func TestDBBlockedWrites(t *testing.T) {
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser

	usr, err := srv.doCreate(ctx, newTestUser("db-blocked"), api, version, kind)
	require.Nil(t, err)

	db, err := postgresutils.NewDB()
	require.Nil(t, err)
	t.Cleanup(func() { db.Close() })
	tx, err := db.BeginTx(ctx, nil)
	require.Nil(t, err)
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, "LOCK TABLE octelium_resources IN SHARE MODE")
	require.Nil(t, err)

	var wg sync.WaitGroup
	for i := range 2 * dbMaxConns {
		wg.Go(func() {
			_, err := srv.doCreate(ctx, newTestUser(fmt.Sprintf("db-blocked-%d", i)), api, version, kind)
			assert.Nil(t, err, "%+v", err)
		})
	}
	require.Eventually(t, func() bool {
		return len(srv.dbLimiter.slots[dbOpWrite][0]) == dbMaxConns/2
	}, 10*time.Second, 10*time.Millisecond)

	{
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_, err := srv.doGet(ctx, &rmetav1.GetOptions{Uid: usr.GetMetadata().Uid}, api, version, kind)
		assert.Nil(t, err, "%+v", err)
		_, _, err = srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
		assert.Nil(t, err, "%+v", err)
		_, _, _, _, err = srv.doListAfterID(ctx, api, version, kind, 0, 500)
		assert.Nil(t, err, "%+v", err)
	}

	require.Nil(t, tx.Rollback())
	wg.Wait()
	items, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
	require.Nil(t, err)
	assert.Len(t, items, 1+2*dbMaxConns)
	requireNoDBSlots(t, srv.dbLimiter)
}

func TestDBBlockedSecretManager(t *testing.T) {
	srv := newTestServer(t, nil)
	backend := newTstSecretMan(t)
	blockCh := make(chan struct{})
	var isReadBlocked, isWriteBlocked atomic.Bool
	var blocked atomic.Int64
	wait := func(ctx context.Context, isBlocked *atomic.Bool) error {
		if !isBlocked.Load() {
			return nil
		}
		blocked.Add(1)
		select {
		case <-blockCh:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	srv.hasSecretManager = true
	srv.secretmanC = &testSecretManClient{
		get: func(ctx context.Context, req *csecretmanv1.GetSecretRequest) (*csecretmanv1.GetSecretResponse, error) {
			if err := wait(ctx, &isReadBlocked); err != nil {
				return nil, err
			}
			return backend.GetSecret(ctx, req)
		},
		list: func(ctx context.Context, req *csecretmanv1.ListSecretRequest) (*csecretmanv1.ListSecretResponse, error) {
			if err := wait(ctx, &isReadBlocked); err != nil {
				return nil, err
			}
			return backend.ListSecret(ctx, req)
		},
		set: func(ctx context.Context, req *csecretmanv1.SetSecretRequest) (*csecretmanv1.SetSecretResponse, error) {
			if err := wait(ctx, &isWriteBlocked); err != nil {
				return nil, err
			}
			return backend.SetSecret(ctx, req)
		},
		delete: backend.DeleteSecret,
	}
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindSecret

	usr, err := srv.doCreate(ctx, newTestUser("db-secret-manager"), api, version, ucorev1.KindUser)
	require.Nil(t, err)
	var secrets []umetav1.ResourceObjectI
	for i := range 2 * dbMaxConns {
		secret, err := srv.doCreate(ctx, newTstSecret(fmt.Sprintf("db-secret-%d", i)), api, version, kind)
		require.Nil(t, err)
		secrets = append(secrets, secret)
	}

	checkUser := func() {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		req := pbutils.Clone(usr).(*corev1.User)
		req.Metadata.DisplayName = utilrand.GetRandomStringCanonical(8)
		usr, _, err = srv.doUpdate(ctx, req, api, version, ucorev1.KindUser)
		require.Nil(t, err, "%+v", err)
		_, _, err = srv.doList(ctx, &rmetav1.ListOptions{}, api, version, ucorev1.KindUser)
		assert.Nil(t, err, "%+v", err)
		_, _, _, _, err = srv.doListAfterID(ctx, api, version, ucorev1.KindUser, 0, 500)
		assert.Nil(t, err, "%+v", err)
	}

	isReadBlocked.Store(true)
	var wg sync.WaitGroup
	for _, secret := range secrets {
		wg.Go(func() {
			_, err := srv.doGet(ctx, &rmetav1.GetOptions{Uid: secret.GetMetadata().Uid}, api, version, kind)
			assert.Nil(t, err, "%+v", err)
		})
		wg.Go(func() {
			_, _, err := srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
			assert.Nil(t, err, "%+v", err)
		})
		wg.Go(func() {
			_, _, _, _, err := srv.doListAfterID(ctx, api, version, kind, 0, 500)
			assert.Nil(t, err, "%+v", err)
		})
	}
	require.Eventually(t, func() bool {
		return blocked.Load() == int64(3*len(secrets))
	}, 5*time.Second, 10*time.Millisecond)
	requireNoDBSlots(t, srv.dbLimiter)
	checkUser()
	isReadBlocked.Store(false)
	close(blockCh)
	wg.Wait()

	blockCh = make(chan struct{})
	isWriteBlocked.Store(true)
	for _, secret := range secrets {
		wg.Go(func() {
			req := pbutils.Clone(secret).(*corev1.Secret)
			req.Data = &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: "updated"}}
			ret, _, err := srv.doUpdate(ctx, req, api, version, kind)
			if assert.Nil(t, err, "%+v", err) {
				assert.Equal(t, "updated", ret.(*corev1.Secret).Data.GetValue())
			}
		})
	}
	require.Eventually(t, func() bool {
		return len(srv.dbLimiter.slots[dbOpSecretUpdate][0]) == dbMaxConns/4
	}, 5*time.Second, 10*time.Millisecond)
	checkUser()
	isWriteBlocked.Store(false)
	close(blockCh)
	wg.Wait()

	stale := pbutils.Clone(secrets[0]).(*corev1.Secret)
	stale.Data = &corev1.Secret_Data{Type: &corev1.Secret_Data_Value{Value: "stale"}}
	_, _, err = srv.doUpdate(ctx, stale, api, version, kind)
	assert.Equal(t, codes.OutOfRange, status.Code(err), "%+v", err)
	_, err = srv.lockResourceVersion(ctx, stale, "changed", api, version, kind)
	assert.Equal(t, codes.OutOfRange, status.Code(err), "%+v", err)
	requireNoDBSlots(t, srv.dbLimiter)
}

func TestDBSlotsReleased(t *testing.T) {
	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser

	usr, err := srv.doCreate(ctx, newTestUser("db-slots"), api, version, kind)
	require.Nil(t, err)
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	run := func() {
		for _, ctx := range []context.Context{ctx, canceledCtx} {
			srv.doGet(ctx, &rmetav1.GetOptions{Uid: usr.GetMetadata().Uid}, api, version, kind)
			srv.doGet(ctx, &rmetav1.GetOptions{Name: "not-found"}, api, version, kind)
			srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
			srv.doList(ctx, &rmetav1.ListOptions{Paginate: true, Page: 9}, api, version, kind)
			srv.doListAfterID(ctx, api, version, kind, 0, 1)
			srv.doCreate(ctx, newTestUser("db-slots"), api, version, kind)
			srv.doExec(ctx, "INVALID")
			srv.doExec(ctx, "INSERT INTO octelium_resources (uid, created_at) VALUES ('uid', now()), ('uid', now())")
			srv.doExistsByUID(ctx, usr.GetMetadata().Uid)
			srv.lockResourceVersion(ctx, usr, "changed", api, version, kind)
			if tx, err := srv.lockResourceVersion(ctx, usr, usr.GetMetadata().ResourceVersion, api, version, kind); err == nil {
				require.Len(t, srv.dbLimiter.slots[dbOpSecretUpdate][0], 1)
				tx.Commit(ctx)
				requireNoDBSlots(t, srv.dbLimiter)
				tx.Rollback()
			}
			requireNoDBSlots(t, srv.dbLimiter)
		}
	}

	run()
	_, err = srv.db.ExecContext(ctx, "INSERT INTO octelium_resources (uid, created_at, api, version, kind, resource) "+
		`VALUES ('invalid', now(), 'core', 'v1', 'User', '{"metadata": []}')`)
	require.Nil(t, err)
	_, _, err = srv.doList(ctx, &rmetav1.ListOptions{}, api, version, kind)
	assert.Equal(t, codes.Internal, status.Code(err))
	_, _, _, _, err = srv.doListAfterID(ctx, api, version, kind, 0, 500)
	assert.Equal(t, codes.Internal, status.Code(err))
	requireNoDBSlots(t, srv.dbLimiter)

	proxy.stop()
	run()
	proxy.start(t)
}

func TestDBHungConnections(t *testing.T) {
	proxy := newTstDBProxy(t)
	srv := newTestServer(t, nil)
	ctx := t.Context()
	const api, version, kind = ucorev1.API, ucorev1.Version, ucorev1.KindUser

	usr, err := srv.doCreate(ctx, newTestUser("db-hung"), api, version, kind)
	require.Nil(t, err)
	getUser := func() error {
		_, err := srv.doGet(ctx, &rmetav1.GetOptions{Uid: usr.GetMetadata().Uid}, api, version, kind)
		return err
	}

	var wg sync.WaitGroup
	for range dbMaxConns {
		wg.Go(func() {
			_, err := srv.db.ExecContext(ctx, "SELECT pg_sleep(0.5)")
			assert.Nil(t, err)
		})
	}
	wg.Wait()
	require.Equal(t, dbMaxConns, srv.db.Stats().Idle)

	srv.dbLimiter.maxHold = 2 * time.Second
	proxy.freeze()

	for range dbMaxConns {
		wg.Go(func() {
			if err := getUser(); err != nil {
				assert.Equal(t, codes.Unavailable, status.Code(err), "%+v", err)
			}
		})
	}
	require.Eventually(t, func() bool {
		return srv.db.Stats().InUse == dbMaxConns
	}, 10*time.Second, 10*time.Millisecond)

	startedAt := time.Now()
	err = getUser()
	assert.Nil(t, err, "%+v", err)
	assert.Greater(t, time.Since(startedAt), time.Second)
	assert.Less(t, time.Since(startedAt), 5*time.Second)

	startedAt = time.Now()
	assert.Nil(t, getUser())
	assert.Less(t, time.Since(startedAt), time.Second)

	proxy.stop()
	proxy.start(t)
	wg.Wait()
	requireNoDBSlots(t, srv.dbLimiter)
}
