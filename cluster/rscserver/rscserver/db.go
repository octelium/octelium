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
	"sync"
	"time"

	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/postgresutils"
	"github.com/octelium/octelium/cluster/rscserver/rscserver/rerr"
	"github.com/pkg/errors"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	dbMaxConns        = 32
	dbConnMaxIdleTime = 1 * time.Minute
	dbConnMaxLifetime = 30 * time.Minute
	dbConnWaitTimeout = 10 * time.Second
	dbConnMaxHold     = 30 * time.Second
	dbConnUserTimeout = 10 * time.Second
)

type dbOp string

const (
	dbOpGet          dbOp = "GET"
	dbOpList         dbOp = "LIST"
	dbOpWrite        dbOp = "WRITE"
	dbOpSecretUpdate dbOp = "SECRET_UPDATE"
	dbOpWatch        dbOp = "WATCH"
)

type dbLimiter struct {
	slots       map[dbOp][]chan struct{}
	waitTimeout time.Duration
	maxHold     time.Duration
}

func newDBLimiter(maxConns int) *dbLimiter {
	connCh := make(chan struct{}, maxConns)

	withLimit := func(limit int) []chan struct{} {
		return []chan struct{}{make(chan struct{}, limit), connCh}
	}

	return &dbLimiter{
		slots: map[dbOp][]chan struct{}{
			dbOpGet:          {connCh},
			dbOpList:         withLimit(maxConns / 2),
			dbOpWrite:        withLimit(maxConns / 2),
			dbOpSecretUpdate: withLimit(maxConns / 4),
			dbOpWatch:        withLimit(maxConns / 4),
		},
		waitTimeout: dbConnWaitTimeout,
		maxHold:     dbConnMaxHold,
	}
}

func (l *dbLimiter) acquire(ctx context.Context, op dbOp) (func(), error) {
	operationAttr := metrics.AttrOperation.String(string(op))
	defer metrics.StorageConnectionWaitDuration.RecordSince(ctx, time.Now(), operationAttr)

	slots := l.slots[op]
	acquired := 0

	release := sync.OnceFunc(func() {
		for _, slot := range slots[:acquired] {
			<-slot
		}
	})

	var timeoutCh <-chan time.Time
	if op != dbOpWatch {
		timer := time.NewTimer(l.waitTimeout)
		defer timer.Stop()
		timeoutCh = timer.C
	}

	for _, slot := range slots {
		select {
		case slot <- struct{}{}:
			acquired++
		case <-ctx.Done():
			release()
			return nil, status.FromContextError(ctx.Err()).Err()
		case <-timeoutCh:
			release()
			metrics.StorageConnectionTimeouts.Add(ctx, 1, operationAttr)
			return nil, rerr.UnavailableWithErr(
				errors.Errorf("Timed out while waiting for a Postgres connection"))
		}
	}

	holdTimer := time.AfterFunc(l.maxHold, release)

	return func() {
		holdTimer.Stop()
		release()
	}, nil
}

type dbTx struct {
	*sql.Tx
	release func()
}

func (t *dbTx) Commit(ctx context.Context) error {
	defer t.release()

	startedAt := time.Now()
	err := t.Tx.Commit()
	recordPostgresOperation(ctx, startedAt, "COMMIT", err)

	return err
}

func (t *dbTx) Rollback() error {
	defer t.release()
	return t.Tx.Rollback()
}

func (s *Server) getDBConn(ctx context.Context) (*sql.Conn, error) {
	for range s.db.Stats().Idle + 1 {
		conn, err := s.db.Conn(ctx)
		if err != nil {
			return nil, err
		}

		err = conn.PingContext(ctx)
		if err == nil {
			return conn, nil
		}

		conn.Close()

		if ctx.Err() != nil || !errors.Is(err, driver.ErrBadConn) {
			return nil, err
		}
	}

	return nil, driver.ErrBadConn
}

func (s *Server) doExec(ctx context.Context, sqln string, sqlargs ...any) (sql.Result, error) {
	release, err := s.dbLimiter.acquire(ctx, dbOpWrite)
	if err != nil {
		return nil, err
	}
	defer release()

	startedAt := time.Now()

	conn, err := s.getDBConn(ctx)
	if err != nil {
		recordPostgresOperation(ctx, startedAt, sqln, err)
		return nil, getDBErr(ctx, err)
	}
	defer conn.Close()
	defer onPanic(func() {
		dropDBConn(conn)
	})

	ret, err := conn.ExecContext(ctx, sqln, sqlargs...)
	recordPostgresOperation(ctx, startedAt, sqln, err)
	if err != nil {
		if postgresutils.IsUniqueViolation(err) {
			return nil, err
		}

		if postgresutils.IsReadOnly(err) {
			dropDBConn(conn)
		}

		return nil, getDBWriteErr(ctx, err)
	}

	return ret, nil
}

func dropDBConn(conn *sql.Conn) {
	conn.Raw(func(any) error {
		return driver.ErrBadConn
	})
}

func getDBErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return status.FromContextError(ctxErr).Err()
	}

	if postgresutils.IsUnavailable(err) {
		return rerr.UnavailableWithErr(err)
	}

	zap.L().Warn("Postgres error", zap.Error(err))

	return status.Error(codes.Internal, "Internal database error")
}

func getDBWriteErr(ctx context.Context, err error) error {
	if postgresutils.IsTransientRejection(err) {
		return getDBErr(ctx, err)
	}

	return rerr.WithoutRetry(getDBErr(ctx, err))
}
