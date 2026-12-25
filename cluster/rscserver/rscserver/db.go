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

	"github.com/octelium/octelium/cluster/common/postgresutils"
	"github.com/octelium/octelium/cluster/rscserver/rscserver/rerr"
	"github.com/pkg/errors"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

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
	conn, err := s.getDBConn(ctx)
	if err != nil {
		return nil, getDBErr(ctx, err)
	}
	defer conn.Close()

	ret, err := conn.ExecContext(ctx, sqln, sqlargs...)
	if err != nil {
		if postgresutils.IsUniqueViolation(err) {
			return nil, err
		}

		if postgresutils.IsReadOnly(err) {
			conn.Raw(func(any) error {
				return driver.ErrBadConn
			})
		}

		return nil, getDBWriteErr(ctx, err)
	}

	return ret, nil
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
