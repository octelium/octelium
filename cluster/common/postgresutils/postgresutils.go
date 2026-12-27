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

package postgresutils

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/lib/pq/pqerror"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

const tableTmpl = `CREATE TABLE IF NOT EXISTS %s (
    id BIGSERIAL PRIMARY KEY,
    uid TEXT UNIQUE NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    api TEXT,
    version TEXT,
    kind TEXT,
    resource JSONB
)`

const hasIndexTmpl = `SELECT EXISTS (SELECT 1 FROM pg_index AS i JOIN pg_class AS c ON c.oid = i.indexrelid
	WHERE i.indrelid = to_regclass('%s') AND c.relname = '%s')`

const indexTmpl = `SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = %d;
CREATE %s IF NOT EXISTS %s ON %s %s;`

const indexAttempts = 3
const indexRetryInterval = 1 * time.Second

type tableIndex struct {
	name       string
	def        string
	timeout    time.Duration
	isUnique   bool
	isOptional bool
}

var tableIndexes = []*tableIndex{
	{
		name:    "name",
		def:     "((resource->'metadata'->>'name'))",
		timeout: 90 * time.Second,
	},
	{
		name:    "uid",
		def:     "((resource->'metadata'->>'uid'))",
		timeout: 90 * time.Second,
	},
	{
		name:    "created_at_ts",
		def:     "(created_at)",
		timeout: 90 * time.Second,
	},
	{
		name: "api_version_kind_name",
		def: `(api COLLATE "C", version COLLATE "C", kind COLLATE "C",
	((resource->'metadata'->>'name')) COLLATE "C")`,
		timeout:  90 * time.Second,
		isUnique: true,
	},
	{
		name:       "api_version_kind_id",
		def:        "(api, version, kind, id) WHERE id > 0",
		timeout:    10 * time.Second,
		isOptional: true,
	},
}

var Tables = []string{
	"octelium_resources",
}

func Migrate(ctx context.Context, db *sql.DB) error {
	for _, table := range Tables {
		if err := migrateTable(ctx, db, table); err != nil {
			return err
		}

		if err := migrateIndexes(ctx, db, table); err != nil {
			return err
		}
	}

	return nil
}

func migrateTable(ctx context.Context, db *sql.DB, table string) error {
	sqln := fmt.Sprintf(tableTmpl, table)

	_, err := db.ExecContext(ctx, sqln)
	if pq.As(err, pqerror.UniqueViolation, pqerror.DuplicateTable, pqerror.DuplicateObject) != nil {
		_, err = db.ExecContext(ctx, sqln)
	}

	return err
}

func migrateIndexes(ctx context.Context, db *sql.DB, table string) error {
	for _, idx := range tableIndexes {
		idxName := fmt.Sprintf("idx_%s_%s", table, idx.name)

		err := setIndex(ctx, db, table, idxName, idx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			continue
		}

		if pqErr := pq.As(err, pqerror.UniqueViolation); pqErr != nil {
			if pqErr.Constraint == idxName {
				zap.L().Error("Could not enforce unique resource names. Duplicate resource names must be removed",
					zap.String("table", table), zap.String("detail", pqErr.Detail))
			}
			continue
		}

		isLocked := pq.As(err, pqerror.LockNotAvailable) != nil
		if !isLocked && !idx.isOptional && pq.As(err, pqerror.QueryCanceled) == nil {
			return err
		}

		zap.L().Warn("Could not create index. Trying again at the next start",
			zap.String("table", table), zap.String("index", idxName), zap.Error(err))

		if isLocked {
			return nil
		}
	}

	return nil
}

func setIndex(ctx context.Context, db *sql.DB, table, idxName string, idx *tableIndex) error {
	kind := "INDEX"
	if idx.isUnique {
		kind = "UNIQUE INDEX"
	}

	var err error
	for i := range indexAttempts {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(indexRetryInterval):
			}
		}

		var exists bool
		if err := db.QueryRowContext(ctx,
			fmt.Sprintf(hasIndexTmpl, table, idxName)).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return nil
		}

		_, err = db.ExecContext(ctx, fmt.Sprintf(indexTmpl,
			idx.timeout.Milliseconds(), kind, idxName, table, idx.def))
		if pq.As(err, pqerror.LockNotAvailable) == nil {
			return err
		}
	}

	return err
}

func IsUniqueViolation(err error) bool {
	return pq.As(err, pqerror.UniqueViolation) != nil
}

func IsReadOnly(err error) bool {
	return pq.As(err, pqerror.ReadOnlySQLTransaction) != nil
}

func IsTransientRejection(err error) bool {
	return pq.As(err,
		pqerror.ReadOnlySQLTransaction,
		pqerror.TRSerializationFailure,
		pqerror.TRDeadlockDetected,
		pqerror.TooManyConnections,
		pqerror.AdminShutdown,
		pqerror.CrashShutdown,
		pqerror.CannotConnectNow,
	) != nil
}

func IsUnavailable(err error) bool {
	if pqErr := pq.As(err); pqErr != nil {
		return IsTransientRejection(err) ||
			strings.HasPrefix(string(pqErr.Code), string(pqerror.ClassConnectionException))
	}

	if errors.Is(err, driver.ErrBadConn) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	var netErr net.Error
	return errors.As(err, &netErr)
}

func getPostgresURL(noDB bool) string {

	return GetPostgresURLFromArgs(&PostgresDBArgs{
		Username: func() string {
			ev := os.Getenv("OCTELIUM_POSTGRES_USERNAME")
			if ev != "" {
				return ev
			}

			return "postgres"
		}(),
		Password: os.Getenv("OCTELIUM_POSTGRES_PASSWORD"),
		Host: func() string {
			ev := os.Getenv("OCTELIUM_POSTGRES_HOST")
			if ev != "" {
				return ev
			}

			return "octelium-deps-postgresql.octelium.svc"
		}(),
		NoSSL: func() bool {
			return os.Getenv("OCTELIUM_POSTGRES_NOSSL") == "true"
		}(),
		DB: func() string {
			if noDB {
				return ""
			}
			return os.Getenv("OCTELIUM_POSTGRES_DATABASE")
		}(),
		Port: func() int {
			ev := os.Getenv("OCTELIUM_POSTGRES_PORT")
			if ev == "" || ev == "0" {
				return 5432
			}

			port, _ := strconv.Atoi(ev)
			if port == 0 {
				return 5432
			}

			return port
		}(),
	})
}

type PostgresDBArgs struct {
	Username string
	Password string
	Port     int
	Host     string
	DB       string
	NoSSL    bool
}

func GetPostgresURLFromArgs(a *PostgresDBArgs) string {
	if a == nil {
		return ""
	}

	if a.Username == "" {
		a.Username = "postgres"
	}

	if a.Port == 0 {
		a.Port = 5432
	}

	ret := url.URL{
		Scheme: "postgres",
		Path:   a.DB,
		Host:   net.JoinHostPort(a.Host, fmt.Sprintf("%d", a.Port)),
		User: func() *url.Userinfo {
			if a.Password == "" {
				return url.User(a.Username)
			} else {
				return url.UserPassword(a.Username, a.Password)
			}
		}(),
	}

	if a.NoSSL {
		q := ret.Query()
		q.Set("sslmode", "disable")
		ret.RawQuery = q.Encode()
	} else {
		q := ret.Query()
		q.Set("sslmode", "require")
		ret.RawQuery = q.Encode()
	}

	return ret.String()
}

func NewDBWithURL(url string) (*sql.DB, error) {
	return sql.Open("postgres", url)
}

func NewDB() (*sql.DB, error) {
	return sql.Open("postgres", getPostgresURL(false))
}

const connectTimeout = 10 * time.Second

func NewDBWithDialer(dialer pq.Dialer) (*sql.DB, error) {
	cfg, err := pq.NewConfig(getPostgresURL(false))
	if err != nil {
		return nil, err
	}

	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = connectTimeout
	}

	connector, err := pq.NewConnectorConfig(cfg)
	if err != nil {
		return nil, err
	}
	connector.Dialer(dialer)
	return sql.OpenDB(connector), nil
}

func NewDBWithNODB() (*sql.DB, error) {
	return sql.Open("postgres", getPostgresURL(true))
}
