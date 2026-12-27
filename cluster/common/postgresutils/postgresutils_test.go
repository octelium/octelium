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
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/lib/pq/pqerror"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestPostgresURL(t *testing.T) {
	assert.Empty(t, GetPostgresURLFromArgs(nil))
	for _, host := range []string{"db.example.com", "2001:db8::1"} {
		for _, noSSL := range []bool{true, false} {
			args := &PostgresDBArgs{Host: host, Username: "user:@/?#", Password: "password:@/?#", DB: "database?sslmode=disable", NoSSL: noSSL}
			u, err := url.Parse(GetPostgresURLFromArgs(args))
			assert.Nil(t, err)
			assert.Equal(t, "postgres", u.Scheme)
			assert.Equal(t, host, u.Hostname())
			assert.Equal(t, "5432", u.Port())
			assert.Equal(t, args.Username, u.User.Username())
			password, ok := u.User.Password()
			assert.True(t, ok)
			assert.Equal(t, args.Password, password)
			assert.Equal(t, "/"+args.DB, u.Path)
			wantSSL := "require"
			if noSSL {
				wantSSL = "disable"
			}
			assert.Equal(t, wantSSL, u.Query().Get("sslmode"))
		}
	}
	u, err := url.Parse(GetPostgresURLFromArgs(&PostgresDBArgs{Host: "localhost"}))
	assert.Nil(t, err)
	assert.Equal(t, "postgres", u.User.Username())
	_, ok := u.User.Password()
	assert.False(t, ok)
}

func TestPostgresEnvironment(t *testing.T) {
	for _, name := range []string{"USERNAME", "PASSWORD", "HOST", "NOSSL", "DATABASE", "PORT"} {
		t.Setenv("OCTELIUM_POSTGRES_"+name, "")
	}
	u, err := url.Parse(getPostgresURL(false))
	assert.Nil(t, err)
	assert.Equal(t, "octelium-deps-postgresql.octelium.svc", u.Hostname())
	assert.Equal(t, "5432", u.Port())
	t.Setenv("OCTELIUM_POSTGRES_DATABASE", "database")
	t.Setenv("OCTELIUM_POSTGRES_HOST", "localhost")
	t.Setenv("OCTELIUM_POSTGRES_USERNAME", "user")
	t.Setenv("OCTELIUM_POSTGRES_NOSSL", "true")
	for _, tc := range []struct{ input, want string }{{"", "5432"}, {"0", "5432"}, {"invalid", "5432"}, {"5433", "5433"}} {
		t.Setenv("OCTELIUM_POSTGRES_PORT", tc.input)
		u, err := url.Parse(getPostgresURL(false))
		assert.Nil(t, err)
		assert.Equal(t, tc.want, u.Port())
		assert.Equal(t, "/database", u.Path)
		assert.Equal(t, "disable", u.Query().Get("sslmode"))
		u, err = url.Parse(getPostgresURL(true))
		assert.Nil(t, err)
		assert.Empty(t, u.Path)
	}
	db, err := NewDB()
	assert.Nil(t, err)
	assert.Nil(t, db.Close())
	db, err = NewDBWithNODB()
	assert.Nil(t, err)
	assert.Nil(t, db.Close())
	db, err = NewDBWithURL("postgres://%")
	assert.Nil(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	assert.NotNil(t, db.PingContext(ctx))
	assert.Nil(t, db.Close())
}

func TestConnectTimeout(t *testing.T) {
	for env, want := range map[string]time.Duration{"0": connectTimeout, "3": 3 * time.Second} {
		t.Setenv("PGCONNECT_TIMEOUT", env)
		dialer := &timeoutDialer{}
		db, err := NewDBWithDialer(dialer)
		assert.Nil(t, err)
		assert.NotNil(t, db.PingContext(t.Context()))
		assert.InDelta(t, want.Seconds(), dialer.timeout.Seconds(), 1)
		assert.Nil(t, db.Close())
	}
}

type timeoutDialer struct {
	timeout time.Duration
}

func (d *timeoutDialer) Dial(network, address string) (net.Conn, error) {
	return nil, errors.New("dial")
}

func (d *timeoutDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	d.timeout = timeout
	return nil, errors.New("dial")
}

func TestErrors(t *testing.T) {
	for _, tc := range []struct {
		err         error
		unavailable bool
		rejection   bool
		readOnly    bool
	}{
		{err: nil},
		{err: errors.New("err")},
		{err: sql.ErrNoRows},
		{err: context.Canceled},
		{err: &pq.Error{}},
		{err: &pq.Error{Code: pqerror.UniqueViolation}},
		{err: &pq.Error{Code: pqerror.InvalidPassword}},
		{err: &pq.Error{Code: pqerror.TRStatementCompletionUnknown}},
		{err: driver.ErrBadConn, unavailable: true},
		{err: io.EOF, unavailable: true},
		{err: io.ErrUnexpectedEOF, unavailable: true},
		{err: &net.OpError{Op: "dial", Err: errors.New("refused")}, unavailable: true},
		{err: &pq.Error{Code: pqerror.ConnectionFailure}, unavailable: true},
		{err: &pq.Error{Code: pqerror.TooManyConnections}, unavailable: true, rejection: true},
		{err: &pq.Error{Code: pqerror.AdminShutdown}, unavailable: true, rejection: true},
		{err: &pq.Error{Code: pqerror.CannotConnectNow}, unavailable: true, rejection: true},
		{err: &pq.Error{Code: pqerror.TRSerializationFailure}, unavailable: true, rejection: true},
		{err: &pq.Error{Code: pqerror.TRDeadlockDetected}, unavailable: true, rejection: true},
		{err: &pq.Error{Code: pqerror.ReadOnlySQLTransaction}, unavailable: true, rejection: true, readOnly: true},
	} {
		for _, err := range []error{tc.err, errors.Wrap(tc.err, "wrapped")} {
			assert.Equal(t, tc.unavailable, IsUnavailable(err), "%+v", tc.err)
			assert.Equal(t, tc.rejection, IsTransientRejection(err), "%+v", tc.err)
			assert.Equal(t, tc.readOnly, IsReadOnly(err), "%+v", tc.err)
		}
	}
}

const tstNameIndex = "idx_octelium_resources_name"
const tstUniqueNameIndex = "idx_octelium_resources_api_version_kind_name"
const tstListIndex = "idx_octelium_resources_api_version_kind_id"

const tstReleasedSchema = `
CREATE TABLE IF NOT EXISTS octelium_resources (
    id BIGSERIAL PRIMARY KEY,
		uid TEXT UNIQUE NOT NULL,
		created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
		api TEXT,
		version TEXT,
		kind TEXT,
    resource JSONB
);

CREATE INDEX IF NOT EXISTS idx_octelium_resources_name ON octelium_resources((resource->'metadata'->>'name'));
CREATE INDEX IF NOT EXISTS idx_octelium_resources_uid ON octelium_resources((resource->'metadata'->>'uid'));
CREATE INDEX IF NOT EXISTS idx_octelium_resources_created_at_ts ON octelium_resources(created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_octelium_resources_api_version_kind_name ON octelium_resources
	(api COLLATE "C", version COLLATE "C", kind COLLATE "C", ((resource->'metadata'->>'name')) COLLATE "C")`

func newTstDB(t *testing.T) *sql.DB {
	t.Helper()
	args := &PostgresDBArgs{Host: "localhost", Username: "postgres", Password: "postgres", NoSSL: true}
	admin, err := NewDBWithURL(GetPostgresURLFromArgs(args))
	require.Nil(t, err)
	args.DB = "octelium" + utilrand.GetRandomStringLowercase(10)
	_, err = admin.ExecContext(t.Context(), "CREATE DATABASE "+args.DB)
	require.Nil(t, err)
	db, err := NewDBWithURL(GetPostgresURLFromArgs(args))
	require.Nil(t, err)
	t.Cleanup(func() {
		assert.Nil(t, db.Close())
		_, err := admin.Exec("DROP DATABASE " + args.DB + " WITH (FORCE)")
		assert.Nil(t, err)
		assert.Nil(t, admin.Close())
	})

	return db
}

func newTstReleasedDB(t *testing.T) *sql.DB {
	t.Helper()
	db := newTstDB(t)
	_, err := db.ExecContext(t.Context(), tstReleasedSchema)
	require.Nil(t, err)
	for i := range 100 {
		require.Nil(t, insertTstResource(t.Context(), db, fmt.Sprintf("legacy-%d", i)))
	}

	return db
}

func insertTstResource(ctx context.Context, db *sql.DB, name string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO octelium_resources (uid, created_at, api, version, kind, resource)
		VALUES ($1, now(), 'core', 'v1', 'User', jsonb_build_object('metadata', jsonb_build_object('name', $1::text, 'uid', $1::text)))`, name)
	return err
}

func dropTstIndex(t *testing.T, db *sql.DB, name string) {
	t.Helper()
	_, err := db.ExecContext(t.Context(), "DROP INDEX "+name)
	require.Nil(t, err)
}

func getTstRows(t *testing.T, db *sql.DB, sqln string) map[string]string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), sqln)
	require.Nil(t, err)
	defer rows.Close()
	ret := map[string]string{}
	for rows.Next() {
		var key, val string
		require.Nil(t, rows.Scan(&key, &val))
		ret[key] = val
	}
	require.Nil(t, rows.Err())
	return ret
}

func getTstIndexes(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	return getTstRows(t, db, `SELECT c.relname, concat_ws(' ', pg_get_indexdef(i.indexrelid), i.indisvalid, i.indisready, i.indisunique)
		FROM pg_index AS i JOIN pg_class AS c ON c.oid = i.indexrelid WHERE i.indrelid = to_regclass('octelium_resources')`)
}

func getTstColumns(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	return getTstRows(t, db, `SELECT column_name, concat_ws(' ', ordinal_position, data_type, is_nullable, column_default)
		FROM information_schema.columns WHERE table_name = 'octelium_resources'`)
}

func getTstFiles(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	return getTstRows(t, db, `SELECT relname, concat_ws(' ', oid, relfilenode) FROM pg_class
		WHERE relname LIKE '%octelium_resources%' AND relname <> '`+tstListIndex+`'`)
}

func countTstResources(t *testing.T, db *sql.DB) int {
	t.Helper()
	var ret int
	require.Nil(t, db.QueryRowContext(t.Context(), "SELECT count(*) FROM octelium_resources").Scan(&ret))
	return ret
}

func beginTstWrite(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.Nil(t, err)
	t.Cleanup(func() { tx.Rollback() })
	_, err = tx.ExecContext(t.Context(), "UPDATE octelium_resources SET kind = kind WHERE uid = 'legacy-0'")
	require.Nil(t, err)
	return tx
}

func setTstIndexTrigger(t *testing.T, db *sql.DB, name, body string) {
	t.Helper()
	_, err := db.ExecContext(t.Context(), fmt.Sprintf(`CREATE FUNCTION tst_index() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN
		IF EXISTS (SELECT 1 FROM pg_event_trigger_ddl_commands() WHERE object_identity LIKE '%%.%s') THEN %s END IF; END $$;
		CREATE EVENT TRIGGER tst_index ON ddl_command_end WHEN TAG IN ('CREATE INDEX') EXECUTE FUNCTION tst_index()`, name, body))
	require.Nil(t, err)
}

func dropTstIndexTrigger(t *testing.T, db *sql.DB) {
	t.Helper()
	_, err := db.ExecContext(t.Context(), "DROP EVENT TRIGGER tst_index; DROP FUNCTION tst_index")
	require.Nil(t, err)
}

func checkTstLiveWrites(t *testing.T, db *sql.DB, maxDuration time.Duration, runFn func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	type result struct {
		count   int
		longest time.Duration
		err     error
	}
	before := countTstResources(t, db)
	doneCh := make(chan result, 1)
	go func() {
		ret := result{}
		for ctx.Err() == nil && ret.err == nil {
			startedAt := time.Now()
			ret.err = insertTstResource(t.Context(), db, fmt.Sprintf("live-%d-%d", before, ret.count))
			ret.count = ret.count + 1
			ret.longest = max(ret.longest, time.Since(startedAt))
			time.Sleep(time.Millisecond)
		}
		doneCh <- ret
	}()
	runFn()
	cancel()
	ret := <-doneCh
	assert.Nil(t, ret.err, "%+v", ret.err)
	assert.Less(t, ret.longest, maxDuration)
	assert.Equal(t, before+ret.count, countTstResources(t, db))
}

func observeTstLogs(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zap.WarnLevel)
	t.Cleanup(zap.ReplaceGlobals(zap.New(core)))
	return logs
}

func TestMigrate(t *testing.T) {
	logs := observeTstLogs(t)
	ctx := t.Context()

	released := newTstReleasedDB(t)
	columns, want, files := getTstColumns(t, released), getTstIndexes(t, released), getTstFiles(t, released)
	require.Len(t, columns, 7)
	require.Len(t, want, 6)
	require.Len(t, files, 8)

	db := newTstDB(t)
	require.Nil(t, Migrate(ctx, db))
	indexes := getTstIndexes(t, db)
	assert.Contains(t, indexes[tstListIndex], "(api, version, kind, id) WHERE (id > 0) t t f")
	want[tstListIndex] = indexes[tstListIndex]
	assert.Equal(t, want, indexes)
	assert.Equal(t, columns, getTstColumns(t, db))

	released.SetMaxOpenConns(1)
	for range 3 {
		require.Nil(t, Migrate(ctx, released))
		assert.Equal(t, want, getTstIndexes(t, released))
		assert.Equal(t, columns, getTstColumns(t, released))
		assert.Equal(t, files, getTstFiles(t, released))
		assert.Equal(t, 100, countTstResources(t, released))
		for _, name := range []string{"lock_timeout", "statement_timeout"} {
			var val string
			require.Nil(t, released.QueryRowContext(ctx, "SHOW "+name).Scan(&val))
			assert.Equal(t, "0", val, name)
		}
	}
	released.SetMaxOpenConns(0)
	_, err := released.ExecContext(ctx, tstReleasedSchema)
	require.Nil(t, err)
	assert.Equal(t, want, getTstIndexes(t, released))
	assert.Zero(t, logs.Len(), "%+v", logs.All())
}

func TestMigrateNoLock(t *testing.T) {
	logs := observeTstLogs(t)
	ctx := t.Context()
	db := newTstReleasedDB(t)
	require.Nil(t, Migrate(ctx, db))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	tx := beginTstWrite(t, db)
	checkTstLiveWrites(t, db, time.Second, func() {
		for range 20 {
			startedAt := time.Now()
			require.Nil(t, Migrate(ctx, db))
			require.Less(t, time.Since(startedAt), time.Second)
		}
	})
	require.Nil(t, tx.Rollback())

	tx, err := db.BeginTx(ctx, nil)
	require.Nil(t, err)
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, "LOCK TABLE octelium_resources IN ACCESS EXCLUSIVE MODE")
	require.Nil(t, err)
	startedAt := time.Now()
	require.Nil(t, Migrate(ctx, db))
	assert.Less(t, time.Since(startedAt), time.Second)
	assert.Zero(t, logs.Len(), "%+v", logs.All())
}

func TestMigrateConcurrent(t *testing.T) {
	logs := observeTstLogs(t)
	ctx := t.Context()
	db := newTstDB(t)
	require.Nil(t, Migrate(ctx, db))
	want := getTstIndexes(t, db)
	require.Len(t, want, 7)

	run := func() {
		errs := make(chan error, 8)
		for range 8 {
			go func() { errs <- Migrate(ctx, db) }()
		}
		for range 8 {
			err := <-errs
			assert.Nil(t, err, "%+v", err)
		}
		assert.Equal(t, want, getTstIndexes(t, db))
	}

	for range 10 {
		_, err := db.ExecContext(ctx, "DROP TABLE octelium_resources")
		require.Nil(t, err)
		run()
		require.Nil(t, insertTstResource(ctx, db, "legacy"))
		for _, idx := range tableIndexes {
			dropTstIndex(t, db, "idx_octelium_resources_"+idx.name)
		}
		run()
		assert.Equal(t, 1, countTstResources(t, db))
	}
	assert.Zero(t, logs.Len(), "%+v", logs.All())
}

func TestMigrateSchemas(t *testing.T) {
	ctx := t.Context()
	db := newTstDB(t)
	require.Nil(t, Migrate(ctx, db))
	want := getTstIndexes(t, db)
	require.Nil(t, insertTstResource(ctx, db, "other"))

	var name string
	require.Nil(t, db.QueryRowContext(ctx, "SELECT current_database()").Scan(&name))
	_, err := db.ExecContext(ctx, "CREATE SCHEMA first; ALTER DATABASE "+name+" SET search_path TO first, public")
	require.Nil(t, err)
	db.SetMaxIdleConns(0)
	db.SetMaxIdleConns(2)

	require.Nil(t, Migrate(ctx, db))
	assert.Zero(t, countTstResources(t, db))
	indexes := getTstIndexes(t, db)
	require.Len(t, indexes, len(want))
	for name, def := range want {
		assert.Equal(t, strings.ReplaceAll(def, "public.", "first."), indexes[name])
	}
}

func TestMigrateLimits(t *testing.T) {
	ctx := t.Context()
	db := newTstDB(t)
	_, err := db.ExecContext(ctx, "CREATE TABLE tst_limits (name TEXT, val TEXT)")
	require.Nil(t, err)
	setTstIndexTrigger(t, db, "%", `INSERT INTO tst_limits SELECT object_identity,
		current_setting('lock_timeout') || ' ' || current_setting('statement_timeout') FROM pg_event_trigger_ddl_commands();`)
	require.Nil(t, Migrate(ctx, db))
	assert.Equal(t, map[string]string{
		"public.idx_octelium_resources_name":                  "3s 90s",
		"public.idx_octelium_resources_uid":                   "3s 90s",
		"public.idx_octelium_resources_created_at_ts":         "3s 90s",
		"public.idx_octelium_resources_api_version_kind_name": "3s 90s",
		"public.idx_octelium_resources_api_version_kind_id":   "3s 10s",
	}, getTstRows(t, db, `SELECT name, replace(val, '1min 30s', '90s') FROM tst_limits`))
}

func TestMigrateDuplicates(t *testing.T) {
	logs := observeTstLogs(t)
	ctx := t.Context()
	db := newTstReleasedDB(t)
	dropTstIndex(t, db, tstUniqueNameIndex)
	_, err := db.ExecContext(ctx, `INSERT INTO octelium_resources (uid, created_at, api, version, kind, resource)
		SELECT 'duplicate', created_at, api, version, kind, resource FROM octelium_resources WHERE uid = 'legacy-0'`)
	require.Nil(t, err)

	require.Nil(t, Migrate(ctx, db))
	entries := logs.TakeAll()
	require.Len(t, entries, 1)
	assert.Equal(t, zap.ErrorLevel, entries[0].Level)
	assert.Contains(t, entries[0].ContextMap()["detail"], "legacy-0")
	assert.NotContains(t, getTstIndexes(t, db), tstUniqueNameIndex)
	assert.Contains(t, getTstIndexes(t, db), tstListIndex)
	assert.Equal(t, 101, countTstResources(t, db))

	_, err = db.ExecContext(ctx, "DELETE FROM octelium_resources WHERE uid = 'duplicate'")
	require.Nil(t, err)
	require.Nil(t, Migrate(ctx, db))
	assert.Contains(t, getTstIndexes(t, db), tstUniqueNameIndex)
	assert.Zero(t, logs.Len(), "%+v", logs.All())
}

func TestMigrateFailure(t *testing.T) {
	logs := observeTstLogs(t)
	getLogs := func(name string) int {
		return logs.FilterMessageSnippet("Could not create index").FilterField(zap.String("index", name)).Len()
	}

	t.Run("group", func(t *testing.T) {
		t.Run("locked", func(t *testing.T) {
			t.Parallel()
			db := newTstReleasedDB(t)
			dropTstIndex(t, db, tstNameIndex)
			dropTstIndex(t, db, tstUniqueNameIndex)
			tx := beginTstWrite(t, db)
			checkTstLiveWrites(t, db, 5*time.Second, func() {
				startedAt := time.Now()
				require.Nil(t, Migrate(t.Context(), db))
				assert.Greater(t, time.Since(startedAt), 10*time.Second)
				assert.Less(t, time.Since(startedAt), 15*time.Second)
			})
			assert.Len(t, getTstIndexes(t, db), 4)
			require.Nil(t, tx.Rollback())
			require.Nil(t, Migrate(t.Context(), db))
			assert.Len(t, getTstIndexes(t, db), 7)
		})

		t.Run("released", func(t *testing.T) {
			t.Parallel()
			db := newTstReleasedDB(t)
			dropTstIndex(t, db, tstUniqueNameIndex)
			tx := beginTstWrite(t, db)
			checkTstLiveWrites(t, db, 5*time.Second, func() {
				timer := time.AfterFunc(3500*time.Millisecond, func() { tx.Rollback() })
				defer timer.Stop()
				require.Nil(t, Migrate(t.Context(), db))
			})
			assert.Len(t, getTstIndexes(t, db), 7)
		})

		t.Run("created-by-another", func(t *testing.T) {
			t.Parallel()
			db := newTstReleasedDB(t)
			tx, err := db.BeginTx(t.Context(), nil)
			require.Nil(t, err)
			defer tx.Rollback()
			_, err = tx.ExecContext(t.Context(), "CREATE INDEX "+tstListIndex+" ON octelium_resources (api, version, kind, id) WHERE id > 0")
			require.Nil(t, err)
			writeTx, err := db.BeginTx(t.Context(), nil)
			require.Nil(t, err)
			defer writeTx.Rollback()
			timer := time.AfterFunc(3500*time.Millisecond, func() {
				assert.Nil(t, tx.Commit())
				_, err := writeTx.ExecContext(t.Context(), "UPDATE octelium_resources SET kind = kind WHERE uid = 'legacy-0'")
				assert.Nil(t, err)
			})
			defer timer.Stop()
			startedAt := time.Now()
			require.Nil(t, Migrate(t.Context(), db))
			assert.Less(t, time.Since(startedAt), 6*time.Second)
			assert.Len(t, getTstIndexes(t, db), 7)
		})

		t.Run("slow", func(t *testing.T) {
			t.Parallel()
			db := newTstReleasedDB(t)
			setTstIndexTrigger(t, db, tstListIndex, "PERFORM pg_sleep(60);")
			checkTstLiveWrites(t, db, 13*time.Second, func() {
				startedAt := time.Now()
				require.Nil(t, Migrate(t.Context(), db))
				assert.Greater(t, time.Since(startedAt), 9*time.Second)
				assert.Less(t, time.Since(startedAt), 15*time.Second)
			})
			assert.Len(t, getTstIndexes(t, db), 6)
			dropTstIndexTrigger(t, db)
			require.Nil(t, Migrate(t.Context(), db))
			assert.Len(t, getTstIndexes(t, db), 7)
		})

		t.Run("canceled-by-database", func(t *testing.T) {
			t.Parallel()
			db := newTstReleasedDB(t)
			dropTstIndex(t, db, tstUniqueNameIndex)
			setTstIndexTrigger(t, db, tstUniqueNameIndex, "RAISE EXCEPTION 'canceled' USING ERRCODE = '57014';")
			require.Nil(t, Migrate(t.Context(), db))
			indexes := getTstIndexes(t, db)
			assert.NotContains(t, indexes, tstUniqueNameIndex)
			assert.Contains(t, indexes, tstListIndex)
			dropTstIndexTrigger(t, db)
			require.Nil(t, Migrate(t.Context(), db))
			assert.Len(t, getTstIndexes(t, db), 7)
		})

		for _, name := range []string{tstNameIndex, tstUniqueNameIndex, tstListIndex} {
			t.Run("rejected-"+name, func(t *testing.T) {
				t.Parallel()
				db := newTstReleasedDB(t)
				if name != tstListIndex {
					dropTstIndex(t, db, name)
				}
				setTstIndexTrigger(t, db, name, "RAISE EXCEPTION 'injected index failure';")
				checkTstLiveWrites(t, db, 3*time.Second, func() {
					err := Migrate(t.Context(), db)
					if name == tstListIndex {
						assert.Nil(t, err, "%+v", err)
					} else {
						assert.ErrorContains(t, err, "injected index failure")
					}
				})
				assert.NotContains(t, getTstIndexes(t, db), name)
			})
		}

		t.Run("canceled", func(t *testing.T) {
			t.Parallel()
			db := newTstReleasedDB(t)
			setTstIndexTrigger(t, db, tstListIndex, "PERFORM pg_sleep(60);")
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			assert.ErrorIs(t, Migrate(ctx, db), context.DeadlineExceeded)
			require.Eventually(t, func() bool {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				return insertTstResource(ctx, db, "canceled") == nil
			}, 5*time.Second, 10*time.Millisecond)
			assert.Len(t, getTstIndexes(t, db), 6)
		})
	})

	assert.Equal(t, 1, getLogs(tstNameIndex))
	assert.Equal(t, 1, getLogs(tstUniqueNameIndex))
	assert.Equal(t, 2, getLogs(tstListIndex))
	assert.Equal(t, 4, logs.Len(), "%+v", logs.All())
}

func TestMigrateError(t *testing.T) {
	ctx := t.Context()
	{
		db := newTstDB(t)
		_, err := db.ExecContext(ctx, "CREATE TABLE octelium_resources (id INTEGER)")
		require.Nil(t, err)
		assert.NotNil(t, Migrate(ctx, db))
	}

	db := newTstReleasedDB(t)
	require.Nil(t, Migrate(ctx, db))
	db.SetMaxOpenConns(1)
	_, err := db.ExecContext(ctx, "SET default_transaction_read_only = on")
	require.Nil(t, err)
	err = Migrate(ctx, db)
	assert.True(t, IsReadOnly(err), "%+v", err)
}
