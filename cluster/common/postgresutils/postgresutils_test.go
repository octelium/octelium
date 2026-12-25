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
	"io"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/lib/pq/pqerror"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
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
