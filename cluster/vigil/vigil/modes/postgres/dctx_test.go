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

package postgres

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rcorev1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/octeliumc"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	utils_cert "github.com/octelium/octelium/pkg/utils/cert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func newTestDctx(pgCfg *corev1.Service_Spec_Config_Postgres, params map[string]string) *dctx {
	return &dctx{
		svcConfig: &corev1.Service_Spec_Config{
			Type: &corev1.Service_Spec_Config_Postgres_{
				Postgres: pgCfg,
			},
		},
		startupMessage: &pgproto3.StartupMessage{
			Parameters: params,
		},
	}
}

func TestGetUpstreamConfig(t *testing.T) {
	upstream := &loadbalancer.Upstream{
		Host: "10.0.0.5",
		Port: 5432,
	}

	{
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{
			User:     "postgres",
			Database: "postgres",
		}, nil)
		c.dbUser = c.getEffectiveUser()
		c.dbName = c.getEffectiveDB()

		pgCfg, err := c.getUpstreamConfig(upstream, "mypassword")
		assert.Nil(t, err, "%+v", err)

		assert.Equal(t, "10.0.0.5", pgCfg.Host)
		assert.Equal(t, uint16(5432), pgCfg.Port)
		assert.Equal(t, "postgres", pgCfg.User)
		assert.Equal(t, "postgres", pgCfg.Database)
		assert.Equal(t, "mypassword", pgCfg.Password)
	}

	{
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{}, map[string]string{
			"user":     "linus",
			"database": "linusdb",
		})
		c.dbUser = c.getEffectiveUser()
		c.dbName = c.getEffectiveDB()

		pgCfg, err := c.getUpstreamConfig(upstream, "mypassword")
		assert.Nil(t, err, "%+v", err)

		assert.Equal(t, "linus", pgCfg.User)
		assert.Equal(t, "linusdb", pgCfg.Database)
	}

	{
		for _, arg := range []struct {
			sslMode corev1.Service_Spec_Config_Postgres_SSLMode
			isTLS   bool
		}{
			{corev1.Service_Spec_Config_Postgres_SSL_MODE_UNSET, true},
			{corev1.Service_Spec_Config_Postgres_DISABLE, false},
			{corev1.Service_Spec_Config_Postgres_REQUIRE, true},
		} {
			c := newTestDctx(&corev1.Service_Spec_Config_Postgres{
				User:    "postgres",
				SslMode: arg.sslMode,
			}, nil)
			c.dbUser = c.getEffectiveUser()
			c.dbName = c.getEffectiveDB()

			pgCfg, err := c.getUpstreamConfig(upstream, "mypassword")
			assert.Nil(t, err, "%+v", err)
			assert.Equal(t, arg.isTLS, pgCfg.TLSConfig != nil, arg.sslMode.String())
		}
	}
}

func TestGetUpstreamConfigDownstreamInjection(t *testing.T) {
	upstream := &loadbalancer.Upstream{
		Host: "10.0.0.5",
		Port: 5432,
	}

	for _, arg := range []string{
		"postgres host=attacker.example.com port=5432",
		`postgres' host=attacker.example.com '`,
		`postgres\' host=attacker.example.com`,
		`postgres\\ host=attacker.example.com`,
		"postgres sslmode=disable",
		"postgres'",
		`postgres\`,
		"postgres passfile=/etc/passwd",
		"postgres host=/var/run/postgresql",
	} {
		{
			c := newTestDctx(&corev1.Service_Spec_Config_Postgres{}, map[string]string{
				"user":     "postgres",
				"database": arg,
			})
			c.dbUser = c.getEffectiveUser()
			c.dbName = c.getEffectiveDB()

			pgCfg, err := c.getUpstreamConfig(upstream, "mypassword")
			assert.Nil(t, err, "%+v", err)

			assert.Equal(t, "10.0.0.5", pgCfg.Host, arg)
			assert.Equal(t, uint16(5432), pgCfg.Port, arg)
			assert.Equal(t, arg, pgCfg.Database, arg)
			assert.Equal(t, "mypassword", pgCfg.Password, arg)
			assert.NotNil(t, pgCfg.TLSConfig, arg)
			for _, fallback := range pgCfg.Fallbacks {
				assert.Equal(t, "10.0.0.5", fallback.Host, arg)
				assert.Equal(t, uint16(5432), fallback.Port, arg)
			}
		}

		{
			c := newTestDctx(&corev1.Service_Spec_Config_Postgres{}, map[string]string{
				"user":     arg,
				"database": "postgres",
			})
			c.dbUser = c.getEffectiveUser()
			c.dbName = c.getEffectiveDB()

			pgCfg, err := c.getUpstreamConfig(upstream, "mypassword")
			assert.Nil(t, err, "%+v", err)

			assert.Equal(t, "10.0.0.5", pgCfg.Host, arg)
			assert.Equal(t, uint16(5432), pgCfg.Port, arg)
			assert.Equal(t, arg, pgCfg.User, arg)
			assert.Equal(t, "mypassword", pgCfg.Password, arg)
			assert.NotNil(t, pgCfg.TLSConfig, arg)
			for _, fallback := range pgCfg.Fallbacks {
				assert.Equal(t, "10.0.0.5", fallback.Host, arg)
				assert.Equal(t, uint16(5432), fallback.Port, arg)
			}
		}
	}
}

func TestGetUpstreamConfigSecretValue(t *testing.T) {
	upstream := &loadbalancer.Upstream{
		Host: "10.0.0.5",
		Port: 5432,
	}

	for _, arg := range []string{
		"my password",
		`my'password`,
		`my\password`,
		`my\\'password`,
		"",
	} {
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{
			User:     "postgres",
			Database: "postgres",
		}, nil)
		c.dbUser = c.getEffectiveUser()
		c.dbName = c.getEffectiveDB()

		pgCfg, err := c.getUpstreamConfig(upstream, arg)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, arg, pgCfg.Password, arg)
	}
}

func TestIsExtendedProtocolMessage(t *testing.T) {
	for _, arg := range []struct {
		msg        pgproto3.FrontendMessage
		isExtended bool
	}{
		{&pgproto3.Query{}, false},
		{&pgproto3.FunctionCall{}, false},
		{&pgproto3.CopyData{}, false},
		{&pgproto3.CopyDone{}, false},
		{&pgproto3.CopyFail{}, false},
		{&pgproto3.Parse{}, true},
		{&pgproto3.Bind{}, true},
		{&pgproto3.Execute{}, true},
		{&pgproto3.Describe{}, true},
		{&pgproto3.Close{}, true},
		{&pgproto3.Flush{}, true},
	} {
		assert.Equal(t, arg.isExtended, isExtendedProtocolMessage(arg.msg),
			fmt.Sprintf("%T", arg.msg))
	}
}

func TestGetUnauthorizedMessage(t *testing.T) {
	c := newTestDctx(&corev1.Service_Spec_Config_Postgres{}, nil)
	c.unauthorizedQuery = "octelium_unauthorized_abcd"

	for _, arg := range []pgproto3.FrontendMessage{
		&pgproto3.Query{String: "UPDATE users SET status = 'inactive'"},
		&pgproto3.FunctionCall{Function: 1234},
	} {
		msg, ok := c.getUnauthorizedMessage(arg).(*pgproto3.Query)
		assert.True(t, ok, fmt.Sprintf("%T", arg))
		assert.Equal(t, c.unauthorizedQuery, msg.String, fmt.Sprintf("%T", arg))
	}

	for _, name := range []string{"", "stmt"} {
		msg, ok := c.getUnauthorizedMessage(&pgproto3.Parse{
			Name:          name,
			Query:         "UPDATE users SET status = $1",
			ParameterOIDs: []uint32{25},
		}).(*pgproto3.Parse)
		assert.True(t, ok, name)
		assert.Equal(t, name, msg.Name)
		assert.Equal(t, c.unauthorizedQuery, msg.Query)
		assert.Empty(t, msg.ParameterOIDs)
	}

	{
		msg, ok := c.getUnauthorizedMessage(&pgproto3.Bind{
			PreparedStatement: "stmt",
			Parameters:        [][]byte{[]byte("inactive")},
		}).(*pgproto3.Parse)
		assert.True(t, ok)
		assert.Equal(t, c.unauthorizedQuery, msg.Name)
		assert.Equal(t, c.unauthorizedQuery, msg.Query)
	}
}

func TestIsUnauthorizedError(t *testing.T) {
	c := newTestDctx(&corev1.Service_Spec_Config_Postgres{}, nil)
	c.unauthorizedQuery = "octelium_unauthorized_abcd"

	for _, arg := range []struct {
		msg            pgproto3.BackendMessage
		isUnauthorized bool
	}{
		{&pgproto3.ErrorResponse{
			Code:    "42601",
			Message: `syntax error at or near "octelium_unauthorized_abcd"`,
		}, true},
		{&pgproto3.ErrorResponse{
			Code:    "42601",
			Message: `erreur de syntaxe sur ou près de « octelium_unauthorized_abcd »`,
		}, true},
		{&pgproto3.ErrorResponse{
			Code:    "42601",
			Message: `syntax error at or near "octelium_unauthorized_efgh"`,
		}, false},
		{&pgproto3.ErrorResponse{
			Code:    "42601",
			Message: `syntax error at or near "UPDATE"`,
		}, false},
		{&pgproto3.ErrorResponse{
			Code:    "42703",
			Message: `column "octelium_unauthorized_abcd" does not exist`,
		}, false},
		{&pgproto3.NoticeResponse{
			Code:    "42601",
			Message: `syntax error at or near "octelium_unauthorized_abcd"`,
		}, false},
		{&pgproto3.ReadyForQuery{TxStatus: 'I'}, false},
	} {
		assert.Equal(t, arg.isUnauthorized, c.isUnauthorizedError(arg.msg),
			fmt.Sprintf("%+v", arg.msg))
	}
}

func TestGetMessageLogInfo(t *testing.T) {
	{
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{}, nil)

		for _, arg := range []struct {
			msg pgproto3.FrontendMessage
			typ corev1.AccessLog_Entry_Info_Postgres_Type
		}{
			{&pgproto3.Query{String: "SELECT 1"}, corev1.AccessLog_Entry_Info_Postgres_QUERY},
			{&pgproto3.Parse{Query: "SELECT 1"}, corev1.AccessLog_Entry_Info_Postgres_PARSE},
			{&pgproto3.Bind{}, corev1.AccessLog_Entry_Info_Postgres_BIND},
			{&pgproto3.Execute{}, corev1.AccessLog_Entry_Info_Postgres_EXECUTE},
			{&pgproto3.Close{}, corev1.AccessLog_Entry_Info_Postgres_CLOSE},
			{&pgproto3.FunctionCall{}, corev1.AccessLog_Entry_Info_Postgres_FUNCTION_CALL},
		} {
			info := c.getMessageLogInfo(arg.msg)
			assert.NotNil(t, info, fmt.Sprintf("%T", arg.msg))
			assert.Equal(t, arg.typ, info.Type, fmt.Sprintf("%T", arg.msg))
			assert.False(t, info.IsTruncated, fmt.Sprintf("%T", arg.msg))
		}

		for _, arg := range []pgproto3.FrontendMessage{
			&pgproto3.Describe{},
			&pgproto3.Flush{},
			&pgproto3.CopyData{},
			&pgproto3.CopyDone{},
			&pgproto3.CopyFail{},
			&pgproto3.Sync{},
			&pgproto3.Terminate{},
		} {
			assert.Nil(t, c.getMessageLogInfo(arg), fmt.Sprintf("%T", arg))
		}
	}

	{
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{}, nil)

		info := c.getMessageLogInfo(&pgproto3.Query{String: "SELECT 1"})
		assert.Equal(t, "SELECT 1", info.GetQuery().Query)

		info = c.getMessageLogInfo(&pgproto3.Parse{Name: "stmt", Query: "SELECT 1"})
		assert.Equal(t, "SELECT 1", info.GetParse().Query)
		assert.Equal(t, "stmt", info.GetParse().Name)
	}

	{
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{
			Visibility: &corev1.Service_Spec_Config_Postgres_Visibility{
				DisableQuery: true,
			},
		}, nil)

		info := c.getMessageLogInfo(&pgproto3.Query{String: "SELECT 1"})
		assert.Equal(t, corev1.AccessLog_Entry_Info_Postgres_QUERY, info.Type)
		assert.Equal(t, "", info.GetQuery().Query)
		assert.False(t, info.IsTruncated)

		info = c.getMessageLogInfo(&pgproto3.Parse{Name: "stmt", Query: "SELECT 1"})
		assert.Equal(t, corev1.AccessLog_Entry_Info_Postgres_PARSE, info.Type)
		assert.Equal(t, "", info.GetParse().Query)
		assert.Equal(t, "stmt", info.GetParse().Name)
	}

	{
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{}, nil)

		query := strings.Repeat("a", maxLoggedQueryLen+100)

		info := c.getMessageLogInfo(&pgproto3.Query{String: query})
		assert.Len(t, info.GetQuery().Query, maxLoggedQueryLen)
		assert.True(t, info.IsTruncated)

		info = c.getMessageLogInfo(&pgproto3.Parse{Query: query})
		assert.Len(t, info.GetParse().Query, maxLoggedQueryLen)
		assert.True(t, info.IsTruncated)
	}

	{
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{
			Visibility: &corev1.Service_Spec_Config_Postgres_Visibility{
				DisableQuery: true,
			},
		}, nil)

		info := c.getMessageLogInfo(&pgproto3.Query{
			String: strings.Repeat("a", maxLoggedQueryLen+100)})
		assert.Equal(t, "", info.GetQuery().Query)
		assert.False(t, info.IsTruncated)
	}

	for _, pgCfg := range []*corev1.Service_Spec_Config_Postgres{
		{},
		{
			Visibility: &corev1.Service_Spec_Config_Postgres_Visibility{
				DisableQuery: true,
			},
		},
		{
			Visibility: &corev1.Service_Spec_Config_Postgres_Visibility{
				StatementMode: corev1.Service_Spec_Config_Postgres_Visibility_ENABLED,
			},
		},
	} {
		c := newTestDctx(pgCfg, nil)

		for _, msg := range []pgproto3.FrontendMessage{
			&pgproto3.Query{String: "DELETE FROM users"},
			&pgproto3.Parse{Name: "stmt", Query: "DELETE FROM users"},
		} {
			info := c.getMessageLogInfo(msg)
			if assert.Len(t, info.Statements, 1, fmt.Sprintf("%T", msg)) {
				assert.Equal(t, corev1.AccessLog_Entry_Info_Postgres_Statement_DELETE, info.Statements[0].Verb)
				assert.Equal(t, []string{"users"}, info.Statements[0].Tables)
				assert.False(t, info.Statements[0].HasWhere)
			}
		}

		assert.Nil(t, c.getMessageLogInfo(&pgproto3.Query{String: "SELEC 1"}).Statements)
		assert.Nil(t, c.getMessageLogInfo(&pgproto3.Bind{}).Statements)
	}

	{
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{
			Visibility: &corev1.Service_Spec_Config_Postgres_Visibility{
				StatementMode: corev1.Service_Spec_Config_Postgres_Visibility_DISABLED,
			},
		}, nil)

		for _, msg := range []pgproto3.FrontendMessage{
			&pgproto3.Query{String: "DELETE FROM users"},
			&pgproto3.Parse{Name: "stmt", Query: "DELETE FROM users"},
		} {
			info := c.getMessageLogInfo(msg)
			assert.Nil(t, info.Statements, fmt.Sprintf("%T", msg))
			assert.Equal(t, "DELETE FROM users", info.GetQuery().GetQuery()+info.GetParse().GetQuery())
		}
	}
}

func TestTruncateQuery(t *testing.T) {
	for _, arg := range []struct {
		query string
		out   string
	}{
		{"", ""},
		{"SELECT 1", "SELECT 1"},
		{strings.Repeat("a", maxLoggedQueryLen), strings.Repeat("a", maxLoggedQueryLen)},
		{strings.Repeat("a", maxLoggedQueryLen+1), strings.Repeat("a", maxLoggedQueryLen)},
	} {
		assert.Equal(t, arg.out, truncateQuery(arg.query))
	}

	{
		query := strings.Repeat("a", maxLoggedQueryLen-1) + "€"
		out := truncateQuery(query)
		assert.True(t, utf8.ValidString(out))
		assert.Equal(t, strings.Repeat("a", maxLoggedQueryLen-1), out)
	}
}

func hasPlaintextFallback(pgCfg *pgconn.Config) bool {
	for _, fallback := range pgCfg.Fallbacks {
		if fallback.TLSConfig == nil {
			return true
		}
	}
	return false
}

func TestGetUpstreamConfigSSLMode(t *testing.T) {
	upstream := &loadbalancer.Upstream{
		Host: "10.0.0.5",
		Port: 5432,
	}

	newCfg := func(t *testing.T,
		sslMode corev1.Service_Spec_Config_Postgres_SSLMode) *pgconn.Config {
		t.Helper()

		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{
			User:    "postgres",
			SslMode: sslMode,
		}, nil)
		c.dbUser = c.getEffectiveUser()

		pgCfg, err := c.getUpstreamConfig(upstream, "mypassword")
		assert.Nil(t, err, "%+v", err)
		return pgCfg
	}

	for _, arg := range []struct {
		sslMode              corev1.Service_Spec_Config_Postgres_SSLMode
		isTLS                bool
		canFallbackPlaintext bool
	}{
		{corev1.Service_Spec_Config_Postgres_SSL_MODE_UNSET, true, true},
		{corev1.Service_Spec_Config_Postgres_DISABLE, false, false},
		{corev1.Service_Spec_Config_Postgres_REQUIRE, true, false},
		{corev1.Service_Spec_Config_Postgres_VERIFY_CA, true, false},
		{corev1.Service_Spec_Config_Postgres_VERIFY_FULL, true, false},
	} {
		pgCfg := newCfg(t, arg.sslMode)
		assert.Equal(t, arg.isTLS, pgCfg.TLSConfig != nil, arg.sslMode.String())
		assert.Equal(t, arg.canFallbackPlaintext, hasPlaintextFallback(pgCfg),
			arg.sslMode.String())
	}

	{
		pgCfg := newCfg(t, corev1.Service_Spec_Config_Postgres_REQUIRE)
		assert.True(t, pgCfg.TLSConfig.InsecureSkipVerify)
		assert.Nil(t, pgCfg.TLSConfig.VerifyPeerCertificate)
	}

	{
		pgCfg := newCfg(t, corev1.Service_Spec_Config_Postgres_VERIFY_CA)
		assert.True(t, pgCfg.TLSConfig.InsecureSkipVerify)
		assert.NotNil(t, pgCfg.TLSConfig.VerifyPeerCertificate)
	}

	{
		pgCfg := newCfg(t, corev1.Service_Spec_Config_Postgres_VERIFY_FULL)
		assert.False(t, pgCfg.TLSConfig.InsecureSkipVerify)
		assert.Nil(t, pgCfg.TLSConfig.VerifyPeerCertificate)
		assert.Equal(t, upstream.Host, pgCfg.TLSConfig.ServerName)
	}
}

func TestSetUpstreamTLSConfig(t *testing.T) {
	ctx := context.Background()

	upstream := &loadbalancer.Upstream{
		Host: "10.0.0.5",
		Port: 5432,
	}

	svc := &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: "svc",
		},
		Spec:   &corev1.Service_Spec{},
		Status: &corev1.Service_Status{},
	}

	ca, err := utils_cert.GenerateCARoot()
	assert.Nil(t, err, "%+v", err)

	caPEM, err := utils_cert.GetCertificatePEMStr(ca.Certificate)
	assert.Nil(t, err, "%+v", err)

	{
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{
			SslMode: corev1.Service_Spec_Config_Postgres_VERIFY_FULL,
		}, nil)

		pgCfg, err := c.getUpstreamConfig(upstream, "mypassword")
		assert.Nil(t, err, "%+v", err)

		assert.Nil(t, c.setUpstreamTLSConfig(ctx, svc, pgCfg, upstream))
		assert.Nil(t, pgCfg.TLSConfig.RootCAs)
	}

	{
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{
			SslMode: corev1.Service_Spec_Config_Postgres_VERIFY_FULL,
		}, nil)
		c.svcConfig.Tls = &corev1.Service_Spec_Config_TLS{
			TrustedCAs: []string{caPEM},
		}

		pgCfg, err := c.getUpstreamConfig(upstream, "mypassword")
		assert.Nil(t, err, "%+v", err)

		assert.Nil(t, c.setUpstreamTLSConfig(ctx, svc, pgCfg, upstream))
		assert.NotNil(t, pgCfg.TLSConfig.RootCAs)
		assert.True(t, pgCfg.TLSConfig.RootCAs.Equal(caPool(t, ca.Certificate)))
	}

	{
		c := newTestDctx(&corev1.Service_Spec_Config_Postgres{
			SslMode: corev1.Service_Spec_Config_Postgres_SSL_MODE_UNSET,
		}, nil)
		c.svcConfig.Tls = &corev1.Service_Spec_Config_TLS{
			TrustedCAs: []string{caPEM},
		}

		pgCfg, err := c.getUpstreamConfig(upstream, "mypassword")
		assert.Nil(t, err, "%+v", err)

		assert.Nil(t, c.setUpstreamTLSConfig(ctx, svc, pgCfg, upstream))
		for _, cfg := range upstreamTLSConfigs(pgCfg) {
			assert.NotNil(t, cfg.RootCAs)
		}
	}
}

func caPool(t *testing.T, crt *x509.Certificate) *x509.CertPool {
	t.Helper()

	ret := x509.NewCertPool()
	ret.AddCert(crt)
	return ret
}

func TestCancelKeyStore(t *testing.T) {
	store := newCancelKeyStore()

	key := cancelKey{
		processID: 1234,
		secretKey: "abcd",
	}

	assert.Nil(t, store.get(key))

	target := &cancelTarget{
		addr:      "10.0.0.5:5432",
		processID: 4321,
		secretKey: []byte("dcba"),
	}
	store.set(key, target)

	assert.Equal(t, target, store.get(key))
	assert.Nil(t, store.get(cancelKey{processID: 1234, secretKey: "abce"}))
	assert.Nil(t, store.get(cancelKey{processID: 1235, secretKey: "abcd"}))

	store.delete(key)
	assert.Nil(t, store.get(key))
}

type tstSecretOcteliumC struct {
	octeliumc.ClientInterface
	rcorev1.ResourceServiceClient
	deadline time.Time
}

func (c *tstSecretOcteliumC) CoreC() rcorev1.ResourceServiceClient {
	return c
}

func (c *tstSecretOcteliumC) GetSecret(ctx context.Context,
	in *rmetav1.GetOptions, opts ...grpc.CallOption) (*corev1.Secret, error) {
	c.deadline, _ = ctx.Deadline()
	return &corev1.Secret{
		Metadata: &metav1.Metadata{Name: in.Name},
		Data: &corev1.Secret_Data{
			Type: &corev1.Secret_Data_Value{Value: "postgres"},
		},
	}, nil
}

func TestConnectUpstreamStalled(t *testing.T) {
	for _, tc := range []struct {
		name     string
		canceled bool
	}{
		{"deadline", false},
		{"canceled", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timeout := time.Second
			if tc.canceled {
				timeout = time.Minute
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()

			lis, err := net.Listen("tcp", "127.0.0.1:0")
			require.Nil(t, err)
			defer lis.Close()

			acceptedCh := make(chan struct{})
			closedCh := make(chan struct{})
			go func() {
				conn, err := lis.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				close(acceptedCh)
				io.Copy(io.Discard, conn)
				close(closedCh)
			}()

			if tc.canceled {
				go func() {
					select {
					case <-acceptedCh:
						cancel()
					case <-ctx.Done():
					}
				}()
			}

			octeliumC := &tstSecretOcteliumC{}
			secretMan, err := secretman.New(ctx, octeliumC, nil)
			require.Nil(t, err)

			c := newTestDctx(&corev1.Service_Spec_Config_Postgres{
				User:     "postgres",
				Database: "postgres",
				Auth: &corev1.Service_Spec_Config_Postgres_Auth{
					Type: &corev1.Service_Spec_Config_Postgres_Auth_Password_{
						Password: &corev1.Service_Spec_Config_Postgres_Auth_Password{
							Type: &corev1.Service_Spec_Config_Postgres_Auth_Password_FromSecret{
								FromSecret: "postgres-password",
							},
						},
					},
				},
			}, nil)
			c.svcConfig.Upstream = &corev1.Service_Spec_Config_Upstream{
				Type: &corev1.Service_Spec_Config_Upstream_Url{
					Url: fmt.Sprintf("postgres://%s", lis.Addr().String()),
				},
			}
			svc := &corev1.Service{
				Metadata: &metav1.Metadata{Name: "postgres.default"},
				Spec:     &corev1.Service_Spec{Config: c.svcConfig},
				Status:   &corev1.Service_Status{},
			}
			c.secretMan = secretMan
			c.authResp = &coctovigilv1.AuthenticateAndAuthorizeResponse{
				RequestContext: &corev1.RequestContext{Service: svc},
			}

			startedAt := time.Now()
			errCh := make(chan error, 1)
			go func() {
				errCh <- c.connect(ctx, loadbalancer.NewLbManager(nil, nil, nil), svc, secretMan)
			}()

			select {
			case err := <-errCh:
				if tc.canceled {
					assert.ErrorIs(t, err, context.Canceled)
					assert.WithinRange(t, octeliumC.deadline,
						startedAt.Add(upstreamConnectTimeout), time.Now().Add(upstreamConnectTimeout))
				} else {
					assert.ErrorIs(t, err, context.DeadlineExceeded)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("connect did not return")
			}

			assert.Nil(t, c.upstreamConn)
			assert.Nil(t, c.upstreamHijackedConn)

			select {
			case <-closedCh:
			case <-time.After(5 * time.Second):
				t.Fatal("upstream conn was not closed")
			}
		})
	}
}
