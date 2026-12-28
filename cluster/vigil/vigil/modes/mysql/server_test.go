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

package mysql

import (
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"context"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/apis/main/metav1"
	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/admin"
	"github.com/octelium/octelium/cluster/apiserver/apiserver/user"
	"github.com/octelium/octelium/cluster/common/ocrypto"
	"github.com/octelium/octelium/cluster/common/tests"
	"github.com/octelium/octelium/cluster/common/tests/tstuser"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes"
	"github.com/octelium/octelium/cluster/vigil/vigil/octovigilc"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	_ "github.com/go-sql-driver/mysql"
)

func TestServer(t *testing.T) {

	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	{
		cc, err := fakeC.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)

		cc.Status.Network.ClusterNetwork = &metav1.DualStackNetwork{
			V4: "127.0.0.0/8",
			V6: "::1/128",
		}
		_, err = fakeC.OcteliumC.CoreC().UpdateClusterConfig(ctx, cc)
		assert.Nil(t, err)
	}

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(fakeC.OcteliumC)

	upstreamPort := 3306

	sec, err := adminSrv.CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Secret_Spec{},
		Data: &corev1.Secret_Data{
			Type: &corev1.Secret_Data_Value{
				Value: "password",
			},
		},
	})
	assert.Nil(t, err)

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			Port: 3307,
			Mode: corev1.Service_Spec_MYSQL,
			Authorization: &corev1.Service_Spec_Authorization{
				InlinePolicies: []*corev1.InlinePolicy{
					{
						Spec: &corev1.Policy_Spec{
							Rules: []*corev1.Policy_Spec_Rule{
								{
									Effect: corev1.Policy_Spec_Rule_ALLOW,
									Condition: &corev1.Condition{
										Type: &corev1.Condition_MatchAny{
											MatchAny: true,
										},
									},
								},
							},
						},
					},
				},
			},
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: fmt.Sprintf("mysql://localhost:%d", upstreamPort),
					},
				},
				Type: &corev1.Service_Spec_Config_Mysql{
					Mysql: &corev1.Service_Spec_Config_MySQL{
						User:     "root",
						Database: "mysql",
						Auth: &corev1.Service_Spec_Config_MySQL_Auth{
							Type: &corev1.Service_Spec_Config_MySQL_Auth_Password_{
								Password: &corev1.Service_Spec_Config_MySQL_Auth_Password{
									Type: &corev1.Service_Spec_Config_MySQL_Auth_Password_FromSecret{
										FromSecret: sec.Metadata.Name,
									},
								},
							},
						},
					},
				},
			},
		},
	})
	assert.Nil(t, err)
	svcV, err := fakeC.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
	assert.Nil(t, err)

	vCache, err := vcache.NewCache(ctx)
	assert.Nil(t, err)
	vCache.SetService(svcV)

	octovigilC, err := octovigilc.NewClient(ctx, &octovigilc.Opts{
		VCache:    vCache,
		OcteliumC: fakeC.OcteliumC,
	})
	assert.Nil(t, err)

	secretMan, err := secretman.New(ctx, fakeC.OcteliumC, vCache)
	assert.Nil(t, err)

	secretMan.Set(sec)

	srv, err := New(ctx, &modes.Opts{
		OcteliumC:  fakeC.OcteliumC,
		VCache:     vCache,
		OctovigilC: octovigilC,
		SecretMan:  secretMan,

		LBManager: loadbalancer.NewLbManager(fakeC.OcteliumC, vCache, nil),
	})
	assert.Nil(t, err)
	err = srv.Run(ctx)
	assert.Nil(t, err)

	{
		time.Sleep(1 * time.Second)
		db, err := sql.Open("mysql", fmt.Sprintf("root:@tcp(127.0.0.1:%d)/mysql", svc.Spec.Port))
		assert.Nil(t, err, "%+v", err)

		_, err = db.Exec("SHOW TABLES;")
		assert.NotNil(t, err)
	}

	usr, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, usrSrv, nil)
	assert.Nil(t, err)
	err = usr.Connect()
	assert.Nil(t, err, "%+v", err)

	usr.Session.Status.Connection = &corev1.Session_Status_Connection{
		Addresses: []*metav1.DualStackNetwork{
			{
				V4: "127.0.0.1/32",
				V6: "::1/128",
			},
		},
		Type:   corev1.Session_Status_Connection_WIREGUARD,
		L3Mode: corev1.Session_Status_Connection_V4,
	}

	usr.Session, err = fakeC.OcteliumC.CoreC().UpdateSession(ctx, usr.Session)
	assert.Nil(t, err)
	usr.Resync()

	srv.octovigilC.GetCache().SetSession(usr.Session)
	usr.Resync()

	time.Sleep(1 * time.Second)

	db, err := sql.Open("mysql", fmt.Sprintf("root:@tcp(127.0.0.1:%d)/mysql", svc.Spec.Port))
	assert.Nil(t, err, "%+v", err)

	{
		_, err := db.Exec("SHOW TABLES;")
		assert.Nil(t, err)

		dbName := utilrand.GetRandomStringCanonical(6)
		_, err = db.Exec(fmt.Sprintf("CREATE DATABASE %s;", dbName))
		assert.Nil(t, err)

		_, err = db.Exec((fmt.Sprintf("use %s;", dbName)))
		assert.Nil(t, err)

		err = db.Ping()
		assert.Nil(t, err)

		st, err := db.Prepare("SHOW TABLES;")
		assert.Nil(t, err)

		_, err = st.Exec()
		assert.Nil(t, err)

		err = st.Close()
		assert.Nil(t, err)

		_, err = db.Exec(fmt.Sprintf("DROP DATABASE %s;", dbName))
		assert.Nil(t, err)
	}

	err = db.Close()
	assert.Nil(t, err)

	time.Sleep(1 * time.Second)

	err = srv.Close()
	zap.L().Debug("close err", zap.Error(err))
}

func TestDownstreamCredentials(t *testing.T) {
	for _, tc := range []struct {
		name     string
		username string
		password string
		fail     bool
	}{
		{"empty", "", "", false},
		{"default password", "user", "password", false},
		{"special username", "user' host=other sslmode=disable", "", false},
		{"large username", strings.Repeat("u", 64*1024), "", false},
		{"wrong password", "user", "wrong", true},
		{"large password", "user", strings.Repeat("p", 64*1024), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			downstream, upstream := net.Pipe()
			defer downstream.Close()
			defer upstream.Close()
			require.Nil(t, downstream.SetDeadline(time.Now().Add(3*time.Second)))
			require.Nil(t, upstream.SetDeadline(time.Now().Add(3*time.Second)))
			done := make(chan error, 1)
			go func() {
				defer upstream.Close()
				var serverErr error
				defer func() { done <- serverErr }()
				defer modes.Recover(func(v any) { serverErr = fmt.Errorf("downstream handshake: %v", v) })
				conn, err := (&Server{}).getDownstreamConn(upstream)
				serverErr = err
				if conn != nil {
					assert.Equal(t, tc.username, conn.GetUser())
					conn.Close()
				}
			}()
			conn, err := client.ConnectWithDialer(t.Context(), "tcp", "127.0.0.1:3306",
				tc.username, tc.password, "", func(ctx context.Context, network, address string) (net.Conn, error) {
					return downstream, nil
				})
			if conn != nil {
				conn.Close()
			}
			serverErr := <-done
			if tc.fail {
				assert.NotNil(t, err)
				assert.NotNil(t, serverErr)
			} else {
				assert.Nil(t, err)
				assert.Nil(t, serverErr)
			}
		})
	}
}

func TestDownstreamConcurrentHandshake(t *testing.T) {
	srv := &Server{}
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Go(func() {
			username := fmt.Sprintf("user-%d", i)
			downstream, upstream := net.Pipe()
			defer downstream.Close()
			defer upstream.Close()
			assert.Nil(t, downstream.SetDeadline(time.Now().Add(5*time.Second)))
			assert.Nil(t, upstream.SetDeadline(time.Now().Add(5*time.Second)))
			done := make(chan error, 1)
			go func() {
				defer upstream.Close()
				var serverErr error
				defer func() { done <- serverErr }()
				defer modes.Recover(func(v any) { serverErr = fmt.Errorf("downstream handshake: %v", v) })
				conn, err := srv.getDownstreamConn(upstream)
				serverErr = err
				if conn != nil {
					assert.Equal(t, username, conn.GetUser())
					conn.Close()
				}
			}()
			conn, err := client.ConnectWithDialer(t.Context(), "tcp", "127.0.0.1:3306",
				username, "", "", func(ctx context.Context, network, address string) (net.Conn, error) {
					return downstream, nil
				})
			assert.Nil(t, err)
			if conn != nil {
				conn.Close()
			}
			assert.Nil(t, <-done)
		})
	}
	wg.Wait()
}

func assertClosedByDeadline(t *testing.T, c net.Conn, timeout time.Duration) {
	t.Helper()

	if err := c.SetReadDeadline(time.Now().Add(timeout + 8*time.Second)); err != nil {
		t.Fatal(err)
	}

	startedAt := time.Now()
	_, err := io.Copy(io.Discard, c)
	elapsed := time.Since(startedAt)

	assert.False(t, isTimeoutErr(err), "the server never closed the idle conn: %+v", err)
	assert.Less(t, elapsed, timeout+8*time.Second)
	assert.Greater(t, elapsed, timeout/2)
}

func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func TestHandshakeDeadline(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	{
		cc, err := fakeC.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)

		cc.Status.Network.ClusterNetwork = &metav1.DualStackNetwork{
			V4: "127.0.0.0/8",
			V6: "::1/128",
		}
		_, err = fakeC.OcteliumC.CoreC().UpdateClusterConfig(ctx, cc)
		assert.Nil(t, err)
	}

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(fakeC.OcteliumC)

	port := tests.GetPort()

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			Port: uint32(port),
			Mode: corev1.Service_Spec_MYSQL,
			Authorization: &corev1.Service_Spec_Authorization{
				InlinePolicies: []*corev1.InlinePolicy{
					{
						Spec: &corev1.Policy_Spec{
							Rules: []*corev1.Policy_Spec_Rule{
								{
									Effect: corev1.Policy_Spec_Rule_ALLOW,
									Condition: &corev1.Condition{
										Type: &corev1.Condition_MatchAny{
											MatchAny: true,
										},
									},
								},
							},
						},
					},
				},
			},
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: "mysql://localhost:3306",
					},
				},
			},
		},
	})
	assert.Nil(t, err, "%+v", err)

	svcV, err := fakeC.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
	assert.Nil(t, err)

	vCache, err := vcache.NewCache(ctx)
	assert.Nil(t, err)
	vCache.SetService(svcV)

	octovigilC, err := octovigilc.NewClient(ctx, &octovigilc.Opts{
		VCache:    vCache,
		OcteliumC: fakeC.OcteliumC,
	})
	assert.Nil(t, err)

	secretMan, err := secretman.New(ctx, fakeC.OcteliumC, vCache)
	assert.Nil(t, err)

	srv, err := New(ctx, &modes.Opts{
		OcteliumC:  fakeC.OcteliumC,
		VCache:     vCache,
		OctovigilC: octovigilC,
		SecretMan:  secretMan,
		LBManager:  loadbalancer.NewLbManager(fakeC.OcteliumC, vCache, nil),
	})
	assert.Nil(t, err)
	err = srv.Run(ctx)
	assert.Nil(t, err)
	t.Cleanup(func() {
		srv.Close()
	})

	usr, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, usrSrv, nil)
	assert.Nil(t, err)
	err = usr.Connect()
	assert.Nil(t, err, "%+v", err)

	usr.Session.Status.Connection = &corev1.Session_Status_Connection{
		Addresses: []*metav1.DualStackNetwork{
			{
				V4: "127.0.0.1/32",
				V6: "::1/128",
			},
		},
		Type:   corev1.Session_Status_Connection_WIREGUARD,
		L3Mode: corev1.Session_Status_Connection_V4,
	}

	usr.Session, err = fakeC.OcteliumC.CoreC().UpdateSession(ctx, usr.Session)
	assert.Nil(t, err)
	usr.Resync()

	srv.octovigilC.GetCache().SetSession(usr.Session)
	usr.Resync()

	time.Sleep(1 * time.Second)

	c, err := net.Dial("tcp", fmt.Sprintf("localhost:%d", port))
	assert.Nil(t, err)
	defer c.Close()

	assertClosedByDeadline(t, c, handshakeTimeout)
}

type testMySQLServer struct {
	srv    *Server
	vCache *vcache.Cache
	svc    *corev1.Service
	port   int
}

func newTestMySQLServer(t *testing.T, ctx context.Context, tst *tests.T,
	rules []*corev1.Policy_Spec_Rule,
	mysqlAuthz *corev1.Service_Spec_Config_MySQL_Authorization) *testMySQLServer {
	t.Helper()

	fakeC := tst.C
	{
		cc, err := fakeC.OcteliumC.CoreV1Utils().GetClusterConfig(ctx)
		assert.Nil(t, err)

		cc.Status.Network.ClusterNetwork = &metav1.DualStackNetwork{
			V4: "127.0.0.0/8",
			V6: "::1/128",
		}
		_, err = fakeC.OcteliumC.CoreC().UpdateClusterConfig(ctx, cc)
		assert.Nil(t, err)
	}

	adminSrv, err := admin.NewServer(ctx, &admin.Opts{
		OcteliumC:  fakeC.OcteliumC,
		IsEmbedded: true,
	})
	assert.Nil(t, err)
	usrSrv := user.NewServer(fakeC.OcteliumC)

	sec, err := adminSrv.CreateSecret(ctx, &corev1.Secret{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Secret_Spec{},
		Data: &corev1.Secret_Data{
			Type: &corev1.Secret_Data_Value{
				Value: "password",
			},
		},
	})
	assert.Nil(t, err)

	port := tests.GetPort()

	svc, err := adminSrv.CreateService(ctx, &corev1.Service{
		Metadata: &metav1.Metadata{
			Name: utilrand.GetRandomStringCanonical(6),
		},
		Spec: &corev1.Service_Spec{
			Port: uint32(port),
			Mode: corev1.Service_Spec_MYSQL,
			Authorization: &corev1.Service_Spec_Authorization{
				InlinePolicies: []*corev1.InlinePolicy{
					{
						Spec: &corev1.Policy_Spec{
							Rules: rules,
						},
					},
				},
			},
			Config: &corev1.Service_Spec_Config{
				Upstream: &corev1.Service_Spec_Config_Upstream{
					Type: &corev1.Service_Spec_Config_Upstream_Url{
						Url: "mysql://localhost:3306",
					},
				},
				Type: &corev1.Service_Spec_Config_Mysql{
					Mysql: &corev1.Service_Spec_Config_MySQL{
						User:          "root",
						Database:      "mysql",
						Authorization: mysqlAuthz,
						Auth: &corev1.Service_Spec_Config_MySQL_Auth{
							Type: &corev1.Service_Spec_Config_MySQL_Auth_Password_{
								Password: &corev1.Service_Spec_Config_MySQL_Auth_Password{
									Type: &corev1.Service_Spec_Config_MySQL_Auth_Password_FromSecret{
										FromSecret: sec.Metadata.Name,
									},
								},
							},
						},
					},
				},
			},
		},
	})
	assert.Nil(t, err, "%+v", err)

	svcV, err := fakeC.OcteliumC.CoreC().GetService(ctx, &rmetav1.GetOptions{Uid: svc.Metadata.Uid})
	assert.Nil(t, err)

	vCache, err := vcache.NewCache(ctx)
	assert.Nil(t, err)
	vCache.SetService(svcV)

	octovigilC, err := octovigilc.NewClient(ctx, &octovigilc.Opts{
		VCache:    vCache,
		OcteliumC: fakeC.OcteliumC,
	})
	assert.Nil(t, err)

	secretMan, err := secretman.New(ctx, fakeC.OcteliumC, vCache)
	assert.Nil(t, err)

	secretMan.Set(sec)

	srv, err := New(ctx, &modes.Opts{
		OcteliumC:  fakeC.OcteliumC,
		VCache:     vCache,
		OctovigilC: octovigilC,
		SecretMan:  secretMan,
		LBManager:  loadbalancer.NewLbManager(fakeC.OcteliumC, vCache, nil),
	})
	assert.Nil(t, err)
	err = srv.Run(ctx)
	assert.Nil(t, err)
	t.Cleanup(func() {
		srv.Close()
	})

	usr, err := tstuser.NewUser(fakeC.OcteliumC, adminSrv, usrSrv, nil)
	assert.Nil(t, err)
	err = usr.Connect()
	assert.Nil(t, err, "%+v", err)

	usr.Session.Status.Connection = &corev1.Session_Status_Connection{
		Addresses: []*metav1.DualStackNetwork{
			{
				V4: "127.0.0.1/32",
				V6: "::1/128",
			},
		},
		Type:   corev1.Session_Status_Connection_WIREGUARD,
		L3Mode: corev1.Session_Status_Connection_V4,
	}

	usr.Session, err = fakeC.OcteliumC.CoreC().UpdateSession(ctx, usr.Session)
	assert.Nil(t, err)
	usr.Resync()

	srv.octovigilC.GetCache().SetSession(usr.Session)

	time.Sleep(1 * time.Second)

	return &testMySQLServer{
		srv:    srv,
		vCache: vCache,
		svc:    svc,
		port:   port,
	}
}

func TestAuthorizationDeny(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})

	ts := newTestMySQLServer(t, ctx, tst, []*corev1.Policy_Spec_Rule{
		{
			Condition: &corev1.Condition{
				Type: &corev1.Condition_Match{
					Match: `ctx.request.mysql.query.query.startsWith("UPDATE")`,
				},
			},
			Effect: corev1.Policy_Spec_Rule_DENY,
		},
		{
			Condition: &corev1.Condition{
				Type: &corev1.Condition_Match{
					Match: `ctx.request.mysql.prepareStatement.query.startsWith("UPDATE")`,
				},
			},
			Effect: corev1.Policy_Spec_Rule_DENY,
		},
		{
			Condition: &corev1.Condition{
				Type: &corev1.Condition_Match{
					Match: `ctx.request.mysql.query.query.startsWith("DELETE")`,
				},
			},
			Effect: corev1.Policy_Spec_Rule_REQUIRE,
			Requirement: &corev1.Policy_Spec_Rule_Requirement{
				Type: &corev1.Policy_Spec_Rule_Requirement_StepUp_{
					StepUp: &corev1.Policy_Spec_Rule_Requirement_StepUp{},
				},
			},
		},
		{
			Effect: corev1.Policy_Spec_Rule_ALLOW,
			Condition: &corev1.Condition{
				Type: &corev1.Condition_MatchAny{
					MatchAny: true,
				},
			},
		},
	}, &corev1.Service_Spec_Config_MySQL_Authorization{
		Mode: corev1.Service_Spec_Config_MySQL_Authorization_ALL,
	})

	db, err := sql.Open("mysql", fmt.Sprintf("root:@tcp(127.0.0.1:%d)/mysql", ts.port))
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		db.Close()
	})

	conn, err := db.Conn(ctx)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		conn.Close()
	})

	table := fmt.Sprintf("users%s", utilrand.GetRandomStringCanonical(6))

	{
		_, err := conn.ExecContext(ctx, fmt.Sprintf(
			"CREATE TABLE %s (id INT PRIMARY KEY, status VARCHAR(50) NOT NULL);", table))
		assert.Nil(t, err, "%+v", err)
	}
	t.Cleanup(func() {
		db.Exec(fmt.Sprintf("DROP TABLE IF EXISTS %s;", table))
	})

	{
		_, err := conn.ExecContext(ctx, fmt.Sprintf(
			"INSERT INTO %s (id, status) VALUES (1, 'active');", table))
		assert.Nil(t, err, "%+v", err)
	}

	{
		_, err := conn.ExecContext(ctx, fmt.Sprintf(
			"UPDATE %s SET status = 'inactive' WHERE id = 1;", table))
		assert.NotNil(t, err)
		assert.Contains(t, err.Error(), "Octelium: Unauthorized")
	}

	{
		_, err := conn.ExecContext(ctx, fmt.Sprintf("DELETE FROM %s WHERE id = 1;", table))
		assert.NotNil(t, err)
		assert.Contains(t, err.Error(), "Octelium: Authenticator authentication is required")
	}

	{
		var status string
		err := conn.QueryRowContext(ctx, fmt.Sprintf(
			"SELECT status FROM %s WHERE id = 1;", table)).Scan(&status)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, "active", status)
	}

	{
		_, err := conn.ExecContext(ctx, fmt.Sprintf(
			"UPDATE %s SET status = ? WHERE id = ?", table), "inactive", 1)
		assert.NotNil(t, err)
		assert.Contains(t, err.Error(), "Octelium: Unauthorized")
	}

	{
		var status string
		err := conn.QueryRowContext(ctx, fmt.Sprintf(
			"SELECT status FROM %s WHERE id = ?", table), 1).Scan(&status)
		assert.Nil(t, err, "%+v", err)
		assert.Equal(t, "active", status)
	}

	{
		assert.Nil(t, conn.PingContext(ctx))
	}
}

func TestTLSCertificate(t *testing.T) {
	ctx := context.Background()

	tst, err := tests.Initialize(nil)
	assert.Nil(t, err, "%+v", err)
	t.Cleanup(func() {
		tst.Destroy()
	})
	fakeC := tst.C

	clusterCrt, err := fakeC.OcteliumC.CoreC().GetSecret(ctx, &rmetav1.GetOptions{Name: vutils.ClusterCertSecretName})
	assert.Nil(t, err)
	expected, err := ocrypto.GetTLSCertificate(clusterCrt)
	assert.Nil(t, err)

	srv := &Server{octeliumC: fakeC.OcteliumC}
	err = srv.setTLSConfig(ctx)
	assert.Nil(t, err)
	tlsCfg := srv.tlsCfgMan.tlsCfg

	crt, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{})
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, expected.Certificate, crt.Certificate)
	cur, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{})
	assert.Nil(t, err)
	assert.Same(t, crt, cur)

	err = srv.SetClusterCertificate(nil)
	assert.Nil(t, err)
	cur, err = tlsCfg.GetCertificate(&tls.ClientHelloInfo{})
	assert.NotNil(t, err)
	assert.Nil(t, cur)

	err = srv.SetClusterCertificate(clusterCrt)
	assert.Nil(t, err)
	cur, err = tlsCfg.GetCertificate(&tls.ClientHelloInfo{})
	assert.Nil(t, err, "%+v", err)
	assert.Equal(t, expected.Certificate, cur.Certificate)
	assert.NotSame(t, crt, cur)
}

func TestSendDeniedMessage(t *testing.T) {
	for _, tc := range []struct {
		typ     corev1.AccessLog_Entry_Common_Reason_Type
		message string
	}{
		{corev1.AccessLog_Entry_Common_Reason_STEP_UP_REQUIRED,
			"Octelium: Authenticator authentication is required. Run `octelium auth authenticator`"},
		{corev1.AccessLog_Entry_Common_Reason_POLICY_MATCH, ""},
	} {
		t.Run(tc.typ.String(), func(t *testing.T) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			assert.Nil(t, err)
			defer lis.Close()

			go func() {
				c, err := lis.Accept()
				if err != nil {
					return
				}
				sendDeniedMessage(c, &corev1.AccessLog_Entry_Common_Reason{Type: tc.typ})
				c.Close()
			}()

			db, err := sql.Open("mysql", fmt.Sprintf("root:@tcp(%s)/mysql", lis.Addr().String()))
			assert.Nil(t, err)
			defer db.Close()

			err = db.PingContext(t.Context())
			assert.NotNil(t, err)
			if tc.message == "" {
				assert.NotContains(t, err.Error(), "Octelium")
				return
			}
			assert.Contains(t, err.Error(), tc.message)
		})
	}
}
