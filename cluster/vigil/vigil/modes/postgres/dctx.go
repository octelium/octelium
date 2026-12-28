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
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/octelium/octelium/apis/cluster/coctovigilv1"
	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/otelutils"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/loadbalancer"
	"github.com/octelium/octelium/cluster/vigil/vigil/logentry"
	"github.com/octelium/octelium/cluster/vigil/vigil/metricutils"
	"github.com/octelium/octelium/cluster/vigil/vigil/modes"
	"github.com/octelium/octelium/cluster/vigil/vigil/mtls"
	"github.com/octelium/octelium/cluster/vigil/vigil/octovigilc"
	"github.com/octelium/octelium/cluster/vigil/vigil/secretman"
	"github.com/octelium/octelium/cluster/vigil/vigil/vcache"
	"github.com/octelium/octelium/cluster/vigil/vigil/vigilutils"
	"github.com/octelium/octelium/pkg/apiutils/ucorev1"
	"github.com/octelium/octelium/pkg/utils/utilrand"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

// countingConn wraps the downstream (client-facing) net.Conn to count bytes read from and
// written to the client, regardless of TLS: it is always the innermost layer touching the
// socket, so it sees raw wire bytes even when pgproto3.NewBackend ends up wrapped in TLS.
type countingConn struct {
	net.Conn
	metrics *metricutils.ServiceMetrics
}

func newCountingConn(c net.Conn, metrics *metricutils.ServiceMetrics) *countingConn {
	return &countingConn{
		Conn:    c,
		metrics: metrics,
	}
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.metrics.AddReceivedBytes(int64(n))
	return n, err
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.metrics.AddSentBytes(int64(n))
	return n, err
}

type dctx struct {
	network *corev1.AccessLog_Entry_Common_Network

	id      string
	sessUID string
	conn    net.Conn

	createdAt time.Time
	secretMan *secretman.SecretManager

	pgBackend  *pgproto3.Backend
	pgFrontend *pgproto3.Frontend

	upstreamConn *pgconn.PgConn

	startupMessage       pgproto3.FrontendMessage
	upstreamHijackedConn *pgconn.HijackedConn

	downstreamCh chan error
	upstreamCh   chan error

	reqCtx *corev1.RequestContext

	svcConfig *corev1.Service_Spec_Config

	dbUser string
	dbName string

	octovigilC *octovigilc.Client
	vCache     *vcache.Cache

	cancelKeys *cancelKeyStore
	cancelKey  cancelKey

	reasonInit *corev1.AccessLog_Entry_Common_Reason
	authResp   *coctovigilv1.AuthenticateAndAuthorizeResponse

	unauthorizedQuery string
	deniedReason      atomic.Pointer[corev1.AccessLog_Entry_Common_Reason]

	stmts        *statements
	rfqExpected  uint64
	lastQueryRFQ uint64
	rfqReceived  atomic.Uint64

	metrics *metricutils.ServiceMetrics
}

func newDctx(ctx context.Context, conn net.Conn,
	i *corev1.RequestContext, secretMan *secretman.SecretManager,
	pgBackend *pgproto3.Backend, startupMessage pgproto3.FrontendMessage,
	octovigilC *octovigilc.Client,
	vCache *vcache.Cache,
	cancelKeys *cancelKeyStore,
	metrics *metricutils.ServiceMetrics,
	authResp *coctovigilv1.AuthenticateAndAuthorizeResponse,
	reasonInit *corev1.AccessLog_Entry_Common_Reason) *dctx {
	return &dctx{
		network:    logentry.GetNetwork(conn.RemoteAddr()),
		id:         vutils.GenerateLogID(),
		sessUID:    i.Session.Metadata.Uid,
		conn:       conn,
		secretMan:  secretMan,
		createdAt:  time.Now(),
		octovigilC: octovigilC,
		vCache:     vCache,
		cancelKeys: cancelKeys,

		downstreamCh: make(chan error, 1),
		upstreamCh:   make(chan error, 1),

		pgBackend:      pgBackend,
		startupMessage: startupMessage,
		reqCtx:         i,
		svcConfig:      vigilutils.GetServiceConfig(ctx, authResp),
		authResp:       authResp,
		reasonInit:     reasonInit,

		unauthorizedQuery: fmt.Sprintf("octelium_unauthorized_%s",
			utilrand.GetRandomStringLowercase(16)),
		stmts: newStatements(),

		metrics: metrics,
	}
}

func (c *dctx) close() error {
	c.cancelKeys.delete(c.cancelKey)
	if c.conn != nil {
		c.conn.Close()
	}
	return nil
}

func (c *dctx) getEffectiveUser() string {
	cfg := c.svcConfig.GetPostgres()
	if cfg.User != "" {
		return cfg.User
	}

	return c.startupMessage.(*pgproto3.StartupMessage).Parameters["user"]
}

func (c *dctx) getEffectiveDB() string {
	cfg := c.svcConfig.GetPostgres()
	if cfg.Database != "" {
		return cfg.Database
	}
	return c.startupMessage.(*pgproto3.StartupMessage).Parameters["database"]
}

func (c *dctx) getUpstreamConfig(upstream *loadbalancer.Upstream, password string) (*pgconn.Config, error) {
	connStr := fmt.Sprintf("host=%s port=%d", upstream.Host, upstream.Port)

	switch c.svcConfig.GetPostgres().SslMode {
	case corev1.Service_Spec_Config_Postgres_DISABLE:
		connStr = fmt.Sprintf("%s sslmode=disable", connStr)
	case corev1.Service_Spec_Config_Postgres_REQUIRE:
		connStr = fmt.Sprintf("%s sslmode=require", connStr)
	case corev1.Service_Spec_Config_Postgres_VERIFY_CA:
		connStr = fmt.Sprintf("%s sslmode=verify-ca", connStr)
	case corev1.Service_Spec_Config_Postgres_VERIFY_FULL:
		connStr = fmt.Sprintf("%s sslmode=verify-full", connStr)
	default:
		connStr = fmt.Sprintf("%s sslmode=prefer", connStr)
	}

	pgCfg, err := pgconn.ParseConfig(connStr)
	if err != nil {
		return nil, err
	}

	if c.dbUser != "" {
		pgCfg.User = c.dbUser
	}
	if c.dbName != "" {
		pgCfg.Database = c.dbName
	}
	pgCfg.Password = password

	return pgCfg, nil
}

func upstreamTLSConfigs(pgCfg *pgconn.Config) []*tls.Config {
	var ret []*tls.Config

	if pgCfg.TLSConfig != nil {
		ret = append(ret, pgCfg.TLSConfig)
	}

	for _, fallback := range pgCfg.Fallbacks {
		if fallback.TLSConfig != nil {
			ret = append(ret, fallback.TLSConfig)
		}
	}

	return ret
}

func (c *dctx) setUpstreamTLSConfig(ctx context.Context, svc *corev1.Service,
	pgCfg *pgconn.Config, upstream *loadbalancer.Upstream) error {
	if c.svcConfig.GetTls() == nil {
		return nil
	}

	tlsCfg, err := mtls.GetClientTLSCfg(ctx, svc, c.svcConfig, c.secretMan, upstream)
	if err != nil {
		return err
	}

	for _, cfg := range upstreamTLSConfigs(pgCfg) {
		cfg.RootCAs = tlsCfg.RootCAs
		cfg.Certificates = tlsCfg.Certificates
	}

	return nil
}

func (c *dctx) setCancelKey() error {
	processID, err := utilrand.GetRandomBytes(4)
	if err != nil {
		return err
	}

	secretKey, err := utilrand.GetRandomBytes(4)
	if err != nil {
		return err
	}

	c.cancelKey = cancelKey{
		processID: binary.BigEndian.Uint32(processID),
		secretKey: string(secretKey),
	}

	c.cancelKeys.set(c.cancelKey, &cancelTarget{
		addr:      c.upstreamHijackedConn.Conn.RemoteAddr().String(),
		processID: c.upstreamHijackedConn.PID,
		secretKey: c.upstreamHijackedConn.SecretKey,
	})

	return nil
}

func (c *dctx) connectUpstream(ctx context.Context, lbManager *loadbalancer.LBManager, svc *corev1.Service) error {
	zap.L().Debug("Starting connecting",
		zap.String("id", c.id),
		zap.Any("startupMsgParams", c.startupMessage.(*pgproto3.StartupMessage).Parameters))
	upstream, err := lbManager.GetUpstream(ctx, c.authResp)
	if err != nil {
		return err
	}

	if c.svcConfig == nil || c.svcConfig.GetPostgres() == nil {
		return errors.Errorf("No postgres config")
	}

	cfg := c.svcConfig.GetPostgres()

	if cfg.Auth.GetPassword() == nil {
		return errors.Errorf("No postgres password in the config")
	}

	passwordSecret, err := c.secretMan.GetByName(ctx, cfg.Auth.GetPassword().GetFromSecret())
	if err != nil {
		return metricutils.NewUpstreamError(err, metrics.UpstreamReasonCredential)
	}

	c.dbUser = c.getEffectiveUser()
	c.dbName = c.getEffectiveDB()

	pgCfg, err := c.getUpstreamConfig(upstream, ucorev1.ToSecret(passwordSecret).GetValueStr())
	if err != nil {
		return err
	}

	if err := c.setUpstreamTLSConfig(ctx, svc, pgCfg, upstream); err != nil {
		return metricutils.NewUpstreamError(err, metrics.UpstreamReasonCredential)
	}

	c.upstreamConn, err = pgconn.ConnectConfig(ctx, pgCfg)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && (pgErr.Code == "28P01" || pgErr.Code == "28000") {
			return metricutils.NewUpstreamError(err, metrics.UpstreamReasonCredential)
		}
		return err
	}

	c.upstreamHijackedConn, err = c.upstreamConn.Hijack()
	if err != nil {
		c.upstreamConn.Close(ctx)
		return err
	}
	c.upstreamConn = nil

	return nil
}

func (c *dctx) connect(ctx context.Context, lbManager *loadbalancer.LBManager, svc *corev1.Service, secretMan *secretman.SecretManager) (retErr error) {

	ctx, cancel := context.WithTimeout(ctx, upstreamConnectTimeout)
	defer cancel()

	startedAt := time.Now()
	err := c.connectUpstream(ctx, lbManager, svc)
	c.metrics.AddUpstreamResult(startedAt, err)
	if err != nil {
		return err
	}

	defer func() {
		if retErr != nil {
			c.upstreamHijackedConn.Conn.Close()
		}
	}()
	c.network = logentry.WithUpstream(c.network, c.upstreamHijackedConn.Conn)

	c.pgFrontend = c.upstreamHijackedConn.Frontend
	c.pgFrontend.SetMaxBodyLen(maxMessageBodyLen)

	if err := c.setCancelKey(); err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			c.cancelKeys.delete(c.cancelKey)
		}
	}()

	c.pgBackend.Send(&pgproto3.AuthenticationOk{})

	c.pgBackend.Send(&pgproto3.BackendKeyData{
		ProcessID: c.cancelKey.processID,
		SecretKey: []byte(c.cancelKey.secretKey),
	})

	for k, v := range c.upstreamHijackedConn.ParameterStatuses {
		c.pgBackend.Send(&pgproto3.ParameterStatus{Name: k, Value: v})
	}

	c.pgBackend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})

	if err := c.pgBackend.Flush(); err != nil {
		return err
	}

	zap.L().Debug("Connecting is successful", zap.String("id", c.id))

	return nil
}

func (c *dctx) serve(ctx context.Context) error {
	defer func() {
		zap.L().Debug("Closing upstream hijacked conn", zap.String("id", c.id))
		if c.upstreamHijackedConn != nil && c.upstreamHijackedConn.Conn != nil {
			c.upstreamHijackedConn.Conn.Close()
		}
	}()

	go c.startDownstreamLoop(ctx)
	go c.startUpstreamLoop(ctx)

	zap.L().Debug("Waiting to end serving dctx", zap.String("id", c.id))
	select {
	case <-ctx.Done():
		zap.L().Debug("ctx done")
	case err := <-c.downstreamCh:
		zap.L().Debug("downstream ch done", zap.Error(err))
	case err := <-c.upstreamCh:
		zap.L().Debug("upstream ch done", zap.Error(err))
	}

	return nil
}

func (c *dctx) startDownstreamLoop(ctx context.Context) {
	defer modes.Recover(func(err any) {
		c.downstreamCh <- errors.Errorf("downstream loop panic: %v", err)
	})

	zap.L().Debug("Starting downstreamLoop")
	defer zap.L().Debug("downstreamLoop exited...")

	var pendingSync bool

	for {
		select {
		case <-ctx.Done():
			zap.L().Debug("ctx done. Exiting downstreamLoop")
			return
		default:
			message, err := c.pgBackend.Receive()
			if err != nil {
				c.downstreamCh <- err
				return
			}

			zap.L().Debug("downstream msg received",
				zap.String("type", fmt.Sprintf("%T", message)),
				zap.Bool("pendingSync", pendingSync))

			switch message.(type) {
			case *pgproto3.Terminate:
				zap.L().Debug("Received terminate msg. Exiting downstreamLoop")
				c.downstreamCh <- nil
				return
			case *pgproto3.Sync:
				pendingSync = false
			default:
				if pendingSync {
					continue
				}
				proceed, reason, err := c.authorizeCommand(ctx, message)
				if err != nil {
					if ctx.Err() == nil {
						c.addCommand(postgresCommandName(message), metrics.DecisionDenied)
					}
					c.downstreamCh <- err
					return
				}

				if proceed {
					c.addCommand(postgresCommandName(message), metrics.DecisionAllowed)
				} else {
					c.addCommand(postgresCommandName(message), metrics.DecisionDenied)
				}

				c.setMessageLog(message, proceed, reason)
				if !proceed {
					c.deniedReason.Store(reason)
					pendingSync = isExtendedProtocolMessage(message)
					message = c.getUnauthorizedMessage(message)
				}
			}

			if c.isAuthorizingCommands() {
				if err := c.updateStatements(message); err != nil {
					c.downstreamCh <- err
					return
				}
			}

			c.pgFrontend.Send(message)
			if err := c.pgFrontend.Flush(); err != nil {
				c.downstreamCh <- err
				return
			}
		}

	}
}

func (c *dctx) authorizeCommand(ctx context.Context, message pgproto3.FrontendMessage) (bool, *corev1.AccessLog_Entry_Common_Reason, error) {
	auth := c.svcConfig.GetPostgres().Authorization
	if auth == nil {
		return true, c.reasonInit, nil
	}

	if auth.Mode != corev1.Service_Spec_Config_Postgres_Authorization_ALL {
		return true, c.reasonInit, nil
	}

	request := &corev1.RequestContext_Request{
		Type: &corev1.RequestContext_Request_Postgres_{
			Postgres: &corev1.RequestContext_Request_Postgres{},
		},
	}

	switch msg := message.(type) {
	case *pgproto3.Query:
		zap.L().Debug("Received a query", zap.String("query", msg.String))
		request.GetPostgres().Type = &corev1.RequestContext_Request_Postgres_Query_{
			Query: &corev1.RequestContext_Request_Postgres_Query{
				Query: msg.String,
			},
		}
	case *pgproto3.Parse:
		zap.L().Debug("Received a parse", zap.String("query", msg.Query))
		request.GetPostgres().Type = &corev1.RequestContext_Request_Postgres_Parse_{
			Parse: &corev1.RequestContext_Request_Postgres_Parse{
				Query: msg.Query,
				Name:  msg.Name,
			},
		}
	case *pgproto3.Bind:
		query, ok := c.stmts.get(msg.PreparedStatement)
		if !ok {
			return c.denyCommand()
		}
		request.GetPostgres().Type = &corev1.RequestContext_Request_Postgres_Parse_{
			Parse: &corev1.RequestContext_Request_Postgres_Parse{
				Query: query,
				Name:  msg.PreparedStatement,
			},
		}
	case *pgproto3.FunctionCall:
		zap.L().Debug("Received a fast-path function call",
			zap.Uint32("oid", msg.Function))
		return c.denyCommand()
	default:
		return true, c.reasonInit, nil
	}

	resp, err := c.octovigilC.Authorize(ctx, &coctovigilv1.AuthorizeRequest{
		SessionUID: c.sessUID,
		Request:    request,
	})
	c.metrics.AddCommandDecision(resp.GetIsAuthorized(), resp.GetReason(), err)
	if err != nil {
		return false, nil, err
	}

	return resp.IsAuthorized, resp.Reason, nil
}

func (c *dctx) denyCommand() (bool, *corev1.AccessLog_Entry_Common_Reason, error) {
	reason := &corev1.AccessLog_Entry_Common_Reason{
		Type: corev1.AccessLog_Entry_Common_Reason_NO_POLICY_MATCH,
	}
	c.metrics.AddCommandDecision(false, reason, nil)

	return false, reason, nil
}

func (c *dctx) startUpstreamLoop(ctx context.Context) {
	defer modes.Recover(func(err any) {
		c.upstreamCh <- errors.Errorf("upstream loop panic: %v", err)
	})

	defer zap.L().Debug("upstreamLoop exited...")
	zap.L().Debug("Starting upstreamLoop")

	for {
		select {
		case <-ctx.Done():
			zap.L().Debug("ctx done. Exiting upstreamLoop")
			return
		default:
			message, err := c.pgFrontend.Receive()
			if err != nil {
				if (c.upstreamConn != nil && c.upstreamConn.IsClosed()) ||
					errors.Is(err, io.EOF) ||
					errors.Is(err, net.ErrClosed) {
					c.upstreamCh <- nil
					return
				}
				c.upstreamCh <- err
				return
			}
			zap.L().Debug("upstream msg received",
				zap.String("type", fmt.Sprintf("%T", message)))

			if _, ok := message.(*pgproto3.ReadyForQuery); ok {
				c.rfqReceived.Add(1)
			}

			if c.isUnauthorizedError(message) {
				message = &pgproto3.ErrorResponse{
					Severity: "ERROR",
					Code:     "42501",
					Message:  vigilutils.GetUnauthorizedMessage(c.deniedReason.Load()),
				}
			}

			c.pgBackend.Send(message)
			if err := c.pgBackend.Flush(); err != nil {
				c.upstreamCh <- err
				return
			}
		}

	}
}

func (c *dctx) getUnauthorizedMessage(msg pgproto3.FrontendMessage) pgproto3.FrontendMessage {
	switch msg := msg.(type) {
	case *pgproto3.Parse:
		return &pgproto3.Parse{
			Name:  msg.Name,
			Query: c.unauthorizedQuery,
		}
	case *pgproto3.Bind:
		return &pgproto3.Parse{
			Name:  c.unauthorizedQuery,
			Query: c.unauthorizedQuery,
		}
	default:
		return &pgproto3.Query{
			String: c.unauthorizedQuery,
		}
	}
}

func (c *dctx) updateStatements(msg pgproto3.FrontendMessage) error {
	if _, ok := msg.(*pgproto3.Sync); ok {
		c.stmts.sync()
		c.rfqExpected++
		return nil
	}

	rfqReceived := c.rfqReceived.Load()
	c.stmts.start(rfqReceived == c.rfqExpected, rfqReceived >= c.lastQueryRFQ)

	switch msg := msg.(type) {
	case *pgproto3.Query:
		c.stmts.close("")
		c.stmts.sync()
		c.rfqExpected++
		c.lastQueryRFQ = c.rfqExpected
	case *pgproto3.Parse:
		switch {
		case msg.Query != c.unauthorizedQuery:
			return c.stmts.parse(msg.Name, msg.Query)
		case msg.Name == "":
			c.stmts.close("")
		}
		c.stmts.fail()
	case *pgproto3.Close:
		switch msg.ObjectType {
		case 'S':
			c.stmts.close(msg.Name)
		case 'P':
		default:
			c.stmts.fail()
		}
	case *pgproto3.Flush:
	default:
		c.stmts.fail()
	}

	return nil
}

func (c *dctx) isUnauthorizedError(msg pgproto3.BackendMessage) bool {
	errResp, ok := msg.(*pgproto3.ErrorResponse)
	return ok && errResp.Code == "42601" &&
		strings.Contains(errResp.Message, c.unauthorizedQuery)
}

func isExtendedProtocolMessage(msg pgproto3.FrontendMessage) bool {
	switch msg.(type) {
	case *pgproto3.Parse, *pgproto3.Bind, *pgproto3.Execute,
		*pgproto3.Describe, *pgproto3.Close, *pgproto3.Flush:
		return true
	default:
		return false
	}
}

func (c *dctx) isAuthorizingCommands() bool {
	auth := c.svcConfig.GetPostgres().GetAuthorization()
	return auth != nil &&
		auth.Mode == corev1.Service_Spec_Config_Postgres_Authorization_ALL
}

func (c *dctx) addCommand(command, decision string) {
	c.metrics.Add(metrics.DBCommands, 1,
		metrics.AttrDBCommand.String(command),
		metrics.AttrDecision.String(decision))
}

func postgresCommandName(msg pgproto3.FrontendMessage) string {
	switch msg.(type) {
	case *pgproto3.Query:
		return "QUERY"
	case *pgproto3.Parse:
		return "PARSE"
	case *pgproto3.Bind:
		return "BIND"
	case *pgproto3.Execute:
		return "EXECUTE"
	case *pgproto3.Close:
		return "CLOSE"
	case *pgproto3.FunctionCall:
		return "FUNCTION_CALL"
	case *pgproto3.Describe:
		return "DESCRIBE"
	case *pgproto3.Flush:
		return "FLUSH"
	case *pgproto3.CopyData:
		return "COPY_DATA"
	case *pgproto3.CopyDone:
		return "COPY_DONE"
	case *pgproto3.CopyFail:
		return "COPY_FAIL"
	default:
		return metricutils.ValueOther
	}
}

func truncateQuery(arg string) string {
	if len(arg) <= maxLoggedQueryLen {
		return arg
	}

	ret := arg[:maxLoggedQueryLen]
	for len(ret) > 0 && !utf8.ValidString(ret) {
		ret = ret[:len(ret)-1]
	}

	return ret
}

func (c *dctx) getLoggedQuery(query string) (string, bool) {
	if c.svcConfig.GetPostgres().GetVisibility().GetDisableQuery() {
		return "", false
	}

	return truncateQuery(query), len(query) > maxLoggedQueryLen
}

func (c *dctx) getLoggedStatements(query string) []*corev1.AccessLog_Entry_Info_Postgres_Statement {
	if c.svcConfig.GetPostgres().GetVisibility().GetStatementMode() ==
		corev1.Service_Spec_Config_Postgres_Visibility_DISABLED {
		return nil
	}

	return getSQLStatements(query)
}

func (c *dctx) getMessageLogInfo(msg pgproto3.FrontendMessage) *corev1.AccessLog_Entry_Info_Postgres {
	info := &corev1.AccessLog_Entry_Info_Postgres{}

	switch m := msg.(type) {
	case *pgproto3.Query:
		query, isTruncated := c.getLoggedQuery(m.String)
		info.Type = corev1.AccessLog_Entry_Info_Postgres_QUERY
		info.IsTruncated = isTruncated
		info.Statements = c.getLoggedStatements(m.String)
		info.Details = &corev1.AccessLog_Entry_Info_Postgres_Query_{
			Query: &corev1.AccessLog_Entry_Info_Postgres_Query{
				Query: query,
			},
		}
	case *pgproto3.Parse:
		query, isTruncated := c.getLoggedQuery(m.Query)
		info.Type = corev1.AccessLog_Entry_Info_Postgres_PARSE
		info.IsTruncated = isTruncated
		info.Statements = c.getLoggedStatements(m.Query)
		info.Details = &corev1.AccessLog_Entry_Info_Postgres_Parse_{
			Parse: &corev1.AccessLog_Entry_Info_Postgres_Parse{
				Name:  m.Name,
				Query: query,
			},
		}
	case *pgproto3.Bind:
		info.Type = corev1.AccessLog_Entry_Info_Postgres_BIND
	case *pgproto3.Execute:
		info.Type = corev1.AccessLog_Entry_Info_Postgres_EXECUTE
	case *pgproto3.Close:
		info.Type = corev1.AccessLog_Entry_Info_Postgres_CLOSE
	case *pgproto3.FunctionCall:
		info.Type = corev1.AccessLog_Entry_Info_Postgres_FUNCTION_CALL
	default:
		return nil
	}

	return info
}

func (c *dctx) setMessageLog(msg pgproto3.FrontendMessage, isAuthorized bool,
	reason *corev1.AccessLog_Entry_Common_Reason) {
	info := c.getMessageLogInfo(msg)
	if info == nil {
		return
	}

	logE := logentry.InitializeLogEntry(&logentry.InitializeLogEntryOpts{
		StartTime:       time.Now(),
		IsAuthenticated: true,
		IsAuthorized:    isAuthorized,
		ReqCtx:          c.reqCtx,
		ConnectionID:    c.id,
		Reason:          reason,
		Network:         c.network,
	})
	logE.Entry.Info.Type = &corev1.AccessLog_Entry_Info_Postgres_{
		Postgres: info,
	}

	otelutils.EmitAccessLog(logE)
}
