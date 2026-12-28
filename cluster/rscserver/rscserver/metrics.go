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
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/pkg/errors"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *Server) observeMetrics() {
	metrics.StorageConnectionActive.Observe(func(observe metrics.ObserveFn[int64]) {
		observe(int64(s.db.Stats().InUse))
	})

	metrics.StorageConnectionLimit.Observe(func(observe metrics.ObserveFn[int64]) {
		observe(dbMaxConns)
	})

	metrics.ResourceEventSubscriberActive.Observe(func(observe metrics.ObserveFn[int64]) {
		observe(int64(s.eventHub.countSubscribers()))
	})

	metrics.SecretManagerEnabled.Observe(func(observe metrics.ObserveFn[int64]) {
		switch {
		case s.hasSecretManager:
			observe(1)
		case s.isSecretManagerUnknown:
			observe(0)
		}
	})
}

func getResourceAttributes(api, version, kind string) []attribute.KeyValue {
	return []attribute.KeyValue{
		metrics.AttrResourceAPIVersion.String(vutils.GetApiVersion(api, version)),
		metrics.AttrResourceKind.String(kind),
	}
}

func recordOperation(ctx context.Context, startedAt time.Time, i *regexResult, err error) {
	operationAttr := metrics.AttrOperation.String(strings.ToUpper(i.verb))

	metrics.ResourceOperationDuration.RecordSince(ctx, startedAt, operationAttr)
	metrics.ResourceOperations.Add(ctx, 1, append(getResourceAttributes(i.api, i.version, i.kind),
		operationAttr, metrics.AttrOutcome.String(getOperationOutcome(ctx, err)))...)
}

func getOperationOutcome(ctx context.Context, err error) string {
	switch {
	case err == nil:
		return metrics.OutcomeSuccess
	case errors.Is(ctx.Err(), context.Canceled):
		return metrics.OutcomeCancelled
	}

	switch status.Code(err) {
	case codes.InvalidArgument,
		codes.NotFound,
		codes.AlreadyExists,
		codes.OutOfRange:
		return metrics.OutcomeRejected
	default:
		return metrics.OutcomeFailure
	}
}

func addEventPublishFailure(ctx context.Context, api, version, kind string) {
	metrics.ResourceEventPublishFailures.Add(ctx, 1, getResourceAttributes(api, version, kind)...)
}

func addSubscriberClosures(streamKey string, count int, reason string) {
	if count < 1 {
		return
	}

	attrs := []attribute.KeyValue{metrics.AttrReason.String(reason)}
	if api, version, kind, err := parseRscStreamKey(streamKey); err == nil {
		attrs = append(attrs, getResourceAttributes(api, version, kind)...)
	}

	metrics.ResourceEventSubscriberClosures.Add(context.Background(), int64(count), attrs...)
}

const (
	dbErrorTypeCanceled   = "canceled"
	dbErrorTypeTimeout    = "timeout"
	dbErrorTypeConnection = "connection"
)

var rgxRedisErrorPrefix = regexp.MustCompile(`^[A-Z]{2,32}$`)

func recordPostgresOperation(ctx context.Context, startedAt time.Time, query string, err error) {
	name, _, _ := strings.Cut(query, " ")

	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}

	var statusCode string
	if pqErr := pq.As(err); pqErr != nil {
		statusCode = string(pqErr.Code)
	}

	recordDBOperation(ctx, startedAt, semconv.DBSystemNamePostgreSQL, name, statusCode, err)
}

func recordRedisOperation(ctx context.Context, startedAt time.Time, name string, err error) {
	if errors.Is(err, redis.Nil) {
		err = nil
	}

	var statusCode string
	var redisErr redis.Error
	if errors.As(err, &redisErr) {
		prefix, _, _ := strings.Cut(redisErr.Error(), " ")
		if rgxRedisErrorPrefix.MatchString(prefix) {
			statusCode = prefix
		}
	}

	recordDBOperation(ctx, startedAt, semconv.DBSystemNameRedis, name, statusCode, err)
}

func recordDBOperation(ctx context.Context, startedAt time.Time,
	systemAttr attribute.KeyValue, name, statusCode string, err error) {
	attrs := append(make([]attribute.KeyValue, 0, 4),
		systemAttr, metrics.AttrDBOperationName.String(name))

	if statusCode != "" {
		attrs = append(attrs, metrics.AttrDBResponseStatusCode.String(statusCode))
	}

	if err != nil {
		attrs = append(attrs, getDBErrorType(ctx, statusCode, err))
	}

	metrics.DBClientOperationDuration.RecordSince(ctx, startedAt, attrs...)
}

func getDBErrorType(ctx context.Context, statusCode string, err error) attribute.KeyValue {
	var netErr net.Error

	switch {
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		return metrics.AttrErrorType.String(dbErrorTypeCanceled)
	case statusCode != "":
		return metrics.AttrErrorType.String(statusCode)
	case errors.Is(ctx.Err(), context.DeadlineExceeded),
		errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, redis.ErrPoolTimeout),
		errors.As(err, &netErr) && netErr.Timeout():
		return metrics.AttrErrorType.String(dbErrorTypeTimeout)
	case netErr != nil,
		errors.Is(err, driver.ErrBadConn),
		errors.Is(err, io.EOF),
		errors.Is(err, io.ErrUnexpectedEOF):
		return metrics.AttrErrorType.String(dbErrorTypeConnection)
	default:
		return semconv.ErrorTypeOther
	}
}

type redisMetricsHook struct{}

func (h redisMetricsHook) DialHook(next redis.DialHook) redis.DialHook {
	return next
}

func (h redisMetricsHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if cmd.Name() == "xread" {
			return next(ctx, cmd)
		}

		startedAt := time.Now()
		err := next(ctx, cmd)
		recordRedisOperation(ctx, startedAt, strings.ToUpper(cmd.Name()), err)

		return err
	}
}

func (h redisMetricsHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		startedAt := time.Now()
		err := next(ctx, cmds)
		recordRedisOperation(ctx, startedAt, getRedisPipelineName(cmds), err)

		return err
	}
}

func getRedisPipelineName(cmds []redis.Cmder) string {
	ret := "PIPELINE"
	if len(cmds) > 2 && cmds[0].Name() == "multi" {
		ret = "MULTI"
		cmds = cmds[1 : len(cmds)-1]
	}

	for _, cmd := range cmds {
		if cmd.Name() != cmds[0].Name() {
			return ret
		}
	}

	if len(cmds) == 0 {
		return ret
	}

	return ret + " " + strings.ToUpper(cmds[0].Name())
}
