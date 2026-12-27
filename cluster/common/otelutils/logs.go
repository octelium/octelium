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

package otelutils

import (
	"context"
	"errors"

	"github.com/octelium/octelium/apis/main/corev1"
	"github.com/octelium/octelium/cluster/common/components"
	"github.com/octelium/octelium/cluster/common/metrics"
	"github.com/octelium/octelium/cluster/common/spiffec"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/octelium/octelium/pkg/utils/ldflags"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.uber.org/zap"
	"google.golang.org/grpc"
)

type LogManagerV2 struct {
}

func getResource(ctx context.Context) (*resource.Resource, error) {

	ret := resource.NewWithAttributes(
		semconv.SchemaURL,
		semconv.ServiceNamespace(components.MyComponentNamespace()),
		semconv.ServiceName(components.MyComponentType()),
		semconv.ServiceInstanceID(components.MyComponentUID()),
		semconv.ServiceVersion(ldflags.GetVersion()),
		attribute.String("octelium.component.type", components.MyComponentType()),
		attribute.String("octelium.component.uid", components.MyComponentUID()),
		attribute.String("octelium.component.namespace", components.MyComponentNamespace()),
		attribute.String("octelium.component.version", ldflags.GetVersion()),
		attribute.String("octelium.region.name", vutils.GetMyRegionName()),
	)

	return ret, nil
}

func getGRPCConn(ctx context.Context, addr string) (*grpc.ClientConn, error) {
	if addr == "" {
		addr = defaultAddr
	}

	opts := []grpc.DialOption{}

	cred, err := spiffec.GetGRPCClientCred(ctx, nil)
	if err != nil {
		return nil, err
	}
	opts = append(opts, cred)

	return grpc.NewClient(addr, opts...)
}

func CreateLoggerProvider(ctx context.Context, addr string) (*sdklog.LoggerProvider, error) {

	conn, err := getGRPCConn(ctx, addr)
	if err != nil {
		return nil, err
	}

	return newLoggerProvider(ctx, conn)
}

func newLoggerProvider(ctx context.Context, conn *grpc.ClientConn) (*sdklog.LoggerProvider, error) {

	accessExporter, err := otlploggrpc.New(ctx, otlploggrpc.WithGRPCConn(conn))
	if err != nil {
		return nil, err
	}

	componentExporter, err := otlploggrpc.New(ctx, otlploggrpc.WithGRPCConn(conn))
	if err != nil {
		return nil, err
	}

	resource, err := getResource(ctx)
	if err != nil {
		return nil, err
	}

	loggerProvider := sdklog.NewLoggerProvider(
		sdklog.WithResource(resource),
		sdklog.WithProcessor(&logProcessor{
			access:    newLogQueue(metrics.LogTypeAccess, accessExporter),
			component: newLogQueue(metrics.LogTypeComponent, componentExporter),
		}),
	)

	return loggerProvider, nil
}

const (
	maxExportSize       = 3 * 1024 * 1024
	exportValueOverhead = 32
)

type logExporter struct {
	sdklog.Exporter
	stats *logStats
}

func (e *logExporter) Export(ctx context.Context, records []sdklog.Record) error {
	e.stats.onDequeue(len(records))

	var err error
	var start, size int

	for i := range records {
		recordSize := getRecordSize(&records[i])
		if i > start && size+recordSize > maxExportSize {
			err = errors.Join(err, e.doExport(ctx, records[start:i]))
			start, size = i, 0
		}
		size += recordSize
	}

	return errors.Join(err, e.doExport(ctx, records[start:]))
}

func (e *logExporter) doExport(ctx context.Context, records []sdklog.Record) error {
	err := e.Exporter.Export(ctx, records)
	e.stats.onExport(ctx, len(records), err)

	return err
}

func getRecordSize(record *sdklog.Record) int {
	ret := 4*exportValueOverhead + len(record.EventName()) + len(record.SeverityText()) +
		getValueSize(record.Body())

	record.WalkAttributes(func(kv attribute.KeyValue) bool {
		ret += len(kv.Key) + getValueSize(kv.Value)
		return true
	})

	return ret
}

func getValueSize(v attribute.Value) int {
	ret := exportValueOverhead

	switch v.Type() {
	case attribute.STRING:
		ret += len(v.AsString())
	case attribute.BYTESLICE:
		ret += len(v.AsByteSlice())
	case attribute.MAP:
		for _, kv := range v.AsMap() {
			ret += len(kv.Key) + getValueSize(kv.Value)
		}
	case attribute.SLICE:
		for _, val := range v.AsSlice() {
			ret += getValueSize(val)
		}
	case attribute.STRINGSLICE:
		for _, val := range v.AsStringSlice() {
			ret += exportValueOverhead + len(val)
		}
	case attribute.BOOLSLICE:
		ret += exportValueOverhead * len(v.AsBoolSlice())
	case attribute.INT64SLICE:
		ret += exportValueOverhead * len(v.AsInt64Slice())
	case attribute.FLOAT64SLICE:
		ret += exportValueOverhead * len(v.AsFloat64Slice())
	}

	return ret
}

func getAccessLogger() log.Logger {
	return otel.Logger(accessLoggerName)
}

func getComponentLogger() log.Logger {
	return otel.Logger(componentLoggerName)
}

func EmitAccessLog(in *corev1.AccessLog) {
	body, ok := convertProtoMessage(in)
	if !ok {
		inMap, err := pbutils.ConvertToMap(in)
		if err != nil {
			in = pbutils.Clone(in).(*corev1.AccessLog)
			vutils.ReplaceInvalidUTF8(in)
			inMap, err = pbutils.ConvertToMap(in)
			if err != nil {
				zap.L().Warn("Could not convert AccessLog to map", zap.Error(err))
			}
		}
		body = convertValue(inMap)
	}

	ret := log.Record{}
	ret.SetTimestamp((in.GetMetadata().CreatedAt.AsTime()))
	ret.SetObservedTimestamp(pbutils.Now().AsTime())
	ret.SetSeverity(log.SeverityInfo)

	ret.SetBody(body)

	getAccessLogger().Emit(context.Background(), ret)
}
