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
	"regexp"
	"strings"

	"github.com/octelium/octelium/apis/rsc/rmetav1"
	"github.com/octelium/octelium/cluster/common/vutils"
	"github.com/octelium/octelium/cluster/rscserver/rscserver/rerr"
	"github.com/octelium/octelium/pkg/apiutils/umetav1"
	"github.com/octelium/octelium/pkg/common/pbutils"
	"github.com/pkg/errors"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type regexResult struct {
	api     string
	version string
	verb    string
	kind    string
}

var rgxPath = regexp.MustCompile(`^\/octelium\.api\.rsc\.(?P<api>[a-z]{2,32})\.v1\.ResourceService\/(?P<verb>(Get|Create|List|Update|Delete|Watch))(?P<kind>[a-zA-Z]{2,32})$`)

func getRequestInfo(u string) (*regexResult, error) {

	match := rgxPath.FindStringSubmatch(u)

	ret := &regexResult{}

	if len(match) == 0 {
		return nil, errors.Errorf("Invalid path")
	}

	for i, name := range rgxPath.SubexpNames() {
		switch name {
		case "api":
			ret.api = match[i]
		case "verb":
			ret.verb = match[i]
		case "kind":
			ret.kind = match[i]
		}
	}

	ret.version = "v1"

	return ret, nil
}

func (s *Server) handleUnaryRequest(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
	defer recoverRequest(info.FullMethod, &err)

	i, err := getRequestInfo(info.FullMethod)
	if err != nil {
		return handler(ctx, req)
	}
	startedAt := pbutils.Now()
	s.commonMetrics.atRequestStart()
	commonAttrs := func(err error, op string) metric.MeasurementOption {
		attrs := []attribute.KeyValue{
			attribute.Bool("error", err != nil),
			attribute.String("api", i.api),
			attribute.String("version", i.version),
			attribute.String("kind", i.kind),
		}
		if op != "" {
			attrs = append(attrs, attribute.String("op", op))
		}
		return metric.WithAttributes(attrs...)
	}

	defer onPanic(func() {
		s.commonMetrics.atRequestEnd(startedAt.AsTime(), commonAttrs(errPanic, strings.ToLower(i.verb)))
	})

	switch i.verb {
	case "Get":
		ret, err := s.doGet(ctx, req.(*rmetav1.GetOptions), i.api, i.version, i.kind)
		s.commonMetrics.atRequestEnd(startedAt.AsTime(), commonAttrs(err, "get"))
		return ret, err
	case "List":
		retItems, listMeta, err := s.doList(ctx, req.(*rmetav1.ListOptions), i.api, i.version, i.kind)
		if err != nil {
			s.commonMetrics.atRequestEnd(startedAt.AsTime(), commonAttrs(err, "list"))
			return nil, err
		}
		ret, err := s.toResourceList(retItems, listMeta, i.api, i.version, i.kind)
		s.commonMetrics.atRequestEnd(startedAt.AsTime(), commonAttrs(err, "list"))
		return ret, err
	case "Create":
		ret, err := s.doCreate(ctx, req.(umetav1.ResourceObjectI), i.api, i.version, i.kind)
		s.commonMetrics.atRequestEnd(startedAt.AsTime(), commonAttrs(err, "create"))
		return ret, err
	case "Update":
		ret, _, err := s.doUpdate(ctx, req.(umetav1.ResourceObjectI), i.api, i.version, i.kind)
		s.commonMetrics.atRequestEnd(startedAt.AsTime(), commonAttrs(err, "update"))
		return ret, err
	case "Delete":
		ret, err := s.doDelete(ctx, req.(*rmetav1.DeleteOptions), i.api, i.version, i.kind)
		s.commonMetrics.atRequestEnd(startedAt.AsTime(), commonAttrs(err, "delete"))
		return ret, err
	default:
		ret, err := handler(ctx, req)
		s.commonMetrics.atRequestEnd(startedAt.AsTime(), commonAttrs(err, ""))
		return ret, err
	}
}

func (s *Server) handleStreamRequest(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
	defer recoverRequest(info.FullMethod, &err)

	i, err := getRequestInfo(info.FullMethod)
	if err != nil {
		return handler(srv, stream)
	}

	switch i.verb {
	case "Watch":
	default:
		return handler(srv, stream)
	}

	initReq := &rmetav1.WatchOptions{}
	if err := stream.RecvMsg(initReq); err != nil {
		return err
	}

	return s.doHandleStreamRequest(initReq, stream, i.api, i.version, i.kind)
}

const (
	maxWatchInitialPages    = 5000
	watchInitialItemsPerPag = 500
	watchAfterIDPageSize    = 500
	watchAfterIDLast        = "$"
)

var errWatchSubscriberClosed = status.Error(codes.Aborted,
	"The Watch subscriber fell too far behind. Please reconnect")

func sendInitialStateMarker(stream grpc.ServerStream, req *rmetav1.WatchOptions,
	typ rmetav1.WatchEvent_InitialState_Type, skippedUIDs []string) error {
	if !req.InitialStateMarkers {
		return nil
	}

	return stream.SendMsg(&rmetav1.WatchEvent{
		InitialState: &rmetav1.WatchEvent_InitialState{
			Type:        typ,
			SkippedUIDs: skippedUIDs,
		},
	})
}

func (s *Server) sendInitialState(ctx context.Context,
	sub *eventSubscriber, stream grpc.ServerStream, req *rmetav1.WatchOptions, api, version, kind string) error {

	if err := sendInitialStateMarker(stream, req, rmetav1.WatchEvent_InitialState_TYPE_START, nil); err != nil {
		return err
	}

	var page uint32
	var afterID int64

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-sub.Done():
			return errWatchSubscriberClosed
		default:
		}

		itmList, skippedUIDs, lastID, hasMore, err := s.doListAfterID(ctx,
			api, version, kind, afterID, watchInitialItemsPerPag)
		if err != nil {
			return rerr.WithoutRetry(err)
		}

		for _, itm := range itmList {
			msg := &rmetav1.WatchEvent{
				Event: &rmetav1.WatchEvent_Event{
					ApiVersion: vutils.GetApiVersion(api, version),
					Kind:       kind,
					Type: &rmetav1.WatchEvent_Event_Create_{
						Create: &rmetav1.WatchEvent_Event_Create{
							Item: pbutils.MessageToAnyMust(itm),
						},
					},
				},
			}

			if err := stream.SendMsg(msg); err != nil {
				return err
			}
		}

		if len(skippedUIDs) > 0 {
			if err := sendInitialStateMarker(stream, req,
				rmetav1.WatchEvent_InitialState_TYPE_SKIP, skippedUIDs); err != nil {
				return err
			}
		}

		if !hasMore {
			if lastID == 0 && req.InitialStateMarkers {
				hasResources, err := s.hasResources(ctx)
				if err != nil {
					return rerr.WithoutRetry(err)
				}

				if !hasResources {
					return nil
				}
			}

			return sendInitialStateMarker(stream, req, rmetav1.WatchEvent_InitialState_TYPE_END, nil)
		}

		afterID = lastID
		page = page + 1

		if page > maxWatchInitialPages {
			return status.Errorf(codes.ResourceExhausted,
				"Too many %s.%s.%s items to send the initial Watch state", api, version, kind)
		}
	}
}

func (s *Server) sendEventsAfterID(ctx context.Context,
	sub *eventSubscriber, stream grpc.ServerStream, req *rmetav1.WatchOptions, api, version, kind string) error {

	cursor := req.AfterID

	if compareStreamIDs(cursor, sub.barrierID) > 0 {
		return status.Errorf(codes.OutOfRange, "The Watch stream does not contain the event %s", cursor)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-sub.Done():
			return errWatchSubscriberClosed
		default:
		}

		msgs, err := s.redisC.XRangeN(ctx, sub.streamKey, cursor, sub.barrierID, watchAfterIDPageSize+1).Result()
		if err != nil {
			return status.Errorf(codes.Unavailable, "Could not read the Watch stream: %+v", err)
		}

		if len(msgs) == 0 || msgs[0].ID != cursor {
			return status.Errorf(codes.OutOfRange, "The Watch stream does not contain the event %s", cursor)
		}

		for _, msg := range msgs[1:] {
			ev, err := parseWatchEventMessage(api, version, kind, msg)
			if err != nil {
				return status.Errorf(codes.Internal, "Invalid Watch stream entry %s: %+v", msg.ID, err)
			}

			ev, err = s.getStreamWatchEvent(ctx, req, ev, api, version, kind)
			if err != nil {
				return err
			}

			if ev != nil {
				if err := stream.SendMsg(ev); err != nil {
					return err
				}
			}

			cursor = msg.ID
		}

		if len(msgs) <= watchAfterIDPageSize {
			return nil
		}
	}
}

func (s *Server) getStreamWatchEvent(ctx context.Context,
	req *rmetav1.WatchOptions, ev *rmetav1.WatchEvent, api, version, kind string) (*rmetav1.WatchEvent, error) {
	if !s.isTypeSecret(kind) || req.SkipSecretData {
		return ev, nil
	}

	return s.getSecretWatchEvent(ctx, ev, api, version, kind)
}

func (s *Server) doHandleStreamRequest(req *rmetav1.WatchOptions, stream grpc.ServerStream, api, version, kind string) error {
	ctx := stream.Context()

	if req.AfterID != "" && req.AfterID != watchAfterIDLast && !isValidStreamID(req.AfterID) {
		return status.Errorf(codes.InvalidArgument, "Invalid afterID: %s", req.AfterID)
	}

	sub, err := s.eventHub.subscribe(ctx, api, version, kind)
	if err != nil {
		return status.Errorf(codes.Unavailable, "Could not start the Watch: %+v", err)
	}
	defer s.eventHub.unsubscribe(sub)

	switch {
	case req.AfterID == watchAfterIDLast:
		if sub.barrierID != streamIDZero {
			if err := stream.SendMsg(&rmetav1.WatchEvent{Id: sub.barrierID}); err != nil {
				return err
			}
		}
	case req.AfterID != "":
		if err := s.sendEventsAfterID(ctx, sub, stream, req, api, version, kind); err != nil {
			return err
		}
	case !req.SkipInitial:
		if err := s.sendInitialState(ctx, sub, stream, req, api, version, kind); err != nil {
			return err
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-sub.Done():
			return errWatchSubscriberClosed
		case ev := <-sub.ch:
			ev, err = s.getStreamWatchEvent(ctx, req, ev, api, version, kind)
			if err != nil {
				return err
			}
			if ev == nil {
				continue
			}

			if err := stream.SendMsg(ev); err != nil {
				return err
			}
		}
	}
}
