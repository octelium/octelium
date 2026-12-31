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

package metrics

import "go.opentelemetry.io/otel/attribute"

var ProcessCPUTime = NewObservableCounter[float64](&Opts{
	Name:        "process.cpu.time",
	Unit:        "s",
	Description: "Total CPU seconds broken down by different CPU modes.",
	Attributes:  []attribute.Key{AttrCPUMode},
})

var ProcessMemoryUsage = NewObservableUpDownCounter[int64](&Opts{
	Name:        "process.memory.usage",
	Unit:        "By",
	Description: "The amount of physical memory in use.",
})

var ProcessUptime = NewObservableGauge[float64](&Opts{
	Name:        "process.uptime",
	Unit:        "s",
	Description: "The time the process has been running.",
})

var GoMemoryUsed = NewObservableUpDownCounter[int64](&Opts{
	Name:        "go.memory.used",
	Unit:        "By",
	Description: "Memory used by the Go runtime.",
	Attributes:  []attribute.Key{AttrGoMemoryType},
})

var GoMemoryLimit = NewObservableUpDownCounter[int64](&Opts{
	Name:        "go.memory.limit",
	Unit:        "By",
	Description: "Go runtime memory limit configured by the user, if a limit exists.",
})

var GoMemoryGCGoal = NewObservableUpDownCounter[int64](&Opts{
	Name:        "go.memory.gc.goal",
	Unit:        "By",
	Description: "Heap size target for the end of the GC cycle.",
})

var GoMemoryGCCycles = NewObservableCounter[int64](&Opts{
	Name:        "go.memory.gc.cycles",
	Unit:        "{gc_cycle}",
	Description: "Number of completed GC cycles.",
})

var GoGoroutineCount = NewObservableUpDownCounter[int64](&Opts{
	Name:        "go.goroutine.count",
	Unit:        "{goroutine}",
	Description: "Count of live goroutines.",
})

var GoProcessorLimit = NewObservableUpDownCounter[int64](&Opts{
	Name:        "go.processor.limit",
	Unit:        "{thread}",
	Description: "The number of OS threads that can execute user-level Go code simultaneously.",
})

var RPCServerCallDuration = NewHistogram(&Opts{
	Name:        "rpc.server.call.duration",
	Unit:        "s",
	Description: "Measures the duration of an incoming Remote Procedure Call (RPC).",
	Components:  []string{componentAPIServer, "octeliumee/apiserver", "octeliumee/policyportal"},
	Attributes:  []attribute.Key{AttrRPCSystemName, AttrRPCMethod, AttrRPCStatusCode, AttrErrorType},
})

var RPCClientCallDuration = NewHistogram(&Opts{
	Name:        "rpc.client.call.duration",
	Unit:        "s",
	Description: "Measures the duration of an outgoing Remote Procedure Call (RPC).",
	Components:  []string{componentVigil, componentAPIServer, componentRscServer, "octeliumee/apiserver"},
	Attributes: withServiceAttributes(AttrRPCSystemName, AttrRPCMethod,
		AttrRPCStatusCode, AttrErrorType),
})

var DBClientOperationDuration = NewHistogram(&Opts{
	Name:        "db.client.operation.duration",
	Unit:        "s",
	Description: "Duration of database client operations.",
	Components:  []string{componentRscServer},
	Attributes: []attribute.Key{AttrDBSystemName, AttrDBOperationName,
		AttrDBResponseStatusCode, AttrErrorType},
	Buckets: BucketsDB,
})

var WatchLag = NewObservableGauge[float64](&Opts{
	Name: "octelium.watch.lag",
	Unit: "s",
	Description: "How far this process is behind the state of the Cluster resources that it watches. " +
		"It is 0 when the whole state has been received and no change is waiting to be applied.",
})

var WatchReconnects = NewCounter(&Opts{
	Name:        "octelium.watch.reconnects",
	Unit:        "{reconnect}",
	Description: "Number of times a resource watch stream was lost or could not be opened.",
	Attributes:  []attribute.Key{AttrResourceAPIVersion, AttrResourceKind, AttrReason},
	Values: Values{
		AttrReason: {WatchReconnectReasonAborted, WatchReconnectReasonUnavailable,
			WatchReconnectReasonOther},
	},
})

var WatchEventFailures = NewCounter(&Opts{
	Name:        "octelium.watch.event.failures",
	Unit:        "{event}",
	Description: "Number of resource changes that could not be applied after all attempts.",
	Attributes:  []attribute.Key{AttrResourceAPIVersion, AttrResourceKind},
})

const (
	WatchReconnectReasonAborted     = "ABORTED"
	WatchReconnectReasonUnavailable = "UNAVAILABLE"
	WatchReconnectReasonOther       = "OTHER"
)

var LogRecords = NewCounter(&Opts{
	Name:        "octelium.telemetry.log.records",
	Unit:        "{record}",
	Description: "Number of log records sent to the Collector, dropped, or without a confirmed delivery.",
	Attributes:  []attribute.Key{AttrLogType, AttrOutcome, AttrReason},
	Values: Values{
		AttrLogType: {LogTypeAccess, LogTypeComponent},
		AttrOutcome: {OutcomeSuccess, OutcomeFailure},
		AttrReason:  {LogRecordReasonQueueFull, LogRecordReasonExport},
	},
})

const (
	LogRecordReasonQueueFull = "QUEUE_FULL"
	LogRecordReasonExport    = "EXPORT"
)

var PanicRecoveries = NewCounter(&Opts{
	Name:        "octelium.panic.recoveries",
	Unit:        "{panic}",
	Description: "Number of panics that were recovered.",
})
