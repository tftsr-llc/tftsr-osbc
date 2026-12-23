// SPDX-License-Identifier: AGPL-3.0-only

package trace

// What the script (internal/render) and the service agree on.
const (
	Queue     = "trace"
	QueueSize = 512
	Table     = "trace"  // the trace that runs: until, kind, value, token; and its counters: calls, long, full
	CallTable = "tracec" // the calls it caught
)
