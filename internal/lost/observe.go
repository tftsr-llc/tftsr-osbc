// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"time"
)

// Exchange is one query put to one server and what came of it, for the record of the call (docs/I3-LOGGING.md). The documents hold the caller's location.
type Exchange struct {
	// whose call it is: of the call that had the query made (others that wait for the same query, or are answered from the cache, have no exchange)
	CallID, IncidentTrackingID, SIPCallID string

	Server   string // the server's address, ip:port; its name when no connection was made
	Request  []byte
	Response []byte // nil when none was read
	Failure  Reason // ReasonRouted when the answer is a usable mapping
	Sent     time.Time
	Received time.Time // when the answer was read, or given up
}

// Format keeps the location out of logs.
func (Exchange) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, redacted) }

// LogValue does the same for log/slog.
func (Exchange) LogValue() slog.Value { return slog.StringValue(redacted) }

// callKey is the context key of the identifiers of the call a query is made for.
type callKey struct{}

// observe reports an exchange to whoever keeps the record. It is called on the path of the call: the observer must not wait.
func (r *Router) observe(ctx context.Context, server string, request, response []byte, peer string, sent time.Time, err error) {
	if r.observer == nil {
		return
	}
	q, _ := ctx.Value(callKey{}).(Query)
	e := Exchange{CallID: q.CallID, IncidentTrackingID: q.IncidentTrackingID, SIPCallID: q.SIPCallID, Server: peer, Request: request, Response: response,
		Failure: ReasonRouted, Sent: sent, Received: time.Now()}
	if e.Server == "" {
		if u, perr := url.Parse(server); perr == nil {
			e.Server = u.Host
		}
	}
	if err != nil {
		e.Failure = reasonFor(err)
	}
	r.observer(e)
}
