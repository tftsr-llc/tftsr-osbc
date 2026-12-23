// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

// Tracer is the trace service (internal/trace.Client, docs/TRACE.md).
type Tracer interface {
	Start(ctx context.Context, f trace.Filter) error
	State(ctx context.Context) (trace.State, error)
	Clear(ctx context.Context) error
	Call(ctx context.Context, id string) (trace.Call, error)
}

func (s *Server) traceRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/trace", OperationID: "trace.get", Summary: "The SIP trace of this node: its filter, its time, what it left out, and the calls it caught",
			Auth: AuthPermission, Permission: auth.PermTrace, Response: trace.State{}, Handler: s.traceGet},
		{Method: http.MethodPost, Path: "/v1/trace", OperationID: "trace.start", Summary: "Start a SIP trace on this node: filter is number (3 to 15 digits, matched from the end), call_id or trunk; minutes is 1 to 60. What an earlier trace kept is forgotten; 409 while one runs",
			Auth: AuthPermission, Permission: auth.PermTrace, Request: trace.Filter{}, Response: trace.State{}, Audited: true, Handler: s.traceStart},
		{Method: http.MethodDelete, Path: "/v1/trace", OperationID: "trace.clear", Summary: "End the SIP trace and forget what it kept",
			Auth: AuthPermission, Permission: auth.PermTrace, Audited: true, Handler: s.traceClear},
		{Method: http.MethodGet, Path: "/v1/trace/calls/{id}", OperationID: "trace.call", Summary: "The messages of one call of the trace: the headers and the SDP without its keys; other bodies are left out. Every call that is opened is an audit record",
			Auth: AuthPermission, Permission: auth.PermTrace, Response: trace.Call{}, Audited: true, Handler: s.traceCall},
	}
}

func (s *Server) tracer() (Tracer, error) {
	if s.deps.Trace == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this SBC has no trace service")
	}
	return s.deps.Trace, nil
}

func (s *Server) traceError(err error) error {
	switch {
	case errors.Is(err, trace.ErrRunning):
		return errf(http.StatusConflict, "running", "a trace is running: end it first")
	case errors.Is(err, trace.ErrNoCall):
		return errf(http.StatusNotFound, "not_found", "the trace has no such call")
	}
	s.deps.Logf("api: trace: %v", err)
	return errf(http.StatusServiceUnavailable, "unavailable", "the trace service or the signalling service does not answer")
}

func (s *Server) traceGet(c *Call) (any, error) {
	t, err := s.tracer()
	if err != nil {
		return nil, err
	}
	st, err := t.State(c.R.Context())
	if err != nil {
		return nil, s.traceError(err)
	}
	return st, nil
}

func (s *Server) traceStart(c *Call) (any, error) {
	t, err := s.tracer()
	if err != nil {
		return nil, err
	}
	f := *c.Body.(*trace.Filter)
	if err := f.Validate(); err != nil {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "%s", strings.TrimPrefix(err.Error(), "trace: "))
	}
	if f.Kind == trace.KindTrunk && (s.deps.IsTrunk == nil || !s.deps.IsTrunk(f.Value)) {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "the running configuration has no trunk of that name")
	}
	// a number is personal data, and the audit log is read by people who may not trace: its last four digits only
	target := f.Value
	if f.Kind == trace.KindNumber && len(target) > 4 {
		target = "ending-" + target[len(target)-4:]
	}
	c.Target(s.safeTarget(target))
	c.Note("filter", f.Kind)
	c.Note("minutes", strconv.Itoa(f.Minutes))
	if err := t.Start(c.R.Context(), f); err != nil {
		return nil, s.traceError(err)
	}
	st, err := t.State(c.R.Context())
	if err != nil {
		return nil, s.traceError(err)
	}
	return st, nil
}

func (s *Server) traceClear(c *Call) (any, error) {
	t, err := s.tracer()
	if err != nil {
		return nil, err
	}
	if err := t.Clear(c.R.Context()); err != nil {
		return nil, s.traceError(err)
	}
	return nil, nil
}

func (s *Server) traceCall(c *Call) (any, error) {
	t, err := s.tracer()
	if err != nil {
		return nil, err
	}
	x, err := t.Call(c.R.Context(), c.R.PathValue("id"))
	if err != nil {
		return nil, s.traceError(err)
	}
	c.Target(s.safeTarget(x.CallID))
	return x, nil
}
