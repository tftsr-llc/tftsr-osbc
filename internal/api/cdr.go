// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
)

const (
	// cdrDefaultLimit is the page the list gives when it is not asked for another.
	cdrDefaultLimit = 50
	// cdrExportMax is the most rows one export holds: a longer history is taken out in ranges of time.
	cdrExportMax = 10000
	// cdrExportEvery is the least time between two exports: an export reads the files, and its audit record must never be left out for a flood of them.
	cdrExportEvery = 2 * time.Second
)

// CDRListResponse is a page of call detail records, newest first. NextCursor is empty at the end. Peer says that the copy of the other node's records is
// read too (a pair); Partial that lines of a file that were not records were left out.
type CDRListResponse struct {
	Records    []cdr.Record `json:"records"`
	NextCursor string       `json:"next_cursor,omitempty"`
	Peer       bool         `json:"peer"`
	Partial    bool         `json:"partial"`
	Masked     bool         `json:"masked"`
}

func (s *Server) cdrRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/cdrs", OperationID: "cdrs.list", Summary: "The call detail records, newest first (query: from, to, number, match, direction, end_cause, trunk, emergency, result, call_id, cursor, limit 1 to 200, default 50); a role without cdr.export sees the numbers masked",
			Auth: AuthPermission, Permission: auth.PermCDRRead, Response: CDRListResponse{}, Handler: s.cdrList},
		{Method: http.MethodGet, Path: "/v1/cdrs/export", OperationID: "cdrs.export", Summary: "The call detail records that match the same filters as a CSV file (at most 10000 rows, newest first); every export is an audit record",
			Auth: AuthPermission, Permission: auth.PermCDRExport, Response: Text{}, Audited: true, Handler: s.cdrExport},
		{Method: http.MethodGet, Path: "/v1/cdrs/{id}", OperationID: "cdrs.get", Summary: "One call detail record, by its identifier",
			Auth: AuthPermission, Permission: auth.PermCDRRead, Response: cdr.Record{}, Handler: s.cdrGet},
	}
}

func (s *Server) cdrStores() ([]*cdr.Store, error) {
	if s.deps.CDR != nil {
		if st := s.deps.CDR(); len(st) > 0 {
			return st, nil
		}
	}
	return nil, errf(http.StatusNotFound, "not_available", "this SBC keeps no call detail records")
}

// cdrMasked says whether the caller sees the numbers masked: a role that may not export does.
func cdrMasked(c *Call) bool { return !c.P.Role.Has(auth.PermCDRExport) }

func (s *Server) cdrFilter(c *Call, own ...string) (cdr.Filter, error) {
	f, err := cdr.ParseFilterAllowing(c.R.URL.Query(), own...)
	if err != nil {
		return f, errf(http.StatusBadRequest, "invalid", "%s", err.Error())
	}
	if f.Number != "" && cdrMasked(c) {
		// a search by number would tell what the masked digits are, one digit at a time
		return f, errf(http.StatusForbidden, "forbidden", "searching by number needs the permission to export call detail records")
	}
	return f, nil
}

// cdrReadContext is the request's context with who it is for: one login (or source address) has one page or export read at a time.
func cdrReadContext(c *Call) context.Context {
	return cdr.WithActor(c.R.Context(), nonEmpty(c.actor, c.Source))
}

// cdrReadError is the answer to a read of the records that failed: too many reads at once, or one that ran out of time, is "busy" (503, try again), not a fault.
func (s *Server) cdrReadError(err error, what string) error {
	if errors.Is(err, cdr.ErrBusy) || errors.Is(err, context.DeadlineExceeded) {
		e := errf(http.StatusServiceUnavailable, "busy", "the call detail records are being read by other requests, try again in a moment")
		e.RetryAfter = 2
		return e
	}
	if errors.Is(err, context.Canceled) {
		return errf(http.StatusServiceUnavailable, "busy", "the request ended")
	}
	s.deps.Logf("api: cdrs: %v", err)
	return errf(http.StatusInternalServerError, "failed", "%s", what)
}

func (s *Server) cdrList(c *Call) (any, error) {
	stores, err := s.cdrStores()
	if err != nil {
		return nil, err
	}
	f, err := s.cdrFilter(c, "cursor", "limit")
	if err != nil {
		return nil, err
	}
	q := c.R.URL.Query()
	limit := cdrDefaultLimit
	if v := q.Get("limit"); v != "" {
		n, perr := strconv.Atoi(v)
		if perr != nil || n < 1 || n > cdr.MaxPage {
			return nil, errf(http.StatusBadRequest, "invalid", "limit is 1 to %d", cdr.MaxPage)
		}
		limit = n
	}
	cursor := q.Get("cursor")
	if !cdr.ValidCursor(cursor) {
		return nil, errf(http.StatusBadRequest, "invalid", "the cursor is not one this service gave")
	}
	p, err := cdr.QueryAll(cdrReadContext(c), stores, f, cursor, limit)
	if err != nil {
		return nil, s.cdrReadError(err, "the call detail records could not be read")
	}
	masked := cdrMasked(c)
	out := CDRListResponse{Records: make([]cdr.Record, 0, len(p.Records)), NextCursor: p.Next, Peer: len(stores) > 1, Partial: p.Skipped > 0, Masked: masked}
	for _, r := range p.Records {
		if masked {
			r = cdr.Mask(r)
		}
		out.Records = append(out.Records, r)
	}
	return out, nil
}

func (s *Server) cdrGet(c *Call) (any, error) {
	stores, err := s.cdrStores()
	if err != nil {
		return nil, err
	}
	r, ok, err := cdr.GetAll(cdrReadContext(c), stores, c.R.PathValue("id"))
	if err != nil {
		return nil, s.cdrReadError(err, "the call detail record could not be read")
	}
	if !ok {
		return nil, errf(http.StatusNotFound, "not_found", "no call detail record has that identifier")
	}
	if cdrMasked(c) {
		r = cdr.Mask(r)
	}
	return r, nil
}

func (s *Server) cdrExport(c *Call) (any, error) {
	stores, err := s.cdrStores()
	if err != nil {
		return nil, err
	}
	f, err := s.cdrFilter(c)
	if err != nil {
		return nil, err
	}
	if s.tooSoon("cdrs.export", cdrExportEvery) {
		e := errf(http.StatusTooManyRequests, "too_soon", "call detail records were exported a moment ago, wait %s", cdrExportEvery)
		e.RetryAfter = int(cdrExportEvery / time.Second)
		return nil, e
	}
	var buf bytes.Buffer
	w := cdr.NewCSV(&buf)
	if err := w.Header(); err != nil {
		return nil, errf(http.StatusInternalServerError, "failed", "the export could not be made")
	}
	rows := 0
	err = cdr.Export(cdrReadContext(c), stores, f, cdrExportMax, func(r cdr.Record) error {
		rows++
		return w.Write(r)
	})
	if err == nil {
		err = w.Flush()
	}
	if err != nil {
		return nil, s.cdrReadError(err, "the export could not be made")
	}
	// the audit record names the filters that were used, and not what was searched for: a number is personal data, and the audit log is read by more people than
	// the records are
	var used []string
	for k := range c.R.URL.Query() {
		used = append(used, k)
	}
	sort.Strings(used)
	c.Note("rows", strconv.Itoa(rows))
	c.Note("filter", strings.Join(used, ","))
	return Text{ContentType: "text/csv; charset=utf-8", Body: buf.Bytes()}, nil
}
