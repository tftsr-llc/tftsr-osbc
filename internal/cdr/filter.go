// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Filter is what a query asks for. A zero field asks for nothing.
type Filter struct {
	From, To  time.Time // on the start time, both ends included
	Number    string    // digits and +; matches the calling number, the asserted identity and the called numbers
	Prefix    bool      // Number is a prefix and not a part
	Direction string
	EndCause  string
	Trunk     string // the ingress or the egress trunk
	Emergency *bool
	Result    string // "answered" or "failed"
	CallID    string // exactly
}

// Match says whether a record is one the filter asks for.
func (f Filter) Match(r Record) bool {
	if !f.From.IsZero() && r.StartTime.Before(f.From) || !f.To.IsZero() && r.StartTime.After(f.To) {
		return false
	}
	if f.Direction != "" && r.Direction != f.Direction || f.EndCause != "" && r.EndCause != f.EndCause {
		return false
	}
	if f.Trunk != "" && r.IngressTrunk != f.Trunk && r.EgressTrunk != f.Trunk {
		return false
	}
	if f.Emergency != nil && r.Emergency != *f.Emergency {
		return false
	}
	switch f.Result {
	case "answered":
		if !r.Answered {
			return false
		}
	case "failed":
		if r.Answered {
			return false
		}
	}
	if f.CallID != "" && r.CallID != f.CallID {
		return false
	}
	if f.Number != "" {
		hit := false
		for _, n := range []string{r.CallerNumber, r.CallerPAI, r.CalledNumber, r.CalledNumberOriginal} {
			if n == "" {
				continue
			}
			if f.Prefix && strings.HasPrefix(n, f.Number) || !f.Prefix && strings.Contains(n, f.Number) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func in(v string, set []string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

// ParseFilter reads the filter of a request's query. Anything it does not know is refused: a parameter that is silently ignored shows a page that is not the one asked for.
func ParseFilter(q url.Values) (Filter, error) { return ParseFilterAllowing(q) }

// ParseFilterAllowing is ParseFilter for a route that has parameters of its own (paging).
func ParseFilterAllowing(q url.Values, own ...string) (Filter, error) {
	var f Filter
	for k, v := range q {
		known := in(k, own)
		for _, n := range []string{"from", "to", "number", "match", "direction", "end_cause", "trunk", "emergency", "result", "call_id"} {
			known = known || k == n
		}
		if !known {
			return f, fmt.Errorf("the parameter %q is not one this route takes", Clean(k, 32))
		}
		if len(v) != 1 {
			return f, fmt.Errorf("the parameter %q is given more than once", k)
		}
	}
	tm := func(name string) (time.Time, error) {
		v := q.Get(name)
		if v == "" {
			return time.Time{}, nil
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil || len(v) > 40 {
			return time.Time{}, fmt.Errorf("%s is not a time (RFC 3339, for example 2026-12-20T12:00:00Z)", name)
		}
		return t.UTC(), nil
	}
	var err error
	if f.From, err = tm("from"); err != nil {
		return f, err
	}
	if f.To, err = tm("to"); err != nil {
		return f, err
	}
	if !f.From.IsZero() && !f.To.IsZero() && f.To.Before(f.From) {
		return f, errors.New("to is before from")
	}
	if n := q.Get("number"); n != "" {
		if len(n) > 32 || strings.Trim(n, "0123456789+*#") != "" {
			return f, errors.New("number is up to 32 digits (and + * #)")
		}
		f.Number = n
	}
	switch q.Get("match") {
	case "", "substring":
	case "prefix":
		f.Prefix = true
	default:
		return f, errors.New("match is substring or prefix")
	}
	if d := q.Get("direction"); d != "" {
		if !in(d, Directions()) {
			return f, errors.New("direction is " + strings.Join(Directions(), ", "))
		}
		f.Direction = d
	}
	if c := q.Get("end_cause"); c != "" {
		if !in(c, Causes()) {
			return f, errors.New("end_cause is one of " + strings.Join(Causes(), ", "))
		}
		f.EndCause = c
	}
	if t := q.Get("trunk"); t != "" {
		if len(t) > MaxName || Clean(t, MaxName) != t || strings.ContainsAny(t, " \t") {
			return f, errors.New("trunk is a trunk name")
		}
		f.Trunk = t
	}
	if e := q.Get("emergency"); e != "" {
		b, err := strconv.ParseBool(e)
		if err != nil || e != "true" && e != "false" {
			return f, errors.New("emergency is true or false")
		}
		f.Emergency = &b
	}
	switch r := q.Get("result"); r {
	case "", "answered", "failed":
		f.Result = r
	default:
		return f, errors.New("result is answered or failed")
	}
	if c := q.Get("call_id"); c != "" {
		if len(c) > MaxCallID || Clean(c, MaxCallID) != c || strings.ContainsAny(c, " \t") {
			return f, errors.New("call_id is 1 to 256 printable characters with no space")
		}
		f.CallID = c
	}
	return f, nil
}

// maskText hides all but the last four characters of a number. A service number (up to four digits: 911, 112) is not a person's and is kept.
func maskText(s string) string {
	if s == "" {
		return s
	}
	if len(s) <= 4 {
		if strings.Trim(s, "0123456789") == "" {
			return s
		}
		return strings.Repeat("*", len(s))
	}
	return strings.Repeat("*", len(s)-4) + s[len(s)-4:]
}

// Mask is the record as a reader who may not see people's numbers gets it.
func Mask(r Record) Record {
	r.CallerNumber, r.CallerPAI = maskText(r.CallerNumber), maskText(r.CallerPAI)
	r.CalledNumber, r.CalledNumberOriginal = maskText(r.CalledNumber), maskText(r.CalledNumberOriginal)
	return r
}

// CSV writes records as CSV (RFC 4180, CRLF). A cell that starts with = + - @ (or a tab or a carriage return) is given a leading apostrophe, so that a spreadsheet
// never reads a number or a header from the network as a formula.
type CSV struct {
	w      *csv.Writer
	header bool
}

// NewCSV writes to w.
func NewCSV(w io.Writer) *CSV {
	c := csv.NewWriter(w)
	c.UseCRLF = true
	return &CSV{w: c}
}

// Columns are the columns of the export, in order.
var Columns = []string{"id", "call_id", "start_time", "ring_time", "answer_time", "end_time", "pdd_seconds", "duration_seconds", "total_seconds", "caller_number", "caller_pai",
	"called_number", "called_number_original", "direction", "ingress_trunk", "egress_trunk", "src", "src_transport", "dst", "dst_transport", "status", "reason", "answered",
	"end_cause", "emergency", "emergency_marker", "recorded", "node", "unknown"}

func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func ts(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// Header writes the header row, once (Write does it before the first record; an export with no record still has one).
func (c *CSV) Header() error {
	if c.header {
		return nil
	}
	c.header = true
	return c.w.Write(Columns)
}

// Write writes the header before the first record, then the record.
func (c *CSV) Write(r Record) error {
	if err := c.Header(); err != nil {
		return err
	}
	pdd := ""
	if r.PDDSeconds != nil {
		pdd = strconv.Itoa(*r.PDDSeconds)
	}
	node := r.Node
	if node == "" {
		node = r.SourceNode
	}
	row := []string{r.ID, r.CallID, r.StartTime.UTC().Format(time.RFC3339), ts(r.RingTime), ts(r.AnswerTime), r.EndTime.UTC().Format(time.RFC3339), pdd, strconv.Itoa(r.DurationSeconds),
		strconv.Itoa(r.TotalSeconds), r.CallerNumber, r.CallerPAI, r.CalledNumber, r.CalledNumberOriginal, r.Direction, r.IngressTrunk, r.EgressTrunk, r.Src, r.SrcTransport, r.Dst,
		r.DstTransport, strconv.Itoa(r.Status), r.Reason, strconv.FormatBool(r.Answered), r.EndCause, strconv.FormatBool(r.Emergency), r.EmergencyMarker, strconv.FormatBool(r.Recorded), node, strings.Join(r.Unknown, " ")}
	for i := range row {
		row[i] = cell(row[i])
	}
	return c.w.Write(row)
}

// Flush writes what is held, and says whether all of it was written.
func (c *CSV) Flush() error { c.w.Flush(); return c.w.Error() }
