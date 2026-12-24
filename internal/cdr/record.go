// SPDX-License-Identifier: AGPL-3.0-only

// Package cdr is the call detail record of the SBC (docs/CDR.md): what the signalling service writes into its queue table when a call ends or is refused, the
// parser that takes a queue value for what it is (a header can hold anything, so no field is ever taken for structure), the durable store on the node, the
// filters of the API and the CSV export.
package cdr

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The directions of a call (docs/CDR.md, "Directions").
const (
	DirInbound  = "inbound"
	DirOutbound = "outbound"
	DirInternal = "internal"
	DirUnknown  = "unknown" // a call refused before it was routed, from a source that is not a trunk: neither side is known
)

// The end causes: a closed set (docs/CDR.md, "End causes").
const (
	CauseCallerHangup = "caller_hangup"
	CauseCalleeHangup = "callee_hangup"
	CauseCancelled    = "cancelled"
	CauseRejected     = "rejected"
	CauseNoAnswer     = "no_answer"
	CauseBusy         = "busy"
	CauseSBCRefused   = "sbc_refused"
	CausePreempted    = "preempted"
	CauseForced       = "forced"
	CauseMaxDuration  = "max_duration"
	CauseMediaFailed  = "media_failed"
	CauseError        = "error"
)

// Causes lists the closed set of end causes.
func Causes() []string {
	return []string{CauseCallerHangup, CauseCalleeHangup, CauseCancelled, CauseRejected, CauseNoAnswer, CauseBusy, CauseSBCRefused, CausePreempted, CauseForced, CauseMaxDuration, CauseMediaFailed, CauseError}
}

// Directions lists the closed set of directions.
func Directions() []string { return []string{DirInbound, DirOutbound, DirInternal, DirUnknown} }

// Markers lists the emergency markers a record can name.
func Markers() []string { return []string{"uri", "number", "resource-priority", "priority"} }

// The bounds of what a record holds. The script caps what it writes; the parser caps again, whatever it was given.
const (
	MaxQueueValue = 4096
	MaxCallID     = 256
	MaxNumber     = 64
	MaxName       = 64
	MaxReason     = 64
	MaxURI        = 160
	// MaxLine is the longest line the store writes or reads.
	MaxLine = 8192
)

// Record is one call, as it is stored, served and exported. Times are UTC and whole seconds.
type Record struct {
	ID                   string     `json:"id"`
	CallID               string     `json:"call_id"`
	Node                 string     `json:"node,omitempty"`
	SourceNode           string     `json:"source_node,omitempty"` // set on a record that came from the other node of the pair
	StartTime            time.Time  `json:"start_time"`
	RingTime             *time.Time `json:"ring_time,omitempty"`
	AnswerTime           *time.Time `json:"answer_time,omitempty"`
	EndTime              time.Time  `json:"end_time"`
	PDDSeconds           *int       `json:"pdd_seconds,omitempty"`
	DurationSeconds      int        `json:"duration_seconds"`
	TotalSeconds         int        `json:"total_seconds"`
	CallerNumber         string     `json:"caller_number"`
	CallerPAI            string     `json:"caller_pai,omitempty"`
	CalledNumber         string     `json:"called_number"`
	CalledNumberOriginal string     `json:"called_number_original"`
	Direction            string     `json:"direction"`
	IngressTrunk         string     `json:"ingress_trunk,omitempty"`
	EgressTrunk          string     `json:"egress_trunk,omitempty"`
	Src                  string     `json:"src"`
	SrcTransport         string     `json:"src_transport"`
	Dst                  string     `json:"dst,omitempty"`
	DstTransport         string     `json:"dst_transport,omitempty"`
	Status               int        `json:"status"`
	Reason               string     `json:"reason,omitempty"`
	Answered             bool       `json:"answered"`
	EndCause             string     `json:"end_cause"`
	Emergency            bool       `json:"emergency"`
	EmergencyMarker      string     `json:"emergency_marker,omitempty"`
	Recorded             bool       `json:"recorded"`
	// Unknown names the fields of this record whose value the node that wrote it did not have (docs/CDR.md, "What a takeover can lose"): they are empty or zero here,
	// and that says nothing of the call.
	Unknown []string `json:"unknown,omitempty"`
}

// The fields a record may name in Unknown, in the order they are named.
const (
	UnknownRing     = "ring_time"
	UnknownAnswer   = "answer_time"
	UnknownDuration = "duration_seconds"
	UnknownEgress   = "egress_trunk"
	UnknownDst      = "dst"
	UnknownRecorded = "recorded"
	UnknownStatus   = "status"
	UnknownEnd      = "end_time"
)

// UnknownFields lists the closed set of the fields a record may name in Unknown.
func UnknownFields() []string {
	return []string{UnknownRing, UnknownAnswer, UnknownDuration, UnknownEgress, UnknownDst, UnknownRecorded, UnknownStatus, UnknownEnd}
}

// notKnown is what the script writes for a value its node does not have.
const notKnown = "?"

// knows says whether the record's node had the value of the field.
func (r Record) knows(field string) bool { return !slices.Contains(r.Unknown, field) }

// validUnknown says whether the list holds fields of the set only, each once.
func validUnknown(u []string) bool {
	for i, f := range u {
		if !slices.Contains(UnknownFields(), f) || slices.Contains(u[:i], f) {
			return false
		}
	}
	return true
}

// Line is the record as one line of the store: JSON with no newline inside, and one at the end.
func (r Record) Line() ([]byte, error) {
	// no HTML escaping: < > & would each take six bytes and push a record over the line
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(b)+1 > MaxLine {
		return nil, errors.New("cdr: the record is longer than a line of the store")
	}
	return append(b, '\n'), nil
}

// ParseLine reads a line of the store. It takes only what Record names, and checks what it takes.
func ParseLine(line []byte) (Record, error) {
	var r Record
	if len(line) > MaxLine {
		return r, errors.New("cdr: the line is too long")
	}
	if err := json.Unmarshal(line, &r); err != nil {
		return Record{}, errors.New("cdr: the line is not a record")
	}
	if !validID(r.ID) || r.StartTime.IsZero() || r.EndTime.IsZero() {
		return Record{}, errors.New("cdr: the line is not a whole record")
	}
	if !validUnknown(r.Unknown) {
		return Record{}, errors.New("cdr: the line names an unknown field that is not one of the set")
	}
	return r, nil
}

func validID(s string) bool {
	if len(s) != 24 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// field is what the script writes for a free text value: lower case hexadecimal of at most max bytes (its own cap), or "-" for none. Whatever bytes it holds, the
// text that comes out is printable ASCII, cut at max.
func field(tok string, max int) (string, error) {
	if tok == "-" {
		return "", nil
	}
	if len(tok) > 2*max*4 || len(tok)%2 != 0 {
		return "", errors.New("a text field is not whole")
	}
	b, err := hex.DecodeString(tok)
	if err != nil {
		return "", errors.New("a text field is not hexadecimal")
	}
	return Clean(string(b), max), nil
}

// Clean makes free text safe to store and show: printable ASCII only (anything else becomes a question mark), at most max bytes.
func Clean(s string, max int) string {
	var b strings.Builder
	n := 0
	for i := 0; i < len(s) && n < max; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		b.WriteByte(c)
		n++
	}
	return b.String()
}

func atoi(tok string, lo, hi int64) (int64, error) {
	n, err := strconv.ParseInt(tok, 10, 64)
	if err != nil || n < lo || n > hi {
		return 0, errors.New("a number is out of range")
	}
	return n, nil
}

// The earliest and latest instants a record may name: a clock that is wrong must not file a call in the year 1970 or in 2100.
const (
	minEpoch = 946684800  // 2000-01-01
	maxEpoch = 4102444800 // 2100-01-01
)

func instant(tok string) (*time.Time, error) {
	if tok == "-" {
		return nil, nil
	}
	n, err := atoi(tok, minEpoch, maxEpoch)
	if err != nil {
		return nil, err
	}
	t := time.Unix(n, 0).UTC()
	return &t, nil
}

var protos = map[string]bool{"udp": true, "tcp": true, "tls": true, "ws": true, "wss": true, "sctp": true}

// destination reads the URI the call was sent to ($du of the script): the host and port, and the transport.
func destination(uri string) (addr, proto string) {
	u := strings.ToLower(uri)
	scheme, rest, ok := strings.Cut(u, ":")
	if !ok || (scheme != "sip" && scheme != "sips") {
		return "", ""
	}
	proto = "udp"
	port := "5060"
	if scheme == "sips" {
		proto, port = "tls", "5061"
	}
	rest, params, _ := strings.Cut(rest, ";")
	for _, p := range strings.Split(params, ";") {
		if k, v, found := strings.Cut(p, "="); found && k == "transport" && protos[v] {
			proto = v
		}
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	host := rest
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return "", ""
		}
		host = rest[1:end]
		if after := rest[end+1:]; strings.HasPrefix(after, ":") {
			port = after[1:]
		}
		if net.ParseIP(host) == nil {
			return "", ""
		}
		if _, err := atoi(port, 1, 65535); err != nil {
			return "", ""
		}
		return net.JoinHostPort(host, port), proto
	}
	if h, p, found := strings.Cut(rest, ":"); found {
		host, port = h, p
	}
	if host == "" || len(host) > 253 || strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
		return "", ""
	}
	if _, err := atoi(port, 1, 65535); err != nil {
		return "", ""
	}
	return host + ":" + port, proto
}

// mapCause turns what the script saw into the end cause of the closed set. raw is one of bye_caller, bye_callee, sys, limit, preempt, endcall, cancel, refused, failed, lost.
func mapCause(raw string, status int, reason string, answered bool) (string, bool) {
	switch raw {
	case "bye_caller":
		return CauseCallerHangup, answered
	case "bye_callee":
		return CauseCalleeHangup, answered
	case "sys":
		return CauseForced, answered
	case "limit":
		return CauseMaxDuration, answered
	case "preempt":
		return CausePreempted, answered
	case "endcall":
		return CauseForced, answered
	case "lost": // no node saw the end
		return CauseError, answered
	case "cancel":
		return CauseCancelled, false
	case "refused":
		if strings.EqualFold(reason, "Media Unavailable") {
			return CauseMediaFailed, false
		}
		return CauseSBCRefused, false
	case "failed":
		switch {
		case status == 486 || status == 600:
			return CauseBusy, false
		case status == 408 || status == 480:
			return CauseNoAnswer, false
		case status == 488 && strings.EqualFold(reason, "Media Unavailable"):
			return CauseMediaFailed, false
		case status >= 300:
			return CauseRejected, false
		}
		return CauseError, false
	}
	return "", false
}

// ParseQueueValue reads one value of the queue table of the signalling service (version 1): the fields, separated by one space each; free text is in
// hexadecimal, so nothing in a header can be taken for structure. It refuses a value that is not exactly of that form.
func ParseQueueValue(v string) (Record, error) {
	var r Record
	if len(v) > MaxQueueValue {
		return r, errors.New("cdr: the queue value is too long")
	}
	tok := strings.Split(v, " ")
	if len(tok) != 24 || tok[0] != "v1" {
		return r, errors.New("cdr: the queue value is not of version 1")
	}
	t := tok[1:]
	var err error
	if !validID(t[0]) {
		return r, errors.New("cdr: the identifier is not 24 hexadecimal digits")
	}
	r.ID = t[0]
	t0, err := instant(t[1])
	if err != nil || t0 == nil {
		return r, errors.New("cdr: the start time is not a time")
	}
	unknown := map[string]bool{}
	// known takes a token that may say that the value is not known: it is then read as none
	known := func(tok, field string) string {
		if tok != notKnown {
			return tok
		}
		unknown[field] = true
		return "-"
	}
	tr, err := instant(known(t[2], UnknownRing))
	if err != nil {
		return r, errors.New("cdr: the ring time is not a time")
	}
	ta, err := instant(known(t[3], UnknownAnswer))
	if err != nil {
		return r, errors.New("cdr: the answer time is not a time")
	}
	te, err := instant(t[4])
	if err != nil || te == nil {
		return r, errors.New("cdr: the end time is not a time")
	}
	st, err := atoi(t[5], 100, 699)
	if err != nil {
		return r, errors.New("cdr: the status is not a SIP status")
	}
	r.Status = int(st)
	if r.Reason, err = field(t[6], MaxReason); err != nil {
		return r, fmt.Errorf("cdr: the reason: %w", err)
	}
	switch t[8] {
	case DirInbound, DirOutbound, DirInternal, DirUnknown:
		r.Direction = t[8]
	default:
		return r, errors.New("cdr: the direction is not one of the set")
	}
	ip := net.ParseIP(t[9])
	if ip == nil {
		return r, errors.New("cdr: the source address is not an address")
	}
	port, err := atoi(t[10], 0, 65535)
	if err != nil {
		return r, errors.New("cdr: the source port is not a port")
	}
	if !protos[t[11]] {
		return r, errors.New("cdr: the source transport is not one of the set")
	}
	r.Src, r.SrcTransport = net.JoinHostPort(ip.String(), strconv.FormatInt(port, 10)), t[11]
	du, err := field(known(t[12], UnknownDst), MaxURI)
	if err != nil {
		return r, fmt.Errorf("cdr: the destination: %w", err)
	}
	r.Dst, r.DstTransport = destination(du)
	if r.IngressTrunk, err = field(t[13], MaxName); err != nil {
		return r, fmt.Errorf("cdr: the ingress trunk: %w", err)
	}
	if r.EgressTrunk, err = field(known(t[14], UnknownEgress), MaxName); err != nil {
		return r, fmt.Errorf("cdr: the egress trunk: %w", err)
	}
	if r.CallID, err = field(t[15], MaxCallID); err != nil || r.CallID == "" {
		return r, errors.New("cdr: the Call-ID is not usable")
	}
	if r.CallerNumber, err = field(t[16], MaxNumber); err != nil {
		return r, fmt.Errorf("cdr: the calling number: %w", err)
	}
	if r.CallerPAI, err = field(t[17], MaxNumber); err != nil {
		return r, fmt.Errorf("cdr: the asserted identity: %w", err)
	}
	if r.CalledNumber, err = field(t[18], MaxNumber); err != nil {
		return r, fmt.Errorf("cdr: the called number: %w", err)
	}
	if r.CalledNumberOriginal, err = field(t[19], MaxNumber); err != nil {
		return r, fmt.Errorf("cdr: the original called number: %w", err)
	}
	if t[20] != "-" {
		ok := false
		for _, m := range Markers() {
			ok = ok || m == t[20]
		}
		if !ok {
			return r, errors.New("cdr: the emergency marker is not one of the set")
		}
		r.Emergency, r.EmergencyMarker = true, t[20]
	}
	switch known(t[21], UnknownRecorded) {
	case "0":
	case "-":
		if t[21] == "-" {
			return r, errors.New("cdr: the recorded flag is not 0 or 1")
		}
	case "1":
		r.Recorded = true
	default:
		return r, errors.New("cdr: the recorded flag is not 0 or 1")
	}
	if r.Node, err = field(t[22], MaxName); err != nil {
		return r, fmt.Errorf("cdr: the node: %w", err)
	}
	// the times: an end before the start (a clock that stepped back) is the start; the ring and the answer lie between
	r.StartTime = *t0
	r.EndTime = *te
	if r.EndTime.Before(r.StartTime) {
		r.EndTime = r.StartTime
	}
	between := func(x *time.Time) *time.Time {
		if x == nil {
			return nil
		}
		y := *x
		if y.Before(r.StartTime) {
			y = r.StartTime
		}
		if y.After(r.EndTime) {
			y = r.EndTime
		}
		return &y
	}
	r.RingTime, r.AnswerTime = between(tr), between(ta)
	cause, answered := mapCause(t[7], r.Status, r.Reason, r.AnswerTime != nil || unknown[UnknownAnswer])
	if cause == "" {
		return r, errors.New("cdr: the end cause is not one of the set")
	}
	r.EndCause, r.Answered = cause, answered
	if !r.Answered {
		r.AnswerTime = nil
	}
	r.TotalSeconds = int(r.EndTime.Sub(r.StartTime) / time.Second)
	if t[7] == "lost" {
		// the time in the value is when what was kept of the call ran out, and not when the call ended
		unknown[UnknownEnd], unknown[UnknownStatus] = true, !r.Answered
		r.TotalSeconds = 0
	}
	// The answer and the end can be of the clocks of two nodes: a call that ends before its answer, or that is longer than any call may be, has no duration that can be told.
	odd := ta != nil && (te.Before(*ta) || te.Sub(*ta) > maxCall)
	if r.Answered && (unknown[UnknownEnd] || r.AnswerTime == nil || odd) {
		unknown[UnknownDuration] = true
	}
	if r.AnswerTime != nil && !unknown[UnknownDuration] {
		r.DurationSeconds = int(r.EndTime.Sub(*r.AnswerTime) / time.Second)
	}
	first := r.AnswerTime
	if r.RingTime != nil {
		first = r.RingTime
	}
	if first != nil && !unknown[UnknownRing] {
		p := int(first.Sub(r.StartTime) / time.Second)
		r.PDDSeconds = &p
	}
	for _, f := range UnknownFields() {
		if unknown[f] {
			r.Unknown = append(r.Unknown, f)
		}
	}
	return r, nil
}
