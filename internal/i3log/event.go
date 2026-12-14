// SPDX-License-Identifier: AGPL-3.0-only

package i3log

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits. MaxEventBytes is below the 512 KiB a Logging Service is expected to take by default, and the Logging Service's own cap (461) is not
// known before it answers; an event over this cap is refused when it is built, not discovered at the sender.
const (
	MaxBody       = 128 << 10 // one content member: a SIP message, a LoST document, an SDP
	MaxEventBytes = 256 << 10 // the whole JSON payload
	maxIDLen      = 512
	maxTokenLen   = 64
	maxURILen     = 512
)

// ErrTooLarge is wrapped by every size refusal.
var ErrTooLarge = errors.New("i3log: too large")

// Type is a logEventType value.
type Type string

// The events this package builds.
const (
	CallStart            Type = "CallStartLogEvent"
	CallEnd              Type = "CallEndLogEvent"
	CallSignalingMessage Type = "CallSignalingMessageLogEvent"
	LostQuery            Type = "LostQueryLogEvent"
	LostResponse         Type = "LostResponseLogEvent"
	LocationQuery        Type = "LocationQueryLogEvent"
	LocationResponse     Type = "LocationResponseLogEvent"
	Route                Type = "RouteLogEvent"
	MediaStart           Type = "MediaStartLogEvent"
	MediaEnd             Type = "MediaEndLogEvent"
)

// Direction is "incoming" or "outgoing".
type Direction string

// The two directions.
const (
	Incoming Direction = "incoming"
	Outgoing Direction = "outgoing"
)

const redacted = "[i3 log content redacted]"

var redactedJSON = []byte(`"` + redacted + `"`)

// Body is content for the Logging Service: a SIP message, a LoST query or answer, a location request or answer, an SDP. It may hold a location.
// Everything that prints it shows a fixed text; Event.Payload is the one way out.
type Body struct{ p *string } // behind a pointer: fmt prints a nested pointer as an address, never the text

// NewBody checks a content member: valid UTF-8 without NUL, not empty, at most MaxBody bytes.
func NewBody(s string) (Body, error) {
	switch {
	case s == "":
		return Body{}, errors.New("i3log: body is empty")
	case len(s) > MaxBody:
		return Body{}, fmt.Errorf("body: %w (at most %d bytes)", ErrTooLarge, MaxBody)
	case !utf8.ValidString(s) || strings.IndexByte(s, 0) >= 0:
		return Body{}, errors.New("i3log: body is not UTF-8 text")
	}
	return Body{&s}, nil
}

// IsZero says the body is absent.
func (b Body) IsZero() bool { return b.p == nil }

// Len is the size in bytes.
func (b Body) Len() int {
	if b.p == nil {
		return 0
	}
	return len(*b.p)
}

// String, Format, GoString, LogValue, MarshalJSON and MarshalText keep the content out of logs.
func (Body) String() string               { return redacted }
func (Body) GoString() string             { return redacted }
func (Body) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, redacted) }
func (Body) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Body) MarshalJSON() ([]byte, error) { return redactedJSON, nil }
func (Body) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// Common is the prologue every event has (4.12.3.1) and the identifiers that apply to it.
type Common struct {
	Time          time.Time // when it happened, with the creator's local offset (whole minutes)
	ElementID     string    // FQDN of this element
	AgencyID      string    // domain name of the agency
	CallID        string    // urn:emergency:uid:callid:<10-32 alphanumerics>:<element FQDN>
	IncidentID    string    // urn:emergency:uid:incidentid:<10-32 alphanumerics>:<element FQDN>
	CallIDSIP     string    // the SIP Call-ID exactly as it is on the wire, case included
	IPAddressPort string    // the other element: IP, IP:port, [IPv6]:port or FQDN[:port]
}

// Event is one LogEvent, built and checked, ready to sign. It is immutable and safe for concurrent use.
type Event struct{ d *eventData } // behind a pointer, and the methods take the value: a copy of an Event prints redacted too

type eventData struct {
	typ     Type
	payload []byte
}

// Type is the event's logEventType.
func (e Event) Type() Type {
	if e.d == nil {
		return ""
	}
	return e.d.typ
}

// Payload is the event's JSON, the content for the Logging Service. Do not log it.
func (e Event) Payload() ([]byte, error) {
	if e.d == nil {
		return nil, errors.New("i3log: no event")
	}
	return bytes.Clone(e.d.payload), nil
}

// String, Format, GoString, LogValue, MarshalJSON and MarshalText show the type and the size, never the content.
func (e Event) String() string {
	if e.d == nil {
		return "i3log.Event(empty)"
	}
	return fmt.Sprintf("i3log.Event(%s, %d bytes, %s)", e.d.typ, len(e.d.payload), redacted)
}
func (e Event) GoString() string           { return e.String() }
func (e Event) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, e.String()) }
func (e Event) LogValue() slog.Value       { return slog.StringValue(e.String()) }
func (e Event) MarshalJSON() ([]byte, error) {
	return json.Marshal(e.String())
}
func (e Event) MarshalText() ([]byte, error) { return []byte(e.String()), nil }

// ---- field rules ----

type kind int

const (
	kHost kind = iota
	kCallURN
	kIncidentURN
	kSIPCallID
	kPeer
	kTime
	kDirection
	kToken   // a short code
	kID      // an identifier such as a queryId
	kURI     // a URI without white space
	kContent // a Body
)

type field struct {
	name     string
	kind     kind
	required bool
}

var (
	fTimestamp = field{"timestamp", kTime, true}
	fElement   = field{"elementId", kHost, true}
	fAgency    = field{"agencyId", kHost, true}
	fCall      = field{"callId", kCallURN, true}
	fIncident  = field{"incidentId", kIncidentURN, true}
	fSIP       = field{"callIdSIP", kSIPCallID, true}
	fPeer      = field{"ipAddressPort", kPeer, true}
	fDirection = field{"direction", kDirection, true}
)

// A type's fields. A conditional prologue field is required where NENA-STA-010.3f says "if associated with a call/an incident/a SIP call/when the
// other element is known" and the call generator's Logging Service simulator reads it so; it is optional elsewhere.
var specs = map[Type][]field{
	CallStart:            {fCall, fIncident, fSIP, fDirection, {"standardPrimaryCallType", kToken, false}},
	CallEnd:              {fCall, fIncident, fSIP, fDirection, {"standardPrimaryCallType", kToken, false}},
	CallSignalingMessage: {fCall, fIncident, fSIP, fPeer, fDirection, {"text", kContent, true}},
	LostQuery:            {fCall, fIncident, fPeer, fDirection, {"queryId", kID, true}, {"queryAdapter", kContent, true}},
	LostResponse: {fCall, fIncident, fPeer, fDirection, {"responseId", kID, true}, {"responseAdapter", kContent, false},
		{"responseStatus", kToken, false}},
	LocationQuery:    {fCall, fIncident, fPeer, fDirection, {"queryId", kID, true}, {"uri", kURI, true}, {"text", kContent, true}},
	LocationResponse: {fCall, fIncident, fPeer, fDirection, {"text", kContent, false}, {"responseStatus", kToken, false}},
	Route:            {fCall, fIncident, {"recipientUri", kURI, true}, {"cause", kToken, false}},
	MediaStart:       {fCall, fIncident, fDirection, {"mediaLabel", kToken, true}, {"sdp", kContent, false}},
	MediaEnd:         {fCall, fIncident, {"mediaLabel", kToken, true}},
}

// Fields of which at least one must be present.
var oneOf = map[Type][2]string{
	LostResponse:     {"responseAdapter", "responseStatus"},
	LocationResponse: {"text", "responseStatus"},
}

// A conditional prologue field not in the type's list is still allowed when it is valid.
var optionalPrologue = []field{
	{"callIdSIP", kSIPCallID, false}, {"ipAddressPort", kPeer, false},
}

var (
	hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	uniqueID  = regexp.MustCompile(`^[A-Za-z0-9]{10,32}$`)
	tokenRE   = regexp.MustCompile(`^[A-Za-z0-9._:+-]+$`)
	schemeRE  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
)

var errField = func(name string) error { return fmt.Errorf("i3log: %s is missing or malformed", name) }

func validHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	// a name, not an address
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != ""
}

func visibleASCII(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validURN(s, kind string) bool {
	rest, ok := strings.CutPrefix(s, "urn:emergency:uid:"+kind+":")
	if !ok {
		return false
	}
	id, host, ok := strings.Cut(rest, ":")
	return ok && uniqueID.MatchString(id) && validHost(host)
}

// normalPeer returns the normalized form of an IP address with or without a port, or of a name with or without a port.
func normalPeer(s string) (string, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 || ap.Addr().Zone() != "" {
			return "", false
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", false
		}
		return a.Unmap().String(), true
	}
	host, port, hasPort := strings.Cut(s, ":")
	if !validHost(host) {
		return "", false
	}
	if hasPort {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
			return "", false
		}
	}
	return s, true
}

// check validates one value and returns the form to send.
func check(f field, v any) (any, error) {
	s, ok := v.(string)
	if !ok {
		return nil, errField(f.name)
	}
	good := false
	switch f.kind {
	case kHost:
		good = validHost(s)
	case kCallURN:
		good = validURN(s, "callid")
	case kIncidentURN:
		good = validURN(s, "incidentid")
	case kSIPCallID:
		good = visibleASCII(s, maxIDLen)
	case kPeer:
		s, good = normalPeer(s)
	case kTime:
		good = validTimestamp(s)
	case kDirection:
		good = s == string(Incoming) || s == string(Outgoing)
	case kToken:
		good = len(s) <= maxTokenLen && tokenRE.MatchString(s)
	case kID:
		good = len(s) <= 256 && tokenRE.MatchString(s)
	case kURI:
		good = visibleASCII(s, maxURILen) && schemeRE.MatchString(s)
	case kContent:
		_, err := NewBody(s)
		if errors.Is(err, ErrTooLarge) {
			return nil, err
		}
		good = err == nil
	}
	if !good {
		return nil, errField(f.name)
	}
	return s, nil
}

// validTimestamp accepts RFC 3339 with an offset (a Z too), as the Logging Service does.
func validTimestamp(s string) bool {
	if len(s) > 64 {
		return false
	}
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

// finish checks a member map against the type's fields and makes the event. Builders and EventFromPayload both end here, so a stored payload is held
// to the rules a new event is.
func finish(typ Type, m map[string]any) (*Event, error) {
	spec, ok := specs[typ]
	if !ok {
		return nil, errors.New("i3log: unknown logEventType")
	}
	fields := append([]field{{"logEventType", kToken, true}, fTimestamp, fElement, fAgency}, spec...)
	for _, o := range optionalPrologue {
		if !hasField(spec, o.name) {
			fields = append(fields, o)
		}
	}
	out := make(map[string]any, len(m))
	for _, f := range fields {
		v, present := m[f.name]
		if !present || v == "" {
			if f.required {
				return nil, errField(f.name)
			}
			continue
		}
		if f.name == "logEventType" {
			if v != string(typ) {
				return nil, errField(f.name)
			}
			out[f.name] = v
			continue
		}
		cv, err := check(f, v)
		if err != nil {
			return nil, err
		}
		out[f.name] = cv
	}
	for k := range m {
		if _, ok := out[k]; !ok && m[k] != "" {
			return nil, fmt.Errorf("i3log: %s is not a field of this event", safeName(k))
		}
	}
	if pair, ok := oneOf[typ]; ok && out[pair[0]] == nil && out[pair[1]] == nil {
		return nil, fmt.Errorf("i3log: %s or %s is needed", pair[0], pair[1])
	}
	// "<" and ">" are written as they are: the documents an event carries are full of them, and six bytes each would more than double one
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return nil, errors.New("i3log: event cannot be encoded")
	}
	p := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(p) > MaxEventBytes {
		return nil, fmt.Errorf("event: %w (at most %d bytes)", ErrTooLarge, MaxEventBytes)
	}
	return &Event{&eventData{typ: typ, payload: p}}, nil
}

func hasField(spec []field, name string) bool {
	for _, f := range spec {
		if f.name == name {
			return true
		}
	}
	return false
}

// safeName keeps an unknown key out of an error unless it is short and plain.
func safeName(k string) string {
	if len(k) <= 32 && tokenRE.MatchString(k) {
		return k
	}
	return "a member"
}

// formatTime writes the timestamp with a numeric offset of whole minutes and milliseconds.
func formatTime(t time.Time) (string, error) {
	if t.IsZero() || t.Year() < 1 || t.Year() > 9999 {
		return "", errField("timestamp")
	}
	if _, off := t.Zone(); off%60 != 0 {
		return "", errField("timestamp")
	}
	return t.Format("2006-01-02T15:04:05.000-07:00"), nil
}

func (c Common) members() (map[string]any, error) {
	ts, err := formatTime(c.Time)
	if err != nil {
		return nil, err
	}
	m := map[string]any{"timestamp": ts, "elementId": c.ElementID, "agencyId": c.AgencyID, "callId": c.CallID, "incidentId": c.IncidentID,
		"callIdSIP": c.CallIDSIP, "ipAddressPort": c.IPAddressPort}
	return m, nil
}

func build(typ Type, c Common, extra map[string]any) (*Event, error) {
	m, err := c.members()
	if err != nil {
		return nil, err
	}
	m["logEventType"] = string(typ)
	for k, v := range extra {
		m[k] = v
	}
	return finish(typ, m)
}

func (b Body) val() any {
	if b.p == nil {
		return ""
	}
	return *b.p
}

// NewCallStart logs the start of the element's handling of a call. callType is an optional standardPrimaryCallType code.
func NewCallStart(c Common, d Direction, callType string) (*Event, error) {
	return build(CallStart, c, map[string]any{"direction": string(d), "standardPrimaryCallType": callType})
}

// NewCallEnd logs the end of it.
func NewCallEnd(c Common, d Direction, callType string) (*Event, error) {
	return build(CallEnd, c, map[string]any{"direction": string(d), "standardPrimaryCallType": callType})
}

// NewCallSignalingMessage logs a whole SIP message.
func NewCallSignalingMessage(c Common, d Direction, sip Body) (*Event, error) {
	return build(CallSignalingMessage, c, map[string]any{"direction": string(d), "text": sip.val()})
}

// NewLostQuery logs a LoST query (the whole document).
func NewLostQuery(c Common, d Direction, queryID string, query Body) (*Event, error) {
	return build(LostQuery, c, map[string]any{"direction": string(d), "queryId": queryID, "queryAdapter": query.val()})
}

// NewLostResponse logs a LoST answer, or, when none was received or it was unusable, a status code from the Status Codes Registry.
func NewLostResponse(c Common, d Direction, responseID string, response Body, status string) (*Event, error) {
	return build(LostResponse, c, map[string]any{"direction": string(d), "responseId": responseID, "responseAdapter": response.val(), "responseStatus": status})
}

// NewLocationQuery logs a HELD dereference request or a SIP SUBSCRIBE sent to uri.
func NewLocationQuery(c Common, d Direction, queryID, uri string, request Body) (*Event, error) {
	return build(LocationQuery, c, map[string]any{"direction": string(d), "queryId": queryID, "uri": uri, "text": request.val()})
}

// NewLocationResponse logs a HELD dereference response, a NOTIFY or a re-INVITE with a new location, or a status code when there was none.
func NewLocationResponse(c Common, d Direction, response Body, status string) (*Event, error) {
	return build(LocationResponse, c, map[string]any{"direction": string(d), "text": response.val(), "responseStatus": status})
}

// NewRoute logs the route chosen: the URI the call is sent to and a short code for the reason (not free text).
func NewRoute(c Common, recipientURI, cause string) (*Event, error) {
	return build(Route, c, map[string]any{"recipientUri": recipientURI, "cause": cause})
}

// NewMediaStart logs the start of one medium; label is its SDP label and sdp the negotiated description (optional).
func NewMediaStart(c Common, d Direction, label string, sdp Body) (*Event, error) {
	return build(MediaStart, c, map[string]any{"direction": string(d), "mediaLabel": label, "sdp": sdp.val()})
}

// NewMediaEnd logs the end of the medium that has this label.
func NewMediaEnd(c Common, label string) (*Event, error) {
	return build(MediaEnd, c, map[string]any{"mediaLabel": label})
}

// EventFromPayload reads a payload that Payload gave out earlier (a spool file) and holds it to the rules of a new event.
func EventFromPayload(p []byte) (*Event, error) {
	if len(p) > MaxEventBytes {
		return nil, fmt.Errorf("payload: %w", ErrTooLarge)
	}
	dec := json.NewDecoder(bytes.NewReader(p))
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, errors.New("i3log: payload is not a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("i3log: payload has data after the object")
	}
	t, _ := m["logEventType"].(string)
	return finish(Type(t), m)
}

// MakeURN makes an emergency call or incident identifier, urn:emergency:uid:<kind>:<id>:<element FQDN>, kind being "callid" or "incidentid". The element
// FQDN is written in lower case, so the same identifier is made on every node whatever case the configuration used; id (10 to 32 alphanumerics) is
// kept as given.
func MakeURN(kind, id, elementFQDN string) (string, error) {
	if kind != "callid" && kind != "incidentid" {
		return "", errors.New("i3log: URN kind is callid or incidentid")
	}
	u := "urn:emergency:uid:" + kind + ":" + id + ":" + strings.ToLower(elementFQDN)
	if !validURN(u, kind) {
		return "", errors.New("i3log: URN needs 10 to 32 alphanumerics and an element host name")
	}
	return u, nil
}

// Size is the length of the event's JSON, for a byte budget.
func (e Event) Size() int {
	if e.d == nil {
		return 0
	}
	return len(e.d.payload)
}
