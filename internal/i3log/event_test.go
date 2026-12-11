// SPDX-License-Identifier: AGPL-3.0-only

package i3log

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

const (
	testCall     = "urn:emergency:uid:callid:a56e556d871:osbc1.example.net"
	testIncident = "urn:emergency:uid:incidentid:b67f667e982:osbc1.example.net"
)

func common() Common {
	return Common{
		Time:      time.Date(2026, 12, 10, 8, 30, 15, 123456789, time.FixedZone("", -6*3600)),
		ElementID: "osbc1.example.net", AgencyID: "psap.example.org",
		CallID: testCall, IncidentID: testIncident, CallIDSIP: "AbC123@Caller.Example", IPAddressPort: "198.51.100.7:5061",
	}
}

func decode(t *testing.T, e *Event) map[string]any {
	t.Helper()
	b, err := e.Payload()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	return m
}

func mustBody(t *testing.T, s string) Body {
	t.Helper()
	b, err := NewBody(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEveryEventTypeCarriesTheAlwaysRequiredFields(t *testing.T) {
	body := mustBody(t, "payload")
	builders := map[string]func() (*Event, error){
		"CallStartLogEvent":            func() (*Event, error) { return NewCallStart(common(), Incoming, "") },
		"CallEndLogEvent":              func() (*Event, error) { return NewCallEnd(common(), Outgoing, "") },
		"CallSignalingMessageLogEvent": func() (*Event, error) { return NewCallSignalingMessage(common(), Incoming, body) },
		"LostQueryLogEvent": func() (*Event, error) {
			return NewLostQuery(common(), Outgoing, "urn:emergency:uid:queryid:abc123:x.example", body)
		},
		"LostResponseLogEvent": func() (*Event, error) {
			return NewLostResponse(common(), Incoming, "urn:emergency:uid:queryid:abc123:x.example", body, "")
		},
		"LocationQueryLogEvent": func() (*Event, error) {
			return NewLocationQuery(common(), Outgoing, "urn:emergency:uid:queryid:abc123:x.example", "https://held.example.net/deref/1", body)
		},
		"LocationResponseLogEvent": func() (*Event, error) { return NewLocationResponse(common(), Incoming, body, "") },
		"RouteLogEvent":            func() (*Event, error) { return NewRoute(common(), "sip:911@trunk.example.net", "lost-mapped") },
		"MediaStartLogEvent":       func() (*Event, error) { return NewMediaStart(common(), Incoming, "audio0", body) },
		"MediaEndLogEvent":         func() (*Event, error) { return NewMediaEnd(common(), "audio0") },
	}
	for typ, build := range builders {
		e, err := build()
		if err != nil {
			t.Errorf("%s: %v", typ, err)
			continue
		}
		m := decode(t, e)
		if m["logEventType"] != typ || e.Type() != Type(typ) {
			t.Errorf("%s: logEventType %v, Type() %v", typ, m["logEventType"], e.Type())
		}
		for _, k := range []string{"timestamp", "elementId", "agencyId", "callId", "incidentId"} {
			if s, _ := m[k].(string); s == "" {
				t.Errorf("%s: %s missing", typ, k)
			}
		}
		if m["timestamp"] != "2026-12-10T08:30:15.123-06:00" {
			t.Errorf("%s: timestamp %v", typ, m["timestamp"])
		}
		back, err := EventFromPayload(mustPayload(t, e))
		if err != nil || back.Type() != e.Type() {
			t.Errorf("%s: payload does not read back: %v", typ, err)
		}
	}
}

func mustPayload(t *testing.T, e *Event) []byte {
	t.Helper()
	b, err := e.Payload()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTimestampAlwaysHasANumericOffset(t *testing.T) {
	c := common()
	c.Time = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	e, err := NewCallStart(c, Incoming, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := decode(t, e)["timestamp"]; got != "2026-01-02T03:04:05.000+00:00" {
		t.Errorf("timestamp %v", got)
	}
	c.Time = time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("odd", 30))
	if _, err := NewCallStart(c, Incoming, ""); err == nil {
		t.Error("an offset that is not whole minutes was accepted")
	}
	c.Time = time.Time{}
	if _, err := NewCallStart(c, Incoming, ""); err == nil {
		t.Error("the zero time was accepted")
	}
}

func TestCallIDSIPKeepsItsExactCase(t *testing.T) {
	e, _ := NewCallStart(common(), Incoming, "")
	if got := decode(t, e)["callIdSIP"]; got != "AbC123@Caller.Example" {
		t.Errorf("callIdSIP %v", got)
	}
	if _, ok := decode(t, e)["callIdSip"]; ok {
		t.Error("the key is callIdSIP, not callIdSip")
	}
}

func TestBuildersRefuseMalformedValues(t *testing.T) {
	body := mustBody(t, "x")
	cases := map[string]func(c *Common){
		"no element":           func(c *Common) { c.ElementID = "" },
		"element not a host":   func(c *Common) { c.ElementID = "not a host" },
		"element is an IP":     func(c *Common) { c.ElementID = "192.0.2.1" },
		"agency not a host":    func(c *Common) { c.AgencyID = "a_b.example" },
		"no call id":           func(c *Common) { c.CallID = "" },
		"call id wrong prefix": func(c *Common) { c.CallID = "urn:emergency:uid:incidentid:a56e556d871:osbc1.example.net" },
		"call id too short":    func(c *Common) { c.CallID = "urn:emergency:uid:callid:abc:osbc1.example.net" },
		"call id too long": func(c *Common) {
			c.CallID = "urn:emergency:uid:callid:" + strings.Repeat("a", 33) + ":osbc1.example.net"
		},
		"call id no element":   func(c *Common) { c.CallID = "urn:emergency:uid:callid:a56e556d871" },
		"call id with a space": func(c *Common) { c.CallID = "urn:emergency:uid:callid:a56e556d871:osbc1 .example.net" },
		"no incident id":       func(c *Common) { c.IncidentID = "" },
		"incident id is a call id": func(c *Common) {
			c.IncidentID = testCall
		},
		"no sip call id":      func(c *Common) { c.CallIDSIP = "" },
		"sip call id space":   func(c *Common) { c.CallIDSIP = "a b" },
		"sip call id newline": func(c *Common) { c.CallIDSIP = "a\r\nVia: x" },
		"sip call id long":    func(c *Common) { c.CallIDSIP = strings.Repeat("a", 513) },
		"no peer":             func(c *Common) { c.IPAddressPort = "" },
		"peer port zero":      func(c *Common) { c.IPAddressPort = "192.0.2.1:0" },
		"peer port huge":      func(c *Common) { c.IPAddressPort = "192.0.2.1:70000" },
		"peer zone":           func(c *Common) { c.IPAddressPort = "[fe80::1%eth0]:5060" },
		"peer junk":           func(c *Common) { c.IPAddressPort = "192.0.2.1:5060 extra" },
	}
	for name, mutate := range cases {
		c := common()
		mutate(&c)
		if _, err := NewCallSignalingMessage(c, Incoming, body); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "a56e556d871") || strings.Contains(err.Error(), "Via: x") {
			t.Errorf("%s: the error repeats the value: %v", name, err)
		}
	}
	if _, err := NewCallSignalingMessage(common(), "sideways", body); err == nil {
		t.Error("an unknown direction was accepted")
	}
	if _, err := NewCallSignalingMessage(common(), Incoming, Body{}); err == nil {
		t.Error("an empty body was accepted")
	}
}

func TestNormalisesThePeerAddress(t *testing.T) {
	for in, want := range map[string]string{
		"198.51.100.7:5061":           "198.51.100.7:5061",
		"[2001:db8:0:0:0:0:0:1]:5060": "[2001:db8::1]:5060",
		"[::ffff:198.51.100.7]:5060":  "198.51.100.7:5060",
		"2001:db8::1":                 "2001:db8::1",
		"198.51.100.7":                "198.51.100.7",
		"ecrf.example.net:443":        "ecrf.example.net:443",
		"ecrf.example.net":            "ecrf.example.net",
	} {
		c := common()
		c.IPAddressPort = in
		e, err := NewCallStart(c, Incoming, "")
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got := decode(t, e)["ipAddressPort"]; got != want {
			t.Errorf("%s: got %v want %s", in, got, want)
		}
	}
}

func TestRouteAndMediaFieldsAreStrict(t *testing.T) {
	body := mustBody(t, "v=0")
	c := common()
	c.CallIDSIP, c.IPAddressPort = "", ""
	if _, err := NewRoute(c, "sip:911@trunk.example.net", "lost-mapped"); err != nil {
		t.Errorf("route needs neither callIdSIP nor a peer: %v", err)
	}
	for _, uri := range []string{"", "911@trunk", "sip:911@trunk example", "sip:a\nb", strings.Repeat("s", 600)} {
		if _, err := NewRoute(c, uri, ""); err == nil {
			t.Errorf("recipientUri %q accepted", uri)
		}
	}
	// the cause is a short code, not free text: a street address does not fit
	for _, cause := range []string{"123 Main Street", "a<b>", strings.Repeat("c", 65), "x\ny"} {
		if _, err := NewRoute(c, "sip:911@trunk.example.net", cause); err == nil {
			t.Errorf("cause %q accepted", cause)
		}
	}
	for _, label := range []string{"", "a b", strings.Repeat("l", 65), "x\"y"} {
		if _, err := NewMediaStart(c, Incoming, label, body); err == nil {
			t.Errorf("mediaLabel %q accepted", label)
		}
		if _, err := NewMediaEnd(c, label); err == nil {
			t.Errorf("mediaLabel %q accepted for MediaEnd", label)
		}
	}
	if _, err := NewMediaStart(c, Incoming, "audio0", Body{}); err != nil {
		t.Errorf("the sdp is optional: %v", err)
	}
}

func TestLostResponseNeedsAnAnswerOrAStatus(t *testing.T) {
	id := "urn:emergency:uid:queryid:abc123:x.example"
	if _, err := NewLostResponse(common(), Incoming, id, Body{}, ""); err == nil {
		t.Error("a response with neither body nor status was accepted")
	}
	e, err := NewLostResponse(common(), Incoming, id, Body{}, "timeout")
	if err != nil {
		t.Fatal(err)
	}
	if m := decode(t, e); m["responseStatus"] != "timeout" || m["responseId"] != id {
		t.Errorf("%v", m)
	}
	if _, err := NewLostResponse(common(), Incoming, id, Body{}, "a status with spaces"); err == nil {
		t.Error("a status that is not a code was accepted")
	}
	if _, err := NewLostResponse(common(), Incoming, "", mustBody(t, "x"), ""); err == nil {
		t.Error("a response without responseId was accepted")
	}
}

func TestSizeCaps(t *testing.T) {
	if _, err := NewBody(strings.Repeat("a", MaxBody+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a body over the cap: %v", err)
	}
	if _, err := NewBody(strings.Repeat("a", MaxBody)); err != nil {
		t.Errorf("a body at the cap: %v", err)
	}
	// a body made of characters JSON escapes at six bytes each cannot push the event over MaxEventBytes
	b, err := NewBody(strings.Repeat("\x01", MaxBody))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCallSignalingMessage(common(), Incoming, b); !errors.Is(err, ErrTooLarge) {
		t.Errorf("an event over the cap: %v", err)
	}
	for _, bad := range []string{"", "a\x00b", "\xff\xfe"} {
		if _, err := NewBody(bad); err == nil {
			t.Errorf("body %q accepted", bad)
		}
	}
}

func TestEventsRedactEverywhereButThePayload(t *testing.T) {
	secret := "<gp:location-info>SECRET-LOCATION 123 Main St</gp:location-info>" //nolint:gosec // a marker, not a credential
	e, err := NewLostQuery(common(), Outgoing, "urn:emergency:uid:queryid:abc123:x.example", mustBody(t, secret))
	if err != nil {
		t.Fatal(err)
	}
	b := mustBody(t, secret)
	var sb strings.Builder
	slog.New(slog.NewJSONHandler(&sb, nil)).Info("event", "e", e, "b", b, "ev", *e)
	slog.New(slog.NewTextHandler(&sb, nil)).Info("event", "e", e, "b", b, "ev", *e)
	outs := []string{
		e.String(), b.String(), sb.String(), fmt.Sprint(e), fmt.Sprint(*e), fmt.Sprint(b), fmt.Sprintf("%v %+v %#v %s %q %x %d", e, e, e, e, e, e, e),
		fmt.Sprintf("%v %+v %#v %s %q %x", b, b, b, b, b, b), fmt.Sprintf("%v", struct{ E *Event }{e}), fmt.Sprintf("%+v", map[string]*Event{"k": e}),
		fmt.Sprintf("%#v", []Body{b}),
	}
	for _, f := range []any{e, *e, b, map[string]any{"e": e}, struct{ B Body }{b}} {
		j, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		outs = append(outs, string(j))
		if x, err := f2text(f); err == nil {
			outs = append(outs, x)
		}
	}
	for i, o := range outs {
		if strings.Contains(o, "SECRET") || strings.Contains(o, "Main St") || strings.Contains(o, "a56e556d871") || strings.Contains(o, "198.51.100.7") {
			t.Errorf("output %d leaks: %s", i, o)
		}
	}
	if !strings.Contains(e.String(), "LostQueryLogEvent") {
		t.Errorf("the redacted form names the type: %s", e.String())
	}
	if p := mustPayload(t, e); !strings.Contains(string(p), "SECRET-LOCATION") {
		t.Error("the payload for the Logging Service lost the content")
	}
}

func f2text(v any) (string, error) {
	type textMarshaler interface{ MarshalText() ([]byte, error) }
	if m, ok := v.(textMarshaler); ok {
		b, err := m.MarshalText()
		return string(b), err
	}
	return "", errors.New("no")
}

func TestEventFromPayloadIsStrict(t *testing.T) {
	e, _ := NewCallStart(common(), Incoming, "")
	good := mustPayload(t, e)
	if _, err := EventFromPayload(good); err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(m map[string]any)) []byte {
		var m map[string]any
		_ = json.Unmarshal(good, &m)
		f(m)
		b, _ := json.Marshal(m)
		return b
	}
	for name, p := range map[string][]byte{
		"not json":      []byte("nope"),
		"array":         []byte("[]"),
		"unknown type":  mutate(func(m map[string]any) { m["logEventType"] = "VersionsLogEvent" }),
		"extra key":     mutate(func(m map[string]any) { m["location"] = "x" }),
		"no timestamp":  mutate(func(m map[string]any) { delete(m, "timestamp") }),
		"naive time":    mutate(func(m map[string]any) { m["timestamp"] = "2026-12-10T08:30:15" }),
		"number id":     mutate(func(m map[string]any) { m["callId"] = 7 }),
		"no direction":  mutate(func(m map[string]any) { delete(m, "direction") }),
		"bad direction": mutate(func(m map[string]any) { m["direction"] = "up" }),
		"trailing":      append(append([]byte{}, good...), []byte(" {}")...),
	} {
		if _, err := EventFromPayload(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := EventFromPayload(make([]byte, MaxEventBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("an oversized payload: %v", err)
	}
}

func FuzzBuilders(f *testing.F) {
	f.Add("osbc1.example.net", testCall, "AbC@x", "198.51.100.7:5061", "text")
	f.Add("a", "", "\x00", "[::1]:0", "\xff")
	f.Fuzz(func(t *testing.T, host, call, sip, peer, text string) {
		c := common()
		c.ElementID, c.CallID, c.CallIDSIP, c.IPAddressPort = host, call, sip, peer
		body, berr := NewBody(text)
		if berr != nil {
			body = Body{}
		}
		e, err := NewCallSignalingMessage(c, Incoming, body)
		if err != nil {
			return
		}
		p, err := e.Payload()
		if err != nil || !json.Valid(p) {
			t.Fatalf("an accepted event has no valid payload: %v", err)
		}
		back, err := EventFromPayload(p)
		if err != nil {
			t.Fatalf("an accepted event does not read back: %v", err)
		}
		if q, _ := back.Payload(); string(q) != string(p) {
			t.Fatalf("round trip changed the payload")
		}
		if m := decode(t, e); m["callIdSIP"] != sip || m["elementId"] != host {
			t.Fatalf("values changed: %v", m)
		}
	})
}

type wrapper struct {
	b Body
	e Event
	j JWS
}

func TestCopiesAndWrappersRedactToo(t *testing.T) {
	e, _ := NewLostQuery(common(), Outgoing, "urn:emergency:uid:queryid:abc123:x.example", mustBody(t, "SECRET-LOCATION"))
	j, _ := Encode(e, AlgNone, nil)
	w := wrapper{mustBody(t, "SECRET-LOCATION"), *e, j}
	var sb strings.Builder
	slog.New(slog.NewTextHandler(&sb, nil)).Info("x", "e", *e, "w", w)
	for _, o := range []string{fmt.Sprintf("%s|%v|%+v|%#v|%x|%d", *e, *e, *e, *e, *e, *e), fmt.Sprintf("%v|%+v|%#v", w, w, w), fmt.Sprintf("%+v", &w), sb.String()} {
		if strings.Contains(o, "SECRET") || strings.Contains(o, "a56e556d871") || strings.Contains(o, "eyJ") || strings.Contains(o, "123 ") {
			t.Errorf("leaks: %s", o)
		}
		// decimal bytes of the payload
		if strings.Contains(o, "[123 34") {
			t.Errorf("leaks bytes: %s", o)
		}
	}
}

func TestMakeURNLowercasesTheElementAndKeepsTheId(t *testing.T) {
	got, err := MakeURN("callid", "AbCdEfGhIj", "SBC.Example.NET")
	if err != nil || got != "urn:emergency:uid:callid:AbCdEfGhIj:sbc.example.net" {
		t.Fatalf("%q %v", got, err)
	}
	if !validURN(got, "callid") {
		t.Fatal("the builders do not accept what MakeURN makes")
	}
	for _, bad := range [][3]string{{"callid", "short", "a.example.net"}, {"nope", "abcdefghij", "a.example.net"}, {"callid", "abcdefghij", "10.0.0.1"}, {"callid", "abcdefghij", "x y.example.net"}} {
		if _, err := MakeURN(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}
