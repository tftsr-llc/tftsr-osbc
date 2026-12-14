// SPDX-License-Identifier: AGPL-3.0-only

package capture

import (
	"encoding/json"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

// The signalling service marks the start of its handling of a call and the end of it: those are CallStart and CallEnd events (NENA-STA-010, 4.12.3), of the
// incoming call, naming the caller's side.
func TestDecodeTheStartAndTheEndOfACall(t *testing.T) {
	for kind, want := range map[string]i3log.Type{"start": i3log.CallStart, "end": i3log.CallEnd, "in": i3log.CallSignalingMessage} {
		m, err := Decode(good(chunk{17, []byte(mark(kind, callURN, incURN, "AbC@192.0.2.1"))}))
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if m.Direction != i3log.Incoming || m.Peer != "192.0.2.1:5060" {
			t.Errorf("%s: direction %q peer %q", kind, m.Direction, m.Peer)
		}
		e, err := m.Event("sbc1.example.com", "county.example.org")
		if err != nil || e.Type() != want {
			t.Fatalf("%s: event %v, err %v, want %s", kind, e, err, want)
		}
		b, err := e.Payload()
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		for member, value := range map[string]string{"callId": callURN, "incidentId": incURN, "callIdSIP": "AbC@192.0.2.1", "direction": "incoming"} {
			if got[member] != value {
				t.Errorf("%s: %s is %v, want %q", kind, member, got[member], value)
			}
		}
		if _, text := got["text"]; text != (kind == "in") {
			t.Errorf("%s: carries the message: %v", kind, text)
		}
	}
}

// Each time a call is sent to a trunk the signalling service marks where to and why: a Route event. The mark's payload is the URI the call was sent to and
// its peer is the address it went to.
func TestDecodeTheRouteOfACall(t *testing.T) {
	const uri = "sip:911@198.51.100.7:5060;transport=tls"
	m, err := Decode(good(chunk{17, []byte(mark("route:lost", callURN, incURN, "AbC|1@192.0.2.1"))}, chunk{15, []byte(uri)}))
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != "route" || m.Direction != i3log.Outgoing || m.Peer != "198.51.100.2:5070" || m.SIPCallID != "AbC|1@192.0.2.1" {
		t.Errorf("%q %q %q %q", m.Kind, m.Direction, m.Peer, m.SIPCallID)
	}
	e, err := m.Event("sbc1.example.com", "county.example.org")
	if err != nil || e.Type() != i3log.Route {
		t.Fatalf("event %v, err %v", e, err)
	}
	b, err := e.Payload()
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got["recipientUri"] != uri || got["cause"] != "lost" || got["callId"] != callURN {
		t.Errorf("%v", got)
	}
	if _, ok := got["text"]; ok {
		t.Error("a route carries no message")
	}
}

func TestDecodeEveryRouteCause(t *testing.T) {
	for _, cause := range []string{"lost", "default", "failover", "overflow", "route"} {
		m, err := Decode(good(chunk{17, []byte(mark("route:"+cause, callURN, incURN, "a@b"))}, chunk{15, []byte("sip:x@y")}))
		if err != nil || m.Cause != cause {
			t.Errorf("%s: %q %v", cause, m.Cause, err)
		}
	}
}

// A cause is a short code of the script's; anything else is not a mark of ours.
func TestDecodeRefusesAnUnknownRouteCause(t *testing.T) {
	for _, kind := range []string{"route", "route:", "route:some street 1", "route:" + string(make([]byte, 80))} {
		if _, err := Decode(good(chunk{17, []byte(mark(kind, callURN, incURN, "a@b"))}, chunk{15, []byte("sip:x@y")})); err == nil {
			t.Errorf("%q was accepted", kind)
		}
	}
}
