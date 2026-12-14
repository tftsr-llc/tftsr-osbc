// SPDX-License-Identifier: AGPL-3.0-only

package lostlog

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
	"github.com/tftsr-llc/tftsr-osbc/internal/lost"
)

const (
	callURN = "urn:emergency:uid:callid:abcdef0123456789:sbc1.example.com"
	incURN  = "urn:emergency:uid:incidentid:0123456789abcdef:sbc1.example.com"
)

var sent = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

func exchange() lost.Exchange {
	return lost.Exchange{CallID: callURN, IncidentTrackingID: incURN, SIPCallID: "a b@192.0.2.1", Server: netip.MustParseAddrPort("192.0.2.9:443").String(),
		Request: []byte("<findService/>"), Response: []byte("<findServiceResponse/>"), Failure: lost.ReasonRouted, Sent: sent, Received: sent.Add(time.Second)}
}

// events runs one exchange and returns what was handed on, decoded as the service decodes it.
func events(t *testing.T, x lost.Exchange) (out []map[string]any) {
	t.Helper()
	Observer("sbc1.example.com", "county.example.org", func(b []byte) {
		if len(b) > 65507 {
			t.Errorf("a datagram of %d bytes cannot be sent", len(b))
		}
		if _, err := i3log.EventFromPayload(b); err != nil {
			t.Errorf("not an event: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	})(x)
	return out
}

func TestAQueryAndItsAnswerAreTwoEvents(t *testing.T) {
	got := events(t, exchange())
	if len(got) != 2 {
		t.Fatalf("%d events", len(got))
	}
	q, a := got[0], got[1]
	for member, want := range map[string]any{"logEventType": "LostQueryLogEvent", "direction": "outgoing", "callId": callURN, "incidentId": incURN,
		"callIdSIP": "a?b@192.0.2.1", "ipAddressPort": "192.0.2.9:443", "queryAdapter": "<findService/>", "elementId": "sbc1.example.com"} {
		if member == "logEventType" {
			want = string(i3log.LostQuery)
		}
		if q[member] != want {
			t.Errorf("query: %s is %v, want %v", member, q[member], want)
		}
	}
	if a["logEventType"] != string(i3log.LostResponse) || a["direction"] != "incoming" || a["responseAdapter"] != "<findServiceResponse/>" {
		t.Errorf("answer: %v", a)
	}
	if id, _ := q["queryId"].(string); !strings.HasPrefix(id, "urn:emergency:uid:queryid:") || !strings.HasSuffix(id, ":sbc1.example.com") || a["responseId"] != id {
		t.Errorf("ids: %v %v", q["queryId"], a["responseId"])
	}
	if q["timestamp"] == a["timestamp"] {
		t.Error("the two have the same time")
	}
	if again := events(t, exchange()); again[0]["queryId"] == q["queryId"] {
		t.Error("two queries with one id")
	}
}

// No answer, or one too large or not text: the response says why in its status.
func TestAnAnswerThatCannotBeCarriedIsAStatus(t *testing.T) {
	for name, c := range map[string]struct {
		response []byte
		failure  lost.Reason
		status   string
	}{
		"none":     {nil, lost.ReasonTimeout, lost.ReasonTimeout.String()},
		"binary":   {[]byte{0, 1, 2}, lost.ReasonBadResponse, lost.ReasonBadResponse.String()},
		"too long": {[]byte(strings.Repeat("a", 70000)), lost.ReasonRouted, "too-large"},
	} {
		x := exchange()
		x.Response, x.Failure = c.response, c.failure
		got := events(t, x)
		if len(got) != 2 || got[1]["responseStatus"] != c.status || got[1]["responseAdapter"] != nil {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A call without its identifiers (not one the record is kept of) has no events.
func TestACallWithoutIdentifiersHasNoEvents(t *testing.T) {
	x := exchange()
	x.CallID = ""
	if got := events(t, x); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

// Nothing about a server's address or an element's long name may cost the record its events.
func TestAnyServerAndAnyElementNameHaveEvents(t *testing.T) {
	for _, server := range []string{"[2001:db8::5]", "2001:db8::5", "ecrf.example.com.", "ecrf.example.com.:443", "[2001:db8::5]:443"} {
		x := exchange()
		x.Server = server
		if got := events(t, x); len(got) != 2 {
			t.Errorf("%q: %d events", server, len(got))
		}
	}
	long := strings.Repeat("abcdefgh.", 26) + "example.com" // 245 characters
	var n int
	x := exchange()
	Observer(long, "county.example.org", func([]byte) { n++ })(x)
	if n != 2 {
		t.Errorf("an element of %d characters: %d events", len(long), n)
	}
}

// A document is mostly angle brackets: they are not written as six bytes each, which would push an ordinary answer past a datagram.
func TestALargeDocumentIsCarried(t *testing.T) {
	x := exchange()
	x.Response = []byte(strings.Repeat("<a/>", 10000))
	got := events(t, x)
	if len(got) != 2 || got[1]["responseAdapter"] != string(x.Response) {
		t.Errorf("%d events, status %v", len(got), got[len(got)-1]["responseStatus"])
	}
}
