// SPDX-License-Identifier: AGPL-3.0-only

package capture

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

const (
	callURN = "urn:emergency:uid:callid:abcdef0123456789:sbc1.example.com"
	incURN  = "urn:emergency:uid:incidentid:0123456789abcdef:sbc1.example.com"
	invite  = "INVITE urn:service:sos SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1\r\nCall-ID: AbC@192.0.2.1\r\nContent-Length: 4\r\n\r\nv=0\n"
)

type chunk struct {
	typ  uint16
	data []byte
}

func u16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func hep(chunks ...chunk) []byte {
	b := []byte("HEP3\x00\x00")
	for _, c := range chunks {
		b = append(b, u16(0)...)
		b = append(b, u16(c.typ)...)
		b = append(b, u16(uint16(6+len(c.data)))...) //nolint:gosec // test data is small
		b = append(b, c.data...)
	}
	binary.BigEndian.PutUint16(b[4:6], uint16(len(b))) //nolint:gosec // test data is small
	return b
}

// good are the chunks of a copy as Kamailio's siptrace sends it; with replaces the chunk of a type (nil data removes it) or adds one of a type it lacks.
func good(with ...chunk) []byte {
	cs := []chunk{
		{1, []byte{2}}, {2, []byte{17}},
		{3, net.ParseIP("192.0.2.1").To4()}, {4, net.ParseIP("198.51.100.2").To4()},
		{7, u16(5060)}, {8, u16(5070)},
		{9, u32(1765708800)}, {10, u32(123000)},
		{11, []byte{1}},
		{17, []byte("i3|in|" + callURN + "|" + incURN)},
		{15, []byte(invite)},
	}
	for _, w := range with {
		i := slices.IndexFunc(cs, func(c chunk) bool { return c.typ == w.typ })
		if i < 0 {
			cs = append(cs, w)
		} else {
			cs[i] = w
		}
	}
	kept := cs[:0]
	for _, c := range cs {
		if c.data != nil {
			kept = append(kept, c)
		}
	}
	return hep(kept...)
}

func TestDecodeAnIncomingMessage(t *testing.T) {
	m, err := Decode(good())
	if err != nil {
		t.Fatal(err)
	}
	want := Message{CallID: callURN, IncidentID: incURN, Direction: i3log.Incoming, Peer: "192.0.2.1:5060",
		Time: time.Unix(1765708800, 123000000), SIPCallID: "AbC@192.0.2.1", SIP: invite}
	if !m.Time.Equal(want.Time) {
		t.Errorf("time %v, want %v", m.Time, want.Time)
	}
	m.Time, want.Time = time.Time{}, time.Time{}
	if m != want {
		t.Errorf("got %+v\nwant %+v", m, want)
	}
}

// The other element is where an outgoing message goes, not where it comes from.
func TestDecodeAnOutgoingMessageNamesTheDestination(t *testing.T) {
	m, err := Decode(good(chunk{17, []byte("i3|out|" + callURN + "|" + incURN)}))
	if err != nil {
		t.Fatal(err)
	}
	if m.Direction != i3log.Outgoing || m.Peer != "198.51.100.2:5070" {
		t.Errorf("direction %q peer %q", m.Direction, m.Peer)
	}
}

func TestDecodeAnIPv6Peer(t *testing.T) {
	// HEP 3 carries IPv6 addresses in chunks of their own (5 and 6)
	m, err := Decode(good(chunk{1, []byte{10}}, chunk{typ: 3}, chunk{typ: 4}, chunk{5, net.ParseIP("2001:db8::1")}, chunk{6, net.ParseIP("2001:db8::2")}))
	if err != nil || m.Peer != "[2001:db8::1]:5060" {
		t.Errorf("peer %q err %v", m.Peer, err)
	}
}

func TestTheSIPCallIDIsReadFromTheHeadersOnly(t *testing.T) {
	for name, c := range map[string]struct{ sip, want string }{
		"compact":    {"BYE sip:a SIP/2.0\r\ni: x1@h\r\n\r\n", "x1@h"},
		"lower case": {"BYE sip:a SIP/2.0\r\ncall-id :  x2@h \r\n\r\n", "x2@h"},
		"body":       {"BYE sip:a SIP/2.0\r\nFrom: a\r\n\r\nCall-ID: forged@h\r\n", ""},
		"none":       {"BYE sip:a SIP/2.0\r\n\r\n", ""},
	} {
		m, err := Decode(good(chunk{15, []byte(c.sip)}))
		if c.want == "" {
			if !errors.Is(err, ErrMalformed) {
				t.Errorf("%s: err %v, want ErrMalformed", name, err)
			}
		} else if err != nil || m.SIPCallID != c.want {
			t.Errorf("%s: Call-ID %q err %v", name, m.SIPCallID, err)
		}
	}
}

func TestPacketsNotMarkedForI3AreNotOurs(t *testing.T) {
	for name, p := range map[string][]byte{
		"no correlation":    good(chunk{typ: 17}),
		"a Call-ID instead": good(chunk{17, []byte("AbC@192.0.2.1")}),
	} {
		if _, err := Decode(p); !errors.Is(err, ErrNotOurs) {
			t.Errorf("%s: err %v, want ErrNotOurs", name, err)
		}
	}
}

func TestMalformedPacketsAreRefused(t *testing.T) {
	whole := good()
	short := append([]byte(nil), whole...)
	binary.BigEndian.PutUint16(short[4:6], uint16(len(short)+1)) //nolint:gosec // test data is small
	badChunk := append([]byte(nil), whole...)
	binary.BigEndian.PutUint16(badChunk[10:12], 2) // a chunk shorter than its own header
	for name, p := range map[string][]byte{
		"empty": nil, "not HEP": []byte("INVITE sip:a SIP/2.0"), "total too long": short, "cut": whole[:len(whole)-3], "bad chunk": badChunk,
		"trailing bytes": append(append([]byte(nil), whole...), 0),
		"no payload":     good(chunk{typ: 15}), "no time": good(chunk{typ: 9}), "no source": good(chunk{typ: 3}), "no source port": good(chunk{typ: 7}),
		"not SIP":   good(chunk{11, []byte{5}}),
		"direction": good(chunk{17, []byte("i3|sideways|" + callURN + "|" + incURN)}),
		"one urn":   good(chunk{17, []byte("i3|in|" + callURN)}),
		"swapped":   good(chunk{17, []byte("i3|in|" + incURN + "|" + callURN)}),
		"bad urn":   good(chunk{17, []byte("i3|in|urn:emergency:uid:callid:short:x.example.com|" + incURN)}),
	} {
		if _, err := Decode(p); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err %v, want ErrMalformed", name, err)
		}
	}
}

// An event must be text. A message with other bytes (a binary body) is still logged, with those bytes replaced, never dropped.
func TestBytesThatAreNotTextAreReplaced(t *testing.T) {
	m, err := Decode(good(chunk{15, []byte("INFO sip:a SIP/2.0\r\ni: x@h\r\n\r\n\x00\xff")}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(m.SIP, "\r\n\r\n��") {
		t.Errorf("SIP %q", m.SIP)
	}
	if _, err := m.Event("sbc1.example.com", "county.example.org"); err != nil {
		t.Errorf("event: %v", err)
	}
}

func TestTheEventOfAMessage(t *testing.T) {
	m, err := Decode(good())
	if err != nil {
		t.Fatal(err)
	}
	e, err := m.Event("sbc1.example.com", "county.example.org")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := e.Payload()
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"logEventType": "CallSignalingMessageLogEvent", "elementId": "sbc1.example.com", "agencyId": "county.example.org",
		"callId": callURN, "incidentId": incURN, "callIdSIP": "AbC@192.0.2.1", "ipAddressPort": "192.0.2.1:5060", "direction": "incoming", "text": invite} {
		if k == "logEventType" {
			want = string(i3log.CallSignalingMessage)
		}
		if got[k] != want {
			t.Errorf("%s = %v, want %q", k, got[k], want)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(good())
	f.Add([]byte("HEP3\x00\x06"))
	f.Fuzz(func(t *testing.T, p []byte) {
		m, err := Decode(p)
		if err == nil && (m.SIPCallID == "" || m.SIP == "" || m.Peer == "") {
			t.Errorf("accepted with a missing field: %+v", m)
		}
	})
}
