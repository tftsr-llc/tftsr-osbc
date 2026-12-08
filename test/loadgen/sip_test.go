// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func crlf(s string) []byte { return []byte(strings.ReplaceAll(s, "\n", "\r\n")) }

func TestParseResponse(t *testing.T) {
	m, err := parseMessage(crlf(`SIP/2.0 200 OK
v: SIP/2.0/UDP 10.0.0.1:5070;branch=z9hG4bKa
Record-Route: <sip:10.0.0.2;lr;a=1>, <sip:10.0.0.3;lr>
Record-Route: <sip:10.0.0.4;lr>
f: "A, <b>" <sip:caller@10.0.0.1>;tag=ff
t: <sip:1555@10.0.0.2>;tag=tt
i: abc@x
CSeq: 1 INVITE
m: <sip:trunk@10.0.0.9:5080;transport=udp>;expires=3
l: 3

abcdef`))
	if err != nil {
		t.Fatal(err)
	}
	if m.status != 200 || m.method != "" {
		t.Fatalf("status %d method %q", m.status, m.method)
	}
	if got := m.get("Call-ID"); got != "abc@x" {
		t.Errorf("call-id %q", got)
	}
	if n, meth := m.cseq(); n != 1 || meth != "INVITE" {
		t.Errorf("cseq %d %s", n, meth)
	}
	if got := tagOf(m.get("From")); got != "ff" {
		t.Errorf("from tag %q", got)
	}
	if got := tagOf(m.get("To")); got != "tt" {
		t.Errorf("to tag %q", got)
	}
	if got := uriOf(m.get("Contact")); got != "sip:trunk@10.0.0.9:5080;transport=udp" {
		t.Errorf("contact %q", got)
	}
	want := []string{"<sip:10.0.0.2;lr;a=1>", "<sip:10.0.0.3;lr>", "<sip:10.0.0.4;lr>"}
	if got := m.list("Record-Route"); !reflect.DeepEqual(got, want) {
		t.Errorf("record-route %q", got)
	}
	if got := branchOf(m.get("Via")); got != "z9hG4bKa" {
		t.Errorf("branch %q", got)
	}
	if string(m.body) != "abc" {
		t.Errorf("body %q must be cut at Content-Length", m.body)
	}
}

func TestParseRequest(t *testing.T) {
	m, err := parseMessage(crlf("BYE sip:caller@10.0.0.1:5070 SIP/2.0\nVia: SIP/2.0/UDP h;branch=z9hG4bKb\nFrom: <sip:a@h>;tag=1\nTo: <sip:b@h>;tag=2\nCall-ID: z\nCSeq: 2 BYE\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m.method != "BYE" || m.ruri != "sip:caller@10.0.0.1:5070" || m.status != 0 {
		t.Fatalf("%+v", m)
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, in := range []string{"", "\r\n\r\n", "hello", "SIP/2.0 abc OK\n\n", "SIP/2.0 99 x\n\n", "INVITE\n\n", "INVITE sip:a SIP/2.0\nCall-ID: x\n\n", "SIP/2.0 200 OK\nCSeq: 1 INVITE\n\n", "\x00\x01\x02"} {
		if m, err := parseMessage(crlf(in)); err == nil {
			t.Errorf("%q parsed as %+v", in, m)
		}
	}
}

func TestSDP(t *testing.T) {
	ap := netip.MustParseAddrPort("192.0.2.5:30000")
	got, ok := mediaAddress(buildSDP(ap))
	if !ok || got != ap {
		t.Fatalf("round trip: %v %v", got, ok)
	}
	got, ok = mediaAddress(crlf("v=0\nc=IN IP4 192.0.2.1\nm=video 2 RTP/AVP 96\nc=IN IP4 192.0.2.2\nm=audio 4000 RTP/AVP 0\nc=IN IP4 192.0.2.3\n"))
	if !ok || got.String() != "192.0.2.3:4000" {
		t.Errorf("media-level c= must win: %v %v", got, ok)
	}
	for _, bad := range []string{"", "v=0\nm=audio 4000 RTP/AVP 0\n", "c=IN IP4 192.0.2.1\nm=audio 0 RTP/AVP 0\n", "c=IN IP4 0.0.0.0\nm=audio 4000 RTP/AVP 0\n", "c=IN IP4 224.0.0.1\nm=audio 4000 RTP/AVP 0\n", "c=IN IP4 255.255.255.255\nm=audio 4000 RTP/AVP 0\n", "c=IN IP4 host\nm=audio 70000 RTP/AVP 0\n"} {
		if a, ok := mediaAddress(crlf(bad)); ok {
			t.Errorf("%q gave %v", bad, a)
		}
	}
}
