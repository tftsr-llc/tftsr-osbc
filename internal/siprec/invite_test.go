// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"bufio"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strconv"
	"strings"
	"testing"
)

func params() Invite {
	return Invite{
		RequestURI: "sip:rec@recorder.example:5060",
		From:       "sip:src@sbc.example",
		FromTag:    "ft1",
		To:         "sip:rec@recorder.example",
		CallID:     "rec-1@sbc.example",
		CSeq:       1,
		Branch:     "z9hG4bKabc",
		Via:        "10.0.0.1:5060",
		Transport:  "UDP",
		Contact:    "sip:src@10.0.0.1:5060",
		SDP:        "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=sendonly\r\na=label:1\r\nm=audio 20002 RTP/AVP 0\r\na=sendonly\r\na=label:2\r\n",
		Metadata:   []byte("<recording xmlns=\"urn:ietf:params:xml:ns:recording:1\"/>"),
	}
}

func readMsg(t *testing.T, b []byte) (string, textproto.MIMEHeader, []byte) {
	t.Helper()
	r := bufio.NewReader(strings.NewReader(string(b)))
	tp := textproto.NewReader(r)
	line, err := tp.ReadLine()
	if err != nil {
		t.Fatal(err)
	}
	h, err := tp.ReadMIMEHeader()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(r)
	return line, h, body
}

func TestTheInviteIsASIPRECInvite(t *testing.T) {
	b, err := BuildInvite(params())
	if err != nil {
		t.Fatal(err)
	}
	line, h, body := readMsg(t, b)
	if line != "INVITE sip:rec@recorder.example:5060 SIP/2.0" {
		t.Fatalf("request line %q", line)
	}
	if h.Get("Require") != "siprec" {
		t.Fatalf("Require: %q", h.Get("Require"))
	}
	if !strings.Contains(h.Get("Contact"), "+sip.src") {
		t.Fatalf("Contact lacks the +sip.src feature tag: %q", h.Get("Contact"))
	}
	if !strings.Contains(h.Get("Via"), "SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKabc") {
		t.Fatalf("Via %q", h.Get("Via"))
	}
	if h.Get("Max-Forwards") == "" || h.Get("CSeq") != "1 INVITE" {
		t.Fatalf("headers: %v", h)
	}
	mt, mp, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || mt != "multipart/mixed" {
		t.Fatalf("Content-Type %q %v", h.Get("Content-Type"), err)
	}
	if h.Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Fatalf("Content-Length %q for %d body bytes", h.Get("Content-Length"), len(body))
	}
	mr := multipart.NewReader(strings.NewReader(string(body)), mp["boundary"])
	var types []string
	for {
		p, err := mr.NextPart()
		if err != nil {
			break
		}
		types = append(types, p.Header.Get("Content-Type"))
		if p.Header.Get("Content-Type") == "application/rs-metadata+xml" && p.Header.Get("Content-Disposition") != "recording-session" {
			t.Fatalf("metadata part disposition %q", p.Header.Get("Content-Disposition"))
		}
	}
	if len(types) != 2 || types[0] != "application/sdp" || types[1] != "application/rs-metadata+xml" {
		t.Fatalf("parts: %v", types)
	}
}

func TestTheInviteRefusesWhatCouldInjectAHeader(t *testing.T) {
	for _, mut := range []func(*Invite){
		func(i *Invite) { i.CallID = "a\r\nVia: x" },
		func(i *Invite) { i.To = "sip:a@b>\r\nX: y" },
		func(i *Invite) { i.RequestURI = "sip:a@b SIP/2.0\r\n" },
		func(i *Invite) { i.FromTag = "a b" },
		func(i *Invite) { i.Transport = "UDP\r\n" },
	} {
		i := params()
		mut(&i)
		if _, err := BuildInvite(i); err == nil {
			t.Errorf("accepted %+v", i)
		}
	}
}

func TestAMetadataPartCannotCarryTheBoundary(t *testing.T) {
	i := params()
	i.Metadata = []byte("x\r\n--" + boundaryFor(i) + "\r\ny")
	b, err := BuildInvite(i)
	if err != nil {
		return // refusing is fine
	}
	_, h, body := readMsg(t, b)
	_, mp, _ := mime.ParseMediaType(h.Get("Content-Type"))
	mr := multipart.NewReader(strings.NewReader(string(body)), mp["boundary"])
	n := 0
	for {
		if _, err := mr.NextPart(); err != nil {
			break
		}
		n++
	}
	if n != 2 {
		t.Fatalf("the body split into %d parts", n)
	}
}

func TestByeAndAckForTheRecordingSession(t *testing.T) {
	d := Dialog{RequestURI: "sip:rec@recorder.example:5060", From: "sip:src@sbc.example", FromTag: "ft1", To: "sip:rec@recorder.example", ToTag: "tt9",
		CallID: "rec-1@sbc.example", Via: "10.0.0.1:5060", Transport: "UDP", Branch: "z9hG4bKdef"}
	bye, err := d.Bye(2)
	if err != nil {
		t.Fatal(err)
	}
	line, h, _ := readMsg(t, bye)
	if line != "BYE sip:rec@recorder.example:5060 SIP/2.0" || h.Get("CSeq") != "2 BYE" {
		t.Fatalf("bye: %q %v", line, h)
	}
	if !strings.Contains(h.Get("To"), "tag=tt9") || !strings.Contains(h.Get("From"), "tag=ft1") {
		t.Fatalf("tags: %v", h)
	}
	ack, _ := d.Ack(1)
	line, h, _ = readMsg(t, ack)
	if line != "ACK sip:rec@recorder.example:5060 SIP/2.0" || h.Get("CSeq") != "1 ACK" {
		t.Fatalf("ack: %q %v", line, h)
	}
}
