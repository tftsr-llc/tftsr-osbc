// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// recorder is a recording server over UDP: it answers the INVITE as told and logs what it receives.
type recorder struct {
	mu     sync.Mutex
	got    []string
	status string // "200", or a failure line like "486 Busy Here", or "silent"
	addr   string
	pc     net.PacketConn
	answer string // the SDP of its 200, when not the usual one
}

func newRecorder(t *testing.T, status string) *recorder {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	r := &recorder{status: status, addr: pc.LocalAddr().String(), pc: pc}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			msg := string(buf[:n])
			r.mu.Lock()
			r.got = append(r.got, msg)
			st, sdp := r.status, r.answer
			r.mu.Unlock()
			method, _, _ := strings.Cut(msg, " ")
			if method == "ACK" || st == "silent" {
				continue
			}
			hdr := func(name string) string {
				for _, l := range strings.Split(msg, "\r\n") {
					if strings.HasPrefix(strings.ToLower(l), strings.ToLower(name)+":") {
						return l
					}
				}
				return ""
			}
			line, body := "200 OK", ""
			if method == "INVITE" {
				if st != "200" {
					line = st
				} else {
					body = "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\na=recvonly\r\n"
					if sdp != "" {
						body = sdp
					}
				}
			}
			to := hdr("To")
			if st == "200" || method == "BYE" {
				if !strings.Contains(to, "tag=") {
					to += ";tag=rectag"
				}
			}
			resp := "SIP/2.0 " + line + "\r\n" + hdr("Via") + "\r\n" + hdr("From") + "\r\n" + to + "\r\n" + hdr("Call-ID") + "\r\n" + hdr("CSeq") + "\r\n"
			if body != "" {
				resp += "Contact: <sip:rec@" + r.addr + ">\r\nContent-Type: application/sdp\r\n"
			}
			resp += "Content-Length: " + itoaN(len(body)) + "\r\n\r\n" + body
			_, _ = pc.WriteTo([]byte(resp), from)
		}
	}()
	return r
}

// answers sets the SDP of the recorder's 200.
func (r *recorder) answers(sdp string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answer = sdp
}

func itoaN(n int) string { return strconv.Itoa(n) }

func (r *recorder) methods() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var m []string
	for _, g := range r.got {
		x, _, _ := strings.Cut(g, " ")
		m = append(m, x)
	}
	return m
}

// subscriber is the relay with the fake ng.
func fakeMedia(t *testing.T) (*Subscriber, *ng) {
	n := newNG(t, map[string]string{
		"subscribe request": "d6:result2:ok3:sdp" + "41:v=0\r\nm=audio 20000 RTP/AVP 0\r\na=label:1\r\n" + "6:to-tag3:sube",
		"subscribe answer":  "d6:result2:oke",
		"unsubscribe":       "d6:result2:oke",
	})
	return &Subscriber{Client: &relay.Client{Addr: n.addr}}, n
}

func TestTheDialerOpensARecordingAndEndsIt(t *testing.T) {
	rec := newRecorder(t, "200")
	m, n := fakeMedia(t)
	d := &UDPDialer{Media: m, Local: "127.0.0.1:0", FromURI: "sip:src@sbc.example", Timeout: 2 * time.Second, URI: func(server string) string { return "sip:rec@" + server }}
	r, err := d.Start(context.Background(), rec.addr, withTags(sample()))
	if err != nil {
		t.Fatal(err)
	}
	if r.Server() != rec.addr {
		t.Fatalf("server %q", r.Server())
	}
	if err := r.End(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	got := rec.methods()
	if len(got) < 3 || got[0] != "INVITE" || got[1] != "ACK" || got[2] != "BYE" {
		t.Fatalf("the server saw %v", got)
	}
	// The relay was told to answer and then to stop.
	joined := strings.Join(n.requests(), "|")
	if !strings.Contains(joined, "subscribe answer") && !strings.Contains(joined, "16:subscribe answer") {
		t.Fatalf("relay never given the answer: %v", n.requests())
	}
	if !strings.Contains(joined, "unsubscribe") {
		t.Fatalf("relay never told to stop: %v", n.requests())
	}
}

func TestARefusingServerIsAnErrorAndTheCopyIsStopped(t *testing.T) {
	rec := newRecorder(t, "486 Busy Here")
	m, n := fakeMedia(t)
	d := &UDPDialer{Media: m, Local: "127.0.0.1:0", FromURI: "sip:src@sbc.example", Timeout: 2 * time.Second, URI: func(server string) string { return "sip:rec@" + server }}
	if _, err := d.Start(context.Background(), rec.addr, withTags(sample())); err == nil {
		t.Fatal("a 486 was taken as a recording")
	}
	if !strings.Contains(strings.Join(n.requests(), "|"), "unsubscribe") {
		t.Fatalf("the relay still copies the media: %v", n.requests())
	}
}

func TestASilentServerTimesOut(t *testing.T) {
	rec := newRecorder(t, "silent")
	m, _ := fakeMedia(t)
	d := &UDPDialer{Media: m, Local: "127.0.0.1:0", FromURI: "sip:src@sbc.example", Timeout: 600 * time.Millisecond, URI: func(server string) string { return "sip:rec@" + server }}
	start := time.Now()
	if _, err := d.Start(context.Background(), rec.addr, withTags(sample())); err == nil {
		t.Fatal("silence was taken as a recording")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

// withTags adds the dialog tags the media subscription needs to the sample session.
func withTags(s Session) Session {
	s.FromTag, s.ToTag = "ft", "tt"
	return s
}
