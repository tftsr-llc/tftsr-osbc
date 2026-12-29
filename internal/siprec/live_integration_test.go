// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package siprec

import (
	"context"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The recording client against the media relay of the image (subscribe request, subscribe answer, unsubscribe) and a recording server that is a UDP socket
// of the test: a copy of each direction of a call's media must arrive at it, and none after the recording is ended.

func udp(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	// The audio of a test is read after it was sent. The kernel's default buffer holds 167 packets on an x86-64 Rocky 9 host, fewer than a test sends.
	if err := c.SetReadBuffer(1 << 20); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func port(c *net.UDPConn) int { return c.LocalAddr().(*net.UDPAddr).Port }

var mline = regexp.MustCompile(`(?m)^m=audio (\d+) `)

func relayPorts(t *testing.T, sdp string) []int {
	t.Helper()
	var out []int
	for _, m := range mline.FindAllStringSubmatch(sdp, -1) {
		p, _ := strconv.Atoi(m[1])
		out = append(out, p)
	}
	return out
}

func sdpFor(p int) string {
	return "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio " + strconv.Itoa(p) + " RTP/AVP 0\r\na=sendrecv\r\n"
}

func rtp(seq int, payload byte) []byte {
	p := make([]byte, 12+160)
	p[0], p[1] = 0x80, 0
	p[2], p[3] = byte(seq>>8&0xff), byte(seq&0xff)
	p[7] = byte(seq * 160 & 0xff)
	p[11] = 0x42
	for i := 12; i < len(p); i++ {
		p[i] = payload
	}
	return p
}

// recorderServer answers a recording INVITE with the two media sockets of the test, and remembers the INVITE it was given. A datagram "REINVITE <SDP>" makes it
// send a re-INVITE with that SDP to who sent it the last INVITE; the answer comes in the list of the INVITEs.
func recorderServer(t *testing.T, media1, media2 *net.UDPConn) (addr string, invites func() []string) {
	t.Helper()
	return recorderTaking(t, media1, media2, "")
}

// recorderTaking is recorderServer with the formats the server takes ("0 8"). Empty: the first that is offered.
func recorderTaking(t *testing.T, media1, media2 *net.UDPConn, formats string) (addr string, invites func() []string) {
	t.Helper()
	return recorderAnswering(t, media1, media2, formats, nil)
}

// recorderAnswering is recorderTaking with a change of the SDP it answers with (nil: none).
func recorderAnswering(t *testing.T, media1, media2 *net.UDPConn, formats string, change func(sdp string) string) (addr string, invites func() []string) {
	t.Helper()
	pc := udp(t)
	var (
		mu  sync.Mutex
		got []string
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65536)
		var client *net.UDPAddr
		session := ""
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			msg := string(buf[:n])
			method, rest, _ := strings.Cut(msg, " ")
			switch method {
			case "ACK":
				continue
			case "REINVITE":
				_, _ = pc.WriteToUDP([]byte("INVITE sip:siprec@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP "+pc.LocalAddr().String()+";branch=z9hG4bKre\r\nFrom: <sip:rec@127.0.0.1>;tag=rec1\r\nTo: <sip:siprec@127.0.0.1>;tag=x\r\n"+
					session+"\r\nCSeq: 77 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: "+strconv.Itoa(len(rest))+"\r\n\r\n"+rest), client)
				continue
			case "SIP/2.0":
				mu.Lock()
				got = append(got, msg)
				mu.Unlock()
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
			to, body := hdr("To"), ""
			if method == "BYE" {
				mu.Lock()
				got = append(got, msg)
				mu.Unlock()
			}
			if method == "INVITE" {
				mu.Lock()
				got = append(got, msg)
				mu.Unlock()
				client, session = from, hdr("Call-ID")
				format := "0" // the first the offer has
				if _, m, ok := strings.Cut(msg, "\r\nm=audio "); formats != "" {
					format = formats
				} else if ok {
					format = strings.Fields(m)[2]
				}
				body = "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n" +
					"m=audio " + strconv.Itoa(port(media1)) + " RTP/AVP " + format + "\r\na=recvonly\r\na=label:1\r\n" +
					"m=audio " + strconv.Itoa(port(media2)) + " RTP/AVP " + format + "\r\na=recvonly\r\na=label:2\r\n"
				if change != nil {
					body = change(body)
				}
			}
			if !strings.Contains(to, "tag=") {
				to += ";tag=rec1"
			}
			resp := "SIP/2.0 200 OK\r\n" + hdr("Via") + "\r\n" + hdr("From") + "\r\n" + to + "\r\n" + hdr("Call-ID") + "\r\n" + hdr("CSeq") + "\r\n"
			if body != "" {
				resp += "Contact: <sip:rec@" + pc.LocalAddr().String() + ">\r\nContent-Type: application/sdp\r\n"
			}
			resp += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
			_, _ = pc.WriteToUDP([]byte(resp), from)
		}
	}()
	return pc.LocalAddr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func expect(t *testing.T, c *net.UDPConn, want byte, within time.Duration) bool {
	t.Helper()
	buf := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(within))
	for {
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			return false
		}
		if n > 12 && buf[12] == want {
			return true
		}
	}
}

func TestACopyOfEachDirectionOfACallReachesTheRecordingServerAndStopsWhenItEnds(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, _, _ := node(t, 0)
	ctx := context.Background()
	caller, callee := udp(t), udp(t)
	rec1, rec2 := udp(t), udp(t)

	off, err := ng.Do(ctx, map[string]any{"command": "offer", "call-id": "live-1", "from-tag": "ft", "sdp": sdpFor(port(caller))})
	if err != nil {
		t.Fatal(err)
	}
	toCallee := relayPorts(t, str(off, "sdp"))
	ans, err := ng.Do(ctx, map[string]any{"command": "answer", "call-id": "live-1", "from-tag": "ft", "to-tag": "tt", "sdp": sdpFor(port(callee))})
	if err != nil {
		t.Fatal(err)
	}
	toCaller := relayPorts(t, str(ans, "sdp"))
	if len(toCallee) != 1 || len(toCaller) != 1 {
		t.Fatalf("the relay's ports: %v %v", toCallee, toCaller)
	}

	recAddr, invites := recorderServer(t, rec1, rec2)
	d := &UDPDialer{Media: &Subscriber{Client: ng}, Local: "127.0.0.1:0", FromURI: "sip:siprec@127.0.0.1", Timeout: 5 * time.Second, URI: func(s string) string { return "sip:" + s }}
	svc := &Service{Group: Group{Servers: []string{recAddr}, Mode: ModeActiveStandby, Dialer: d}}
	st, err := svc.Start(ctx, Request{CallID: "live-1", FromTag: "ft", ToTag: "tt", Caller: "sip:+15551230001@carrier.example", Callee: "sip:911@psap.example",
		NENACall: "urn:emergency:uid:callid:abc:psap.example", Incident: "urn:emergency:uid:incidentid:xyz:psap.example", Emergency: true})
	if err != nil || !st.Recording {
		t.Fatalf("%+v %v", st, err)
	}

	// what the recording server was sent
	inv := invites()
	if len(inv) != 1 {
		t.Fatalf("invites: %d", len(inv))
	}
	for _, want := range []string{"Require: siprec", "+sip.src", "application/rs-metadata+xml", "sip:+15551230001@carrier.example", "urn:emergency:uid:callid:abc:psap.example", "a=label:1", "a=label:2", "m=audio"} {
		if !strings.Contains(inv[0], want) {
			t.Errorf("the recording INVITE lacks %q:\n%s", want, inv[0])
		}
	}

	// the caller's media is copied, and so is the callee's; the call itself carries on
	sendBoth := func(payloadA, payloadB byte) {
		for i := 0; i < 6; i++ {
			_, _ = caller.WriteToUDP(rtp(i, payloadA), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: toCaller[0]})
			_, _ = callee.WriteToUDP(rtp(i, payloadB), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: toCallee[0]})
			time.Sleep(20 * time.Millisecond)
		}
	}
	sendBoth(0xA1, 0xB2)
	if !expect(t, callee, 0xA1, 2*time.Second) || !expect(t, caller, 0xB2, 2*time.Second) {
		t.Fatal("recording disturbed the call's own media")
	}
	// the first stream of the recording is the caller's and the second the callee's, as the metadata says: the order is the one the metadata declares
	if !expect(t, rec1, 0xA1, 2*time.Second) {
		t.Fatal("the caller's media did not reach the first stream of the recording")
	}
	if !expect(t, rec2, 0xB2, 2*time.Second) {
		t.Fatal("the callee's media did not reach the second stream of the recording")
	}

	// ending the recording stops the copy
	if err := svc.Stop(ctx, "live-1"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*net.UDPConn{rec1, rec2} {
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		buf := make([]byte, 2048)
		for { // what was already on its way
			if _, _, err := c.ReadFromUDP(buf); err != nil {
				break
			}
		}
	}
	sendBoth(0xC3, 0xD4)
	for _, c := range []*net.UDPConn{rec1, rec2} {
		if expect(t, c, 0xC3, 600*time.Millisecond) || expect(t, c, 0xD4, 100*time.Millisecond) {
			t.Fatal("media still reaches the recording server after the recording ended")
		}
	}
	if !expect(t, callee, 0xC3, 2*time.Second) {
		t.Fatal("the call's own media stopped when the recording ended")
	}
}
