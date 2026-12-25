// SPDX-License-Identifier: AGPL-3.0-only

package main

// The limits on an SDP (docs/SDP-LIMITS.md): sdplimit:WHERE:KIND
//
//	A call is set up and carries audio. Then a second one brings, in the message WHERE names, an SDP that the media relay would write out as more than it can
//	send. Printed: what came of the second call, and whether audio of the first one still crosses the relay.
//
//	WHERE  invite, invite-tcp, invite-multi (SDP and location), invite-911, answer, answer-tcp, answer-911 (the caller then ACKs, and the call has to stay), answer-911-near (KIND n1), reoffer-911 (the trunk asks with a re-INVITE without SDP, the caller offers KIND), reinvite, reinvite-tcp, trunk-reinvite, update, prack, ack, longtag (KIND n1), sources (KIND n1)
//	KIND   see limitSDP

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// limitSDP is an SDP of the kind:
//
//	secure   80 secure audio sections
//	bare     1100 plain audio sections
//	lf       the same as secure, with line feeds alone
//	repeat   one section that names one payload type 60 times, with a long format line
//	n<K>     K secure audio sections
func limitSDP(ip string, port int, kind string) string {
	head := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\n", ip, ip)
	secure := fmt.Sprintf("m=audio %d RTP/SAVP 0\r\n", port)
	switch kind {
	case "secure":
		return head + strings.Repeat(secure, 80)
	case "lf":
		return strings.ReplaceAll(head+strings.Repeat(secure, 80), "\r\n", "\n")
	case "bare":
		return head + strings.Repeat(fmt.Sprintf("m=audio %d RTP/AVP 0\r\n", port), 1100)
	case "repeat":
		return head + fmt.Sprintf("m=audio %d RTP/AVP%s\r\na=rtpmap:96 foo/8000\r\na=fmtp:96 %s\r\n", port, strings.Repeat(" 96", 60), strings.Repeat("x", 2000))
	}
	if n, err := strconv.Atoi(strings.TrimPrefix(kind, "n")); err == nil {
		return head + strings.Repeat(secure, n)
	}
	return ""
}

// nearSDP is an audio and a video section, the video naming one payload type "times" times: at 50 the script works out somewhat under 36,000 bytes for it.
func nearSDP(ip string, port, times int) string {
	return fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\nm=video %d RTP/AVP%s\r\na=rtpmap:97 H264/90000\r\na=fmtp:97 %s\r\n",
		ip, ip, port, port+2, strings.Repeat(" 97", times), strings.Repeat("x", 500))
}

// sections are the media lines of a message, all and those that are not declined.
func sections(msg string) string {
	_, body, _ := strings.Cut(msg, "\r\n\r\n")
	all, on := 0, 0
	for _, l := range strings.Split(body, "\n") {
		if f := strings.Fields(l); strings.HasPrefix(l, "m=") && len(f) > 1 {
			all++
			if f[1] != "0" {
				on++
			}
		}
	}
	return fmt.Sprintf("%d/%d", on, all)
}

// audioCrosses sends packets from the caller's media address of the call set up last and waits for one at the trunk's.
func (e *env) audioCrosses() func() bool {
	port, _ := strconv.Atoi(firstAudioPort(e.lastCaller200))
	_, body, _ := strings.Cut(e.lastCaller200, "c=IN IP4 ")
	relayIP, _, _ := strings.Cut(body, "\r\n")
	from, err1 := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(e.ip), Port: 40000})
	to, err2 := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(e.ip), Port: 41000})
	if err1 != nil || err2 != nil {
		return func() bool { return false }
	}
	seq := byte(0)
	return func() bool {
		buf := make([]byte, 2048)
		for i := 0; i < 20; i++ {
			seq++
			pkt := append([]byte{0x80, 0, 0, seq, 0, 0, 0, seq, 1, 2, 3, seq}, make([]byte, 160)...)
			_, _ = from.WriteToUDP(pkt, &net.UDPAddr{IP: net.ParseIP(relayIP), Port: port})
			_ = to.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if n, _, err := to.ReadFromUDP(buf); err == nil && n == len(pkt) && buf[3] == seq {
				return true
			}
		}
		return false
	}
}

// tcpCaller is a caller that speaks TCP: send and recv work like those of the UDP one.
type tcpCaller struct {
	conn net.Conn
	rest string
}

func dialCaller(ip string) (*tcpCaller, error) {
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(context.Background(), "tcp", net.JoinHostPort(ip, fmt.Sprint(sbcPort))) //nolint:gosec // a test probe dials the SBC under test
	if err != nil {
		return nil, err
	}
	return &tcpCaller{conn: conn}, nil
}

func (t *tcpCaller) send(msg string) {
	_, _ = t.conn.Write([]byte(strings.Replace(msg, "SIP/2.0/UDP", "SIP/2.0/TCP", 1)))
}

// recvFinal is the next reply that is not a 1xx.
func (t *tcpCaller) recvFinal(d time.Duration) string {
	_ = t.conn.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 65536)
	for {
		for {
			head, body, ok := strings.Cut(t.rest, "\r\n\r\n")
			if !ok {
				break
			}
			size := 0
			if h := headers(head+"\r\n\r\n", "Content-Length"); len(h) == 1 {
				size, _ = strconv.Atoi(strings.TrimSpace(h[0]))
			}
			if len(body) < size {
				break
			}
			msg := head + "\r\n\r\n" + body[:size]
			t.rest = body[size:]
			if strings.HasPrefix(msg, "SIP/2.0 ") && !strings.HasPrefix(msg, "SIP/2.0 1") {
				return msg
			}
		}
		n, err := t.conn.Read(buf)
		t.rest += string(buf[:n])
		if err != nil {
			return ""
		}
	}
}

// withSDP is msg with the SDP as its body, and a Content-Type when it has none.
func withSDP(msg, body string) string {
	if !strings.Contains(msg, "\r\nContent-Type:") {
		msg = strings.Replace(msg, "\r\nContent-Length:", "\r\nContent-Type: application/sdp\r\nContent-Length:", 1)
	}
	return withBody(msg, body)
}

// limitCall is the second call.
func (e *env) limitCall(where, kind string) string {
	id := "lim"
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	send, final := func(m string) { e.caller.send(sbcPort, m) }, func() string { return e.caller.recvMatching(6*time.Second, finalFor(id)) }
	where, tcp := strings.CutSuffix(where, "-tcp")
	if tcp {
		t, err := dialCaller(e.ip)
		if err != nil {
			return "FAIL " + err.Error()
		}
		defer func() { _ = t.conn.Close() }()
		send, final = t.send, func() string { return t.recvFinal(6 * time.Second) }
	}
	number := "15551234567"
	if where == "invite-911" {
		number, where = "911", "invite"
	}
	reoffer := where == "reoffer-911"
	if reoffer {
		number, where = "911", "trunk-reinvite"
	}
	stays := where == "answer-911"
	if stays {
		number, where = "911", "answer"
	}
	offer, answer := "", limitSDP(e.ip, 41100, kind)
	if where == "answer-911-near" { // an offer close to what the relay is given at most, and an answer far larger than it
		number, where, stays = "911", "answer", true
		offer, answer = nearSDP(e.ip, 40100, 50), nearSDP(e.ip, 41100, 600)
	}
	ruri, trunkURI := fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
	bad := limitSDP(e.ip, 40100, kind)
	trunkGets := func(method string) string {
		return e.trunk.recvMatching(6*time.Second, forCall(id, isRequest(method)))
	}
	switch where {
	case "invite", "invite-multi":
		c.sdpBody = bad
		msg := c.request("INVITE", ruri, "", 1, nil, "")
		if where == "invite-multi" {
			c.sdpBody, c.multipart = "", true
			msg = fixLength(strings.Replace(c.request("INVITE", ruri, "", 1, nil, ""), sdp(e.ip, 40000), bad, 1))
		}
		send(msg)
		got := e.trunk.recvMatching(4*time.Second, forCall(id, isRequest("INVITE")))
		if got == "" {
			return "trunk=none caller=" + statusCode(final())
		}
		e.trunkReply(got, "200 OK", "tt"+id, true)
		ok200 := final()
		return "trunk=" + sections(got) + " caller=" + statusCode(ok200) + " answer=" + sections(ok200)
	case "prack", "ack":
		c.noSDP = true
		msg := c.request("INVITE", ruri, "", 1, nil, "")
		if where == "prack" {
			msg = strings.Replace(msg, "Content-Length: 0", "Supported: 100rel\r\nContent-Length: 0", 1)
		}
		send(msg)
		inv := trunkGets("INVITE")
		if inv == "" {
			return "FAIL the trunk got no INVITE"
		}
		if where == "ack" {
			e.trunkReply(inv, "200 OK", "tt"+id, true)
			ok200 := e.caller.recvMatching(3*time.Second, forCall(id, isStatus("200")))
			rrs := headers(ok200, "Record-Route")
			if len(rrs) == 0 {
				return "FAIL no 200"
			}
			send(withSDP(c.request("ACK", trunkURI, "tt"+id, 1, []string{rrs[0]}, ""), bad))
			return "trunk=" + firstLine(trunkGets("ACK"))
		}
		r := withSDP(strings.ReplaceAll(reply(inv, "183 Session Progress", "tt"+id, true), "TRUNKIP", e.ip), sdp(e.ip, 41100))
		e.trunk.send(sbcPort, strings.Replace(r, "\r\nContent-Length:", "\r\nRequire: 100rel\r\nRSeq: 1\r\nContent-Length:", 1))
		p183 := e.caller.recvMatching(3*time.Second, forCall(id, isStatus("183")))
		rrs := headers(p183, "Record-Route")
		if len(rrs) == 0 {
			return "FAIL no 183"
		}
		send(withSDP(c.request("PRACK", trunkURI, "tt"+id, 2, []string{rrs[0]}, "RAck: 1 1 INVITE\r\n"), bad))
		return "caller=" + statusCode(final())
	}
	invite := c.request("INVITE", ruri, "", 1, nil, "")
	if offer != "" {
		invite = withSDP(invite, offer)
	}
	send(invite)
	inv := trunkGets("INVITE")
	if inv == "" {
		return "FAIL the trunk got no INVITE"
	}
	if where == "longtag" { // an answer that is as it should be, but for a To-tag of 3000 characters
		e.trunkReply(inv, "200 OK", strings.Repeat("t", 3000), true)
		return "caller=" + statusCode(final())
	}
	if where == "answer" {
		e.trunk.send(sbcPort, withSDP(strings.ReplaceAll(reply(inv, "200 OK", "tt"+id, true), "TRUNKIP", e.ip), answer))
		ok200 := final()
		out := "caller=" + statusCode(ok200) + " answer=" + sections(ok200)
		if rrs := headers(ok200, "Record-Route"); stays && len(rrs) > 0 {
			send(c.request("ACK", trunkURI, "tt"+id, 1, []string{rrs[0]}, ""))
			ack := trunkGets("ACK") != ""
			bye := e.trunk.recvMatching(2*time.Second, forCall(id, isRequest("BYE"))) != ""
			out += fmt.Sprintf(" ack=%t bye=%t", ack, bye)
		}
		return out
	}
	e.trunkReply(inv, "200 OK", "tt"+id, true)
	rrs := headers(final(), "Record-Route")
	if len(rrs) == 0 {
		return "FAIL no 200"
	}
	send(c.request("ACK", trunkURI, "tt"+id, 1, []string{rrs[0]}, ""))
	if trunkGets("ACK") == "" {
		return "FAIL the trunk got no ACK"
	}
	if reoffer {
		e.trunk.send(sbcPort, fmt.Sprintf("INVITE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKlimro\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
			"From: <sip:callee@%s>;tag=tt%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 50 INVITE\r\nContact: <sip:trunk@%s:%d>\r\nContent-Length: 0\r\n\r\n",
			e.ip, callerPort, e.ip, trunkPort, rrs[0], e.ip, id, e.ip, c.fromTag, id, e.ip, trunkPort))
		got := e.caller.recvMatching(6*time.Second, forCall(id, isRequest("INVITE")))
		if got == "" {
			return "FAIL the caller got no re-INVITE"
		}
		e.caller.send(sbcPort, withSDP(strings.ReplaceAll(reply(got, "200 OK", "", true), "TRUNKIP", e.ip), bad))
		ok200 := e.trunk.recvMatching(6*time.Second, finalFor(id))
		return "trunk=" + statusCode(ok200) + " offer=" + sections(ok200)
	}
	if where == "trunk-reinvite" {
		e.trunk.send(sbcPort, fmt.Sprintf("INVITE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKlimri\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
			"From: <sip:callee@%s>;tag=tt%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 50 INVITE\r\nContact: <sip:trunk@%s:%d>\r\n"+
			"Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
			e.ip, callerPort, e.ip, trunkPort, rrs[0], e.ip, id, e.ip, c.fromTag, id, e.ip, trunkPort, len(bad), bad))
		return "trunk=" + statusCode(e.trunk.recvMatching(6*time.Second, finalFor(id)))
	}
	method := strings.ToUpper(where)
	if where == "reinvite" {
		method = "INVITE"
	}
	c.noSDP = true
	send(withSDP(c.request(method, trunkURI, "tt"+id, 2, []string{rrs[0]}, ""), bad))
	return "caller=" + statusCode(final())
}

func (e *env) limitScenario(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, "sdplimit:")
	if !ok {
		return "", false
	}
	where, kind, _ := strings.Cut(rest, ":")
	if limitSDP(e.ip, 1, kind) == "" {
		return "FAIL unknown kind", true
	}
	if _, _, up := e.establish("standing"); !up {
		return "FAIL the first call: " + e.estFail, true
	}
	crosses := e.audioCrosses()
	if !crosses() {
		return "FAIL the first call has no audio", true
	}
	if where == "sources" { // the packets had RTP sources of their own: how many lists of them the relay's answer holds
		for i := 0; i < 30; i++ {
			crosses()
		}
		return fmt.Sprintf("lists=%d", strings.Count(ngQuery("standing@probe"), "SSRCsld")), true
	}
	out := e.limitCall(where, kind)
	return fmt.Sprintf("%s first_call_audio=%t", out, crosses()), true
}
