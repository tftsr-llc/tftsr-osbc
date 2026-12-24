// SPDX-License-Identifier: AGPL-3.0-only

package main

// From where the relay takes a call's media (docs/NETWORK.md, media_source): media-source:NUMBER
//
//	One call from 127.0.0.1 (a caller that is no trunk) to the trunk, with audio of both parties and of a stranger who found the media ports. Prints what was
//	heard in each part of the call: c the caller heard the trunk, e the trunk heard the caller, i the trunk heard the stranger, j the caller heard the stranger,
//	s the stranger heard anything (alone in the call it hears itself: it has the place of both parties).
//
//	first    after the 183, before a party has sent anything: only the stranger sends
//	early    the parties talk before the answer
//	mid      in mid-call, the stranger sends too
//	resumed  after a hold and its end
//	moved    after a re-INVITE of the caller that moves its audio to another address
//	tmoved   after a re-INVITE of the trunk that moves its audio
//	roamed   after the caller's audio comes from another address and nothing was signalled

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

type mediaParty struct {
	conn net.PacketConn
	mark byte
	seq  byte
}

func newMediaParty(ip string, mark byte) (*mediaParty, error) {
	var lc net.ListenConfig
	c, err := lc.ListenPacket(context.Background(), "udp", net.JoinHostPort(ip, "0"))
	if err != nil {
		return nil, err
	}
	return &mediaParty{conn: c, mark: mark}, nil
}

func (p *mediaParty) port() int { return p.conn.LocalAddr().(*net.UDPAddr).Port }

func (p *mediaParty) sdp(attr string) string {
	return sdp(p.conn.LocalAddr().(*net.UDPAddr).IP.String(), p.port()) + "a=" + attr + "\r\n"
}

func (p *mediaParty) sendTo(port string) {
	b := make([]byte, 172)
	b[0], b[3], b[11] = 0x80, p.seq, p.mark
	for i := 12; i < len(b); i++ {
		b[i] = p.mark
	}
	p.seq++
	if a, err := net.ResolveUDPAddr("udp", "127.0.0.1:"+port); err == nil {
		_, _ = p.conn.WriteTo(b, a)
	}
}

// heard counts what waits at the socket, by who said it.
func (p *mediaParty) heard() map[byte]int {
	got, buf := map[byte]int{}, make([]byte, 2048)
	for {
		_ = p.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, _, err := p.conn.ReadFrom(buf)
		if err != nil {
			return got
		}
		if n > 12 {
			got[buf[12]]++
		}
	}
}

func (e *env) mediaSource(number string) string {
	const ip = "127.0.0.1"
	sip, err := listen(ip, e.ip, callerPort)
	if err != nil {
		return "ERROR " + err.Error()
	}
	var parties [5]*mediaParty
	for i, p := range []struct {
		ip   string
		mark byte
	}{{"127.0.0.2", 0xA1}, {"127.0.0.3", 0xB2}, {"127.0.0.9", 0xEE}, {"127.0.0.8", 0xA1}, {"127.0.0.4", 0xB2}} {
		if parties[i], err = newMediaParty(p.ip, p.mark); err != nil {
			return "ERROR " + err.Error()
		}
	}
	caller, trunk, stranger := parties[0], parties[1], parties[2]
	var forCaller, forTrunk string // where each sends
	part := func(n int, talk, intrude bool) string {
		for _, p := range parties {
			p.heard()
		}
		for range n {
			if intrude {
				stranger.sendTo(forCaller)
				stranger.sendTo(forTrunk)
			}
			if talk {
				caller.sendTo(forCaller)
				trunk.sendTo(forTrunk)
			}
			time.Sleep(5 * time.Millisecond)
		}
		a, b, out := caller.heard(), trunk.heard(), ""
		x := stranger.heard()
		for _, h := range []struct {
			m    map[byte]int
			mark byte
			l    string
		}{{a, 0xB2, "c"}, {b, 0xA1, "e"}, {b, 0xEE, "i"}, {a, 0xEE, "j"}, {x, 0xEE, "s"}, {x, 0xA1, "s"}, {x, 0xB2, "s"}} {
			if h.m[h.mark] > 10 {
				out += h.l
			}
		}
		if out == "" {
			out = "-"
		}
		return out
	}

	id := fmt.Sprintf("ms%d", time.Now().UnixNano())
	c := &call{id: id, fromTag: "f" + id, ip: ip, sdpBody: caller.sdp("sendrecv")}
	sip.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(10*time.Second, forCall(id, isRequest("INVITE"))) // another trunk may be tried first
	if inv == "" {
		return "ERROR the trunk got no INVITE: " + status(sip.recvMatching(2*time.Second, finalFor(id)))
	}
	forTrunk = firstAudioPort(inv)
	contact := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
	answer := func(req, st, attr string) {
		m := withBody(reply(req, st, "tt"+id, true), trunk.sdp(attr))
		if !strings.Contains(m, "Content-Type:") { // a 183 has none of its own
			m = strings.Replace(m, "Content-Length:", "Content-Type: application/sdp\r\nContent-Length:", 1)
		}
		e.trunk.send(sbcPort, fixLength(strings.ReplaceAll(m, "TRUNKIP", e.ip)))
	}
	answer(inv, "183 Session Progress", "sendrecv")
	early := sip.recvMatching(4*time.Second, forCall(id, isStatus("183")))
	if early == "" {
		return "ERROR no 183"
	}
	forCaller = firstAudioPort(early)
	out := "first=" + part(40, false, true) + " early=" + part(40, true, false)

	answer(inv, "200 OK", "sendrecv")
	ok := sip.recvMatching(4*time.Second, forCall(id, isStatus("200")))
	rr := headers(ok, "Record-Route")
	if len(rr) == 0 {
		return out + " ERROR no answer"
	}
	sip.send(sbcPort, c.request("ACK", contact, "tt"+id, 1, rr[:1], ""))
	part(650, true, false) // until the relay has fixed what it learned
	out += " mid=" + part(40, true, true)

	cseq := 1
	again := func(callerAttr, trunkAttr string) bool {
		cseq++
		c.sdpBody = caller.sdp(callerAttr)
		sip.send(sbcPort, c.request("INVITE", contact, "tt"+id, cseq, rr[:1], ""))
		inv := e.trunk.recvMatching(4*time.Second, forCall(id, isRequest("INVITE")))
		if inv == "" {
			return false
		}
		answer(inv, "200 OK", trunkAttr)
		ok := sip.recvMatching(4*time.Second, forCall(id, isStatus("200")))
		if ok == "" {
			return false
		}
		// a party sends to the port of the last description it got
		forTrunk, forCaller = firstAudioPort(inv), firstAudioPort(ok)
		sip.send(sbcPort, c.request("ACK", contact, "tt"+id, cseq, rr[:1], ""))
		return true
	}
	if !again("sendonly", "recvonly") {
		return out + " ERROR hold"
	}
	time.Sleep(time.Second)
	if !again("sendrecv", "sendrecv") {
		return out + " ERROR resume"
	}
	out += " resumed=" + part(40, true, false)

	caller = parties[3]
	if !again("sendrecv", "sendrecv") {
		return out + " ERROR move"
	}
	out += " moved=" + part(40, true, false)

	trunk = parties[4]
	body := trunk.sdp("sendrecv")
	e.trunk.send(sbcPort, fmt.Sprintf("INVITE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKms%s\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
		"From: <sip:callee@%s>;tag=tt%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 50 INVITE\r\nContact: <%s>\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
		ip, callerPort, e.ip, trunkPort, id, rr[0], ip, id, ip, c.fromTag, id, contact, len(body), body))
	got := sip.recvMatching(4*time.Second, forCall(id, isRequest("INVITE")))
	if got == "" {
		return out + " ERROR the trunk's re-INVITE"
	}
	sip.send(sbcPort, fixLength(strings.ReplaceAll(withBody(reply(got, "200 OK", "", true), caller.sdp("sendrecv")), fmt.Sprintf("TRUNKIP:%d", trunkPort), fmt.Sprintf("%s:%d", ip, callerPort))))
	ans := e.trunk.recvMatching(4*time.Second, forCall(id, isStatus("200")))
	if ans == "" {
		return out + " ERROR the answer to the trunk"
	}
	forCaller, forTrunk = firstAudioPort(got), firstAudioPort(ans)
	out += " tmoved=" + part(40, true, false)

	part(650, true, false)
	old := caller
	if caller, err = newMediaParty("127.0.0.5", 0xA1); err != nil {
		return out + " ERROR " + err.Error()
	}
	caller.seq = old.seq
	out += " roamed=" + part(40, true, false)
	sip.send(sbcPort, c.request("BYE", contact, "tt"+id, cseq+1, rr[:1], ""))
	if bye := e.trunk.recvMatching(3*time.Second, forCall(id, isRequest("BYE"))); bye != "" {
		e.trunk.send(sbcPort, fixLength(reply(bye, "200 OK", "", false)))
	}
	return out
}
