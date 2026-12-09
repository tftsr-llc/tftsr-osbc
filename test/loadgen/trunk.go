// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"
)

// uasCall is one call the trunk was offered.
type uasCall struct {
	inbox  chan *message
	branch string
	tag    string
	last   atomic.Pointer[[]byte] // the latest answer to the INVITE, for its retransmissions
	from   netip.AddrPort
}

func (g *generator) trunkReceives(m *message, from netip.AddrPort) {
	callID := m.get("Call-ID")
	g.mu.Lock()
	c := g.incoming[callID]
	down := g.shuttingDown
	g.mu.Unlock()
	inTag := tagOf(m.get("To"))
	switch {
	case m.method == "":
		if _, method := m.cseq(); c != nil && method == "BYE" {
			deliver(c.inbox, m)
			return
		}
		g.stats.unexpected("response at the trunk")
	case m.method == "OPTIONS":
		g.send(g.trunk, response(m, "200 OK", g.tag(), "", nil), from)
	case m.method == "INVITE" && inTag == "":
		switch {
		case c == nil && !down:
			g.offered(m, from)
		case c == nil:
		case branchOf(m.get("Via")) == c.branch:
			if last := c.last.Load(); last != nil {
				g.send(g.trunk, *last, from)
			}
		default:
			g.stats.unexpected("second INVITE for a call")
		}
	case m.method == "INVITE":
		g.send(g.trunk, response(m, "488 Not Acceptable Here", "", "", nil), from)
		g.stats.unexpected("re-INVITE at the trunk")
	case c == nil:
		if m.method != "ACK" {
			g.send(g.trunk, response(m, "481 Call/Transaction Does Not Exist", g.tag(), "", nil), from)
		}
		g.stats.unexpected("request for an unknown call at the trunk")
	case m.method == "ACK":
		deliver(c.inbox, m)
	case m.method == "BYE" || m.method == "CANCEL":
		g.send(g.trunk, response(m, "200 OK", c.tag, "", nil), from)
		deliver(c.inbox, m)
	default:
		g.send(g.trunk, response(m, "405 Method Not Allowed", c.tag, "", nil), from)
		g.stats.unexpected(requestName(m.method) + " request at the trunk")
	}
}

func (g *generator) offered(invite *message, from netip.AddrPort) {
	c := &uasCall{inbox: make(chan *message, 32), branch: branchOf(invite.get("Via")), tag: g.tag(), from: from}
	callID := invite.get("Call-ID")
	g.mu.Lock()
	if g.shuttingDown {
		g.mu.Unlock()
		return
	}
	// each costs a goroutine and a socket; twice the target leaves room for calls whose end is still on its way
	if g.trunkUp >= 2*g.cfg.Concurrent {
		g.mu.Unlock()
		g.send(g.trunk, response(invite, "503 Service Unavailable", c.tag, "", nil), from)
		g.stats.unexpected("more calls at the trunk than twice the target")
		return
	}
	g.trunkUp++
	g.incoming[callID] = c
	g.trunkCalls.Add(1)
	g.mu.Unlock()
	g.answer(c, response(invite, "100 Trying", "", "", nil))
	go g.serve(c, invite)
}

func (g *generator) answer(c *uasCall, b []byte) {
	c.last.Store(&b)
	g.send(g.trunk, b, c.from)
}

// untilACK repeats a final answer until it is acknowledged (or, for a success, hung up).
func (g *generator) untilACK(c *uasCall, final []byte) (got string) {
	g.answer(c, final)
	interval := g.cfg.T1
	again := time.NewTimer(interval)
	defer again.Stop()
	limit := time.After(g.cfg.timeout())
	for {
		select {
		case m := <-c.inbox:
			if m.method == "ACK" || m.method == "BYE" {
				return m.method
			}
		case <-again.C:
			g.send(g.trunk, final, c.from)
			g.stats.retransmitted()
			interval = min(2*interval, timerT2)
			again.Reset(interval)
		case <-limit:
			return ""
		case <-g.quit:
			return "stopped"
		}
	}
}

// serve answers one call.
func (g *generator) serve(c *uasCall, invite *message) {
	callID := invite.get("Call-ID")
	contact := "<sip:trunk@" + g.trunkAt.String() + ">"
	var audio *stream
	answered := false
	defer func() {
		if audio != nil {
			g.stats.media(audio.close(), answered)
		}
		g.mu.Lock()
		delete(g.answeringStreams, callID)
		delete(g.trunkKeys, callID)
		g.mu.Unlock()
		time.AfterFunc(g.cfg.timeout(), func() {
			g.mu.Lock()
			delete(g.incoming, callID)
			g.mu.Unlock()
		})
		g.mu.Lock()
		g.trunkUp--
		g.mu.Unlock()
		g.trunkCalls.Done()
	}()

	if g.cfg.reject != 0 {
		if g.untilACK(c, response(invite, strconv.Itoa(g.cfg.reject)+" Refused", c.tag, "", nil)) == "" {
			g.stats.unexpected("refusal never acknowledged")
		}
		return
	}

	offered, keys, wrong := g.trunkSRTP(invite.body)
	if wrong != "" {
		g.stats.unexpected(wrong)
		g.untilACK(c, response(invite, "488 Not Acceptable Here", c.tag, "", nil))
		return
	}

	local := netip.AddrPortFrom(g.cfg.LocalIP, 41000)
	if g.cfg.Media {
		s, err := openStreamVia(g.batch, g.cfg.LocalIP, g.ssrc(), g.allowed...)
		if err != nil {
			g.untilACK(c, response(invite, "500 Server Internal Error", c.tag, "", nil))
			g.stats.unexpected("cannot open a media socket: " + err.Error())
			return
		}
		audio, local = s, s.addr()
		if len(keys) > 0 {
			audio.protect(keys[0].key, keys[0].suite)
			audio.verify(offered.key, offered.suite)
		}
		g.mu.Lock()
		if far := g.pairs[callID]; far != nil {
			audio.expectSSRC(far.ssrc)
		}
		g.answeringStreams[callID] = audio
		g.mu.Unlock()
	}

	if len(keys) > 0 {
		g.mu.Lock()
		g.trunkKeys[callID] = trunkKeys{offered: offered.key, own: keys[0].key}
		g.mu.Unlock()
	}

	g.answer(c, response(invite, "180 Ringing", c.tag, contact, nil))
	ring := time.After(g.cfg.ring)
ringing:
	for {
		select {
		case m := <-c.inbox:
			if m.method == "CANCEL" {
				g.untilACK(c, response(invite, "487 Request Terminated", c.tag, "", nil))
				return
			}
		case <-ring:
			break ringing
		case <-g.quit:
			return
		}
	}

	answered = true
	switch g.untilACK(c, response(invite, "200 OK", c.tag, contact, buildSDP(local, keys...))) {
	case "BYE", "stopped":
		return
	case "":
		g.stats.add(func(r *Report) { r.NoACK++ })
		g.hangUp(c, invite)
		return
	}
	if audio != nil && !g.cfg.trunkMute {
		g.talk(audio, invite.body)
	}

	// the caller hangs up after the hold time; if its BYE never gets here, the audio must not go on for ever
	limit := time.After(g.cfg.Hold + g.cfg.Jitter + g.cfg.timeout() + time.Minute)
	for {
		select {
		case m := <-c.inbox:
			if m.method == "BYE" {
				return
			}
		case <-limit:
			g.stats.unexpected("call never hung up at the trunk")
			return
		case <-g.quit:
			g.stats.unexpected("call still up at the trunk at the end")
			return
		}
	}
}

// trunkSRTP chooses the media security of the trunk's answer: the offered key it takes and its own (none for plain
// RTP). An offer that is not what the run is meant to test is refused with the reason, which is one of fixed texts:
// a run must not quietly measure something else.
func (g *generator) trunkSRTP(sdp []byte) (offered sdpCrypto, answer []sdpCrypto, wrong string) {
	if g.cfg.SRTP == "" {
		return offered, nil, ""
	}
	savp, keys := audioCrypto(sdp)
	if g.cfg.SRTP == "caller" {
		if savp {
			return offered, nil, "trunk offered SRTP: -srtp caller needs media_security off on the SBC's trunk"
		}
		return offered, nil, ""
	}
	for _, k := range keys {
		if savp && k.suite == g.cfg.TrunkSuite {
			return k, []sdpCrypto{{tag: k.tag, suite: k.suite, key: newSRTPKey()}}, ""
		}
	}
	return offered, nil, "trunk not offered SRTP with " + g.cfg.TrunkSuite.name + ": is media_security unset on the SBC's trunk?"
}

// hangUp is the trunk's BYE, for an answer nobody acknowledged (RFC 3261, 13.3.1.4).
func (g *generator) hangUp(c *uasCall, invite *message) {
	raw := request{method: "BYE", ruri: uriOf(invite.get("Contact")), via: "SIP/2.0/UDP " + g.trunkAt.String() + ";rport;branch=" + g.branch(),
		from: invite.get("To") + ";tag=" + c.tag, to: invite.get("From"), callID: invite.get("Call-ID"), cseq: 1, routes: invite.list("Record-Route")}.bytes()
	g.send(g.trunk, raw, c.from)
	interval := g.cfg.T1
	again := time.NewTimer(interval)
	defer again.Stop()
	limit := time.After(g.cfg.timeout())
	for {
		select {
		case m := <-c.inbox:
			if m.method == "" && m.status >= 200 {
				return
			}
		case <-again.C:
			g.send(g.trunk, raw, c.from)
			g.stats.retransmitted()
			interval = min(2*interval, timerT2)
			again.Reset(interval)
		case <-limit:
			return
		case <-g.quit:
			return
		}
	}
}
