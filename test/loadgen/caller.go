// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

// uacCall is what the caller's reader needs to know about a call.
type uacCall struct {
	inbox chan *message

	mu    sync.Mutex
	ack   []byte // once there is a final answer to the INVITE: what acknowledges it, and every repeat of it
	toTag string // of that answer
	over  bool
}

func (c *uacCall) state() (ack []byte, toTag string, over bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ack, c.toTag, c.over
}

func (g *generator) callerReceives(m *message, from netip.AddrPort) {
	g.mu.Lock()
	c := g.outgoing[m.get("Call-ID")]
	g.mu.Unlock()
	if m.method != "" {
		switch {
		case m.method == "OPTIONS":
			g.send(g.caller, response(m, "200 OK", g.tag(), "", nil), from)
		case m.method == "BYE" && c != nil:
			g.send(g.caller, response(m, "200 OK", "", "", nil), from)
			deliver(c.inbox, m)
		case m.method == "BYE":
			g.send(g.caller, response(m, "481 Call/Transaction Does Not Exist", g.tag(), "", nil), from)
			g.stats.unexpected("request for an unknown call at the caller")
		default:
			g.stats.unexpected(requestName(m.method) + " request at the caller")
		}
		return
	}
	if c == nil {
		g.stats.unexpected("response for an unknown call")
		return
	}
	ack, toTag, over := c.state()
	_, method := m.cseq()
	if method == "INVITE" && ack != nil && m.status >= 200 {
		if tagOf(m.get("To")) != toTag {
			g.stats.unexpected("second answer with another tag")
			return
		}
		g.send(g.caller, ack, from)
		return
	}
	if !over {
		deliver(c.inbox, m)
	}
}

// requestName keeps what a stranger writes out of the report's keys.
func requestName(method string) string {
	if slices.Contains([]string{"INVITE", "ACK", "BYE", "CANCEL", "UPDATE", "PRACK", "INFO", "OPTIONS", "NOTIFY", "REFER", "MESSAGE", "SUBSCRIBE", "REGISTER", "PUBLISH"}, method) {
		return method
	}
	return "unknown"
}

func deliver(inbox chan *message, m *message) {
	select {
	case inbox <- m:
	default: // more than the call can have asked for; a retransmission brings it again
	}
}

// dialog is what the requests after the 200 are made of.
type dialog struct {
	target, from, to, callID string
	routes                   []string
}

// call makes one call and holds it for hold.
func (g *generator) call(ctx context.Context, hold time.Duration) {
	g.stats.add(func(r *Report) { r.Attempted++ })
	n := g.serial.Add(1)
	callID := g.runID + "-" + strconv.FormatUint(n, 10) + "@" + g.cfg.LocalIP.String()
	c := &uacCall{inbox: make(chan *message, 32)}

	var audio *stream
	offer := netip.AddrPortFrom(g.cfg.LocalIP, 40000)
	if g.cfg.Media {
		s, err := openStreamVia(g.batch, g.cfg.LocalIP, g.ssrc(), g.allowed...)
		if err != nil {
			g.stats.add(func(r *Report) { r.Failed++; r.LocalErrors++ })
			g.stats.unexpected("cannot open a media socket: " + err.Error())
			return
		}
		audio, offer = s, s.addr()
	}
	var keys []sdpCrypto // what the INVITE offers
	if g.cfg.SRTP != "" {
		keys = []sdpCrypto{{tag: 1, suite: suiteSHA1_80, key: newSRTPKey()}}
		if audio != nil {
			audio.protect(keys[0].key, keys[0].suite)
			audio.requireSRTP()
		}
	}
	g.mu.Lock()
	g.outgoing[callID] = c
	if audio != nil {
		g.pairs[callID] = audio
	}
	g.mu.Unlock()
	answered := false
	defer func() {
		if audio != nil {
			g.stats.media(audio.close(), answered)
		}
		g.mu.Lock()
		delete(g.pairs, callID)
		g.mu.Unlock()
		c.mu.Lock()
		c.over = true
		c.mu.Unlock()
		// remembered a while, to acknowledge repeats of the final answer
		time.AfterFunc(g.cfg.timeout(), func() {
			g.mu.Lock()
			delete(g.outgoing, callID)
			g.mu.Unlock()
		})
	}()

	invite := request{method: "INVITE", ruri: "sip:" + g.cfg.Number + "@" + g.cfg.SBC.String(),
		via:  "SIP/2.0/UDP " + g.callerAt.String() + ";rport;branch=" + g.branch(),
		from: "<sip:loadgen@" + g.callerAt.String() + ">;tag=" + g.tag(), to: "<sip:" + g.cfg.Number + "@" + g.cfg.SBC.String() + ">",
		callID: callID, cseq: 1, contact: "<sip:loadgen@" + g.callerAt.String() + ">", contentType: "application/sdp", body: buildSDP(offer, keys...)}

	started := time.Now()
	final, cancelled := g.inviteTransaction(ctx, c, invite)
	operator := ctx.Err() != nil
	switch {
	case final == nil || cancelled && final.status >= 300:
		g.stats.add(func(r *Report) {
			if cancelled && operator {
				r.Aborted++
				return
			}
			r.Failed++
			r.Timeouts++
		})
		if final != nil {
			g.acknowledgeRefusal(c, invite, final)
		}
		return
	case final.status >= 300:
		g.acknowledgeRefusal(c, invite, final)
		g.stats.add(func(r *Report) {
			r.Failed++
			if r.FailuresByStatus == nil {
				r.FailuresByStatus = map[string]int{}
			}
			r.FailuresByStatus[strconv.Itoa(final.status)]++
		})
		return
	}

	d := dialog{target: uriOf(final.get("Contact")), from: invite.from, to: final.get("To"), callID: callID, routes: final.list("Record-Route")}
	slices.Reverse(d.routes)
	if d.target == "" {
		g.stats.unexpected("answer without a Contact")
		d.target = invite.ruri
	}
	// the key of the audio to come is needed before the ACK, which is what makes the trunk talk
	var answerKey sdpCrypto
	secured := len(keys) == 0
	if !secured {
		if answerKey, secured = answerTo(keys[0], final.body); secured && audio != nil {
			audio.verify(answerKey.key, answerKey.suite)
		}
	}
	ack := g.inDialog(d, "ACK", 1)
	c.mu.Lock()
	c.ack, c.toTag = ack, tagOf(d.to)
	c.mu.Unlock()
	g.send(g.caller, ack, g.cfg.SBC)

	if cancelled { // answered although we gave up on it: end it, and the setup still failed
		g.stats.add(func(r *Report) {
			if operator {
				r.Aborted++
				return
			}
			r.Failed++
			r.Timeouts++
		})
		g.bye(c, d)
		return
	}

	if !secured {
		g.stats.add(func(r *Report) { r.Failed++; r.SRTPRefused++ })
		if !g.bye(c, d) {
			g.stats.add(func(r *Report) { r.BYEsFailed++ })
		}
		return
	}

	answered = true
	g.stats.answered(time.Since(started))
	if len(keys) > 0 {
		g.noteKeys(callID, keys[0].key, answerKey.key)
	}
	if audio != nil {
		g.mu.Lock()
		far := g.answeringStreams[callID]
		g.mu.Unlock()
		if far != nil {
			audio.expectSSRC(far.ssrc)
		}
		g.talk(audio, final.body)
	}

	dropped := g.holdCall(ctx, c, hold)
	// both sides stop talking before the BYE, so that audio still on its way is not counted as lost
	if audio != nil {
		audio.stop()
		g.mu.Lock()
		far := g.answeringStreams[callID]
		g.mu.Unlock()
		if far != nil {
			far.stop()
		}
		if !dropped {
			dropped = g.holdCall(context.WithoutCancel(ctx), c, g.cfg.Drain)
		}
	}
	g.stats.ended()
	if dropped {
		g.stats.add(func(r *Report) { r.Failed++; r.DroppedByFarEnd++ })
		return
	}
	if !g.bye(c, d) {
		g.stats.add(func(r *Report) { r.Failed++; r.BYEsFailed++ })
	}
}

// answerTo finds the key of an answer to an SRTP offer: SRTP, with the offered tag and suite (RFC 4568 5.1.2).
func answerTo(offer sdpCrypto, sdp []byte) (sdpCrypto, bool) {
	savp, keys := audioCrypto(sdp)
	for _, k := range keys {
		if savp && k.tag == offer.tag && k.suite == offer.suite {
			return k, true
		}
	}
	return sdpCrypto{}, false
}

// noteKeys compares the keys of the two legs: whether the SBC put its own between them.
func (g *generator) noteKeys(callID string, offered, answered srtpKey) {
	g.mu.Lock()
	far, ok := g.trunkKeys[callID]
	g.mu.Unlock()
	switch {
	case !ok: // the trunk leg is plain RTP
	case far.offered == offered && far.own == answered:
		g.stats.add(func(r *Report) { r.SRTP.PassedThrough++ })
	case far.offered != offered && far.own != answered:
		g.stats.add(func(r *Report) { r.SRTP.Rekeyed++ })
	default:
		g.stats.unexpected("SBC re-keyed one direction only")
	}
}

// holdCall waits, and reports whether the far end hung up meanwhile.
func (g *generator) holdCall(ctx context.Context, c *uacCall, d time.Duration) bool {
	end := time.NewTimer(d)
	defer end.Stop()
	for {
		select {
		case <-end.C:
			return false
		case <-ctx.Done():
			return false
		case m := <-c.inbox:
			if m.method == "BYE" {
				return true
			}
			if _, method := m.cseq(); method == "INVITE" && m.status >= 200 {
				if ack, _, _ := c.state(); ack != nil {
					g.send(g.caller, ack, g.cfg.SBC)
				}
			}
		}
	}
}

// inviteTransaction sends the INVITE until something answers, and returns the final response (nil: none came).
// A call that rings too long, or is interrupted, is cancelled.
func (g *generator) inviteTransaction(ctx context.Context, c *uacCall, invite request) (final *message, cancelled bool) {
	raw := invite.bytes()
	g.send(g.caller, raw, g.cfg.SBC)
	interval := g.cfg.T1
	again := time.NewTimer(interval)
	defer again.Stop()
	limit := time.NewTimer(g.cfg.timeout())
	defer limit.Stop()

	var cancel []byte
	var cancelAgain <-chan time.Time
	cancelInterval := g.cfg.T1
	proceeding, wanted := false, false
	done := ctx.Done()
	giveUp := func() {
		wanted = true
		if !proceeding || cancel != nil { // a CANCEL may not go before a provisional answer
			return
		}
		q := invite
		q.method, q.contact, q.body = "CANCEL", "", nil
		cancel = q.bytes()
		g.send(g.caller, cancel, g.cfg.SBC)
		cancelAgain = time.After(cancelInterval)
		limit.Reset(g.cfg.timeout())
	}
	for {
		select {
		case m := <-c.inbox:
			_, method := m.cseq()
			switch {
			case m.method != "":
				g.stats.unexpected("request before the answer")
			case method == "CANCEL":
				cancelAgain = nil
			case method != "INVITE":
				g.stats.unexpected("response to a request that was not sent")
			case m.status >= 200:
				return m, cancel != nil
			case !proceeding:
				proceeding = true
				again.Stop()
				limit.Reset(g.cfg.SetupTimeout)
				if wanted {
					giveUp()
				}
			}
		case <-again.C:
			if !proceeding {
				g.send(g.caller, raw, g.cfg.SBC)
				g.stats.retransmitted()
				interval *= 2
				again.Reset(interval)
			}
		case <-cancelAgain:
			g.send(g.caller, cancel, g.cfg.SBC)
			g.stats.retransmitted()
			cancelInterval = min(2*cancelInterval, timerT2)
			cancelAgain = time.After(cancelInterval)
		case <-done:
			done = nil
			giveUp()
		case <-limit.C:
			if proceeding && cancel == nil {
				giveUp()
				continue
			}
			return nil, wanted
		}
	}
}

// acknowledgeRefusal sends the ACK of a final answer that is not a success: it belongs to the INVITE's transaction.
func (g *generator) acknowledgeRefusal(c *uacCall, invite request, final *message) {
	q := invite
	q.method, q.contact, q.body, q.to = "ACK", "", nil, final.get("To")
	ack := q.bytes()
	c.mu.Lock()
	c.ack, c.toTag = ack, tagOf(q.to)
	c.mu.Unlock()
	g.send(g.caller, ack, g.cfg.SBC)
}

func (g *generator) inDialog(d dialog, method string, cseq int) []byte {
	return request{method: method, ruri: d.target, via: "SIP/2.0/UDP " + g.callerAt.String() + ";rport;branch=" + g.branch(),
		from: d.from, to: d.to, callID: d.callID, cseq: cseq, routes: d.routes, contact: "<sip:loadgen@" + g.callerAt.String() + ">"}.bytes()
}

// bye ends the call and reports whether that was confirmed.
func (g *generator) bye(c *uacCall, d dialog) bool {
	raw := g.inDialog(d, "BYE", 2)
	g.send(g.caller, raw, g.cfg.SBC)
	interval := g.cfg.T1
	again := time.NewTimer(interval)
	defer again.Stop()
	limit := time.After(g.cfg.timeout())
	for {
		select {
		case m := <-c.inbox:
			_, method := m.cseq()
			switch {
			case m.method == "BYE": // the two BYEs crossed
			case method == "BYE" && m.status >= 200:
				return m.status < 300
			case method == "INVITE" && m.status >= 200:
				if ack, _, _ := c.state(); ack != nil {
					g.send(g.caller, ack, g.cfg.SBC)
				}
			}
		case <-again.C:
			g.send(g.caller, raw, g.cfg.SBC)
			g.stats.retransmitted()
			interval = min(2*interval, timerT2)
			again.Reset(interval)
		case <-limit:
			return false
		}
	}
}
