// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

// A stub trunk address for the failover scenario: it answers the SBC's OPTIONS pings, and hands every other request to msgs.
// mode: stubUp answers everything, stubBusy answers a call with 503, stubDead answers nothing at all.
const (
	stubUp = iota
	stubBusy
	stubDead
	stubRefusesOptions // answers a call, but its OPTIONS get a 404 (a carrier that does not take an OPTIONS from a stranger)
	stubDecline        // answers every call with 486 at once, and counts it
	stubSilentOptions  // answers a call, and never an OPTIONS
)

const secondTrunkPort = trunkPort + 1

type stub struct {
	p       *peer
	mode    atomic.Int32
	msgs    chan string
	invites atomic.Int32 // the INVITEs it got (counted whatever the mode)
	first   atomic.Int64 // when the first of them came, in ns
}

func (e *env) startStub(p *peer) *stub {
	s := &stub{p: p, msgs: make(chan string, 64)}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, _, err := p.conn.ReadFrom(buf)
			if err != nil {
				return
			}
			m := string(buf[:n])
			if strings.HasPrefix(m, "INVITE ") {
				s.invites.Add(1)
				s.first.CompareAndSwap(0, time.Now().UnixNano())
			}
			if s.mode.Load() == stubDead {
				continue
			}
			if strings.HasPrefix(m, "OPTIONS ") && s.mode.Load() == stubSilentOptions {
				continue
			}
			if strings.HasPrefix(m, "OPTIONS ") {
				status := "200 OK"
				if s.mode.Load() == stubRefusesOptions {
					status = "404 Not Found"
				}
				p.send(sbcPort, fixLength(strings.ReplaceAll(reply(m, status, "", false), "TRUNKIP", e.ip)))
				continue
			}
			if strings.HasPrefix(m, "INVITE ") && s.mode.Load() == stubDecline {
				p.send(sbcPort, fixLength(reply(m, "486 Busy Here", "", false)))
				continue
			}
			if s.mode.Load() == stubDecline {
				continue // the ACKs of its 486s: nobody reads them, and a full channel would stop it answering the probes
			}
			if strings.HasPrefix(m, "INVITE ") && s.mode.Load() == stubBusy {
				p.send(sbcPort, fixLength(reply(m, "503 Service Unavailable", "", false)))
				s.msgs <- "BUSY " + m
				continue
			}
			s.msgs <- m
		}
	}()
	return s
}

// nextInvite waits for an INVITE at either stub and returns which one ("pri" or "sec"), whether it was refused (busy), and the message.
func nextInvite(pri, sec *stub, d time.Duration) (who string, busy bool, inv string) {
	end := time.After(d)
	for {
		select {
		case m := <-pri.msgs:
			if rest, ok := strings.CutPrefix(m, "BUSY "); ok {
				return "pri", true, rest
			}
			if strings.HasPrefix(m, "INVITE ") {
				return "pri", false, m
			}
		case m := <-sec.msgs:
			if rest, ok := strings.CutPrefix(m, "BUSY "); ok {
				return "sec", true, rest
			}
			if strings.HasPrefix(m, "INVITE ") {
				return "sec", false, m
			}
		case <-end:
			return "", false, ""
		}
	}
}

// failoverCall places one call and says which addresses saw an INVITE and what the caller was finally told. A refused INVITE
// (503 from a busy stub) is followed for up to 5 s by the next address's INVITE.
func (e *env) failoverCall(id string, pri, sec *stub, hangUp bool) string {
	return e.failoverCallTo("15551234567", id, pri, sec, hangUp)
}

func (e *env) failoverCallTo(number, id string, pri, sec *stub, hangUp bool) string {
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), "", 1, nil, ""))
	var path []string
	var answered *stub
	sawRR, anchored := false, false
	for i := 0; i < 3; i++ {
		who, busy, inv := nextInvite(pri, sec, 6*time.Second)
		if who == "" {
			break
		}
		if busy {
			path = append(path, who+":503")
			continue
		}
		s := pri
		if who == "sec" {
			s = sec
		}
		s.p.send(sbcPort, fixLength(strings.ReplaceAll(reply(inv, "200 OK", "tt"+id, true), "TRUNKIP", e.ip)))
		path = append(path, who+":200")
		sawRR = strings.Contains(inv, "Record-Route:")
		anchored = !strings.Contains(inv, "m=audio 40000 ") // the caller's own media port would mean the SBC's rewrite was lost
		answered = s
		break
	}
	status := "none"
	var rr string
	if m := e.caller.recvMatching(4*time.Second, func(m string) bool {
		// the final answer to this call's INVITE (not a late answer to an earlier call's BYE)
		return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") &&
			strings.Contains(m, "Call-ID: "+id+"@probe") && strings.Contains(m, "CSeq: 1 INVITE")
	}); m != "" {
		status = strings.ReplaceAll(firstLine(m), " ", "_")
		if rrs := headers(m, "Record-Route"); len(rrs) > 0 {
			rr = rrs[0]
		}
	}
	out := fmt.Sprintf("%s=%s caller=%s invite_has_record_route=%v media_anchored=%v", id, strings.Join(path, ">"), status, sawRR, anchored)
	if answered != nil && rr != "" && hangUp {
		e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+id, 1, []string{rr}, ""))
		e.caller.send(sbcPort, c.request("BYE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+id, 2, []string{rr}, ""))
		bye := "none"
		end := time.After(3 * time.Second)
	wait:
		for {
			select {
			case m := <-answered.msgs:
				if strings.HasPrefix(m, "BYE ") {
					bye = "ok"
					answered.p.send(sbcPort, fixLength(reply(m, "200 OK", "", false)))
					break wait
				}
			case <-end:
				break wait
			}
		}
		out += " bye_at_answering_address=" + bye
		_ = e.caller.recvMatching(2*time.Second, func(m string) bool { return strings.Contains(m, "CSeq: 2 BYE") }) // the answer to the hang-up
	}
	return out
}

// failover runs the calls of the multi-address trunk scenario: the primary first, a refusing primary, a dead one (after the
// SBC noticed), and the primary back.
func (e *env) failover() string {
	pri := e.startStub(e.trunk)
	secPeer, err := listen(e.ip, e.ip, secondTrunkPort)
	if err != nil {
		return "error:" + err.Error()
	}
	sec := e.startStub(secPeer)
	res := []string{e.failoverCall("c1", pri, sec, true)}

	pri.mode.Store(stubBusy)
	res = append(res, e.failoverCall("c2", pri, sec, true))

	pri.mode.Store(stubDead)
	time.Sleep(22 * time.Second) // two missed pings 5 s apart, and a margin
	res = append(res, e.failoverCall("c3", pri, sec, false))

	pri.mode.Store(stubUp)
	time.Sleep(14 * time.Second) // the next ping brings it back
	res = append(res, e.failoverCall("c4", pri, sec, false))

	pri.mode.Store(stubRefusesOptions)
	time.Sleep(14 * time.Second) // two probes: an address that answers them with an error is alive
	res = append(res, e.failoverCall("c5", pri, sec, false))
	return strings.Join(res, " ")
}

// lastResort places one call to a trunk that never answers an OPTIONS, while its other address answers nothing at all: once the probes have given up on both, the
// call still goes to the trunk.
func (e *env) lastResort() string {
	pri := e.startStub(e.trunk)
	secPeer, err := listen(e.ip, e.ip, secondTrunkPort)
	if err != nil {
		return "error:" + err.Error()
	}
	sec := e.startStub(secPeer)
	pri.mode.Store(stubSilentOptions)
	sec.mode.Store(stubDead)
	time.Sleep(22 * time.Second) // two missed pings 5 s apart, and a margin
	return e.failoverCall("p1", pri, sec, false)
}

// lastResort911 places one call to 911 while the trunk's own address says nothing to anything, probes included, and the other address is up: the call is tried at
// the trunk first and then at the other one.
func (e *env) lastResort911() string {
	pri := e.startStub(e.trunk)
	secPeer, err := listen(e.ip, e.ip, secondTrunkPort)
	if err != nil {
		return "error:" + err.Error()
	}
	sec := e.startStub(secPeer)
	pri.mode.Store(stubDead)
	time.Sleep(22 * time.Second) // two missed pings 5 s apart, and a margin
	res := e.failoverCallTo("911", "e1", pri, sec, true)
	at := pri.first.Load()
	return res + fmt.Sprintf(" trunk_tried_first=%v", at != 0 && at < sec.first.Load())
}

// distribution places n calls to a trunk of two addresses that decline every call with 486 (nothing is held afterwards, and a 486 does not
// hand the call to the other address) and says how many INVITEs each address got.
func (e *env) distribution(n int, number string) string {
	pri := e.startStub(e.trunk)
	secPeer, err := listen(e.ip, e.ip, secondTrunkPort)
	if err != nil {
		return "error:" + err.Error()
	}
	sec := e.startStub(secPeer)
	pri.mode.Store(stubDecline)
	sec.mode.Store(stubDecline)
	time.Sleep(1500 * time.Millisecond) // both addresses answered their first probe
	refused := 0
	var other []string
	for i := 0; i < n; i++ {
		time.Sleep(40 * time.Millisecond) // 25 calls a second: under the limit of the SBC on INVITEs from one source
		c := &call{id: fmt.Sprintf("dist%d", i), fromTag: fmt.Sprintf("fdist%d", i), ip: e.ip}
		e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), "", 1, nil, ""))
		if got := e.caller.recvMatching(3*time.Second, func(m string) bool {
			return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 100") && strings.Contains(m, "Call-ID: "+c.id+"@probe")
		}); strings.HasPrefix(got, "SIP/2.0 486") {
			refused++
		} else {
			other = append(other, fmt.Sprintf("%d:%s", i, strings.ReplaceAll(firstLine(got), " ", "_")))
		}
	}
	return fmt.Sprintf("pri=%d sec=%d refused=%d other=%s", pri.invites.Load(), sec.invites.Load(), refused, strings.Join(other, ","))
}
