// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// Calls that move from one node of a pair to the other while they stand: the caller and the trunk of a call that was set up through the SBC of this container
// go on with the SBC whose address is in the file /work/moved-to, as they do when the virtual address moves.

// moveTo makes the caller and the trunk speak with the SBC at ip, and gives the Route of the call that goes with it.
func (e *env) moveTo(ip, rr string) string {
	old := e.caller.ip
	e.caller.ip, e.trunk.ip = ip, ip
	return strings.ReplaceAll(rr, old, ip)
}

// waitMove waits for the test to move the calls: the address of the other SBC.
func waitMove() (string, bool) {
	if !waitFor("moved", 200*time.Second) {
		return "", false
	}
	b, err := os.ReadFile(workDir + "/moved-to") //nolint:gosec // a file of the test's own directory
	_ = os.Remove(workDir + "/moved")
	return strings.TrimSpace(string(b)), err == nil
}

// dial911 makes the number called the emergency number.
func dial911(m string) string { return strings.Replace(m, "sip:15551234567@", "sip:911@", 1) }

// movedCall is a call to 911 that is set up here and goes on through the other node. by says how it ends there: "caller" and "trunk" hang up, "sbc" waits for the BYEs the other
// node sends. "back-" before it moves the call a second time, back to this node.
func (e *env) movedCall(by string) string {
	by, back := strings.CutPrefix(by, "back-")
	number := dial911
	if e.trunkLate > 0 { // an emergency call takes no part in a parallel rule
		number = func(m string) string { return m }
	}
	c, rr, ok := e.establishWith("mv1", number)
	if !ok {
		return "FAIL establish: " + e.estFail
	}
	signal("established")
	moves := 1
	if back {
		moves = 2
	}
	for i := range moves {
		ip, ok := waitMove()
		if !ok {
			return "FAIL not-moved"
		}
		rr = e.moveTo(ip, rr)
		signal(fmt.Sprintf("moved-%d", i+1))
	}
	return e.movedEnd(c, rr, by)
}

func (e *env) movedEnd(c *call, rr, by string) string {
	switch by {
	case "reinvite":
		if got := e.trunkReinvites(c, rr); got != "reached" {
			return "re-INVITE " + got
		}
		return e.trunkHangsUp(c, rr)
	case "caller":
		return e.byeWorks(c, rr)
	case "trunk":
		return e.trunkHangsUp(c, rr)
	}
	return e.byesFromTheSBC()
}

// movedRinging is a call that rings when its node is lost: the trunk answers to the other one.
func (e *env) movedRinging() string {
	_, invite := e.invite("mvr1")
	e.caller.send(sbcPort, dial911(invite))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL no-invite"
	}
	e.trunkReply(inv, "180 Ringing", "ttmvr1", true)
	if e.caller.recvMatching(3*time.Second, isStatus("180")) == "" {
		return "FAIL no-ringing"
	}
	signal("established")
	ip, ok := waitMove()
	if !ok {
		return "FAIL not-moved"
	}
	e.moveTo(ip, "")
	e.trunkReply(inv, "200 OK", "ttmvr1", true)
	if e.caller.recvMatching(2*time.Second, isStatus("200")) != "" {
		return "answered"
	}
	return "not-answered"
}

// movedFar is movedCall for a call that another trunk took than the one its INVITE went to at first: the trunk on the port of the second one of a list.
func (e *env) movedFar(by string) string {
	p, err := listen(e.ip, e.ip, listPort+1)
	if err != nil {
		return "ERROR " + err.Error()
	}
	e.trunk, e.trunkLate = p, 6*time.Second
	return e.movedCall(by)
}

// trunkReinvites is a re-INVITE of the trunk: "reached" when the caller gets it, else what the trunk is told.
func (e *env) trunkReinvites(c *call, rr string) string {
	body := sdp(e.ip, 41000)
	e.trunk.send(sbcPort, fmt.Sprintf("INVITE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKtrunkre\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
		"From: <sip:callee@%s>;tag=tt%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 40 INVITE\r\nContact: <sip:trunk@%s:%d>\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
		e.ip, callerPort, e.ip, trunkPort, rr, e.ip, c.id, e.ip, c.fromTag, c.id, e.ip, trunkPort, len(body), body))
	if got := e.caller.recvMatching(3*time.Second, isRequest("INVITE")); got != "" {
		e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(got, "488 Not Acceptable Here", "", false), "TRUNKIP", e.ip)))
		e.trunk.recvMatching(3*time.Second, isStatus("488"))
		return "reached"
	}
	return firstLine(e.trunk.recvMatching(time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 100") }))
}

// movedLate is movedCall for a call whose INVITE has no description of media: the answer has the offer, and the ACK the answer.
func (e *env) movedLate(by string) string {
	c := &call{id: "ml1", fromTag: "fml1", ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL no-invite"
	}
	e.trunkReply(inv, "200 OK", "ttml1", true)
	rrs := headers(e.caller.recvMatching(3*time.Second, isStatus("200")), "Record-Route")
	if len(rrs) == 0 {
		return "FAIL no-200"
	}
	body := sdp(e.ip, 40000)
	e.caller.send(sbcPort, strings.Replace(c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttml1", 1, rrs[:1], "Content-Type: application/sdp\r\n"),
		"Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body), 1))
	if e.trunk.recvMatching(3*time.Second, isRequest("ACK")) == "" {
		return "FAIL no-ack"
	}
	signal("established")
	ip, ok := waitMove()
	if !ok {
		return "FAIL not-moved"
	}
	rr := e.moveTo(ip, rrs[0])
	signal("moved-1")
	return e.movedEnd(c, rr, by)
}

// relaySession makes the relay of this node hold a session of the call, under the tag of the side that made the offer, as the copy of the sessions does on a pair.
func (e *env) relaySession(callID, tag string) string {
	body := sdp(e.ip, 41000)
	s := func(v string) string { return fmt.Sprintf("%d:%s", len(v), v) }
	r := ngAsk("d" + s("call-id") + s(callID) + s("command") + s("offer") + s("from-tag") + s(tag) + s("sdp") + s(body) + "e")
	if !strings.Contains(r, "6:result2:ok") {
		return "FAIL " + r
	}
	return ngCount()
}

// movedPreempt: the trunk is full of regular calls when they go on through the other node, and a call to 911 comes there: what is said is which call was ended, and how.
func (e *env) movedPreempt() string {
	for _, id := range []string{"pvA", "pvB", "pvC"} {
		if _, _, ok := e.establish(id); !ok {
			return "FAIL establish " + id
		}
	}
	signal("established")
	ip, ok := waitMove()
	if !ok {
		return "FAIL not-moved"
	}
	inv := e.emergencyInvite("pvE", "number")
	line, rest, _ := strings.Cut(inv, "\r\n")
	e.moveTo(ip, "")
	e.caller.send(sbcPort, strings.ReplaceAll(line, e.ip, ip)+"\r\n"+rest)
	p := e.pump(4*time.Second, nil, map[string]string{})
	_, byes := p.ended()
	tb, cb := p.trunkFirst("BYE ", "pvC"), p.callerFirst("BYE ", "pvC")
	return fmt.Sprintf("byes=%d trunk=%v,%s caller=%v,%s emergency=%v", byes, tb != "", reasonOf(tb), cb != "", reasonOf(cb), p.callerFirst("SIP/2.0 200", "pvE") != "")
}

// movedNamed is movedCall for a call whose two sides name themselves by a host name in their Contact, which only the SBC that saw the answer was told: the other one ends it.
func (e *env) movedNamed() string {
	named := func(m, side string) string {
		return strings.Replace(m, fmt.Sprintf("Contact: <sip:%s@%s:", side, e.ip), fmt.Sprintf("Contact: <sip:%s@%s.peer.example:", side, side), 1)
	}
	c := &call{id: "mn1", fromTag: "fmn1", ip: e.ip}
	e.caller.send(sbcPort, named(c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""), "caller"))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL no-invite"
	}
	e.trunk.send(sbcPort, named(fixLength(strings.ReplaceAll(reply(inv, "200 OK", "ttmn1", true), "TRUNKIP", e.ip)), "trunk"))
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	if ok200 == "" {
		return "FAIL no-200"
	}
	e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttmn1", 1, headers(ok200, "Record-Route"), ""))
	if e.trunk.recvMatching(3*time.Second, isRequest("ACK")) == "" {
		return "FAIL no-ack"
	}
	signal("established")
	ip, ok := waitMove()
	if !ok {
		return "FAIL not-moved"
	}
	e.moveTo(ip, "")
	signal("moved-1")
	return e.byesFromTheSBC()
}
