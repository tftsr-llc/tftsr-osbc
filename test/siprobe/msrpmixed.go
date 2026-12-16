// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

// messageDoc is the message stream of a description as a description of its own, so that it can be read; "" when there is not exactly one.
func messageDoc(b string) string {
	if strings.Count(b, "m=message ") != 1 {
		return ""
	}
	head, section := "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\n", b[strings.Index(b, "m=message "):]
	if end := strings.Index(section, "\r\nm="); end >= 0 {
		section = section[:end+2]
	}
	c := strings.Index(section, "c=IN ")
	if c < 0 {
		return ""
	}
	line, _, _ := strings.Cut(section[c:], "\r\n")
	return head + line + "\r\nt=0 0\r\n" + section[:c] + section[c+len(line)+2:]
}

// relayed says what is wrong with a description one side was given of the other's: the audio, and a message stream that names the relay and nothing of the other side.
func relayed(b, otherSession string, otherPort int) (msrp.SDP, string) {
	if !strings.Contains(b, "m=audio ") || strings.Contains(b, otherSession) || strings.Contains(b, fmt.Sprint(":", otherPort)) || strings.Contains(b, fmt.Sprint(" ", otherPort, " ")) {
		return msrp.SDP{}, fmt.Sprintf("%q", b)
	}
	d, err := msrp.ParseSDP(messageDoc(b))
	if err != nil {
		return d, fmt.Sprintf("%v: %q", err, b)
	}
	return d, ""
}

// msrpMixedRelayed: audio and MSRP to a trunk that takes it. Each side is given the relay's stream in the other's place, text crosses both ways, the stream
// stays as it is through holds from either side, and a changed one ends the text while the offer's audio goes through.
func (e *env) msrpMixedRelayed() string {
	const audio, audioHeld = "m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n", "m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendonly\r\n"
	callerDoc := msrpDoc(e.ip, msrpCallerPort, "callersess", "active")
	trunkDoc := msrpDoc(e.ip, msrpTrunkPort, "trunksess", "active")
	offer := callerDoc + audio
	answer := trunkDoc + "m=audio 45000 RTP/AVP 0\r\n"
	c := &call{id: "mr1", fromTag: "fmr1", ip: e.ip, sdpBody: offer}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the trunk saw no INVITE: " + firstLine(e.caller.recvMatching(time.Second, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0 100") }))
	}
	toTrunk, w := relayed(bodyOf(inv), "callersess", msrpCallerPort)
	if w != "" {
		return "FAIL the trunk's offer: " + w
	}
	e.trunkReplyBody(inv, "200 OK", "ttmr", answer)
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return "FAIL the caller got no 200"
	}
	toCaller, w := relayed(bodyOf(ok200), "trunksess", msrpTrunkPort)
	if w != "" {
		return "FAIL the caller's answer: " + w
	}
	rr := rrs[0]
	inDialog := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
	e.caller.send(sbcPort, c.request("ACK", inDialog, "ttmr", 1, []string{rr}, ""))
	if e.trunk.recvMatching(2*time.Second, isRequest("ACK")) == "" {
		return "FAIL the trunk got no ACK"
	}

	callerMe := msrp.URI{Host: e.ip, Port: msrpCallerPort, Session: "callersess"}
	trunkMe := msrp.URI{Host: e.ip, Port: msrpTrunkPort, Session: "trunksess"}
	cp, err := msrpDial(e.ip, toCaller.Port, callerMe, toCaller.Path[0])
	if err != nil {
		return "FAIL the caller cannot connect: " + err.Error()
	}
	tp, err := msrpDial(e.ip, toTrunk.Port, trunkMe, toTrunk.Path[0])
	if err != nil {
		return "FAIL the trunk cannot connect: " + err.Error()
	}
	if err := cp.bind(); err != nil {
		return "FAIL caller bind: " + err.Error()
	}
	if err := tp.bind(); err != nil {
		return "FAIL trunk bind: " + err.Error()
	}
	n := 0
	says := func() string { return crossText(cp, tp, &n) }
	if w := says(); w != "" {
		return "FAIL " + w
	}

	// a hold from the caller: the same stream on both sides
	c.sdpBody = callerDoc + audioHeld
	e.caller.send(sbcPort, c.request("INVITE", inDialog, "ttmr", 2, []string{rr}, ""))
	re := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if d, w := relayed(bodyOf(re), "callersess", msrpCallerPort); w != "" || d.Port != toTrunk.Port || d.Path[0] != toTrunk.Path[0] || !strings.Contains(bodyOf(re), "a=sendonly") {
		return fmt.Sprintf("FAIL the caller's hold at the trunk: %s %q", w, bodyOf(re))
	}
	e.trunkReplyBody(re, "200 OK", "ttmr", answer)
	okHold := e.caller.recvMatching(3*time.Second, isStatus("200"))
	if d, w := relayed(bodyOf(okHold), "trunksess", msrpTrunkPort); w != "" || d.Path[0] != toCaller.Path[0] {
		return fmt.Sprintf("FAIL the answer to the hold: %s %q", w, bodyOf(okHold))
	}
	e.caller.send(sbcPort, c.request("ACK", inDialog, "ttmr", 2, []string{rr}, ""))
	e.trunk.recvMatching(2*time.Second, isRequest("ACK"))

	// a hold from the trunk
	e.trunk.send(sbcPort, e.trunkInvite(inv, "ttmr", answer+"a=sendonly\r\n"))
	held := e.caller.recvMatching(3*time.Second, isRequest("INVITE"))
	if d, w := relayed(bodyOf(held), "trunksess", msrpTrunkPort); w != "" || d.Path[0] != toCaller.Path[0] {
		return fmt.Sprintf("FAIL the trunk's hold at the caller: %s %q", w, bodyOf(held))
	}
	e.trunkReply(held, "100 Trying", "", false) // only to stop the retransmissions while the answer is made
	back := reply(held, "200 OK", "", false)
	head, _, _ := strings.Cut(back, "\r\n\r\n")
	e.caller.send(sbcPort, fixLength(head+"\r\n\r\n"+callerDoc+audio+"a=recvonly\r\n"))
	okBack := e.trunk.recvMatching(3*time.Second, isStatus("200"))
	if d, w := relayed(bodyOf(okBack), "callersess", msrpCallerPort); w != "" || d.Path[0] != toTrunk.Path[0] {
		return fmt.Sprintf("FAIL the caller's answer at the trunk: %s %q", w, bodyOf(okBack))
	}
	if w := says(); w != "" {
		return "FAIL after the holds: " + w
	}

	// an offer with another stream that the trunk refuses changes nothing: the session stands
	c.sdpBody = msrpDoc(e.ip, msrpCallerPort+1, "othersess", "active") + audioHeld
	e.caller.send(sbcPort, c.request("INVITE", inDialog, "ttmr", 3, []string{rr}, ""))
	refused := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if refused == "" {
		return "FAIL the offer to be refused did not arrive"
	}
	e.trunkReply(refused, "488 Not Acceptable Here", "ttmr", false)
	if e.caller.recvMatching(3*time.Second, isStatus("488")) == "" {
		return "FAIL the caller got no 488"
	}
	e.caller.send(sbcPort, c.request("ACK", inDialog, "ttmr", 3, []string{rr}, ""))
	if w := says(); w != "" {
		return "FAIL after a refused offer: " + w
	}

	// another stream in a later offer ends the text, and the offer's audio goes through as any other
	c.sdpBody = msrpDoc(e.ip, msrpCallerPort+1, "othersess", "active") + audioHeld
	e.caller.send(sbcPort, c.request("INVITE", inDialog, "ttmr", 4, []string{rr}, ""))
	moved := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if b := bodyOf(moved); !strings.Contains(b, "m=message 0 ") || strings.Contains(b, "msrp://") || !strings.Contains(b, "a=sendonly") {
		return fmt.Sprintf("FAIL the changed offer at the trunk: %q %s", b, firstLine(e.caller.recvMatching(time.Second, isStatus("4"))))
	}
	e.trunkReplyBody(moved, "200 OK", "ttmr", "v=0\r\no=- 2 3 IN IP4 "+e.ip+"\r\ns=-\r\nc=IN IP4 "+e.ip+"\r\nt=0 0\r\n"+msrpDeclined+"m=audio 45000 RTP/AVP 0\r\na=recvonly\r\n")
	okMoved := e.caller.recvMatching(3*time.Second, isStatus("200"))
	if w := declined(bodyOf(okMoved)); w != "" {
		return "FAIL the answer to the changed offer: " + w
	}
	e.caller.send(sbcPort, c.request("ACK", inDialog, "ttmr", 4, []string{rr}, ""))
	e.trunk.recvMatching(2*time.Second, isRequest("ACK"))
	// the text ended with it: the connections close
	_ = cp.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		if _, err := cp.r.ReadByte(); err != nil {
			if strings.Contains(err.Error(), "timeout") {
				return "FAIL the caller's text connection stays"
			}
			break
		}
	}

	e.caller.send(sbcPort, c.request("BYE", inDialog, "ttmr", 5, []string{rr}, ""))
	bye := e.trunk.recvMatching(3*time.Second, isRequest("BYE"))
	if bye == "" {
		return "FAIL the BYE did not arrive"
	}
	e.trunkReply(bye, "200 OK", "", false)
	if e.caller.recvMatching(3*time.Second, isStatus("200")) == "" {
		return "FAIL no 200 to the BYE"
	}
	return "OK"
}

// crossText sends a message each way; what else is on a connection (the answers to earlier messages) is passed over.
func crossText(a, b *msrpPeer, n *int) string {
	for _, x := range []struct{ from, to *msrpPeer }{{a, b}, {b, a}} {
		*n++
		text := fmt.Sprint("line ", *n)
		if err := x.from.send(fmt.Sprint("x", *n), text); err != nil {
			return err.Error()
		}
		for {
			f, err := x.to.read()
			if err != nil {
				return "not read: " + err.Error()
			}
			if f.Method == "SEND" && string(f.Body) == text {
				break
			}
		}
	}
	return ""
}

// msrpMoved: the call's first destination ("one" of the list) refuses it and the second takes it. A destination that takes MSRP is offered a text session of
// its own (textAtOne and textAtTwo say what each takes), another the audio alone, and the caller is answered accordingly.
func (e *env) msrpMoved(textAtOne, textAtTwo bool) string {
	t, err := e.listTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	const audio = "m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
	c := &call{id: "mv1", fromTag: "fmv1", ip: e.ip, sdpBody: msrpDoc(e.ip, msrpCallerPort, "callersess", "active") + audio}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	first := t.peers["one"].recvMatching(3*time.Second, isRequest("INVITE"))
	if first == "" {
		return "FAIL the first trunk saw no INVITE: " + firstLine(e.caller.recvMatching(time.Second, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0 100") }))
	}
	var before msrp.SDP
	if textAtOne {
		var w string
		if before, w = relayed(bodyOf(first), "callersess", msrpCallerPort); w != "" {
			return "FAIL the first trunk's offer: " + w
		}
	} else if strings.Contains(bodyOf(first), "message ") {
		return "FAIL the first trunk is offered text: " + bodyOf(first)
	}
	t.peers["one"].send(sbcPort, e.ovReply(t, "one", first, "503 Refused", "tone", false))
	inv := t.peers["two"].recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the second trunk saw no INVITE"
	}
	var toTrunk msrp.SDP
	answer := "v=0\r\no=- 2 2 IN IP4 " + e.ip + "\r\ns=-\r\nc=IN IP4 " + e.ip + "\r\nt=0 0\r\nm=audio 45000 RTP/AVP 0\r\n"
	if textAtTwo {
		var w string
		if toTrunk, w = relayed(bodyOf(inv), "callersess", msrpCallerPort); w != "" {
			return "FAIL the second trunk's offer: " + w
		}
		if textAtOne && toTrunk.Path[0] == before.Path[0] {
			return "FAIL the second trunk is given the first's session"
		}
		answer = msrpDoc(e.ip, msrpTrunkPort, "trunksess", "active") + "m=audio 45000 RTP/AVP 0\r\n"
	} else if strings.Contains(bodyOf(inv), "message ") || !strings.Contains(bodyOf(inv), "m=audio ") {
		return "FAIL the second trunk's offer: " + bodyOf(inv)
	}
	r := strings.Replace(reply(inv, "200 OK", "ttmv", true), fmt.Sprintf("@TRUNKIP:%d>", trunkPort), fmt.Sprintf("@TRUNKIP:%d>", t.ports["two"]), 1)
	head, _, _ := strings.Cut(strings.ReplaceAll(r, "TRUNKIP", e.ip), "\r\n\r\n")
	t.peers["two"].send(sbcPort, fixLength(head+"\r\n\r\n"+answer))
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return "FAIL the caller got no 200"
	}
	contact := fmt.Sprintf("sip:trunk@%s:%d", e.ip, t.ports["two"])
	e.caller.send(sbcPort, c.request("ACK", contact, "ttmv", 1, []string{rrs[0]}, ""))
	if t.peers["two"].recvMatching(3*time.Second, isRequest("ACK")) == "" {
		return "FAIL the second trunk got no ACK"
	}
	if textAtTwo {
		toCaller, w := relayed(bodyOf(ok200), "trunksess", msrpTrunkPort)
		if w != "" {
			return "FAIL the caller's answer: " + w
		}
		cp, err := msrpDial(e.ip, toCaller.Port, msrp.URI{Host: e.ip, Port: msrpCallerPort, Session: "callersess"}, toCaller.Path[0])
		if err != nil {
			return "FAIL the caller cannot connect: " + err.Error()
		}
		tp, err := msrpDial(e.ip, toTrunk.Port, msrp.URI{Host: e.ip, Port: msrpTrunkPort, Session: "trunksess"}, toTrunk.Path[0])
		if err != nil {
			return "FAIL the trunk cannot connect: " + err.Error()
		}
		if err := cp.bind(); err != nil {
			return "FAIL caller bind: " + err.Error()
		}
		if err := tp.bind(); err != nil {
			return "FAIL trunk bind: " + err.Error()
		}
		n := 0
		if w := crossText(cp, tp, &n); w != "" {
			return "FAIL " + w
		}
	} else if w := declined(bodyOf(ok200)); w != "" {
		return "FAIL the caller's answer: " + w
	}
	e.caller.send(sbcPort, c.request("BYE", contact, "ttmv", 2, []string{rrs[0]}, ""))
	bye := t.peers["two"].recvMatching(3*time.Second, isRequest("BYE"))
	if bye == "" {
		return "FAIL the BYE did not arrive"
	}
	t.peers["two"].send(sbcPort, e.ovReply(t, "two", bye, "200 OK", "", false))
	if e.caller.recvMatching(3*time.Second, isStatus("200")) == "" {
		return "FAIL no 200 to the BYE"
	}
	return "OK"
}
