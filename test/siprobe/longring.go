// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// longRing rings one call for nine seconds (longer than the ring time of its test) and answers it then: "answered" when the caller gets the answer, else the reply
// the caller got meanwhile. kind: "number" dials 911, "marker" carries an emergency marker, "regular" neither. first is what the trunk says at once. far: the call
// is taken by the second destination of a list, which listens on its own port.
func (e *env) longRing(kind, first string, far bool) string {
	if far {
		p, err := listen(e.ip, e.ip, listPort+1)
		if err != nil {
			return "ERROR " + err.Error()
		}
		e.trunk = p
	}
	id := "lr-" + kind
	_, invite := e.invite(id)
	switch kind {
	case "number":
		invite = dial911(invite)
	case "marker":
		invite = addHeader(invite, "Resource-Priority: esnet.1")
	}
	e.caller.send(sbcPort, invite)
	inv := e.trunk.recvMatching(8*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the trunk got no INVITE"
	}
	e.trunkReply(inv, first, "tt"+id, true)
	final := func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") }
	if got := e.caller.recvMatching(9*time.Second, final); got != "" {
		return strings.Fields(firstLine(got))[1]
	}
	e.trunkReply(inv, "200 OK", "tt"+id, true)
	if e.caller.recvMatching(3*time.Second, isStatus("200")) == "" {
		return "FAIL the answer did not reach the caller"
	}
	return "answered"
}

// longRingCancel: a 911 call rings, the trunk then says nothing at all (it died), and the caller hangs up. The caller gets the 487: "<reply>".
func (e *env) longRingCancel() string {
	id := "lr-dead"
	c, invite := e.invite(id)
	e.caller.send(sbcPort, dial911(invite))
	inv := e.trunk.recvMatching(8*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the trunk got no INVITE"
	}
	e.trunkReply(inv, "180 Ringing", "tt"+id, true)
	if e.caller.recvMatching(3*time.Second, isStatus("180")) == "" {
		return "FAIL the caller got no 180"
	}
	c.branch = 0 // CANCEL reuses the INVITE's Via branch
	e.caller.send(sbcPort, c.request("CANCEL", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	got := e.caller.recvMatching(45*time.Second, func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 ") && strings.HasSuffix(strings.Join(headers(m, "CSeq"), ","), "INVITE") && !strings.HasPrefix(m, "SIP/2.0 1")
	})
	if got == "" {
		return "no final reply"
	}
	// the relay's session goes with the call (a moment after the reply)
	media := ngKnows(id+"@probe", "")
	for i := 0; i < 20 && media == "alive"; i++ {
		time.Sleep(200 * time.Millisecond)
		media = ngKnows(id+"@probe", "")
	}
	return strings.Fields(firstLine(got))[1] + " media=" + media
}

// ringHeld: a 911 call rings until something other than this probe ends it; the trunk answers the CANCEL. "<final reply to the caller>".
func (e *env) ringHeld() string {
	id := "lr-held"
	_, invite := e.invite(id)
	e.caller.send(sbcPort, dial911(invite))
	inv := e.trunk.recvMatching(8*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the trunk got no INVITE"
	}
	e.trunkReply(inv, "180 Ringing", "tt"+id, true)
	cancel := e.trunk.recvMatching(45*time.Second, isRequest("CANCEL"))
	if cancel == "" {
		return "FAIL the trunk got no CANCEL"
	}
	e.trunkReply(cancel, "200 OK", "tt"+id, false)
	e.trunkReply(inv, "487 Request Terminated", "tt"+id, false)
	got := e.caller.recvMatching(8*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") })
	if got == "" {
		return "no final reply"
	}
	return strings.Fields(firstLine(got))[1]
}
