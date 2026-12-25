// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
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
