// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// msrpHung: two calls with audio and MSRP while the relay answers nothing, one after the other. It prints how long each took to reach the trunk; the text of
// both is declined and the audio goes on.
func (e *env) msrpHung() string {
	const audio = "m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
	out := ""
	for i, name := range []string{"first", "second"} {
		c := &call{id: fmt.Sprint("hg", i), fromTag: fmt.Sprint("fhg", i), ip: e.ip, sdpBody: msrpDoc(e.ip, msrpCallerPort, "callersess", "active") + audio}
		start := time.Now()
		e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
		inv := e.trunk.recvMatching(4*time.Second, forCall(c.id, isRequest("INVITE")))
		took := time.Since(start)
		if inv == "" {
			return "FAIL the trunk saw no INVITE"
		}
		if b := bodyOf(inv); strings.Contains(b, "message ") || !strings.Contains(b, "m=audio ") {
			return "FAIL the trunk's offer: " + b
		}
		e.trunkReplyBody(inv, "486 Busy Here", "tthg", "")
		if e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("486"))) == "" {
			return "FAIL no 486"
		}
		out += fmt.Sprintf("%s=%d ", name, took.Milliseconds())
	}
	return strings.TrimSpace(out)
}
