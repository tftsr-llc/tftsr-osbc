// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// redirect: the trunk answers a call with 302 and a Contact naming an address of its choice. The result is what the caller was told
// and whether the trunk's Contact reached it.
func (e *env) redirect() string {
	c := &call{id: "rd1", fromTag: "frd1", ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL no-invite-at-trunk"
	}
	r302 := strings.ReplaceAll(reply(inv, "302 Moved Temporarily", "ttrd1", false), "Contact: <sip:trunk@TRUNKIP:5080>", "Contact: <sip:911@evil.example.net>")
	e.lastTrunkMsg = fixLength(r302)
	e.trunk.send(sbcPort, e.lastTrunkMsg)
	m := e.caller.recvMatching(4*time.Second, func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") && strings.Contains(m, "Call-ID: rd1@probe")
	})
	if m == "" {
		return "status=none"
	}
	return fmt.Sprintf("status=%s contact_leaked=%v", strings.ReplaceAll(firstLine(m), " ", "_"), strings.Contains(m, "evil.example.net"))
}

// redirect-reinvite: after a call is established the caller sends a re-INVITE and the trunk answers it with 302 and a Contact of its
// choice. The Contact must not reach the caller.
func (e *env) redirectReinvite() string {
	c, rr, ok := e.establish("rd2")
	if !ok {
		return "FAIL establish"
	}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttrd2", 2, []string{rr}, ""))
	inv := e.trunk.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "INVITE ") && strings.Contains(m, "CSeq: 2 INVITE") })
	if inv == "" {
		return "FAIL no-reinvite-at-trunk"
	}
	r302 := strings.ReplaceAll(reply(inv, "302 Moved Temporarily", "", false), "Contact: <sip:trunk@TRUNKIP:5080>", "Contact: <sip:911@evil.example.net>\r\nDiversion: <sip:evil@evil.example.net>;reason=unconditional")
	e.trunk.send(sbcPort, fixLength(r302))
	m := e.caller.recvMatching(4*time.Second, func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 3") && strings.Contains(m, "CSeq: 2 INVITE")
	})
	if m == "" {
		return "status=none"
	}
	return fmt.Sprintf("status=%s contact_leaked=%v", strings.ReplaceAll(firstLine(m), " ", "_"), strings.Contains(m, "evil.example.net"))
}
