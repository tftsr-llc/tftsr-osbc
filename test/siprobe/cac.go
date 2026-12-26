// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// cacCall sends one INVITE (an emergency one of the variant marker, when it is set) and answers it at the trunk if it arrives there. It returns
// what the caller was finally told and whether the trunk saw the INVITE. An answered call is left standing (no ACK, no BYE).
func (e *env) cacCall(id, marker string) (status string, atTrunk bool) {
	_, msg := e.invite(id)
	if marker != "" {
		msg = e.emergencyInvite(id, marker)
	}
	e.caller.send(sbcPort, msg)
	inv := e.trunk.recvMatching(1500*time.Millisecond, func(m string) bool {
		return strings.HasPrefix(m, "INVITE ") && strings.Contains(m, "Call-ID: "+id+"@probe")
	})
	if inv != "" {
		e.trunkReply(inv, "200 OK", "tt"+id, true)
	}
	m := e.caller.recvMatching(3*time.Second, func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") && strings.Contains(m, "Call-ID: "+id+"@probe")
	})
	if m == "" {
		return "none", inv != ""
	}
	return strings.Fields(m)[1], inv != ""
}

// cac fills a trunk capped at 3 calls with 1 reserved for emergency calls: two regular calls are admitted, the third is refused
// before the trunk sees it, an emergency call (by its marker) takes the reserved place, the next one is refused too (a marker alone passes no limit), and a call
// that dials 911 goes on over the cap.
func (e *env) cac() string {
	var out []string
	for _, step := range []struct {
		id, marker string
	}{{"cacA", ""}, {"cacB", ""}, {"cacC", ""}, {"cacD", "rph"}, {"cacE", "rph"}, {"cacF", "number"}} {
		st, seen := e.cacCall(step.id, step.marker)
		out = append(out, fmt.Sprintf("%s=%s,trunk=%v", step.id, st, seen))
	}
	return strings.Join(out, " ")
}
