// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// cacCall sends one INVITE (an emergency one when emergency is set) and answers it at the trunk if it arrives there. It returns
// what the caller was finally told and whether the trunk saw the INVITE. An answered call is left standing (no ACK, no BYE).
func (e *env) cacCall(id string, emergency bool) (status string, atTrunk bool) {
	var msg string
	if emergency {
		msg = e.emergencyInvite(id, "number")
	} else {
		_, msg = e.invite(id)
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
// before the trunk sees it, an emergency call takes the reserved place, and the next one is refused too.
func (e *env) cac() string {
	var out []string
	for _, step := range []struct {
		id        string
		emergency bool
	}{{"cacA", false}, {"cacB", false}, {"cacC", false}, {"cacD", true}, {"cacE", true}} {
		st, seen := e.cacCall(step.id, step.emergency)
		out = append(out, fmt.Sprintf("%s=%s,trunk=%v", step.id, st, seen))
	}
	return strings.Join(out, " ")
}
