// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// pumped is what the two peers received while the probe played the trunk and the callers for a while.
type pumped struct{ trunk, caller []string }

func (p pumped) trunkFirst(prefix, callID string) string { return firstMatch(p.trunk, prefix, callID) }
func (p pumped) callerFirst(prefix, callID string) string {
	return firstMatch(p.caller, prefix, callID)
}

func firstMatch(msgs []string, prefix, callID string) string {
	for _, m := range msgs {
		if strings.HasPrefix(m, prefix) && strings.Contains(m, "Call-ID: "+callID+"@probe") {
			return m
		}
	}
	return ""
}

// pump plays the trunk (an INVITE is answered 200 unless its Call-ID is in ring, which is left ringing and kept in held; a CANCEL gets 200 and its INVITE
// 487; a BYE gets 200) and the callers (a BYE gets 200) for d, and returns everything that arrived.
func (e *env) pump(d time.Duration, ring map[string]bool, held map[string]string) pumped {
	var out pumped
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if m := e.trunk.recv(60 * time.Millisecond); m != "" {
			out.trunk = append(out.trunk, m)
			switch {
			case strings.HasPrefix(m, "INVITE "):
				id := headers(m, "Call-ID")[0]
				if ring[strings.TrimSuffix(id, "@probe")] {
					held[id] = m
					e.trunkReply(m, "180 Ringing", "tt"+strings.TrimSuffix(id, "@probe"), true)
				} else {
					e.trunkReply(m, "200 OK", "tt"+strings.TrimSuffix(id, "@probe"), true)
				}
			case strings.HasPrefix(m, "CANCEL "):
				e.trunkReply(m, "200 OK", "", false)
				if inv := held[headers(m, "Call-ID")[0]]; inv != "" {
					e.trunkReply(inv, "487 Request Terminated", "tt"+strings.TrimSuffix(headers(m, "Call-ID")[0], "@probe"), false)
				}
			case strings.HasPrefix(m, "BYE "):
				e.trunkReply(m, "200 OK", "", false)
			}
		}
		if m := e.caller.recv(60 * time.Millisecond); m != "" {
			out.caller = append(out.caller, m)
			if strings.HasPrefix(m, "BYE ") {
				e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(m, "200 OK", "", false), "TRUNKIP", e.ip)))
			}
		}
	}
	return out
}

func reasonOf(m string) string {
	if m == "" {
		return "none"
	}
	r := headers(m, "Reason")
	if len(r) != 1 {
		return fmt.Sprintf("lines=%d", len(r))
	}
	return strings.ReplaceAll(r[0], " ", "")
}

// leaks says whether a message names an address of the SBC's inside (a Reason or a Warning is the place a leak would be): none of the headers it adds outside the usual ones.
func (e *env) reasonLeaks(m string) bool {
	for _, r := range headers(m, "Reason") {
		if strings.Contains(r, e.ip) || strings.Contains(r, "carrier") {
			return true
		}
	}
	return false
}

// preempt: a trunk capped at 3 calls (with the key preemption, which has no effect). Two regular calls are answered (A, B), a third rings (C), a regular call over
// the cap is refused (D, plain 503). Then emergency calls, none of which may end a call: E, F and G dial 911, H has a strong marker, I dials 911 again; each goes
// over the cap and reaches the trunk at once. W has a weak marker only (Priority: emergency) and is refused.
func (e *env) preempt() string {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	for _, id := range []string{"pvA", "pvB"} {
		if _, _, ok := e.establish(id); !ok {
			return "setup failed for " + id
		}
	}
	held := map[string]string{}
	ring := map[string]bool{"pvC": true}
	_, c := e.invite("pvC")
	e.caller.send(sbcPort, c)
	e.pump(500*time.Millisecond, ring, held)
	st, seen := e.cacCall("pvD", "")
	add("D=%s,trunk=%v", st, seen)

	e.caller.send(sbcPort, e.emergencyInvite("pvE", "number"))
	p := e.pump(2500*time.Millisecond, ring, held)
	cancel := p.trunkFirst("CANCEL ", "pvC")
	add("E:cancel=%v,noReason=%v", cancel != "", len(headers(cancel, "Reason")) == 0)
	add("E:c487=%v,eAtTrunk=%v,e200=%v", p.callerFirst("SIP/2.0 487", "pvC") != "", p.trunkFirst("INVITE ", "pvE") != "", p.callerFirst("SIP/2.0 200", "pvE") != "")

	e.caller.send(sbcPort, e.emergencyInvite("pvF", "number"))
	p = e.pump(3500*time.Millisecond, nil, held)
	for _, v := range []string{"pvB"} {
		tb, cb := p.trunkFirst("BYE ", v), p.callerFirst("BYE ", v)
		add("F:byeTrunk=%v,reason=%s,byeCaller=%v,reason=%s,leak=%v", tb != "", reasonOf(tb), cb != "", reasonOf(cb), e.reasonLeaks(tb) || e.reasonLeaks(cb))
	}
	add("F:fAtTrunk=%v,noByeForA=%v,noCancelForF=%v,noByeForE=%v", p.trunkFirst("INVITE ", "pvF") != "", p.trunkFirst("BYE ", "pvA") == "", p.trunkFirst("CANCEL ", "pvF") == "", p.trunkFirst("BYE ", "pvE") == "")

	e.caller.send(sbcPort, e.emergencyInvite("pvG", "number"))
	p = e.pump(3500*time.Millisecond, nil, held)
	add("G:byeTrunk=%v,byeCaller=%v,gAtTrunk=%v,noEndForEmergency=%v", p.trunkFirst("BYE ", "pvA") != "", p.callerFirst("BYE ", "pvA") != "", p.trunkFirst("INVITE ", "pvG") != "",
		p.trunkFirst("BYE ", "pvE") == "" && p.trunkFirst("BYE ", "pvF") == "" && p.trunkFirst("CANCEL ", "pvG") == "" && p.trunkFirst("CANCEL ", "pvF") == "")

	e.caller.send(sbcPort, e.emergencyInvite("pvH", "rph"))
	p = e.pump(2500*time.Millisecond, nil, held)
	cancels, byes := p.ended()
	add("H:hAtTrunk=%v,h200=%v,noEnd=%v", p.trunkFirst("INVITE ", "pvH") != "", p.callerFirst("SIP/2.0 200", "pvH") != "", cancels+byes == 0)

	e.caller.send(sbcPort, e.emergencyInvite("pvW", "priority"))
	p = e.pump(2500*time.Millisecond, nil, held)
	cancels, byes = p.ended()
	add("W:first=%q,wAtTrunk=%v,noEnd=%v", firstLine(p.callerFirst("SIP/2.0 503", "pvW")), p.trunkFirst("INVITE ", "pvW") != "", cancels+byes == 0)

	e.caller.send(sbcPort, e.emergencyInvite("pvI", "number"))
	p = e.pump(2500*time.Millisecond, nil, held)
	cancels, byes = p.ended()
	add("I:iAtTrunk=%v,i200=%v,noEnd=%v", p.trunkFirst("INVITE ", "pvI") != "", p.callerFirst("SIP/2.0 200", "pvI") != "", cancels+byes == 0)
	return strings.Join(out, " ")
}

// ended counts what the trunk was told to end: the CANCELs and the BYEs it received.
func (p pumped) ended() (cancels, byes int) {
	for _, m := range p.trunk {
		switch {
		case strings.HasPrefix(m, "CANCEL "):
			cancels++
		case strings.HasPrefix(m, "BYE "):
			byes++
		}
	}
	return cancels, byes
}
