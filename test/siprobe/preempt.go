// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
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

// preempt: a trunk capped at 3 calls with preemption. Two regular calls are answered (A, B), a third rings (C), a regular call over the cap is refused
// (D, plain 503). Then emergency calls: E preempts C (the one that rings: CANCEL, 487 to its caller), F preempts B (the newest answered one: BYE to both
// legs), G preempts A. H, known by its marker, finds only emergency calls and is refused with 503 "Emergency Call Failed" and Retry-After 1; I dials 911 and goes on over
// the cap. E, F, G and I reach the trunk at once.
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
	h := p.callerFirst("SIP/2.0 503", "pvH")
	add("H:first=%q,retryAfter=%v,hAtTrunk=%v", firstLine(h), strings.Join(headers(h, "Retry-After"), ","), p.trunkFirst("INVITE ", "pvH") != "")

	e.caller.send(sbcPort, e.emergencyInvite("pvI", "number"))
	p = e.pump(2500*time.Millisecond, nil, held)
	cancels, byes := p.ended()
	add("I:iAtTrunk=%v,i200=%v,noEnd=%v", p.trunkFirst("INVITE ", "pvI") != "", p.callerFirst("SIP/2.0 200", "pvI") != "", cancels+byes == 0)
	return strings.Join(out, " ")
}

// kc runs kamcmd in the probe's container (a fixed program, arguments of this file) and returns its output.
func kc(args ...string) string {
	out, _ := exec.CommandContext(context.Background(), "kamcmd", args...).CombinedOutput() //nolint:gosec // fixed program, arguments of this file
	return string(out)
}

// preemptFull fills the capped trunk: two regular calls answered (pvA, pvB) and a third that rings (pvC).
func (e *env) preemptFull() (ring map[string]bool, held map[string]string, ok bool) {
	for _, id := range []string{"pvA", "pvB"} {
		if _, _, ok := e.establish(id); !ok {
			return nil, nil, false
		}
	}
	held, ring = map[string]string{}, map[string]bool{"pvC": true}
	_, c := e.invite("pvC")
	e.caller.send(sbcPort, c)
	e.pump(500*time.Millisecond, ring, held)
	return ring, held, true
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

func (p pumped) invites(id string) (n int) {
	for _, m := range p.trunk {
		if strings.HasPrefix(m, "INVITE ") && strings.Contains(m, "Call-ID: "+id+"@probe") {
			n++
		}
	}
	return n
}

// preemptRefused: with the trunk full, an emergency INVITE that the SBC refuses for another reason (kind: quiesce, license, loop) must end no call; "retx" sends
// the same emergency INVITE twice at once and exactly one call may be ended.
func (e *env) preemptRefused(kind string) string {
	ring, held, ok := e.preemptFull()
	if !ok {
		return "FAIL setup"
	}
	msg := e.emergencyInvite("pvX", "number")
	switch kind {
	case "quiesce":
		kc("htable.sets", "maint", "code", "s:503")
	case "license":
		kc("htable.seti", "lic", "cap", "3")
	case "loop":
		msg = strings.Replace(e.emergencyInvite("pvA", "number"), "branch=z9hG4bK", "branch=z9hG4bKother", 1)
	}
	e.caller.send(sbcPort, msg)
	if kind == "retx" {
		e.caller.send(sbcPort, msg)
	}
	id := "pvX"
	if kind == "loop" {
		id = "pvA"
	}
	p := e.pump(3500*time.Millisecond, ring, held)
	switch kind {
	case "quiesce":
		kc("htable.delete", "maint", "code")
	case "license":
		kc("htable.seti", "lic", "cap", "0")
	}
	cancels, byes := p.ended()
	final := ""
	for _, m := range p.caller {
		if strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") && strings.Contains(m, "Call-ID: "+id+"@probe") && final == "" {
			final = strings.Fields(m)[1]
		}
	}
	return fmt.Sprintf("final=%s cancels=%d byes=%d invitesAtTrunk=%d", final, cancels, byes, p.invites(id))
}

// preemptSeq: two regular calls are registered, the call counter is lost (as on a node that has taken over from its peer with the copied registry), and a
// third regular call is registered: its number must follow the highest one.
func (e *env) preemptSeq() string {
	for _, id := range []string{"pvA", "pvB"} {
		if _, _, ok := e.establish(id); !ok {
			return "FAIL setup"
		}
	}
	kc("htable.delete", "pvseq", "seq")
	if _, _, ok := e.establish("pvC"); !ok {
		return "FAIL setup C"
	}
	return strings.Join(strings.Fields(kc("htable.dump", "pv_1")), " ")
}

// preemptMarker: with the trunk full, one emergency INVITE with the marker variant v. A weak marker (Priority: emergency, the Resource-Priority namespace
// emergency) is refused as without preemption and ends nothing; a strong one (a dialled number, Resource-Priority esnet.*) ends the call that rings.
func (e *env) preemptMarker(v string) string {
	ring, held, ok := e.preemptFull()
	if !ok {
		return "FAIL setup"
	}
	var msg string
	switch v {
	case "both": // a weak marker and a strong one
		msg = addHeader(e.emergencyInvite("pvX", "number"), "Priority: emergency")
	case "weak-then-strong": // two Resource-Priority lines: the first is the weak namespace
		_, plain := e.invite("pvX")
		msg = fixLength(addHeader(addHeader(plain, "Resource-Priority: emergency.0"), "Resource-Priority: esnet.1"))
	default:
		msg = e.emergencyInvite("pvX", v)
	}
	e.caller.send(sbcPort, msg)
	p := e.pump(3500*time.Millisecond, ring, held)
	cancels, byes := p.ended()
	final := ""
	for _, m := range p.caller {
		if strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") && strings.Contains(m, "Call-ID: pvX@probe") && final == "" {
			final = strings.Join(strings.Fields(firstLine(m))[1:], " ")
		}
	}
	return fmt.Sprintf("final=%s cancels=%d byes=%d", strings.ReplaceAll(final, " ", "_"), cancels, byes)
}

// stopRTPEngine ends the media relay of this container (the offer of the next call then fails).
func stopRTPEngine() {
	ents, _ := os.ReadDir("/proc")
	for _, d := range ents {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		if comm, err := os.ReadFile("/proc/" + d.Name() + "/comm"); err == nil && strings.TrimSpace(string(comm)) == "rtpengine" { //nolint:gosec // /proc of the probe's own container
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	time.Sleep(300 * time.Millisecond)
}

// preemptLate: with the trunk full, an emergency INVITE (a dialled number) that is refused AFTER the checks of the cap, by the media or body checks (kind: sdp2 two
// SDP parts, leak an address outside the SDP part, garbage an SDP that is not one, rtpengine the relay is down) ends no call.
func (e *env) preemptLate(kind string) string {
	ring, held, ok := e.preemptFull()
	if !ok {
		return "FAIL setup"
	}
	msg := e.emergencyInvite("pvX", "number")
	s := sdp(e.ip, 40000)
	switch kind {
	case "sdp2":
		msg = withCT(msg, "multipart/mixed;boundary=b2", "--b2\r\nContent-Type: application/sdp\r\n\r\n"+s+"\r\n--b2\r\nContent-Type: application/sdp\r\n\r\n"+s+"\r\n--b2--\r\n")
	case "leak":
		msg = withCT(msg, "multipart/mixed;boundary=b2", "--b2\r\nContent-Type: application/sdp\r\n\r\n"+s+"\r\n--b2\r\nContent-Type: application/pidf+xml\r\n\r\nc=IN IP4 192.0.2.77\r\n\r\n--b2--\r\n")
	case "garbage":
		msg = withCT(msg, "application/sdp", "v=0\r\nthis is not sdp\r\n")
	case "rtpengine":
		stopRTPEngine()
	}
	e.caller.send(sbcPort, msg)
	p := e.pump(3500*time.Millisecond, ring, held)
	cancels, byes := p.ended()
	final := ""
	for _, m := range p.caller {
		if strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") && strings.Contains(m, "Call-ID: pvX@probe") && final == "" {
			final = strings.Fields(m)[1]
		}
	}
	refused := final != "200" && final != ""
	return fmt.Sprintf("refused=%v cancels=%d byes=%d invitesAtTrunk=%d", refused, cancels, byes, p.invites("pvX"))
}

// preemptProtect: a call with a strong marker from a source that is not eligible (the attacker address, an allowed source) is a regular call to the SBC, but is
// never a victim, nor is one that dials 911 (marker number): with the trunk full (pvA answered, pvB rings, that call rings and is the newest), an emergency call ends pvB, not that one.
func (e *env) preemptProtect(marker string) string {
	if _, _, ok := e.establish("pvA"); !ok {
		return "FAIL setup"
	}
	held, ring := map[string]string{}, map[string]bool{"pvB": true, "pvS": true}
	_, b := e.invite("pvB")
	e.caller.send(sbcPort, b)
	e.pump(500*time.Millisecond, ring, held)
	e.attack.send(sbcPort, e.emergencyInvite("pvS", marker))
	e.pump(500*time.Millisecond, ring, held)
	e.caller.send(sbcPort, e.emergencyInvite("pvE", "number"))
	p := e.pump(3500*time.Millisecond, ring, held)
	return fmt.Sprintf("cancelB=%v cancelS=%v eAtTrunk=%v", p.trunkFirst("CANCEL ", "pvB") != "", p.trunkFirst("CANCEL ", "pvS") != "", p.trunkFirst("INVITE ", "pvE") != "")
}

// preemptSeqStale: the counter is stale (as after a failback: it is behind the copied registry): a new call must not take the number of a call that is up.
func (e *env) preemptSeqStale() string {
	for _, id := range []string{"pvA", "pvB"} {
		if _, _, ok := e.establish(id); !ok {
			return "FAIL setup"
		}
	}
	kc("htable.seti", "pvseq", "seq", "0")
	if _, _, ok := e.establish("pvC"); !ok {
		return "FAIL setup C"
	}
	return strings.Join(strings.Fields(kc("htable.dump", "pv_1")), " ")
}

// preemptLastResort: the trunk is full of calls with a strong marker from a source that may not mark (the attacker address, an allowed source): one answered
// (pvS1), two ringing (pvS2, pvS3). Two emergency calls from the eligible source end the newest ringing one, then the next (last resort); nothing else is ended.
func (e *env) preemptLastResort() string {
	held, ring := map[string]string{}, map[string]bool{"pvS1": false, "pvS2": true, "pvS3": true}
	e.attack.send(sbcPort, e.emergencyInvite("pvS1", "rph"))
	e.pump(600*time.Millisecond, ring, held)
	for _, id := range []string{"pvS2", "pvS3"} {
		e.attack.send(sbcPort, e.emergencyInvite(id, "rph"))
		e.pump(500*time.Millisecond, ring, held)
	}
	e.caller.send(sbcPort, e.emergencyInvite("pvE1", "number"))
	p1 := e.pump(2500*time.Millisecond, ring, held)
	e.caller.send(sbcPort, e.emergencyInvite("pvE2", "number"))
	p2 := e.pump(2500*time.Millisecond, ring, held)
	return fmt.Sprintf("E1:cancelS3=%v,cancelS2=%v,e1AtTrunk=%v E2:cancelS2=%v,noByeS1=%v,e2AtTrunk=%v", p1.trunkFirst("CANCEL ", "pvS3") != "", p1.trunkFirst("CANCEL ", "pvS2") != "", p1.trunkFirst("INVITE ", "pvE1") != "",
		p2.trunkFirst("CANCEL ", "pvS2") != "", p2.trunkFirst("BYE ", "pvS1") == "", p2.trunkFirst("INVITE ", "pvE2") != "")
}

// preemptTiers: two ordinary calls answered (pvA, pvB) and, newer, a call with a strong marker from a source that may not mark that rings (pvS). An emergency call ends
// the newest ordinary one (BYE), not the last-resort one (no CANCEL).
func (e *env) preemptTiers() string {
	for _, id := range []string{"pvA", "pvB"} {
		if _, _, ok := e.establish(id); !ok {
			return "FAIL setup"
		}
	}
	held, ring := map[string]string{}, map[string]bool{"pvS": true}
	e.attack.send(sbcPort, e.emergencyInvite("pvS", "rph"))
	e.pump(500*time.Millisecond, ring, held)
	e.caller.send(sbcPort, e.emergencyInvite("pvE", "number"))
	p := e.pump(3500*time.Millisecond, ring, held)
	return fmt.Sprintf("byeB=%v,noByeA=%v,noCancelS=%v,eAtTrunk=%v", p.trunkFirst("BYE ", "pvB") != "", p.trunkFirst("BYE ", "pvA") == "", p.trunkFirst("CANCEL ", "pvS") == "", p.trunkFirst("INVITE ", "pvE") != "")
}
