// SPDX-License-Identifier: AGPL-3.0-only

package main

// LoST overflow (docs/LOST.md): a call that the location sent to a trunk that cannot take it goes to the default trunk (carrier-a), once.
//
//	lost-overflow:full       the chosen trunk (psap-b, one call at most) is full: the second call goes to carrier-a, and when the first call has ended the third goes to psap-b again
//	lost-overflow:KIND       the chosen trunk answers 503, 408 or nothing (503, 408, silent): the call goes to carrier-a and is a whole call there
//	lost-overflow:ring       the chosen trunk rings and then answers 503: the call is not sent on
//	lost-overflow:both       both trunks answer 503: the caller gets 503 and each trunk saw one INVITE
//	lost-overflow:same       the chosen trunk is the default one (the configuration says so) and answers 503: the caller gets 503, nothing else is tried
//	lost-overflow:cancel     the chosen trunk answers 503, the default trunk gets the INVITE, and the caller cancels it
//	lost-overflow:cancelfirst the caller cancels while the chosen trunk has not answered, which then answers 503: the default trunk gets nothing
//	lost-overflow:retx       the chosen trunk answers 503 and the caller sends its INVITE again, twice: no further INVITE goes anywhere
//	lost-overflow:count      like 503, and then the call counts of the profiles are read by the test (the call stands)
//	lost-overflow:preempt2   the chosen trunk (psap-b) is full of emergency calls, the default trunk (carrier-a) of one regular call: the next emergency call ends that call and goes there
//	lost-overflow:preempt    an emergency call at the limit of psap-b ends a regular call there; the next, with none to end, goes to carrier-a

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// ovStart sends the INVITE of a call routed by location (geo=10 is psap-b) and returns it.
func (e *env) ovStart(id, kind, loc string) (*call, string) {
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	inv := e.lostInvite(c, kind, loc)
	e.caller.send(sbcPort, inv)
	return c, inv
}

// ovReply is a trunk's answer to an INVITE it got, with the trunk's own Contact.
func (e *env) ovReply(t *lostTrunks, name, inv, status, tag string, record bool) string {
	return fixLength(strings.ReplaceAll(strings.Replace(reply(inv, status, tag, record), fmt.Sprintf(":%d>", trunkPort), fmt.Sprintf(":%d>", t.ports[name]), 1), "TRUNKIP", e.ip))
}

// ovInvite waits for the INVITE of a call at one trunk.
func (t *lostTrunks) ovInvite(name, id string, d time.Duration) string {
	return t.peers[name].recvMatching(d, forCall(id, isRequest("INVITE")))
}

// ovStand answers the call at its trunk and leaves it standing: no ACK, no BYE. It returns the caller's 200.
func (e *env) ovStand(t *lostTrunks, name, inv, id string) string {
	t.peers[name].send(sbcPort, e.ovReply(t, name, inv, "200 OK", "tt"+id, true))
	return e.caller.recvMatching(3*time.Second, forCall(id, isStatus("200")))
}

// ovEnd ends a call that stands: ACK, BYE, and the trunk's answer to it.
func (e *env) ovEnd(t *lostTrunks, name, id, ok200 string, c *call) bool {
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return false
	}
	contact := fmt.Sprintf("sip:trunk@%s:%d", e.ip, t.ports[name])
	e.caller.send(sbcPort, c.request("ACK", contact, "tt"+id, 1+c.cseq0, []string{rrs[0]}, ""))
	t.peers[name].recvMatching(2*time.Second, forCall(id, isRequest("ACK")))
	e.caller.send(sbcPort, c.request("BYE", contact, "tt"+id, 2+c.cseq0, []string{rrs[0]}, ""))
	bye := t.peers[name].recvMatching(3*time.Second, forCall(id, isRequest("BYE")))
	if bye == "" {
		return false
	}
	t.peers[name].send(sbcPort, e.ovReply(t, name, bye, "200 OK", "", false))
	return e.caller.recvMatching(3*time.Second, forCall(id, isStatus("200"))) != ""
}

// ovFinish completes a call the trunk has the INVITE of, as lostCall does: answer, ACK, BYE; it says what the call came to.
func (e *env) ovFinish(t *lostTrunks, name, inv, id string, c *call) string {
	ok200 := e.ovStand(t, name, inv, id)
	if ok200 == "" || len(headers(ok200, "Record-Route")) == 0 {
		return "status=none"
	}
	rrs := headers(ok200, "Record-Route")
	contact := fmt.Sprintf("sip:trunk@%s:%d", e.ip, t.ports[name])
	e.caller.send(sbcPort, c.request("ACK", contact, "tt"+id, 1, []string{rrs[0]}, ""))
	ack := t.peers[name].recvMatching(3*time.Second, forCall(id, isRequest("ACK")))
	e.caller.send(sbcPort, c.request("BYE", contact, "tt"+id, 2, []string{rrs[0]}, ""))
	bye := t.peers[name].recvMatching(3*time.Second, forCall(id, isRequest("BYE")))
	if bye != "" {
		t.peers[name].send(sbcPort, e.ovReply(t, name, bye, "200 OK", "", false))
	}
	done := e.caller.recvMatching(3*time.Second, forCall(id, isStatus("200"))) != ""
	return fmt.Sprintf("status=200 anchored=%v ack=%v bye=%v", e.anchored(ok200), ack != "", done)
}

// ovShape is what an INVITE at a trunk looks like: its Request-URI and its Route.
func ovShape(inv string) string {
	route := strings.Join(headers(inv, "Route"), ",")
	if route == "" {
		route = "-"
	}
	return fmt.Sprintf("ruri=%s route=%s", strings.Fields(inv)[1], route)
}

// ovFinal is the first final answer the caller gets to the INVITE of a call, by its status.
func (e *env) ovFinal(id string, d time.Duration) string {
	return status(e.caller.recvMatching(d, finalFor(id)))
}

// ovWatch answers every INVITE any trunk gets with the status for d, and counts the transactions (by the Via the SBC wrote) each trunk saw.
func (e *env) ovWatch(t *lostTrunks, id, status string, d time.Duration, ignore ...string) map[string]int {
	seen := map[string]map[string]bool{}
	for end := time.Now().Add(d); time.Now().Before(end); {
		for _, n := range []string{"carrier-a", "psap-b", "psap-r"} {
			if m := t.peers[n].recvMatching(20*time.Millisecond, forCall(id, isRequest("INVITE"))); m != "" {
				if seen[n] == nil {
					seen[n] = map[string]bool{}
				}
				if via := headers(m, "Via")[0]; !slices.Contains(ignore, via) {
					seen[n][via] = true
				}
				if status != "" {
					t.peers[n].send(sbcPort, e.ovReply(t, n, m, status, "tr"+n, false))
				}
			}
		}
	}
	out := map[string]int{}
	for n, v := range seen {
		out[n] = len(v)
	}
	return out
}

func (e *env) lostOverflow(kind string) string {
	t, err := e.lostTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	switch kind {
	case "full":
		return e.ovFull(t)
	case "503", "500", "504", "408", "silent", "count":
		return e.ovReject(t, kind)
	case "ring":
		return e.ovRing(t)
	case "both":
		return e.ovBoth(t)
	case "same":
		return e.ovSame(t)
	case "cancel":
		return e.ovCancel(t)
	case "cancelfirst":
		return e.ovCancelFirst(t)
	case "retx":
		return e.ovRetx(t)
	case "preempt":
		return e.ovPreempt(t)
	case "preempt2":
		return e.ovPreempt2(t)
	}
	return "ERROR unknown overflow scenario " + kind
}

// ovFull: psap-b takes one call at most.
func (e *env) ovFull(t *lostTrunks) string {
	ca, invA := e.ovStart("ova", "urn", "geo=10")
	na, invAt := t.invite("ova", 6*time.Second)
	if invAt == "" {
		return "a=none"
	}
	_ = invA
	okA := e.ovStand(t, na, invAt, "ova")
	cb, _ := e.ovStart("ovb", "urn", "geo=10")
	nb, invB := t.invite("ovb", 6*time.Second)
	if invB == "" {
		return fmt.Sprintf("a=%s b=none final=%s", na, e.ovFinal("ovb", time.Second))
	}
	outB := fmt.Sprintf("b=%s %s %s", nb, ovShape(invB), e.ovFinish(t, nb, invB, "ovb", cb))
	endA := e.ovEnd(t, na, "ova", okA, ca)
	time.Sleep(400 * time.Millisecond)
	cc, _ := e.ovStart("ovc", "urn", "geo=10")
	nc, invC := t.invite("ovc", 6*time.Second)
	outC := "c=none"
	if invC != "" {
		outC = fmt.Sprintf("c=%s %s", nc, e.ovFinish(t, nc, invC, "ovc", cc))
	}
	return fmt.Sprintf("a=%s %s endA=%v %s", na, outB, endA, outC)
}

// ovReject: the chosen trunk (psap-b) answers 503, 408 or nothing.
func (e *env) ovReject(t *lostTrunks, how string) string {
	c, _ := e.ovStart("ovr", "urn", "geo=10")
	inv1 := t.ovInvite("psap-b", "ovr", 6*time.Second)
	if inv1 == "" {
		return "first=none"
	}
	switch how {
	case "503", "count":
		t.peers["psap-b"].send(sbcPort, e.ovReply(t, "psap-b", inv1, "503 Service Unavailable", "tf", false))
	case "408":
		t.peers["psap-b"].send(sbcPort, e.ovReply(t, "psap-b", inv1, "408 Request Timeout", "tf", false))
	case "500":
		t.peers["psap-b"].send(sbcPort, e.ovReply(t, "psap-b", inv1, "500 Server Internal Error", "tf", false))
	case "504":
		t.peers["psap-b"].send(sbcPort, e.ovReply(t, "psap-b", inv1, "504 Server Time-out", "tf", false))
	}
	inv2 := t.ovInvite("carrier-a", "ovr", 8*time.Second)
	if inv2 == "" {
		return fmt.Sprintf("first=psap-b second=none final=%s", e.ovFinal("ovr", time.Second))
	}
	out := fmt.Sprintf("first=psap-b second=carrier-a %s", ovShape(inv2))
	if how == "count" {
		ok200 := e.ovStand(t, "carrier-a", inv2, "ovr")
		_ = c
		return out + fmt.Sprintf(" standing=%v", ok200 != "")
	}
	out += " " + e.ovFinish(t, "carrier-a", inv2, "ovr", c)
	if b := t.peers["psap-b"].recvMatching(400*time.Millisecond, forCall("ovr", isRequest("BYE"))); b != "" {
		out += " byeAtChosen=true"
	}
	return out
}

// ovRing: the chosen trunk rings and then refuses.
func (e *env) ovRing(t *lostTrunks) string {
	e.ovStart("ovg", "urn", "geo=10")
	inv := t.ovInvite("psap-b", "ovg", 6*time.Second)
	if inv == "" {
		return "first=none"
	}
	t.peers["psap-b"].send(sbcPort, e.ovReply(t, "psap-b", inv, "180 Ringing", "tf", false))
	time.Sleep(300 * time.Millisecond)
	t.peers["psap-b"].send(sbcPort, e.ovReply(t, "psap-b", inv, "503 Service Unavailable", "tf", false))
	second := t.ovInvite("carrier-a", "ovg", 2*time.Second)
	return fmt.Sprintf("second=%v final=%s", second != "", e.ovFinal("ovg", 2*time.Second))
}

// ovBoth: every trunk refuses.
func (e *env) ovBoth(t *lostTrunks) string {
	e.ovStart("ovx", "urn", "geo=10")
	n := e.ovWatch(t, "ovx", "503 Service Unavailable", 3*time.Second)
	return fmt.Sprintf("psap-b=%d carrier-a=%d psap-r=%d final=%s", n["psap-b"], n["carrier-a"], n["psap-r"], e.ovFinal("ovx", time.Second))
}

// ovSame: the chosen trunk is the default one.
func (e *env) ovSame(t *lostTrunks) string {
	e.ovStart("ovs", "urn", "geo=10")
	n := e.ovWatch(t, "ovs", "503 Service Unavailable", 2500*time.Millisecond)
	return fmt.Sprintf("psap-b=%d carrier-a=%d psap-r=%d final=%s", n["psap-b"], n["carrier-a"], n["psap-r"], e.ovFinal("ovs", time.Second))
}

// ovCancel: the caller cancels the call while the default trunk has it.
func (e *env) ovCancel(t *lostTrunks) string {
	_, inv := e.ovStart("ovk", "urn", "geo=10")
	inv1 := t.ovInvite("psap-b", "ovk", 6*time.Second)
	if inv1 == "" {
		return "first=none"
	}
	t.peers["psap-b"].send(sbcPort, e.ovReply(t, "psap-b", inv1, "503 Service Unavailable", "tf", false))
	inv2 := t.ovInvite("carrier-a", "ovk", 6*time.Second)
	if inv2 == "" {
		return "second=none"
	}
	t.peers["carrier-a"].send(sbcPort, e.ovReply(t, "carrier-a", inv2, "180 Ringing", "tt", false))
	time.Sleep(200 * time.Millisecond)
	e.caller.send(sbcPort, cancelOf(inv))
	cancel200 := e.caller.recvMatching(2*time.Second, forCall("ovk", func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 200") && strings.Contains(m, "1 CANCEL")
	})) != ""
	cx := t.peers["carrier-a"].recvMatching(2*time.Second, forCall("ovk", isRequest("CANCEL")))
	if cx != "" {
		t.peers["carrier-a"].send(sbcPort, e.ovReply(t, "carrier-a", cx, "200 OK", "", false))
		t.peers["carrier-a"].send(sbcPort, e.ovReply(t, "carrier-a", inv2, "487 Request Terminated", "tt", false))
	}
	more := t.ovInvite("psap-b", "ovk", 800*time.Millisecond) != ""
	return fmt.Sprintf("cancel200=%v cancelAtDefault=%v final=%s moreAtChosen=%v", cancel200, cx != "", e.ovFinal("ovk", 3*time.Second), more)
}

// ovCancelFirst: the call is cancelled before the chosen trunk answers, and the trunk answers 503 anyway (it had not seen the CANCEL yet).
func (e *env) ovCancelFirst(t *lostTrunks) string {
	_, inv := e.ovStart("ovf", "urn", "geo=10")
	inv1 := t.ovInvite("psap-b", "ovf", 6*time.Second)
	if inv1 == "" {
		return "first=none"
	}
	t.peers["psap-b"].send(sbcPort, e.ovReply(t, "psap-b", inv1, "100 Trying", "", false))
	time.Sleep(200 * time.Millisecond)
	e.caller.send(sbcPort, cancelOf(inv))
	cancel200 := e.caller.recvMatching(2*time.Second, forCall("ovf", func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 200") && strings.Contains(m, "1 CANCEL")
	})) != ""
	cx := t.peers["psap-b"].recvMatching(2*time.Second, forCall("ovf", isRequest("CANCEL")))
	t.peers["psap-b"].send(sbcPort, e.ovReply(t, "psap-b", inv1, "503 Service Unavailable", "tf", false))
	if cx != "" {
		t.peers["psap-b"].send(sbcPort, e.ovReply(t, "psap-b", cx, "200 OK", "", false))
	}
	second := t.ovInvite("carrier-a", "ovf", 2*time.Second) != ""
	return fmt.Sprintf("cancel200=%v cancelAtChosen=%v carrier-a=%v final=%s", cancel200, cx != "", second, e.ovFinal("ovf", 2*time.Second))
}

// ovRetx: the caller's INVITE arrives again while the call moves to the default trunk.
func (e *env) ovRetx(t *lostTrunks) string {
	c, inv := e.ovStart("ovt", "urn", "geo=10")
	inv1 := t.ovInvite("psap-b", "ovt", 6*time.Second)
	if inv1 == "" {
		return "first=none"
	}
	e.caller.send(sbcPort, inv)
	t.peers["psap-b"].send(sbcPort, e.ovReply(t, "psap-b", inv1, "503 Service Unavailable", "tf", false))
	e.caller.send(sbcPort, inv)
	inv2 := t.ovInvite("carrier-a", "ovt", 6*time.Second)
	if inv2 == "" {
		return "second=none"
	}
	e.caller.send(sbcPort, inv)
	time.Sleep(200 * time.Millisecond)
	e.caller.send(sbcPort, inv)
	// what the trunks get besides: another INVITE with another branch
	n := e.ovWatch(t, "ovt", "", 1200*time.Millisecond, headers(inv1, "Via")[0], headers(inv2, "Via")[0])
	extra := 0
	for _, v := range n {
		if v > 0 {
			extra += v
		}
	}
	return fmt.Sprintf("extra=%d %s", extra, e.ovFinish(t, "carrier-a", inv2, "ovt", c))
}

// ovPreempt: psap-b holds one call at most and preemption is on there. A regular call stands on it; an emergency call by location ends that call and
// takes its place; the next emergency call finds none to end, and goes to carrier-a.
func (e *env) ovPreempt(t *lostTrunks) string {
	cr := &call{id: "ovp0", fromTag: "fovp0", ip: e.ip}
	e.caller.send(sbcPort, e.lostInvite(cr, "regular", ""))
	n0, inv0 := t.invite("ovp0", 6*time.Second)
	if inv0 == "" {
		return "regular=none"
	}
	ok0 := e.ovStand(t, n0, inv0, "ovp0")
	_ = ok0
	c1, _ := e.ovStart("ovp1", "urn", "geo=10")
	n1, inv1 := t.invite("ovp1", 6*time.Second)
	if inv1 == "" {
		return fmt.Sprintf("regular=%s e1=none final=%s", n0, e.ovFinal("ovp1", time.Second))
	}
	// the regular call is ended with a BYE to both legs
	byeTrunk := t.peers[n0].recvMatching(2*time.Second, forCall("ovp0", isRequest("BYE")))
	if byeTrunk != "" {
		t.peers[n0].send(sbcPort, e.ovReply(t, n0, byeTrunk, "200 OK", "", false))
	}
	byeCaller := e.caller.recvMatching(2*time.Second, forCall("ovp0", isRequest("BYE")))
	if byeCaller != "" {
		e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(byeCaller, "200 OK", "", false), "TRUNKIP", e.ip)))
	}
	ok1 := e.ovStand(t, n1, inv1, "ovp1")
	_ = c1
	_, _ = e.ovStart("ovp2", "urn", "geo=10")
	n2, inv2 := t.invite("ovp2", 6*time.Second)
	out := fmt.Sprintf("regular=%s e1=%s e1ok=%v byeTrunk=%v byeCaller=%v", n0, n1, ok1 != "", byeTrunk != "", byeCaller != "")
	if inv2 == "" {
		return out + fmt.Sprintf(" e2=none final=%s", e.ovFinal("ovp2", time.Second))
	}
	return out + fmt.Sprintf(" e2=%s", n2)
}

// ovPreempt2: a regular call stands on carrier-a (one call at most, preemption on), an emergency call fills psap-b (the same); the next emergency call by location
// finds psap-b full, nobody to end there, and carrier-a full of a call it may end.
func (e *env) ovPreempt2(t *lostTrunks) string {
	cr := &call{id: "ovq0", fromTag: "fovq0", ip: e.ip}
	e.caller.send(sbcPort, e.lostInvite(cr, "regularA", ""))
	n0, inv0 := t.invite("ovq0", 6*time.Second)
	if inv0 == "" {
		return "regular=none"
	}
	e.ovStand(t, n0, inv0, "ovq0")
	e.ovStart("ovq1", "urn", "geo=10")
	n1, inv1 := t.invite("ovq1", 6*time.Second)
	if inv1 == "" {
		return fmt.Sprintf("regular=%s e0=none", n0)
	}
	e.ovStand(t, n1, inv1, "ovq1")
	e.ovStart("ovq2", "urn", "geo=10")
	n2, inv2 := t.invite("ovq2", 6*time.Second)
	if inv2 == "" {
		return fmt.Sprintf("regular=%s e0=%s e1=none final=%s", n0, n1, e.ovFinal("ovq2", time.Second))
	}
	byeTrunk := t.peers[n0].recvMatching(2*time.Second, forCall("ovq0", isRequest("BYE")))
	if byeTrunk != "" {
		t.peers[n0].send(sbcPort, e.ovReply(t, n0, byeTrunk, "200 OK", "", false))
	}
	byeCaller := e.caller.recvMatching(2*time.Second, forCall("ovq0", isRequest("BYE")))
	if byeCaller != "" {
		e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(byeCaller, "200 OK", "", false), "TRUNKIP", e.ip)))
	}
	return fmt.Sprintf("regular=%s e0=%s e1=%s byeTrunk=%v byeCaller=%v", n0, n1, n2, byeTrunk != "", byeCaller != "")
}
