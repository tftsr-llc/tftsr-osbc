// SPDX-License-Identifier: AGPL-3.0-only

package main

// Parallel forking (docs/CONFIG.md): the rule for 1555... rings the trunks "one", "two" and "three" at once.
//
//	fork-hold:A,B,C  the same, the answered call is left standing until the test says "continue"
//	fork:A,B,C   what each trunk does with the INVITE it gets: "ok" (200, then ACK and BYE), "silent", "ring" (180 and nothing more), "late" (180 only after the call was answered), "late183" (a 183 with media then), "media183" (a 183 with media right before the answer), or a status code
//
// The output says which trunks got the INVITE, how the call ended, and which trunks were cancelled.

import (
	"fmt"
	"strings"
	"time"
)

// forkSeen waits up to d for the INVITE of the call at every trunk, and returns what each got.
func (e *env) forkSeen(t *lostTrunks, id string, d time.Duration) map[string]string {
	got := map[string]string{}
	for end := time.Now().Add(d); time.Now().Before(end) && len(got) < len(listNames); {
		for _, n := range listNames {
			if got[n] != "" {
				continue
			}
			if m := t.peers[n].recvMatching(20*time.Millisecond, forCall(id, isRequest("INVITE"))); m != "" {
				got[n] = m
			}
		}
	}
	return got
}

// forkCancelled says which of the trunks are sent a CANCEL of the call.
func (e *env) forkCancelled(t *lostTrunks, id string, got map[string]string, d time.Duration) string {
	var out []string
	for _, n := range listNames {
		if got[n] == "" {
			continue
		}
		cx := t.peers[n].recvMatching(d, forCall(id, isRequest("CANCEL")))
		if cx == "" {
			if any := t.peers[n].recvMatching(300*time.Millisecond, forCall(id, func(string) bool { return true })); any != "" {
				out = append(out, n+"?"+strings.SplitN(any, "\r\n", 2)[0]) // what came instead
			}
		}
		if cx != "" {
			out = append(out, n)
			t.peers[n].send(sbcPort, e.ovReply(t, n, cx, "200 OK", "", false))
			t.peers[n].send(sbcPort, e.ovReply(t, n, got[n], "487 Request Terminated", "t"+n, false))
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

func (e *env) fork(answers string, hold bool) string {
	t, err := e.listTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	how := map[string]string{}
	for i, a := range strings.Split(answers, ",") {
		how[listNames[i]] = a
	}
	id := fmt.Sprintf("fk%d", time.Now().UnixNano())
	c, _ := e.listCall(id, "15551234567")
	got := e.forkSeen(t, id, 4*time.Second)
	var seen []string
	for _, n := range listNames {
		if got[n] != "" {
			seen = append(seen, n)
		}
	}
	winner := ""
	for _, n := range seen {
		answer := func(status, tag string) { t.peers[n].send(sbcPort, e.ovReply(t, n, got[n], status, tag, false)) }
		switch a := how[n]; a {
		case "ok":
			winner = n
		case "silent":
		case "ring":
			answer("180 Ringing", "t"+n)
		case "late", "late183": // rings only after the call was answered elsewhere
		case "ok2", "ok3": // answers 200 too, after the first answer ("ok3": and sends it again)
		case "early", "media183": // 183 with media; "media183" does not wait for the caller to see it before the answer
			t.peers[n].send(sbcPort, e.forkEarly(t, n, got[n]))
		default:
			answer(a+" Refused", "t"+n)
		}
	}
	if winner == "" {
		return fmt.Sprintf("seen=%s final=%s cancelled=%s", strings.Join(seen, ","), e.ovFinal(id, 3*time.Second), e.forkCancelled(t, id, got, 400*time.Millisecond))
	}
	// the call is answered and left standing while the others are looked at, then ended
	time.Sleep(20 * time.Millisecond) // what rang is heard a moment before the answer
	early := ""
	if strings.Contains(answers, "early") {
		early = " " + e.forkProvisional(id)
	}
	ok200 := e.ovStand(t, winner, got[winner], id)
	for _, n := range seen {
		switch how[n] {
		case "late":
			t.peers[n].send(sbcPort, e.ovReply(t, n, got[n], "180 Ringing", "t"+n, false))
		case "late183":
			t.peers[n].send(sbcPort, e.forkEarly(t, n, got[n]))
		}
	}
	var second []string
	for _, n := range seen {
		if how[n] == "ok2" || how[n] == "ok3" {
			t.peers[n].send(sbcPort, e.ovReply(t, n, got[n], "200 OK", "tt"+n, true))
			if how[n] == "ok3" {
				time.Sleep(50 * time.Millisecond)
				t.peers[n].send(sbcPort, e.ovReply(t, n, got[n], "200 OK", "tt"+n, true))
			}
			second = append(second, n)
		}
	}
	extra := ""
	if len(second) > 0 {
		extra = fmt.Sprintf(" extra200=%v", e.caller.recvMatching(time.Second, forCall(id, isStatus("200"))) != "")
	}
	if hold {
		signal("established")
		if !waitFor("continue", 30*time.Second) {
			return "FAIL no-continue-signal"
		}
	}
	ended := e.ovEnd(t, winner, id, ok200, c)
	for _, n := range second {
		ack := t.peers[n].recvMatching(3*time.Second, forCall(id, isRequest("ACK")))
		bye := t.peers[n].recvMatching(3*time.Second, forCall(id, isRequest("BYE")))
		if bye != "" {
			t.peers[n].send(sbcPort, e.ovReply(t, n, bye, "200 OK", "", false))
		}
		// they belong to the dialog the trunk made: its tag in the To, the caller's From, and the INVITE's number on the ACK
		right := ack != "" && bye != "" &&
			strings.Contains(headers(ack, "To")[0], "tag=tt"+n) && strings.Contains(headers(bye, "To")[0], "tag=tt"+n) &&
			strings.Contains(headers(ack, "From")[0], "tag=f"+id) && strings.Contains(headers(bye, "From")[0], "tag=f"+id) &&
			strings.HasPrefix(headers(ack, "CSeq")[0], fmt.Sprintf("%d ACK", 1+c.cseq0)) && strings.HasPrefix(headers(bye, "CSeq")[0], fmt.Sprintf("%d BYE", 2+c.cseq0))
		again := ""
		if how[n] == "ok3" {
			again = fmt.Sprintf(",again:%v", t.peers[n].recvMatching(700*time.Millisecond, forCall(id, func(m string) bool { return (isRequest("ACK")(m) || isRequest("BYE")(m)) && m != ack && m != bye })) != "")
		}
		extra += fmt.Sprintf(" %s=ack:%v,bye:%v,dialog:%v%s", n, ack != "", bye != "", right, again)
		if !right && ack != "" && bye != "" {
			extra += fmt.Sprintf(" [%s | %s | %s | %s | %s]", strings.SplitN(ack, "\r\n", 2)[0], headers(ack, "From")[0], headers(ack, "To")[0], headers(ack, "CSeq")[0], headers(ack, "Call-ID")[0])
			extra += fmt.Sprintf(" [bye %s | %s]", headers(bye, "CSeq")[0], headers(bye, "To")[0])
		}
	}
	cancelled := e.forkCancelled(t, id, without(got, winner), 3*time.Second)
	return fmt.Sprintf("seen=%s answered=%v anchored=%v ended=%v cancelled=%s%s", strings.Join(seen, ","), ok200 != "", ok200 != "" && e.anchored(ok200), ended, cancelled, early+extra)
}

// forkEarly is a trunk's 183 with a description of media in it.
func (e *env) forkEarly(t *lostTrunks, name, inv string) string {
	r := e.ovReply(t, name, inv, "183 Session Progress", "t"+name, false)
	body := strings.ReplaceAll(sdp("TRUNKIP", 41000+len(name)), "TRUNKIP", e.ip)
	r = strings.Replace(r, "Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", len(body), body), 1)
	return r
}

// forkProvisional says how many provisional replies the caller got and how many of them carry media: "provisional=WITH/ALL".
func (e *env) forkProvisional(id string) string {
	all, with := 0, 0
	for {
		m := e.caller.recvMatching(300*time.Millisecond, forCall(id, func(m string) bool {
			return strings.HasPrefix(m, "SIP/2.0 18")
		}))
		if m == "" {
			break
		}
		all++
		if strings.Contains(m, "v=0") {
			with++
		}
	}
	return fmt.Sprintf("provisional=%d/%d", with, all)
}

// without is the INVITEs of the trunks other than one.
func without(got map[string]string, name string) map[string]string {
	out := map[string]string{}
	for n, m := range got {
		if n != name {
			out[n] = m
		}
	}
	return out
}

// forkCancel: the three trunks ring and the caller gives up.
func (e *env) forkCancel() string {
	t, err := e.listTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	id := fmt.Sprintf("fc%d", time.Now().UnixNano())
	_, inv := e.listCall(id, "15551234567")
	got := e.forkSeen(t, id, 4*time.Second)
	for _, n := range listNames {
		if got[n] != "" {
			t.peers[n].send(sbcPort, e.ovReply(t, n, got[n], "180 Ringing", "t"+n, false))
		}
	}
	time.Sleep(300 * time.Millisecond)
	e.caller.send(sbcPort, cancelOf(inv))
	cancelled := e.forkCancelled(t, id, got, 3*time.Second)
	final := e.caller.recvMatching(3*time.Second, forCall(id, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 4") }))
	return fmt.Sprintf("seen=%d cancelled=%s final=%s", len(got), cancelled, status(final))
}

// forkCSeq0 is added to the numbers of the caller's requests in fork-cseq.
var forkCSeq0 int

func (e *env) forkScenario(name string) (string, bool) {
	head, rest, _ := strings.Cut(name, ":")
	switch head {
	case "fork":
		return e.fork(rest, false), true
	case "fork-cseq":
		forkCSeq0 = 101
		return e.fork(rest, false), true
	case "fork-hold":
		return e.fork(rest, true), true
	case "fork-lateoffer":
		return e.forkLateOffer(), true
	case "fork-uri":
		return e.forkURIs(), true
	case "fork-marked":
		return e.forkMarked(), true
	case "fork-cancel":
		return e.forkCancel(), true
	}
	return "", false
}

// forkMarked: a call that carries an emergency marker (Resource-Priority) to the number of the parallel rule goes to the route table's other rules, not to the
// trunks of the rule: it says which trunks got the INVITE.
func (e *env) forkMarked() string {
	t, err := e.listTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	id := fmt.Sprintf("fm%d", time.Now().UnixNano())
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	e.caller.send(sbcPort, addHeader(c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""), "Resource-Priority: esnet.1"))
	got := e.forkSeen(t, id, 2*time.Second)
	var seen []string
	for _, n := range listNames {
		if got[n] != "" {
			seen = append(seen, n)
		}
	}
	return "seen=" + strings.Join(seen, ",")
}

// forkURIs: the number each trunk of the fork is asked for ("one=15551234567,two=915551234567,..."); the call is then cancelled.
func (e *env) forkURIs() string {
	t, err := e.listTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	id := fmt.Sprintf("fu%d", time.Now().UnixNano())
	_, inv := e.listCall(id, "15551234567")
	got := e.forkSeen(t, id, 3*time.Second)
	var out []string
	for _, n := range listNames {
		if m := got[n]; m != "" {
			line := strings.SplitN(m, "\r\n", 2)[0]
			user, _, _ := strings.Cut(strings.TrimPrefix(strings.Fields(line)[1], "sip:"), "@")
			out = append(out, n+"="+user)
		}
	}
	e.caller.send(sbcPort, cancelOf(inv))
	e.forkCancelled(t, id, got, time.Second)
	return strings.Join(out, ",")
}

// forkLateOffer: an INVITE that offers no media (the offer comes in the answer) is not forked: it says which trunks got it.
func (e *env) forkLateOffer() string {
	t, err := e.listTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	id := fmt.Sprintf("fl%d", time.Now().UnixNano())
	c := &call{id: id, fromTag: "f" + id, ip: e.ip, noSDP: true}
	inv := c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, "")
	e.caller.send(sbcPort, inv)
	got := e.forkSeen(t, id, 2*time.Second)
	var seen []string
	for _, n := range listNames {
		if got[n] != "" {
			seen = append(seen, n)
		}
	}
	e.caller.send(sbcPort, cancelOf(inv))
	e.forkCancelled(t, id, got, time.Second)
	return "seen=" + strings.Join(seen, ",")
}
