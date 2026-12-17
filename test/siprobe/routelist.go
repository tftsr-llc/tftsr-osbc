// SPDX-License-Identifier: AGPL-3.0-only

package main

// Routing rules with several destinations (docs/CONFIG.md): the trunks "one", "two" and "three" listen on their own ports.
//
//	list:A,B,C    one, two and three answer A, B and C: a status code, "ok" (200, then ACK and BYE), "silent", "trying" (100 Trying and nothing more), "ringing" (180 and nothing more), "ringing12" (180, then silence for 12 s), "slowring" (100, 5 s, then 180) or "ring503" (180, then 503)
//	list-held:A,B,C  like list, while a call for 1444... stands where it arrived
//	list-cancel   one answers 503, two rings, and the caller cancels
//	list-full     two calls, neither ended: where each INVITE goes, then both are ended
//	list-sos:HOW  one holds one call; HOW is what stands there when an emergency call for 911 comes: "emergency" (another) or "regular"

import (
	"fmt"
	"strings"
	"time"
)

var listNames = []string{"one", "two", "three"}

const listPort = 5091

func (e *env) listTrunks() (*lostTrunks, error) {
	t := &lostTrunks{peers: map[string]*peer{}, ports: map[string]int{}}
	for i, n := range listNames {
		p, err := listen(e.ip, e.ip, listPort+i)
		if err != nil {
			return nil, err
		}
		t.peers[n], t.ports[n] = p, listPort+i
	}
	return t, nil
}

func (e *env) listCall(id, number string) (*call, string) {
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	c.cseq0 = forkCSeq0
	inv := c.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), "", 1+c.cseq0, nil, "")
	e.caller.send(sbcPort, inv)
	return c, inv
}

// next waits for the INVITE of the call at a trunk that has not had it.
func (e *env) next(t *lostTrunks, id string, seen []string, d time.Duration) (name, inv string) {
	for end := time.Now().Add(d); time.Now().Before(end); {
		for _, n := range listNames {
			if strings.Contains(strings.Join(seen, ","), n) {
				continue
			}
			if m := t.peers[n].recvMatching(20*time.Millisecond, forCall(id, isRequest("INVITE"))); m != "" {
				return n, m
			}
		}
	}
	return "", ""
}

// list: the trunks answer in the order the call reaches them.
func (e *env) list(answers string) string {
	t, err := e.listTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	return e.listRun(t, answers)
}

// listHeld is list while another call stands at the trunk its number goes to.
func (e *env) listHeld(answers string) string {
	t, err := e.listTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	where, c, ok200 := e.listStand(t, "lh", "14445551234")
	out := e.listRun(t, answers)
	return fmt.Sprintf("held=%s ended=%v %s", where, e.ovEnd(t, where, "lh", ok200, c), out)
}

func (e *env) listRun(t *lostTrunks, answers string) string {
	how := map[string]string{}
	for i, a := range strings.Split(answers, ",") {
		how[listNames[i]] = a
	}
	// a call of its own each time: the SBC would take a repeated Via branch for a retransmission
	id := fmt.Sprintf("ls%d", time.Now().UnixNano())
	c, _ := e.listCall(id, "15551234567")
	var seen []string
	out := ""
	// a destination that is held for a long time (ringing12) is followed after a long wait too
	wait := 6 * time.Second
	for _, a := range how {
		if a == "ringing12" {
			wait = 25 * time.Second
		}
	}
	for {
		name, inv := e.next(t, id, seen, wait)
		if name == "" {
			break
		}
		seen = append(seen, name)
		answer := func(status, tag string) { t.peers[name].send(sbcPort, e.ovReply(t, name, inv, status, tag, false)) }
		switch a := how[name]; a {
		case "ok":
			ruri := strings.Fields(inv)[1]
			out = fmt.Sprintf("ruri=%s %s", ruri, e.ovFinish(t, name, inv, id, c))
		case "silent":
			continue
		case "trying":
			answer("100 Trying", "")
		case "ringing":
			answer("180 Ringing", "t"+name)
		case "ringing12":
			answer("180 Ringing", "t"+name)
			time.Sleep(12 * time.Second)
		case "slowring":
			answer("100 Trying", "")
			time.Sleep(5 * time.Second)
			answer("180 Ringing", "t"+name)
		case "ring503":
			answer("180 Ringing", "t"+name)
			time.Sleep(300 * time.Millisecond)
			answer("503 Refused", "t"+name)
		default:
			answer(a+" Refused", "t"+name)
		}
		if how[name] == "ok" || how[name] == "ringing12" {
			break
		}
	}
	if out == "" {
		out = "final=" + e.ovFinal(id, 2*time.Second)
	}
	return fmt.Sprintf("seen=%s %s", strings.Join(seen, ","), out)
}

func (e *env) listCancel() string {
	t, err := e.listTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	_, inv := e.listCall("lc", "15551234567")
	inv1 := t.ovInvite("one", "lc", 6*time.Second)
	if inv1 == "" {
		return "one=none"
	}
	t.peers["one"].send(sbcPort, e.ovReply(t, "one", inv1, "503 Refused", "t1", false))
	inv2 := t.ovInvite("two", "lc", 6*time.Second)
	if inv2 == "" {
		return "two=none"
	}
	t.peers["two"].send(sbcPort, e.ovReply(t, "two", inv2, "180 Ringing", "t2", false))
	time.Sleep(200 * time.Millisecond)
	e.caller.send(sbcPort, cancelOf(inv))
	cx := t.peers["two"].recvMatching(3*time.Second, forCall("lc", isRequest("CANCEL")))
	if cx != "" {
		t.peers["two"].send(sbcPort, e.ovReply(t, "two", cx, "200 OK", "", false))
		t.peers["two"].send(sbcPort, e.ovReply(t, "two", inv2, "487 Request Terminated", "t2", false))
	}
	more := t.ovInvite("three", "lc", 800*time.Millisecond) != ""
	final := e.caller.recvMatching(3*time.Second, forCall("lc", func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 4") }))
	return fmt.Sprintf("cancelAtTwo=%v final=%s more=%v", cx != "", status(final), more)
}

// listStand places a call, answers it where it arrives and leaves it standing.
func (e *env) listStand(t *lostTrunks, id, number string) (where string, c *call, ok200 string) {
	c, _ = e.listCall(id, number)
	where, inv := e.next(t, id, nil, 6*time.Second)
	if where == "" {
		return "none", c, ""
	}
	return where, c, e.ovStand(t, where, inv, id)
}

func (e *env) listFull() string {
	t, err := e.listTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	a, ca, okA := e.listStand(t, "lfa", "15551234567")
	b, cb, okB := e.listStand(t, "lfb", "15551234567")
	endA := e.ovEnd(t, a, "lfa", okA, ca)
	endB := e.ovEnd(t, b, "lfb", okB, cb)
	return fmt.Sprintf("a=%s b=%s endA=%v endB=%v", a, b, endA, endB)
}

func (e *env) listSOS(standing string) string {
	t, err := e.listTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	number := "15551234567"
	if standing == "emergency" {
		number = "911"
	}
	a, _, _ := e.listStand(t, "lsa", number)
	e.listCall("lsb", "911")
	bye := t.peers["one"].recvMatching(2*time.Second, forCall("lsa", isRequest("BYE")))
	if bye != "" {
		t.peers["one"].send(sbcPort, e.ovReply(t, "one", bye, "200 OK", "", false))
	}
	b, inv := e.next(t, "lsb", nil, 6*time.Second)
	if b == "" {
		return fmt.Sprintf("a=%s b=none ended=%v final=%s", a, bye != "", e.ovFinal("lsb", time.Second))
	}
	ok200 := e.ovStand(t, b, inv, "lsb")
	return fmt.Sprintf("a=%s b=%s ended=%v answered=%v", a, b, bye != "", ok200 != "")
}

func (e *env) listScenario(name string) (string, bool) {
	head, rest, _ := strings.Cut(name, ":")
	switch head {
	case "list":
		return e.list(rest), true
	case "list-held":
		return e.listHeld(rest), true
	case "list-cancel":
		return e.listCancel(), true
	case "list-full":
		return e.listFull(), true
	case "list-sos":
		return e.listSOS(rest), true
	}
	return "", false
}
