// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// cpsBurst sends emerg emergency INVITEs and then reg regular ones at once (the call-ids start with tag), answers at the trunk those that arrive,
// and says, for each kind, how many callers were told 200 and how many 503, and how many the trunk saw. It starts just after a second begins, so
// that the burst does not straddle a second (the limit counts in whole seconds). The answered calls are left standing.
func (e *env) cpsBurst(tag string, reg, emerg int) (regular, emergency string) {
	alignSecond()
	for i := 0; i < emerg; i++ {
		e.caller.send(sbcPort, e.emergencyInvite(fmt.Sprintf("%sE%d", tag, i), "number"))
	}
	if emerg > 0 && reg > 0 {
		time.Sleep(250 * time.Millisecond) // the emergency calls take the longer way to the limit: they must be through it before the regular ones come
	}
	for i := 0; i < reg; i++ {
		_, msg := e.invite(fmt.Sprintf("%sR%d", tag, i))
		e.caller.send(sbcPort, msg)
	}
	seen := map[byte]int{}
	for {
		inv := e.trunk.recvMatching(500*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "INVITE ") && strings.Contains(m, "Call-ID: "+tag) })
		if inv == "" {
			break
		}
		kind := byte('R')
		for _, h := range headers(inv, "Call-ID") {
			kind = h[len(tag)]
			e.trunkReply(inv, "200 OK", "tt"+strings.TrimSuffix(h, "@probe"), true)
		}
		seen[kind]++
	}
	ok, busy := map[byte]int{}, map[byte]int{}
	for ok['R']+busy['R']+ok['E']+busy['E'] < reg+emerg {
		m := e.caller.recvMatching(2*time.Second, func(m string) bool {
			return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") && strings.Contains(m, "Call-ID: "+tag)
		})
		if m == "" {
			break
		}
		kind := byte('R')
		for _, h := range headers(m, "Call-ID") {
			kind = h[len(tag)]
		}
		switch strings.Fields(m)[1] {
		case "200":
			ok[kind]++
		case "503":
			busy[kind]++
		}
	}
	sum := func(k byte) string { return fmt.Sprintf("ok=%d,refused=%d,trunk=%d", ok[k], busy[k], seen[k]) }
	return sum('R'), sum('E')
}

// cps runs a trunk limited to 2 calls a second with a burst of 3: a burst of 5 gets 3 through and 2 refused; after the bucket has had time to
// refill (to the burst, not beyond) 4 calls get 3 through and 1 refused; and in a burst of 4 emergency calls followed by 4 regular ones every
// emergency call is admitted and spends no token, so the regular ones still find 3 in the bucket (3 through, 1 refused).
func (e *env) cps() string {
	first, _ := e.cpsBurst("cpsA", 5, 0)
	time.Sleep(2300 * time.Millisecond)
	second, _ := e.cpsBurst("cpsB", 4, 0)
	time.Sleep(2300 * time.Millisecond)
	regular, emergency := e.cpsBurst("cpsC", 4, 4)
	return fmt.Sprintf("first{%s} second{%s} regular{%s} emergency{%s}", first, second, regular, emergency)
}

// cpsReplay answers a call, waits until its INVITE transaction is gone (the call slot still holds its branch), replays that INVITE many times
// (each replay is a retransmission as far as the call slot can tell, and is not judged), and then sends a burst of 5: the limit must still hold. A
// flag that a retransmission sets must not survive into the next message a worker handles.
func (e *env) cpsReplay() string {
	_, msg := e.invite("cpsRep")
	e.caller.send(sbcPort, msg)
	if inv := e.trunk.recvMatching(2*time.Second, isRequest("INVITE")); inv != "" {
		e.trunkReply(inv, "200 OK", "ttcpsRep", true)
	}
	e.caller.recvMatching(2*time.Second, isStatus("200"))
	time.Sleep(7 * time.Second)
	for i := 0; i < 60; i++ {
		e.caller.send(sbcPort, msg)
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	burst, _ := e.cpsBurst("cpsZ", 5, 0)
	return fmt.Sprintf("burst{%s}", burst)
}
