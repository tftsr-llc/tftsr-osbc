// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// dial places one unanswered-then-refused call for each number and says where it went. The first trunk is this tool on trunkPort, the
// second on secondTrunkPort. A call a trunk sees is refused with 486 there, so the SBC holds nothing afterwards; a call no route takes is
// told 404 by the SBC. The result is "number=A", "number=B" or "number=404" (or "number=none" if nothing happened) for each number, in
// the order given; the numbers are sent in the Request-URI as they are written, so a leading "+" and non-digits can be tested.
func (e *env) dial(numbers []string) string {
	a := e.startStub(e.trunk)
	secPeer, err := listen(e.ip, e.ip, secondTrunkPort)
	if err != nil {
		return "error:" + err.Error()
	}
	b := e.startStub(secPeer)
	var res []string
	for i, n := range numbers {
		id := fmt.Sprintf("dial%d", i)
		c := &call{id: id, fromTag: "f" + id, ip: e.ip}
		uri := fmt.Sprintf("sip:%s@%s:%d", n, e.ip, sbcPort)
		if n == "NOUSER" { // a Request-URI with no user part at all
			uri = fmt.Sprintf("sip:%s:%d", e.ip, sbcPort)
		}
		e.caller.send(sbcPort, c.request("INVITE", uri, "", 1, nil, ""))
		where, inv := "none", ""
		for end := time.Now().Add(1500 * time.Millisecond); where == "none" && time.Now().Before(end); {
			select {
			case m := <-a.msgs:
				if strings.HasPrefix(m, "INVITE ") {
					where, inv = "A", m
				}
			case m := <-b.msgs:
				if strings.HasPrefix(m, "INVITE ") {
					where, inv = "B", m
				}
			case <-time.After(20 * time.Millisecond):
				if m := e.caller.recvMatching(5*time.Millisecond, func(m string) bool {
					return isStatus("404")(m) && strings.Contains(m, "Call-ID: "+id+"@probe")
				}); m != "" {
					where = "404"
				}
			}
		}
		switch where {
		case "A":
			a.p.send(sbcPort, fixLength(strings.ReplaceAll(reply(inv, "486 Busy Here", "", false), "TRUNKIP", e.ip)))
		case "B":
			b.p.send(sbcPort, fixLength(strings.ReplaceAll(reply(inv, "486 Busy Here", "", false), "TRUNKIP", e.ip)))
		}
		if where == "A" || where == "B" {
			e.caller.recvMatching(2*time.Second, func(m string) bool {
				return strings.HasPrefix(m, "SIP/2.0 486") && strings.Contains(m, "Call-ID: "+id+"@probe")
			})
		}
		res = append(res, n+"="+where)
		time.Sleep(25 * time.Millisecond)
	}
	return strings.Join(res, " ")
}
