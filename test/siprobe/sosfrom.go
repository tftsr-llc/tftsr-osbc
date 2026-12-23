// SPDX-License-Identifier: AGPL-3.0-only

package main

// Calls that come in from a trunk that is a destination too (docs/EMERGENCY.md). The trunk "own" is the only one the test configures to send from
// this address, and an INVITE that comes back to it arrives at its port. Every trunk refuses with 503, so the result is the whole order in which the call was offered.
//
//	sos-from:WHAT[:marked]  WHAT is a number, or "urn" (urn:service:sos); marked adds Resource-Priority: esnet.1. The call always has a location (latitude 10).

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const ownPort = 5094

func (e *env) sosFrom(what string, marked bool) string {
	t := &lostTrunks{peers: map[string]*peer{"carrier-a": e.trunk}, ports: map[string]int{"carrier-a": trunkPort, "psap-b": psapBPort, "psap-r": psapRPort, "own": ownPort}}
	for i, n := range listNames {
		t.ports[n] = listPort + i
	}
	var names []string
	for n, port := range t.ports {
		names = append(names, n)
		if n == "carrier-a" {
			continue
		}
		p, err := listen(e.ip, e.ip, port)
		if err != nil {
			return "ERROR " + err.Error()
		}
		t.peers[n] = p
	}
	slices.Sort(names)

	ruri, extra := fmt.Sprintf("sip:%s@%s:%d", what, e.ip, sbcPort), "Geolocation: <geo:10,1>\r\nGeolocation-Routing: yes\r\n"
	if what == "urn" {
		ruri = "urn:service:sos"
	}
	if marked {
		extra += "Resource-Priority: esnet.1\r\n"
	}
	id := fmt.Sprintf("sf%d", time.Now().UnixNano())
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", ruri, "", 1, nil, extra))

	var seen []string
	for quiet := time.Now().Add(4 * time.Second); time.Now().Before(quiet); {
		for _, n := range names {
			inv := t.peers[n].recvMatching(10*time.Millisecond, forCall(id, isRequest("INVITE")))
			if inv == "" {
				continue
			}
			t.peers[n].send(sbcPort, e.ovReply(t, n, inv, "503 Refused", "t"+n, false))
			if !slices.Contains(seen, n) {
				seen = append(seen, n)
				quiet = time.Now().Add(4 * time.Second)
			}
		}
	}
	return fmt.Sprintf("seen=%s final=%s", strings.Join(seen, ","), e.ovFinal(id, 2*time.Second))
}

func (e *env) sosFromScenario(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, "sos-from:")
	if !ok {
		return "", false
	}
	what, mark, _ := strings.Cut(rest, ":")
	return e.sosFrom(what, mark == "marked"), true
}
