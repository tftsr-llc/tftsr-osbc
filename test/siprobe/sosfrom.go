// SPDX-License-Identifier: AGPL-3.0-only

package main

// Calls that come in from a trunk that is a destination too (docs/EMERGENCY.md). The trunk "own" is the only one the test configures to send from
// this address, and an INVITE that comes back to it arrives at its port. Every trunk refuses with 503, so the result is the whole order in which the call was offered.
// When a trunk is asked for something else than WHAT, "as=" lists the user part each of them got.
//
//	sos-from:WHAT[:marked]  WHAT is a number, or "urn" (urn:service:sos); marked adds Resource-Priority: esnet.1. The call always has a location (latitude 10).
//	                        "tel=NUMBER" asks for the tel URI tel:NUMBER, and "phone=NUMBER" for the sip URI with ;user=phone after the host.

//	sos-loop                the trunk "two" sends the call to 911 back as a proxy does (the same Call-ID, a Via more), and hands on the answer it gets.

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const ownPort = 5094

// sosTrunks listens as every trunk of these tests.
func (e *env) sosTrunks() (*lostTrunks, []string, error) {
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
			return nil, nil, err
		}
		t.peers[n] = p
	}
	slices.Sort(names)
	return t, names, nil
}

func (e *env) sosFrom(what string, marked bool) string {
	t, names, err := e.sosTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	ruri, extra := fmt.Sprintf("sip:%s@%s:%d", what, e.ip, sbcPort), "Geolocation: <geo:10,1>\r\nGeolocation-Routing: yes\r\n"
	if what == "urn" {
		ruri = "urn:service:sos"
	} else if n, ok := strings.CutPrefix(what, "tel="); ok {
		what, ruri = n, "tel:"+n
	} else if n, ok := strings.CutPrefix(what, "phone="); ok {
		what, ruri = n, fmt.Sprintf("sip:%s@%s:%d;user=phone", n, e.ip, sbcPort)
	}
	if marked {
		extra += "Resource-Priority: esnet.1\r\n"
	}
	id := fmt.Sprintf("sf%d", time.Now().UnixNano())
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", ruri, "", 1, nil, extra))

	var seen, users []string
	for quiet := time.Now().Add(4 * time.Second); time.Now().Before(quiet); {
		for _, n := range names {
			inv := t.peers[n].recvMatching(10*time.Millisecond, forCall(id, isRequest("INVITE")))
			if inv == "" {
				continue
			}
			t.peers[n].send(sbcPort, e.ovReply(t, n, inv, "503 Refused", "t"+n, false))
			if !slices.Contains(seen, n) {
				seen = append(seen, n)
				user, _, _ := strings.Cut(strings.TrimPrefix(inv, "INVITE sip:"), "@")
				users = append(users, user)
				quiet = time.Now().Add(4 * time.Second)
			}
		}
	}
	as := ""
	if what != "urn" && slices.ContainsFunc(users, func(u string) bool { return u != what }) {
		as = " as=" + strings.Join(users, ",")
	}
	return fmt.Sprintf("seen=%s final=%s%s", strings.Join(seen, ","), e.ovFinal(id, 2*time.Second), as)
}

func (e *env) sosLoop() string {
	t, names, err := e.sosTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	id := fmt.Sprintf("sl%d", time.Now().UnixNano())
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	uri := fmt.Sprintf("sip:911@%s:%d", e.ip, sbcPort)
	e.caller.send(sbcPort, c.request("INVITE", uri, "", 1, nil, ""))
	inv := t.ovInvite("two", id, 3*time.Second)
	if inv == "" {
		return "ERROR no INVITE at the trunk"
	}
	_, rest, _ := strings.Cut(inv, "\r\n")
	t.peers["two"].send(sbcPort, fmt.Sprintf("INVITE %s SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;branch=z9hG4bKback%s\r\n%s", uri, e.ip, t.ports["two"], id, rest))
	back := status(t.peers["two"].recvMatching(3*time.Second, forCall(id, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 4") || strings.HasPrefix(m, "SIP/2.0 5") })))
	t.peers["two"].send(sbcPort, e.ovReply(t, "two", inv, "482 Loop Detected", "ttwo", false))
	final := e.ovFinal(id, 3*time.Second)
	var others []string
	for _, n := range names {
		if n != "two" && t.ovInvite(n, id, 300*time.Millisecond) != "" {
			others = append(others, n)
		}
	}
	return fmt.Sprintf("back=%s final=%s others=%s", back, final, strings.Join(others, ","))
}

func (e *env) sosFromScenario(name string) (string, bool) {
	if name == "sos-loop" {
		return e.sosLoop(), true
	}
	rest, ok := strings.CutPrefix(name, "sos-from:")
	if !ok {
		return "", false
	}
	what, mark, _ := strings.Cut(rest, ":")
	return e.sosFrom(what, mark == "marked"), true
}
