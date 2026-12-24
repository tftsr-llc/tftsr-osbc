// SPDX-License-Identifier: AGPL-3.0-only

package main

// The topology-hiding scenario (docs/TOPOLOGY.md): a call between a caller that sits behind a proxy of its own network (a second Via, a Record-Route and a
// Contact with its internal addresses) and a trunk that has internal addresses too (a Record-Route of a proxy in front of it and a Contact). What each side
// receives must not hold the other side's addresses in the Via, Record-Route and Contact headers, and the dialog must go on all the same: the caller gets its
// own Vias and its own Record-Route back, the ACK, a re-INVITE and the trunk's BYE reach the other side with the real Request-URI.

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	topoCallerNet   = "10.77."           // the caller's network: what the trunk must never see
	topoCallerProxy = "10.77.1.1"        // the caller's proxy: a Via and a Record-Route
	topoCallerURI   = "10.77.0.5:5070"   // the caller's Contact
	topoTrunkNet    = "10.88."           // the trunk's network: what the caller must never see
	topoTrunkProxy  = "10.88.0.1"        // the trunk's proxy: a Record-Route
	topoTrunkURI    = "10.88.0.9:5080"   // the trunk's Contact
	topoCallerVia   = "z9hG4bKupstream1" // the branch of the caller's proxy
)

// via2 is the Via line of the caller's proxy, under the caller's own.
const via2 = "Via: SIP/2.0/UDP " + topoCallerProxy + ":5060;branch=" + topoCallerVia

// onlyTheSBC is true when msg has one Contact and that holds the SBC's own address and nothing else: no user, no parameter, nothing made from the address
// of the other side (the masking is not an encoding, docs/TOPOLOGY.md).
func (e *env) onlyTheSBC(msg string) bool {
	h := headers(msg, "Contact")
	return len(h) == 1 && uriOf(h[0]) == fmt.Sprintf("sip:%s:%d", e.ip, sbcPort)
}

// addrIn lists the headers among names (Via, Record-Route and Contact) of msg that hold needle, "none" if no header does.
func addrIn(msg, needle string, names ...string) string {
	var out []string
	for _, n := range names {
		for _, h := range headers(msg, n) {
			if strings.Contains(h, needle) {
				out = append(out, n)
				break
			}
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, "+")
}

// uriOf is the URI of a Contact or Record-Route value.
func uriOf(v string) string {
	if i := strings.Index(v, "<"); i >= 0 {
		if j := strings.Index(v[i:], ">"); j > 0 {
			return v[i+1 : i+j]
		}
	}
	return strings.TrimSpace(v)
}

func requestURI(m string) string {
	f := strings.Fields(firstLine(m))
	if len(f) < 2 {
		return ""
	}
	return f[1]
}

// topologyRoute is the route set a caller makes of the Record-Route lines of an answer: its own proxy's line left out (that proxy took the request on the way
// to the SBC), the others in the reverse order.
func topologyRoute(rrs []string) []string {
	var out []string
	for i := len(rrs) - 1; i >= 0; i-- {
		if !strings.Contains(rrs[i], topoCallerProxy) {
			out = append(out, rrs[i])
		}
	}
	return out
}

// trunkReplyWith builds the trunk's answer to req with its own proxy's Record-Route in front of the ones it was given and its own Contact.
func (e *env) trunkReplyWith(req, status, tag string, mutate ...func(string) string) string {
	r := reply(req, status, tag, true)
	r = strings.Replace(r, "Record-Route:", "Record-Route: <sip:"+topoTrunkProxy+";lr>\r\nRecord-Route:", 1)
	r = strings.Replace(r, fmt.Sprintf("Contact: <sip:trunk@TRUNKIP:%d>", trunkPort), "Contact: <sip:trunk@"+topoTrunkURI+">", 1)
	for _, m := range mutate {
		r = m(r)
	}
	r = fixLength(strings.ReplaceAll(r, "TRUNKIP", e.ip))
	if e.trunkNoCL { // a UDP answer with a body and no Content-Length (RFC 3261, 18.3)
		r = regexp.MustCompile(`(?mi)^Content-Length:[^\r\n]*\r\n`).ReplaceAllString(r, "")
	}
	e.lastTrunkMsg = r
	e.trunk.send(sbcPort, r)
	return r
}

// topologyUp makes the call of the scenario up to the ACK. It returns the caller's side (the call, the route set and the Contact it was given), the INVITE the
// trunk received, what was seen so far, and whether the call is up (else the last of what was seen says where it stopped).
func (e *env) topologyUp(id string) (c *call, routes []string, contact, got string, out []string, ok bool) {
	return e.topologyUpWith(id, func(m string) string { return m })
}

// topologyUpWith is topologyUp with a change to the caller's INVITE.
func (e *env) topologyUpWith(id string, tweak func(string) string) (c *call, routes []string, contact, got string, out []string, ok bool) {
	c = &call{id: id, fromTag: "f" + id, ip: e.ip}
	add := func(k string, v any) { out = append(out, fmt.Sprintf("%s=%v", k, v)) }
	inv := c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, e.callerRR())
	inv = strings.Replace(inv, "\r\nMax-Forwards", "\r\n"+via2+"\r\nMax-Forwards", 1)
	inv = strings.Replace(inv, fmt.Sprintf("Contact: <sip:caller@%s:%d>", e.ip, callerPort), "Contact: <sip:caller@"+topoCallerURI+">", 1)
	e.caller.send(sbcPort, tweak(inv))
	got = e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("INVITE")))
	if got == "" {
		return c, nil, "", "", []string{"invite=none"}, false
	}
	add("invite_internal", addrIn(got, topoCallerNet, "Via", "Record-Route", "Contact"))
	add("invite_contact", e.onlyTheSBC(got))

	// the trunk's 180 and 200: its own proxy's Record-Route in front, its own Contact
	e.trunkReplyWith(got, "180 Ringing", "tt"+id)
	ringing := e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("180")))
	if ringing == "" {
		return c, nil, "", got, append(out, "ringing=none"), false
	}
	add("180_internal", addrIn(ringing, topoTrunkNet, "Via", "Record-Route", "Contact"))
	e.trunkReplyWith(got, "200 OK", "tt"+id)
	ok200 := e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("200")))
	if ok200 == "" {
		return c, nil, "", got, append(out, "ok200=none"), false
	}
	add("200_internal", addrIn(ok200, topoTrunkNet, "Via", "Record-Route", "Contact"))
	vias := headers(ok200, "Via")
	add("200_vias_restored", len(vias) == 2 && strings.Contains(vias[0], "branch=z9hG4bK"+id+"1") && strings.Contains(vias[1], topoCallerProxy+":5060;branch="+topoCallerVia))
	add("200_own_record_route", slices.ContainsFunc(headers(ok200, "Record-Route"), func(v string) bool { return strings.Contains(v, topoCallerProxy) }))
	routes = topologyRoute(headers(ok200, "Record-Route"))
	contact = uriOf(strings.Join(headers(ok200, "Contact"), ""))
	if e.topoRR != "" {
		add("200_proxies", strings.Count(strings.Join(headers(ok200, "Record-Route"), ","), "<sip:"+topoCallerProxy))
	}
	if len(routes) == 0 || contact == "" {
		return c, nil, "", got, append(out, "no_route_set"), false
	}
	add("200_contact", e.onlyTheSBC(ok200))

	// the ACK to the Contact the caller was given, over the route set it made: the trunk gets it at its real address
	e.caller.send(sbcPort, c.request("ACK", contact, "tt"+id, 1, routes, ""))
	ack := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("ACK")))
	if ack == "" {
		return c, routes, contact, got, append(out, "ack=none"), false
	}
	add("ack_uri", requestURI(ack) == "sip:trunk@"+topoTrunkURI)
	add("ack_internal", addrIn(ack, topoCallerNet, "Via", "Record-Route", "Contact"))
	return c, routes, contact, got, out, true
}

// callerRR is the Record-Route lines of the caller's INVITE: one of its proxy, unless the scenario has others.
func (e *env) callerRR() string {
	if e.topoRR != "" {
		return e.topoRR
	}
	return "Record-Route: <sip:" + topoCallerProxy + ";lr>\r\n"
}

func (e *env) topologyCall() string {
	c, routes, contact, got, out, ok := e.topologyUp("tp1")
	if !ok {
		return strings.Join(out, " ")
	}
	id := c.id
	add := func(k string, v any) { out = append(out, fmt.Sprintf("%s=%v", k, v)) }
	// a re-INVITE from the caller, with its Contact: the trunk gets the real Request-URI and none of the caller's addresses; its 200 comes back as the first one did
	re := c.request("INVITE", contact, "tt"+id, 2, routes, e.callerRR())
	re = strings.Replace(re, "\r\nMax-Forwards", "\r\n"+via2+"\r\nMax-Forwards", 1)
	re = strings.Replace(re, fmt.Sprintf("Contact: <sip:caller@%s:%d>", e.ip, callerPort), "Contact: <sip:caller@"+topoCallerURI+">", 1)
	e.caller.send(sbcPort, re)
	gre := e.trunk.recvMatching(3*time.Second, forCall(c.id, func(m string) bool { return isRequest("INVITE")(m) && strings.Contains(m, "CSeq: 2 INVITE") }))
	if gre == "" {
		return strings.Join(out, " ") + " reinvite=none"
	}
	add("reinvite_uri", requestURI(gre) == "sip:trunk@"+topoTrunkURI)
	add("reinvite_internal", addrIn(gre, topoCallerNet, "Via", "Record-Route", "Contact", "Route"))
	// the proxy in front of the trunk is on the route of the request, as it asked to be
	add("reinvite_route", strings.Contains(strings.Join(headers(gre, "Route"), ","), topoTrunkProxy))
	e.trunkReplyWith(gre, "200 OK", "tt"+id)
	reok := e.caller.recvMatching(3*time.Second, forCall(c.id, func(m string) bool { return isStatus("200")(m) && strings.Contains(m, "CSeq: 2 INVITE") }))
	if reok == "" {
		return strings.Join(out, " ") + " reinvite_200=none"
	}
	add("reinvite_200_internal", addrIn(reok, topoTrunkNet, "Via", "Record-Route", "Contact"))
	e.caller.send(sbcPort, c.request("ACK", contact, "tt"+id, 2, routes, ""))
	e.trunk.recvMatching(2*time.Second, forCall(c.id, isRequest("ACK")))

	// the trunk's BYE: the route set it made of the request it was given (the Record-Route lines in the order they came), the Contact of the caller it was given
	tcontact := uriOf(strings.Join(headers(got, "Contact"), ""))
	var troutes []string
	for _, r := range headers(got, "Record-Route") {
		troutes = append(troutes, "Route: "+r)
	}
	bye := fmt.Sprintf("BYE %s SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKtrunkbye%s\r\nMax-Forwards: 70\r\n%s\r\n"+
		"From: <sip:callee@%s>;tag=tt%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 52 BYE\r\nContent-Length: 0\r\n\r\n",
		tcontact, e.ip, trunkPort, id, strings.Join(troutes, "\r\n"), e.ip, id, e.ip, c.fromTag, c.id)
	e.trunk.send(sbcPort, bye)
	gb := e.caller.recvMatching(3*time.Second, forCall(c.id, isRequest("BYE")))
	if gb == "" {
		return strings.Join(out, " ") + " bye=none"
	}
	add("bye_uri", requestURI(gb) == "sip:caller@"+topoCallerURI)
	add("bye_internal", addrIn(gb, topoTrunkNet, "Via", "Record-Route", "Contact", "Route"))
	add("bye_route", strings.Contains(strings.Join(headers(gb, "Route"), ","), topoCallerProxy))
	if e.topoRR != "" {
		add("bye_proxies", strings.Count(strings.Join(headers(gb, "Route"), ","), "<sip:"+topoCallerProxy))
	}
	e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(gb, "200 OK", "", false), "TRUNKIP", e.ip)))
	end := e.trunk.recvMatching(3*time.Second, isStatus("200"))
	add("bye_200", end != "")
	return strings.Join(out, " ")
}

// topologyForged sends requests of a call that is up whose masked values were made up (a Request-URI and a Route line of the shape the masking writes, with
// nothing the SBC wrote behind them) or that name a victim, and reports what the trunk and the victim received. Nothing may reach the victim, and the call
// goes on: its own BYE still ends it.
func (e *env) topologyForged() string {
	c, routes, contact, _, out, ok := e.topologyUp("tp2")
	if !ok {
		return strings.Join(out, " ")
	}
	id := c.id
	add := func(k string, v any) { out = append(out, fmt.Sprintf("%s=%v", k, v)) }
	notReply := func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0") }
	seen := func(name string) {
		trunk := "none"
		if m := e.trunk.recvMatching(1500*time.Millisecond, notReply); m != "" {
			trunk = strings.Fields(m)[0] + ":other"
			if requestURI(m) == "sip:trunk@"+topoTrunkURI {
				trunk = strings.Fields(m)[0] + ":real"
			}
		}
		victim := "none"
		if m := e.victim.recv(500 * time.Millisecond); m != "" {
			victim = firstLine(m)
		}
		add(name+"_trunk", trunk)
		add(name+"_victim", victim)
	}
	garbageURI := "sip:" + e.ip + ";line=sr-AAAAAAAAAAAAAAAAAAAAAAAA**"
	garbageRR := "<sip:" + e.ip + ";line=sr-AAAAAAAAAAAAAAAAAAAAAAAA**>"
	victimURI := fmt.Sprintf("sip:target@%s:%d", e.ip, victimPort)

	// a Request-URI of the shape of a masked Contact that holds nothing
	e.caller.send(sbcPort, c.request("INFO", garbageURI, "tt"+id, 7, routes, "Info-Package: x-probe\r\n"))
	seen("garbled_uri")
	// a route set whose masked line holds nothing
	bad := append([]string{routes[0]}, garbageRR)
	e.caller.send(sbcPort, c.request("INFO", contact, "tt"+id, 8, bad, "Info-Package: x-probe\r\n"))
	seen("garbled_route")
	// the victim named in the Request-URI and in the route set, beside a masked line that holds nothing
	e.caller.send(sbcPort, c.request("INVITE", victimURI, "tt"+id, 9, append(bad, fmt.Sprintf("<sip:%s:%d;lr>", e.ip, victimPort)), ""))
	seen("victim")
	// the call is still up: its own BYE, over the route set it was given, ends it
	e.caller.send(sbcPort, c.request("BYE", contact, "tt"+id, 10, routes, ""))
	gb := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("BYE")))
	add("bye_ok", gb != "" && requestURI(gb) == "sip:trunk@"+topoTrunkURI)
	if gb != "" {
		e.trunkReply(gb, "200 OK", "", false)
	}
	return strings.Join(out, " ")
}

// topologyContacts sends a Contact that is more than one (a second line, a list in one line) in a request of the call and in the answers to it: the module
// masks the first address of the first line, and the others would cross as they are.
func (e *env) topologyContacts() string {
	c, routes, contact, _, out, ok := e.topologyUp("tp3")
	if !ok {
		return strings.Join(out, " ")
	}
	id := c.id
	add := func(k string, v any) { out = append(out, fmt.Sprintf("%s=%v", k, v)) }
	two := "<sip:caller@10.77.0.6:5070>"
	for i, shape := range []string{"lines", "list"} {
		re := c.request("INVITE", contact, "tt"+id, 2+i*2, routes, "")
		re = strings.Replace(re, "\r\nMax-Forwards", "\r\n"+via2+"\r\nMax-Forwards", 1)
		re = strings.Replace(re, fmt.Sprintf("Contact: <sip:caller@%s:%d>", e.ip, callerPort), "Contact: <sip:caller@"+topoCallerURI+">", 1)
		if shape == "lines" {
			re = withHeaderLines(re, "Contact: "+two)
		} else {
			re = strings.Replace(re, "Contact: <sip:caller@"+topoCallerURI+">", "Contact: <sip:caller@"+topoCallerURI+">, "+two, 1)
		}
		e.caller.send(sbcPort, re)
		gre := e.trunk.recvMatching(3*time.Second, forCall(c.id, func(m string) bool {
			return isRequest("INVITE")(m) && strings.Contains(m, fmt.Sprintf("CSeq: %d INVITE", 2+i*2))
		}))
		if gre == "" {
			add(shape+"_request", "none")
			continue
		}
		add(shape+"_request_internal", addrIn(gre, topoCallerNet, "Via", "Record-Route", "Contact"))
		extra := "<sip:trunk@10.88.0.77:5080>"
		e.trunkReplyWith(gre, "200 OK", "tt"+id, func(r string) string {
			if shape == "lines" {
				return withHeaderLines(r, "Contact: "+extra)
			}
			return strings.Replace(r, "Contact: <sip:trunk@"+topoTrunkURI+">", "Contact: <sip:trunk@"+topoTrunkURI+">, "+extra, 1)
		})
		reok := e.caller.recvMatching(3*time.Second, forCall(c.id, func(m string) bool {
			return isStatus("200")(m) && strings.Contains(m, fmt.Sprintf("CSeq: %d INVITE", 2+i*2))
		}))
		if reok == "" {
			add(shape+"_200", "none")
			continue
		}
		add(shape+"_200_internal", addrIn(reok, topoTrunkNet, "Via", "Record-Route", "Contact"))
		e.caller.send(sbcPort, c.request("ACK", contact, "tt"+id, 2+i*2, routes, ""))
		e.trunk.recvMatching(2*time.Second, forCall(c.id, isRequest("ACK")))
	}
	e.caller.send(sbcPort, c.request("BYE", contact, "tt"+id, 20, routes, ""))
	gb := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("BYE")))
	add("bye_ok", gb != "")
	if gb != "" {
		e.trunkReply(gb, "200 OK", "", false)
	}
	return strings.Join(out, " ")
}

// topologyEdges is what the review of the design asked for: an OPTIONS inside the dialog is the far side's and reaches it, an ACK that has no Route and names a
// victim reaches nobody, and a copy of the trunk's 200 with a Via line of the trunk's own after the one of the SBC is not followed.
func (e *env) topologyEdges() string {
	c, routes, contact, _, out, ok := e.topologyUp("tp4")
	if !ok {
		return strings.Join(out, " ")
	}
	id := c.id
	add := func(k string, v any) { out = append(out, fmt.Sprintf("%s=%v", k, v)) }
	// an OPTIONS inside the dialog: not answered by the SBC, it goes to the trunk
	e.caller.send(sbcPort, c.request("OPTIONS", contact, "tt"+id, 3, routes, ""))
	opt := e.trunk.recvMatching(2*time.Second, forCall(c.id, isRequest("OPTIONS")))
	add("options_reaches_trunk", opt != "")
	if opt != "" {
		e.trunkReply(opt, "200 OK", "", false)
		add("options_200_to_caller", e.caller.recvMatching(2*time.Second, forCall(c.id, isStatus("200"))) != "")
	}
	// an ACK with a to-tag, no Route and a victim as its Request-URI: nobody gets it
	victimURI := fmt.Sprintf("sip:target@%s:%d", e.ip, victimPort)
	e.caller.send(sbcPort, c.request("ACK", victimURI, "tt"+id, 1, nil, ""))
	add("noroute_ack_victim", e.victim.recv(700*time.Millisecond) != "")
	add("noroute_ack_trunk", e.trunk.recvMatching(700*time.Millisecond, forCall(c.id, isRequest("ACK"))) != "")
	// a copy of the 200 the trunk sent first, with a Via line of its own after the SBC's: it is not followed
	inj := withHeaderLines(e.lastTrunkMsg, fmt.Sprintf("Via: SIP/2.0/UDP %s:%d;branch=z9hG4bKvictim%s", e.ip, victimPort, id))
	e.trunk.send(sbcPort, inj)
	add("late_injected_victim", e.victim.recv(700*time.Millisecond) != "")
	add("late_injected_caller", e.caller.recvMatching(700*time.Millisecond, forCall(c.id, isStatus("200"))) != "")
	// the call goes on: its BYE over its route set reaches the trunk at its real address
	e.caller.send(sbcPort, c.request("BYE", contact, "tt"+id, 10, routes, ""))
	gb := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("BYE")))
	add("bye_ok", gb != "" && requestURI(gb) == "sip:trunk@"+topoTrunkURI)
	if gb != "" {
		e.trunkReply(gb, "200 OK", "", false)
	}
	return strings.Join(out, " ")
}

// topologyViaSteer: the caller writes where an answer is to go (received and rport, a transport) in the Via of its INVITE. A copy of the trunk's 200 that
// comes after the transaction has gone is given the Via lines kept for the call, and the core sends it to the address its second Via names: it must be the
// address the INVITE came from, and not one the caller wrote.
func (e *env) topologyViaSteer() string {
	steer := func(m string) string {
		return strings.Replace(m, ";rport;", fmt.Sprintf(";received=%s;rport=%d;", e.ip, victimPort), 1)
	}
	c, _, _, _, out, ok := e.topologyUpWith("tp5", steer)
	if !ok {
		return strings.Join(out, " ")
	}
	add := func(k string, v any) { out = append(out, fmt.Sprintf("%s=%v", k, v)) }
	e.trunk.send(sbcPort, e.lastTrunkMsg)
	add("late_victim", e.victim.recv(700*time.Millisecond) != "")
	add("late_caller", e.caller.recvMatching(1500*time.Millisecond, forCall(c.id, isStatus("200"))) != "")
	return strings.Join(out, " ")
}

// topologySBCEnds: the call is up, and the SBC itself ends it (an operator, the call cap, a missing ACK, a preemption). The BYE must reach each side by the route
// that side's own proxy asked for, at the real Contact it gave: a trunk behind a proxy that record-routes answers a BYE that does not come through it with a 404.
func (e *env) topologySBCEnds() string {
	c, _, _, _, out, ok := e.topologyUp("tp6")
	if !ok {
		return strings.Join(out, " ")
	}
	add := func(k string, v any) { out = append(out, fmt.Sprintf("%s=%v", k, v)) }
	signal("established")
	if !waitFor("continue", 30*time.Second) {
		return "FAIL no-continue-signal"
	}
	tb := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("BYE")))
	add("trunk_bye", tb != "")
	if tb != "" {
		add("trunk_bye_uri", requestURI(tb) == "sip:trunk@"+topoTrunkURI)
		add("trunk_bye_route", strings.Contains(strings.Join(headers(tb, "Route"), ","), topoTrunkProxy))
		add("trunk_bye_internal", addrIn(tb, topoCallerNet, "Via", "Record-Route", "Contact", "Route"))
		e.trunkReply(tb, "200 OK", "", false)
	}
	cb := e.caller.recvMatching(3*time.Second, forCall(c.id, isRequest("BYE")))
	add("caller_bye", cb != "")
	if cb != "" {
		add("caller_bye_uri", strings.Contains(requestURI(cb), topoCallerURI))
		add("caller_bye_route", strings.Contains(strings.Join(headers(cb, "Route"), ","), topoCallerProxy))
		add("caller_bye_internal", addrIn(cb, topoTrunkNet, "Via", "Record-Route", "Contact", "Route"))
	}
	return strings.Join(out, " ")
}
