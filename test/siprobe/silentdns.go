// SPDX-License-Identifier: AGPL-3.0-only

package main

// A name server that does not answer (docs/CONFIG.md, host names):
//
//	silent-dns:N        N calls for a trunk that has a host name (1555...), and beside them an OPTIONS every 100 ms and one call for a trunk with an address (1310...)
//	named-call:PORT     one call for the trunk that has a host name, answered at the port
//	named-peers:HOW     a call whose two sides name themselves by a host name in their Contact ("contact") or in a Record-Route of their own ("route"); the SBC ends it.
//	                    With "stolen" both write the host name of a trunk in their Contact, and the call goes on
//	                    With "again" they do it in a later INVITE of each
//	                    With "renamed" they have a first name in the first INVITE and its answer, and another one in a later INVITE of each; "answered": the trunk in its answer to one only
//	moved-call:PORT     a call to the trunk that has a host name; after the file "moved" is there, where its second INVITE and its BYE arrive
//	old-address:N,O[,911]  one call for the trunk that has a host name, whose new address (the loopback) does N and whose old one (this container's) does O: "ok" (the
//	                    caller ends the call), "okbye" (the trunk does), "silent", "ring" (180 and nothing more), "ringCODE", "slow" (100, and 200 after 5 s), "cancelCODE" (the caller
//	                    cancels the call before the code comes) or a status code. A third trunk answers 486.
//	                    "late" is said of a call that had its final answer after more than 8 s
//	start-calls:S       a call for 911 every 100 ms for S seconds, each INVITE repeated as over UDP, while the SBC starts: the final answers and how many reached
//	                    the trunk at 5091
//	named-911           one call for 911: where it goes and how it ends
//	dns-sink            a name server on 127.0.0.1 that answers nothing and writes the names it is asked for to /work/dns-asked

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// silentDNS counts what the SBC answers while calls go to a name that nobody resolves: every answer within a second, or not.
func (e *env) silentDNS(n int) string {
	other, err := listen(e.ip, e.ip, 5071) // the OPTIONS and the call that have nothing to do with the name
	if err != nil {
		return "ERROR " + err.Error()
	}
	sent := map[string]time.Time{}
	took := map[string]time.Duration{}
	options := func(i int) {
		id := fmt.Sprintf("sdo%d", i)
		sent[id] = time.Now()
		other.send(sbcPort, fmt.Sprintf("OPTIONS sip:%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:5071;rport;branch=z9hG4bK%s\r\nMax-Forwards: 70\r\nFrom: <sip:a@%s>;tag=%s\r\nTo: <sip:%s>\r\nCall-ID: %s@probe\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
			e.ip, sbcPort, e.ip, id, e.ip, id, e.ip, id))
	}
	for i := range n {
		c := &call{id: fmt.Sprintf("sdn%d", i), fromTag: fmt.Sprintf("fsdn%d", i), ip: e.ip}
		e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:1555123%04d@%s:%d", i, e.ip, sbcPort), "", 1, nil, ""))
		time.Sleep(20 * time.Millisecond)
	}
	good := &call{id: "sdgood", fromTag: "fsdgood", ip: e.ip}
	start := time.Now()
	e.caller.send(sbcPort, good.request("INVITE", fmt.Sprintf("sip:13105551000@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	call := time.Duration(-1)
	count := 0
	for next := time.Now(); time.Since(start) < 6*time.Second; {
		if time.Now().After(next) && count < 40 {
			options(count)
			count++
			next = next.Add(100 * time.Millisecond)
		}
		if m := other.recvMatching(5*time.Millisecond, isStatus("200")); m != "" {
			id := strings.TrimSuffix(headers(m, "Call-ID")[0], "@probe")
			if _, ok := took[id]; !ok {
				took[id] = time.Since(sent[id])
			}
		}
		if call < 0 && e.trunk.recvMatching(5*time.Millisecond, forCall("sdgood", isRequest("INVITE"))) != "" {
			call = time.Since(start)
		}
	}
	late := 0
	for id := range sent {
		if d, ok := took[id]; !ok || d > time.Second {
			late++
		}
	}
	finals := map[string]int{}
	seen := map[string]bool{}
	for {
		m := e.caller.recvMatching(300*time.Millisecond, func(m string) bool {
			return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") && strings.Contains(m, "Call-ID: sdn")
		})
		if m == "" {
			break
		}
		if id := headers(m, "Call-ID")[0]; !seen[id] {
			seen[id] = true
			finals[status(m)]++
		}
	}
	var named []string
	for s, k := range finals {
		named = append(named, fmt.Sprintf("%s*%d", s, k))
	}
	sort.Strings(named)
	return fmt.Sprintf("late=%d call=%v named=%s", late, call >= 0 && call < time.Second, strings.Join(named, ","))
}

// namedCall is one whole call for the trunk that has a host name; at says whether it came to the port of this container's address or of the loopback.
func (e *env) namedCall(port int) string {
	id := fmt.Sprintf("nc%d", time.Now().UnixNano())
	var at []*peer
	for _, a := range []string{e.ip, "127.0.0.1"} {
		p, err := listen(a, e.ip, port)
		if err != nil {
			return "ERROR " + err.Error()
		}
		at = append(at, p)
	}
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); {
		for i, p := range at {
			if inv := p.recvMatching(20*time.Millisecond, forCall(id, isRequest("INVITE"))); inv != "" {
				p.send(sbcPort, reply(inv, "486 Busy Here", "tt", false))
				return fmt.Sprintf("at=%s ruri=%s to=%s final=%s", []string{"own", "loopback"}[i], strings.Fields(inv)[1], headers(inv, "To")[0], status(e.caller.recvMatching(2*time.Second, finalFor(id))))
			}
		}
	}
	return "at=none final=" + status(e.caller.recvMatching(2*time.Second, finalFor(id)))
}

// movedName: the trunk answers at this container's address; then the name gets the loopback address, and the requests inside the call must not follow it.
func (e *env) movedName(port int) string {
	var at []*peer
	for _, a := range []string{e.ip, "127.0.0.1"} {
		p, err := listen(a, e.ip, port)
		if err != nil {
			return "ERROR " + err.Error()
		}
		at = append(at, p)
	}
	where := func(method string) (string, *peer, string) {
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
			for i, p := range at {
				if m := p.recvMatching(20*time.Millisecond, isRequest(method)); m != "" {
					return []string{"own", "loopback"}[i], p, m
				}
			}
		}
		return "none", nil, ""
	}
	c := &call{id: "mc1", fromTag: "fmc1", ip: e.ip}
	target := fmt.Sprintf("sip:trunk@%s:%d", e.ip, port)
	var routes []string
	invite := func(ruri, toTag string, cseq int) string {
		e.caller.send(sbcPort, c.request("INVITE", ruri, toTag, cseq, routes, ""))
		w, p, inv := where("INVITE")
		if p == nil {
			return w
		}
		p.send(sbcPort, fixLength(strings.ReplaceAll(reply(inv, "200 OK", "ttmc1", true), "TRUNKIP", e.ip)))
		ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
		if ok200 == "" {
			return w + "-no-200"
		}
		if routes == nil {
			routes = headers(ok200, "Record-Route")
		}
		e.caller.send(sbcPort, c.request("ACK", target, "ttmc1", cseq, routes, ""))
		ack, _, _ := where("ACK")
		return w + "," + ack
	}
	out := "first=" + invite(fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1)
	signal("established")
	if !waitFor("moved", 60*time.Second) {
		return out + " never moved"
	}
	out += " second=" + invite(target, "ttmc1", 2)
	e.caller.send(sbcPort, c.request("BYE", target, "ttmc1", 3, routes, ""))
	w, _, _ := where("BYE")
	return out + " bye=" + w
}

// oldAddress says where the INVITE went, in order, how the call ended and where the BYE went.
func (e *env) oldAddress(arg string) string {
	how := strings.Split(arg+",", ",")
	number := "15551234567"
	if how[2] != "" {
		number = how[2]
	}
	names := []string{"new", "old", "next"}
	at := map[string]*peer{"next": e.trunk}
	for i, a := range []string{"127.0.0.1", e.ip} {
		p, err := listen(a, e.ip, 5091)
		if err != nil {
			return "ERROR " + err.Error()
		}
		at[names[i]] = p
	}
	id := fmt.Sprintf("oa%d", time.Now().UnixNano())
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), "", 1, nil, ""))
	var went []string
	final, took := "", "" // the final answer, and who gave a 200
	begin := time.Now()
	uris := map[string]bool{}
	for end := time.Now().Add(14 * time.Second); time.Now().Before(end) && final == ""; {
		for i, n := range names {
			inv := at[n].recvMatching(10*time.Millisecond, forCall(id, isRequest("INVITE")))
			if inv == "" || strings.Contains(strings.Join(went, ","), n) {
				continue
			}
			went = append(went, n)
			uris[strings.Fields(inv)[1]] = true
			does := "486"
			if n != "next" {
				does = how[i]
			}
			switch does {
			case "silent":
			case "ring":
				at[n].send(sbcPort, reply(inv, "180 Ringing", "t"+n, false))
			case "ok", "okbye", "slow":
				if does == "slow" {
					at[n].send(sbcPort, reply(inv, "100 Trying", "", false))
					time.Sleep(5 * time.Second)
				}
				took = n
				at[n].send(sbcPort, fixLength(strings.ReplaceAll(reply(inv, "200 OK", "t"+n, true), "TRUNKIP", e.ip)))
			case "401", "407": // two demands, as with two algorithms
				head, text := "WWW-Authenticate", "401 Unauthorized"
				if does == "407" {
					head, text = "Proxy-Authenticate", "407 Proxy Authentication Required"
				}
				demand := head + ": Digest realm=\"" + n + "\", nonce=\"1\", algorithm="
				at[n].send(sbcPort, strings.Replace(reply(inv, text, "t"+n, false), "Content-Length:", demand+"SHA-256\r\n"+demand+"MD5\r\nContent-Length:", 1))
			case "407long", "407huge", "407fold", "407lf", "407cr": // what a strange trunk writes: too long (one of two, or the only one), and line breaks in a value
				one := func(v string) string { return "Proxy-Authenticate: Digest realm=\"" + n + "\"" + v + "\r\n" }
				heads := map[string]string{
					"407long": one(", opaque=\""+strings.Repeat("x", 9000)+"\"") + one(""), "407huge": one(", opaque=\"" + strings.Repeat("x", 9000) + "\""),
					"407fold": one(",\r\n X-Evil: 1"), "407lf": one(",\nX-Evil: 1"), "407cr": one(",\rX-Evil: 1") + one(""),
				}[does]
				at[n].send(sbcPort, strings.Replace(reply(inv, "407 Proxy Authentication Required", "t"+n, false), "Content-Length:", heads+"Content-Length:", 1))
			default:
				if code, ok := strings.CutPrefix(does, "ring"); ok {
					at[n].send(sbcPort, reply(inv, "180 Ringing", "t"+n, false))
					time.Sleep(300 * time.Millisecond)
					does = code
				}
				if code, ok := strings.CutPrefix(does, "cancel"); ok {
					at[n].send(sbcPort, reply(inv, "100 Trying", "", false))
					time.Sleep(200 * time.Millisecond) // (tm sends no CANCEL before a provisional reply)
					c.branch = 0                       // (that of the INVITE)
					e.caller.send(sbcPort, c.request("CANCEL", fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), "", 1, nil, ""))
					cx := at[n].recvMatching(3*time.Second, forCall(id, isRequest("CANCEL")))
					if cx == "" {
						return "no CANCEL at " + n
					}
					at[n].send(sbcPort, reply(cx, "200 OK", "t"+n, false))
					e.caller.recvMatching(time.Second, forCall(id, func(m string) bool { return isStatus("200")(m) && strings.HasSuffix(headers(m, "CSeq")[0], "CANCEL") }))
					does = code
				}
				at[n].send(sbcPort, reply(inv, does+" Refused", "t"+n, false))
			}
		}
		final = e.caller.recvMatching(10*time.Millisecond, finalFor(id))
	}
	out := fmt.Sprintf("went=%s uris=%d final=%s", strings.Join(went, ","), len(uris), status(final))
	if final != "" && time.Since(begin) > 8*time.Second {
		out += " late"
	}
	if h := append(headers(final, "Proxy-Authenticate"), headers(final, "WWW-Authenticate")...); len(h) > 0 {
		out += " realm=" + strings.Split(h[0], `"`)[1]
		if len(h) != 2 {
			out += fmt.Sprintf(" demands=%d", len(h))
		}
	}
	if slices.ContainsFunc(strings.FieldsFunc(final, func(r rune) bool { return r == '\r' || r == '\n' }), func(l string) bool { return strings.HasPrefix(l, "X-Evil") }) {
		out += " evil"
	}
	if took == "" || !isStatus("200")(final) {
		return out
	}
	target, routes := fmt.Sprintf("sip:trunk@%s:5091", e.ip), headers(final, "Record-Route")
	e.caller.send(sbcPort, c.request("ACK", target, "t"+took, 1, routes, ""))
	if at[took].recvMatching(2*time.Second, forCall(id, isRequest("ACK"))) == "" {
		return out + " no-ack"
	}
	if how[1] == "okbye" {
		at[took].send(sbcPort, fmt.Sprintf("BYE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:5091;branch=z9hG4bKb%s;rport\r\nMax-Forwards: 70\r\n%sFrom: %s\r\nTo: <sip:caller@%s>;tag=f%s\r\nCall-ID: %s\r\nCSeq: 9 BYE\r\nContent-Length: 0\r\n\r\n",
			e.ip, callerPort, e.ip, id, "Route: "+strings.Join(routes, ", ")+"\r\n", headers(final, "To")[0], e.ip, id, headers(final, "Call-ID")[0]))
		bye := e.caller.recvMatching(3*time.Second, forCall(id, isRequest("BYE")))
		if bye == "" {
			return out + " bye=lost " + status(at[took].recvMatching(time.Second, forCall(id, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") })))
		}
		e.caller.send(sbcPort, reply(bye, "200 OK", "", false))
		return out + " bye=caller"
	}
	e.caller.send(sbcPort, c.request("BYE", target, "t"+took, 2, routes, ""))
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		for _, n := range names {
			if bye := at[n].recvMatching(10*time.Millisecond, forCall(id, isRequest("BYE"))); bye != "" {
				at[n].send(sbcPort, reply(bye, "200 OK", "", false))
				return out + " bye=" + n
			}
		}
	}
	return out + " bye=none"
}

// startCalls calls 911 while the SBC starts. The trunk answers nothing but a 486, so a call that reached it ends with that.
func (e *env) startCalls(d time.Duration) string {
	p, err := listen(e.ip, e.ip, 5091)
	if err != nil {
		return "ERROR " + err.Error()
	}
	type attempt struct {
		invite string
		next   time.Time
		pause  time.Duration
	}
	open := map[string]*attempt{}
	finals := map[string]int{}
	reached := map[string]bool{}
	begin := time.Now()
	n := 0
	for time.Since(begin) < d+9*time.Second && (time.Since(begin) < d || len(open) > 0) {
		if time.Since(begin) < d && time.Since(begin) > time.Duration(n)*100*time.Millisecond {
			id := fmt.Sprintf("st%d", n)
			n++
			c := &call{id: id, fromTag: "f" + id, ip: e.ip}
			open[id] = &attempt{invite: c.request("INVITE", fmt.Sprintf("sip:911@%s:%d", e.ip, sbcPort), "", 1, nil, ""), pause: 500 * time.Millisecond}
		}
		for _, a := range open {
			if time.Now().After(a.next) && a.pause < 9*time.Second {
				e.caller.send(sbcPort, a.invite)
				a.next = time.Now().Add(a.pause)
				a.pause *= 2
			}
		}
		if inv := p.recvMatching(2*time.Millisecond, isRequest("INVITE")); inv != "" {
			reached[headers(inv, "Call-ID")[0]] = true
			p.send(sbcPort, reply(inv, "486 Busy Here", "tt", false))
		}
		if m := e.caller.recvMatching(2*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") }); m != "" {
			id := strings.TrimSuffix(headers(m, "Call-ID")[0], "@probe")
			if a, ok := open[id]; ok && !strings.HasPrefix(m, "SIP/2.0 1") {
				finals[status(m)]++
				delete(open, id)
			} else if ok {
				a.pause = 10 * time.Second
			}
		}
	}
	return fmt.Sprintf("calls=%d reached=%d unavailable=%d unanswered=%d", n, len(reached), finals["503"], len(open))
}

// named911 says whether a call for 911 reached the trunk with an address, how fast, and otherwise the answer.
func (e *env) named911() string {
	id := fmt.Sprintf("n9%d", time.Now().UnixNano())
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	start := time.Now()
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:911@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	if inv := e.trunk.recvMatching(time.Second, forCall(id, isRequest("INVITE"))); inv != "" {
		e.trunk.send(sbcPort, reply(inv, "486 Busy Here", "tt", false))
		return fmt.Sprintf("reached=true soon=%v", time.Since(start) < time.Second)
	}
	return "reached=false final=" + status(e.caller.recvMatching(12*time.Second, finalFor(id)))
}

// namedPeers: a call whose sides are reached, by what they say of themselves, at a host name only; the test then has the SBC end it.
func (e *env) namedPeers(how string) string {
	var again func(m, side string) string
	first := ""
	rename := func(m, side string) string {
		if how == "again" {
			return m
		}
		if how == "renamed" || how == "answered" {
			first = "first-"
			defer func() { first = "" }()
		}
		return again(m, side)
	}
	again = func(m, side string) string {
		name := first + side + ".peer.example"
		switch how {
		case "stolen":
			name = "trunk.example.com"
		case "STOLEN":
			name = "TRUNK.Example.COM"
		}
		port := map[string]int{"caller": callerPort, "trunk": trunkPort}[side]
		if how == "route" {
			before := "Contact: "
			if side == "trunk" {
				before = "Record-Route: " // a proxy puts its own above the ones that are there
			}
			return strings.Replace(m, before, fmt.Sprintf("Record-Route: <sip:%s:%d;lr>\r\n%s", name, port, before), 1)
		}
		return strings.Replace(m, fmt.Sprintf("Contact: <sip:%s@%s:", side, e.ip), fmt.Sprintf("Contact: <sip:%s@%s:", side, name), 1)
	}
	c := &call{id: "np1", fromTag: "fnp1", ip: e.ip}
	e.caller.send(sbcPort, rename(c.request("INVITE", fmt.Sprintf("sip:13105551000@%s:%d", e.ip, sbcPort), "", 1, nil, ""), "caller"))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL no-invite"
	}
	route := strings.Join(headers(inv, "Record-Route"), ", ")
	e.trunk.send(sbcPort, rename(fixLength(strings.ReplaceAll(reply(inv, "200 OK", "ttnp1", true), "TRUNKIP", e.ip)), "trunk"))
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	if ok200 == "" {
		return "FAIL no-200"
	}
	e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttnp1", 1, headers(ok200, "Record-Route"), ""))
	if e.trunk.recvMatching(3*time.Second, isRequest("ACK")) == "" {
		return "FAIL no-ack"
	}
	if strings.EqualFold(how, "stolen") {
		return "established"
	}
	if how != "contact" && how != "route" {
		e.caller.send(sbcPort, again(c.request("INVITE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttnp1", 2, headers(ok200, "Record-Route"), ""), "caller"))
		inv = e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
		if inv == "" {
			return "FAIL no-second-invite"
		}
		// (the dialog of the SBC takes no Contact from an answer to a later INVITE, only from the INVITE of a side itself)
		first = "answer-"
		e.trunk.send(sbcPort, again(fixLength(strings.ReplaceAll(reply(inv, "200 OK", "ttnp1", true), "TRUNKIP", e.ip)), "trunk"))
		first = ""
		if e.caller.recvMatching(3*time.Second, isStatus("200")) == "" {
			return "FAIL no-second-200"
		}
		e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttnp1", 2, headers(ok200, "Record-Route"), ""))
		if e.trunk.recvMatching(3*time.Second, isRequest("ACK")) == "" {
			return "FAIL no-second-ack"
		}
		if how == "answered" { // the trunk says its new name in the answer only
			signal("established")
			return e.byesFromTheSBC()
		}
		req := fmt.Sprintf("INVITE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKnp1re\r\nMax-Forwards: 70\r\nRoute: %s\r\nFrom: <sip:callee@%s>;tag=ttnp1\r\n"+
			"To: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 50 INVITE\r\nContact: <sip:trunk@%s:%d>\r\nContent-Type: application/sdp\r\nContent-Length: 0\r\n\r\n%s",
			e.ip, callerPort, e.ip, trunkPort, route, e.ip, e.ip, c.fromTag, c.id, e.ip, trunkPort, sdp(e.ip, 41000))
		e.trunk.send(sbcPort, fixLength(again(req, "trunk")))
		inv = e.caller.recvMatching(3*time.Second, isRequest("INVITE"))
		if inv == "" {
			return "FAIL no-third-invite"
		}
		e.caller.send(sbcPort, again(fixLength(strings.ReplaceAll(reply(inv, "200 OK", "", true), "TRUNKIP", e.ip)), "caller"))
		if e.trunk.recvMatching(3*time.Second, isStatus("200")) == "" {
			return "FAIL no-third-200"
		}
		e.trunk.send(sbcPort, strings.Replace(strings.Replace(req[:strings.Index(req, "Content-Type")]+"Content-Length: 0\r\n\r\n", "INVITE", "ACK", 2), "np1re", "np1ack", 1))
		if e.caller.recvMatching(3*time.Second, isRequest("ACK")) == "" {
			return "FAIL no-third-ack"
		}
	}
	signal("established")
	return e.byesFromTheSBC()
}

// dnsSink takes the questions of the resolver and answers none.
func dnsSink() string {
	p, err := listen("127.0.0.1", "127.0.0.1", 53)
	if err != nil {
		return "ERROR " + err.Error()
	}
	f, err := os.OpenFile(workDir+"/dns-asked", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644) //nolint:gosec // read by the test outside the container
	if err != nil {
		return "ERROR " + err.Error()
	}
	for end := time.Now().Add(9 * time.Minute); time.Now().Before(end); {
		m := p.recv(time.Second)
		if len(m) < 13 {
			continue
		}
		var labels []string
		for i := 12; i < len(m) && m[i] != 0; i += int(m[i]) + 1 {
			if i+1+int(m[i]) > len(m) {
				break
			}
			labels = append(labels, m[i+1:i+1+int(m[i])])
		}
		_, _ = fmt.Fprintln(f, strings.Join(labels, "."))
	}
	return "OK"
}

func (e *env) silentScenario(name string) (string, bool) {
	head, rest, _ := strings.Cut(name, ":")
	n, _ := strconv.Atoi(rest)
	switch head {
	case "silent-dns":
		return e.silentDNS(n), true
	case "named-call":
		return e.namedCall(n), true
	case "old-address":
		return e.oldAddress(rest), true
	case "moved-call":
		return e.movedName(n), true
	case "start-calls":
		return e.startCalls(time.Duration(n) * time.Second), true
	case "named-911":
		return e.named911(), true
	case "named-peers":
		return e.namedPeers(rest), true
	}
	return "", false
}
