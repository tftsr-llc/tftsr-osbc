// SPDX-License-Identifier: AGPL-3.0-only

package main

// The calls of the restart tests (docs/KEEP-CALLS.md): several calls are up, one for each thing a side can do with a call; the test restarts the
// signalling service between the signal "established" and the file "continue", and each call then does its thing.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// keepWait is how long a side waits for the far side to see a request: UDP sends it again after 0.5, 1.5 and 3.5 s, as a real side does.
const keepWait = 5 * time.Second

// sendUntil sends a request the way a UDP side does, again and again until the far side has it (or, for a request that is refused, the sender has its answer).
// It returns what the far side got, "" for nothing, and the first final answer the sender got meanwhile.
func sendUntil(from, to *peer, id, method, msg string) (got, refused string) {
	gap, end := 500*time.Millisecond, time.Now().Add(keepWait)
	for time.Now().Before(end) {
		from.send(sbcPort, msg)
		if got = to.recvMatching(gap, forCall(id, isRequest(method))); got != "" {
			return got, ""
		}
		if r := from.recvMatching(50*time.Millisecond, forCall(id, func(m string) bool {
			return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") && strings.Contains(strings.Join(headers(m, "CSeq"), ""), method)
		})); r != "" {
			return "", statusCode(r)
		}
		gap *= 2
	}
	return "", ""
}

// keepCall is one call of the scenario: its caller's side and the route the SBC gave.
type keepCall struct {
	c  *call
	rr string
}

func (e *env) callerAsks(k keepCall, method string, cseq int, extra string) string {
	msg := k.c.request(method, fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+k.c.id, cseq, []string{k.rr}, extra)
	got, refused := sendUntil(e.caller, e.trunk, k.c.id, method, msg)
	if got == "" {
		return "no(" + refused + ")"
	}
	e.trunkReply(got, "200 OK", "tt"+k.c.id, false)
	ok := e.caller.recvMatching(3*time.Second, forCall(k.c.id, isStatus("200")))
	if ok == "" {
		return "no-answer"
	}
	if method == "INVITE" {
		if !strings.Contains(ok, "m=audio ") || strings.Contains(ok, "m=audio 41000 ") { // the trunk's own port: not through the relay
			return "media-leaked"
		}
		e.caller.send(sbcPort, k.c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+k.c.id, cseq, []string{k.rr}, ""))
		if e.trunk.recvMatching(3*time.Second, forCall(k.c.id, isRequest("ACK"))) == "" {
			return "no-ack"
		}
	}
	return "ok"
}

func (e *env) trunkAsks(k keepCall, method string, cseq int) string {
	body, ctype := "", ""
	if method == "INVITE" {
		body, ctype = sdp(e.ip, 41000), "Content-Type: application/sdp\r\n"
	}
	head := func(m string) string {
		return fmt.Sprintf("%s sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKtrunk%s%s%d\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
			"From: <sip:callee@%s>;tag=tt%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: %d %s\r\nContact: <sip:trunk@%s:%d>\r\n",
			m, e.ip, callerPort, e.ip, trunkPort, k.c.id, m, cseq, k.rr, e.ip, k.c.id, e.ip, k.c.fromTag, k.c.id, cseq, m, e.ip, trunkPort)
	}
	got, refused := sendUntil(e.trunk, e.caller, k.c.id, method, fmt.Sprintf("%s%sContent-Length: %d\r\n\r\n%s", head(method), ctype, len(body), body))
	if got == "" {
		return "no(" + refused + ")"
	}
	e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(got, "200 OK", "", false), "TRUNKIP", e.ip)))
	if e.trunk.recvMatching(3*time.Second, forCall(k.c.id, isStatus("200"))) == "" {
		return "no-answer"
	}
	if method == "INVITE" {
		e.trunk.send(sbcPort, head("ACK")+"Content-Length: 0\r\n\r\n")
		if e.caller.recvMatching(3*time.Second, forCall(k.c.id, isRequest("ACK"))) == "" {
			return "no-ack"
		}
	}
	return "ok"
}

// keepScenario runs "keep" (the calls over UDP) and "keep-tcp" (a caller on TCP).
func (e *env) keepScenario(name string) (string, bool) {
	switch name {
	case "keep":
		return e.keep(), true
	case "keep-tcp":
		return e.keepTCP(nil, true), true
	case "keep-tcp-deaf":
		return e.keepTCP(nil, false), true
	case "keep-tls":
		cert, err := tls.LoadX509KeyPair(tlsDir+"trunk.crt", tlsDir+"trunk.key")
		if err != nil {
			return "error:" + err.Error(), true
		}
		return e.keepTCP(&cert, true), true
	case "keep-sos":
		return e.keepSOS(), true
	case "keep-wait":
		return e.keepWait(), true
	case "keep-settle":
		return e.keepSettle(), true
	case "keep-ghost": // one call; the caller hangs up right before the service ends
		c, rr, ok := e.establish("kghost")
		if !ok {
			return "FAIL " + e.estFail, true
		}
		signal("established")
		if !waitFor("continue", 60*time.Second) {
			return "FAIL no-continue-signal", true
		}
		return e.callerAsks(keepCall{c, rr}, "BYE", 20, ""), true
	case "keep-lost": // two calls; what each side is told after the restart
		for _, id := range []string{"klosta", "klostb"} {
			if _, _, ok := e.establish(id); !ok {
				return "FAIL " + e.estFail, true
			}
		}
		signal("established")
		if !waitFor("continue", 90*time.Second) {
			return "FAIL no-continue-signal", true
		}
		told := map[bool]string{true: "told", false: "not"}
		var out []string
		for _, id := range []string{"klosta", "klostb"} {
			var sides []string
			for _, side := range []*peer{e.caller, e.trunk} {
				bye := side.recvMatching(2*time.Second, forCall(id, isRequest("BYE")))
				if bye != "" {
					side.send(sbcPort, fixLength(strings.ReplaceAll(reply(bye, "200 OK", "", false), "TRUNKIP", e.ip)))
				}
				sides = append(sides, told[bye != ""])
			}
			out = append(out, strings.Join(sides, "+"))
		}
		return strings.Join(out, " "), true
	case "keep-big": // one call whose answer is some 20 KB
		e.answerPad = 200
		c, rr, ok := e.establish("kbig")
		if !ok {
			return "FAIL " + e.estFail, true
		}
		if len(e.lastCaller200) < 20000 {
			return "FAIL the answer is short", true
		}
		signal("established")
		if !waitFor("continue", 60*time.Second) {
			return "FAIL no-continue-signal", true
		}
		return e.trunkAsks(keepCall{c, rr}, "BYE", 50), true
	case "keep-cap":
		return e.keepCap(), true
	}
	return "", false
}

func (e *env) keep() string {
	calls := map[string]keepCall{}
	for _, id := range []string{"kcbye", "ktbye", "kcinv", "ktinv", "kcupd", "kcinf", "khold", "kreuse", "kstay"} {
		c, rr, ok := e.establish(id)
		if !ok {
			return "FAIL establish " + id + ": " + e.estFail
		}
		calls[id] = keepCall{c, rr}
	}
	if r := e.callerAsks(calls["khold"], "INVITE", 2, ""); r != "ok" {
		return "FAIL hold: " + r
	}
	// one that rings: the trunk has it, and answers only after the restart
	ring, invite := e.invite("kring")
	e.caller.send(sbcPort, invite)
	ringing := e.trunk.recvMatching(3*time.Second, forCall(ring.id, isRequest("INVITE")))
	if ringing == "" {
		return "FAIL no ringing call"
	}
	e.trunkReply(ringing, "180 Ringing", "tt"+ring.id, true)
	if e.caller.recvMatching(3*time.Second, forCall(ring.id, isStatus("180"))) == "" {
		return "FAIL no 180"
	}
	signal("established")
	if !waitFor("continue", 60*time.Second) {
		return "FAIL no-continue-signal"
	}
	var out []string
	add := func(k, v string) { out = append(out, k+"="+v) }
	if m := e.caller.recvMatching(200*time.Millisecond, forCall(ring.id, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") })); m != "" {
		told := "told-" + statusCode(m)
		if e.trunk.recvMatching(3*time.Second, forCall(ring.id, isRequest("CANCEL"))) != "" {
			told += "+cancelled"
		}
		add("ringing", told)
	} else {
		e.trunkReply(ringing, "200 OK", "tt"+ring.id, true)
		if e.caller.recvMatching(3*time.Second, forCall(ring.id, isStatus("200"))) != "" {
			add("ringing", "answered")
		} else {
			add("ringing", "lost")
		}
	}
	add("caller-bye", e.callerAsks(calls["kcbye"], "BYE", 20, ""))
	add("trunk-bye", e.trunkAsks(calls["ktbye"], "BYE", 50))
	add("caller-reinvite", e.callerAsks(calls["kcinv"], "INVITE", 20, "")+"+"+e.callerAsks(calls["kcinv"], "BYE", 21, ""))
	add("trunk-reinvite", e.trunkAsks(calls["ktinv"], "INVITE", 50)+"+"+e.trunkAsks(calls["ktinv"], "BYE", 51))
	add("update", e.callerAsks(calls["kcupd"], "UPDATE", 20, "")+"+"+e.callerAsks(calls["kcupd"], "BYE", 21, ""))
	add("info", e.callerAsks(calls["kcinf"], "INFO", 20, "")+"+"+e.callerAsks(calls["kcinf"], "BYE", 21, ""))
	add("hold", e.trunkAsks(calls["khold"], "BYE", 50))
	// somebody else at an address that may call makes a new call with the Call-ID of one that is up
	k := calls["kreuse"]
	other, err := listen(e.ip, e.ip, 0)
	if err != nil {
		return "FAIL " + err.Error()
	}
	hijack := &call{id: k.c.id, fromTag: k.c.fromTag, ip: e.ip, branch: 100}
	other.send(sbcPort, hijack.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 5, nil, ""))
	r := other.recvMatching(3*time.Second, forCall(k.c.id, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0 100") }))
	if e.trunk.recvMatching(500*time.Millisecond, forCall(k.c.id, isRequest("INVITE"))) != "" {
		add("reuse", "TAKEN")
	} else {
		add("reuse", statusCode(r))
	}
	add("after-reuse", e.callerAsks(k, "BYE", 20, ""))
	return strings.Join(out, " ")
}

// keepTCP: the caller is on a TCP connection (TLS with a certificate), which the restart ends; it makes a new one for its BYE. The trunk's BYE has to find it at the port
// of its Contact, where it listens, unless it does not.
func (e *env) keepTCP(cert *tls.Certificate, listens bool) string {
	proto, port := "SIP/2.0/TCP", sbcPort
	if cert != nil {
		proto, port = "SIP/2.0/TLS", tlsListenPort
	}
	dial := func() (net.Conn, error) {
		if cert != nil {
			roots, err := loadPool("ca.pem")
			if err != nil {
				return nil, err
			}
			client, err := tls.LoadX509KeyPair(tlsDir+"client.crt", tlsDir+"client.key")
			if err != nil {
				return nil, err
			}
			d := tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: e.ip, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{client}}, NetDialer: &net.Dialer{Timeout: 3 * time.Second}}
			return d.DialContext(context.Background(), "tcp", net.JoinHostPort(e.ip, fmt.Sprint(port)))
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(context.Background(), "tcp", net.JoinHostPort(e.ip, fmt.Sprint(port))) //nolint:gosec // a test probe dials the SBC under test
	}
	read := func(conn net.Conn, d time.Duration, ok func(string) bool) string {
		_ = conn.SetReadDeadline(time.Now().Add(d))
		all, buf := "", make([]byte, 65535)
		for {
			n, err := conn.Read(buf)
			all += string(buf[:n])
			for _, m := range strings.SplitAfter(all, "Content-Length: 0\r\n\r\n") {
				if ok(m) {
					return m
				}
			}
			if err != nil {
				return ""
			}
		}
	}
	heard := make(chan string, 1)
	if listens {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(e.ip, fmt.Sprint(callerPort)))
		if err != nil {
			return "FAIL " + err.Error()
		}
		if cert != nil {
			ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12})
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				if m := read(conn, 5*time.Second, func(m string) bool { return strings.HasPrefix(m, "BYE ") }); m != "" {
					_, _ = conn.Write([]byte(fixLength(strings.ReplaceAll(reply(m, "200 OK", "", false), "TRUNKIP", e.ip))))
					heard <- m
				}
			}
		}()
	}
	up := func(id string) (keepCall, net.Conn, string) {
		conn, err := dial()
		if err != nil {
			return keepCall{}, nil, err.Error()
		}
		c := &call{id: id, fromTag: "f" + id, ip: e.ip}
		_, _ = conn.Write([]byte(strings.Replace(e.rawInvite(c), "SIP/2.0/UDP", proto, 1)))
		inv := e.trunk.recvMatching(3*time.Second, forCall(id, isRequest("INVITE")))
		if inv == "" {
			return keepCall{}, nil, "the trunk got no INVITE"
		}
		e.trunkReply(inv, "200 OK", "tt"+id, true)
		ok := read(conn, 3*time.Second, func(m string) bool { return strings.Contains(m, "SIP/2.0 200") && strings.Contains(m, "m=audio") })
		_, ok, _ = strings.Cut(ok, "SIP/2.0 200")
		rrs := headers("SIP/2.0 200"+ok, "Record-Route")
		if len(rrs) == 0 {
			return keepCall{}, nil, "no 200 with a Record-Route"
		}
		k := keepCall{c, strings.Join(rrs, ", ")}
		_, _ = conn.Write([]byte(strings.Replace(c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+id, 1, []string{k.rr}, ""), "SIP/2.0/UDP", proto, 1)))
		if e.trunk.recvMatching(3*time.Second, forCall(id, isRequest("ACK"))) == "" {
			return keepCall{}, nil, "the trunk got no ACK"
		}
		return k, conn, ""
	}
	a, connA, fail := up("ktcpa")
	if fail != "" {
		return "FAIL " + fail
	}
	b, connB, fail := up("ktcpb")
	if fail != "" {
		return "FAIL " + fail
	}
	defer func() { _ = connA.Close(); _ = connB.Close() }()
	signal("established")
	if !waitFor("continue", 60*time.Second) {
		return "FAIL no-continue-signal"
	}
	conn, err := dial()
	if err != nil {
		return "FAIL dial again " + err.Error()
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte(strings.Replace(a.c.request("BYE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+a.c.id, 20, []string{a.rr}, ""), "SIP/2.0/UDP", proto, 1)))
	res := "caller-bye="
	if bye := e.trunk.recvMatching(3*time.Second, forCall(a.c.id, isRequest("BYE"))); bye != "" {
		e.trunkReply(bye, "200 OK", "", false)
		res += "ok"
	} else {
		res += "no(" + statusCode(read(conn, time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") })) + ")"
	}
	bye := fmt.Sprintf("BYE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKtcpb\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
		"From: <sip:callee@%s>;tag=tt%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 50 BYE\r\nContent-Length: 0\r\n\r\n",
		e.ip, callerPort, e.ip, trunkPort, b.rr, e.ip, b.c.id, e.ip, b.c.fromTag, b.c.id)
	e.trunk.send(sbcPort, bye)
	r := e.trunk.recvMatching(8*time.Second, forCall(b.c.id, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") }))
	res += " trunk-bye-answer=" + statusCode(r)
	select {
	case <-heard:
		return res + " caller-told=true"
	default:
		return res + " caller-told=false"
	}
}

// keepWait: a call rings while the service waits before a restart. An ordinary call that comes late in the wait is refused, one to 911 is not; both that ring are answered.
func (e *env) keepWait() string {
	ring, invite := e.invite("kwring")
	e.caller.send(sbcPort, invite)
	ringing := e.trunk.recvMatching(3*time.Second, forCall(ring.id, isRequest("INVITE")))
	if ringing == "" {
		return "FAIL no ringing call"
	}
	e.trunkReply(ringing, "180 Ringing", "tt"+ring.id, true)
	signal("established")
	if !waitFor("continue", 60*time.Second) {
		return "FAIL no-continue-signal"
	}
	late, m := e.invite("kwlate")
	e.caller.send(sbcPort, m)
	res := "late=" + statusCode(e.caller.recvMatching(3*time.Second, forCall(late.id, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 100") })))
	sos := &call{id: "kwsos", fromTag: "fkwsos", ip: e.ip}
	e.caller.send(sbcPort, sos.request("INVITE", fmt.Sprintf("sip:911@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	urgent := e.trunk.recvMatching(3*time.Second, forCall(sos.id, isRequest("INVITE")))
	res += fmt.Sprintf(" 911-at-trunk=%v", urgent != "")
	if urgent != "" {
		e.trunkReply(urgent, "180 Ringing", "tt"+sos.id, true)
	}
	// the time an ordinary call gets is over before the 911 call is answered
	time.Sleep(14 * time.Second)
	for _, r := range []struct{ inv, id string }{{ringing, ring.id}, {urgent, sos.id}} {
		e.trunkReply(r.inv, "200 OK", "tt"+r.id, true)
		ok := e.caller.recvMatching(3*time.Second, forCall(r.id, isStatus("200")))
		res += fmt.Sprintf(" %s-answered=%v", r.id, ok != "")
		if rr := headers(ok, "Record-Route"); len(rr) > 0 {
			c := &call{id: r.id, fromTag: "f" + r.id, ip: e.ip}
			e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+r.id, 1, []string{rr[0]}, ""))
			_ = e.trunk.recvMatching(3*time.Second, forCall(r.id, isRequest("ACK")))
		}
	}
	return res
}

// keepSOS: a 911 call that rings until the test says to answer it.
func (e *env) keepSOS() string {
	sos := &call{id: "ksos", fromTag: "fksos", ip: e.ip}
	e.caller.send(sbcPort, sos.request("INVITE", fmt.Sprintf("sip:911@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, forCall(sos.id, isRequest("INVITE")))
	if inv == "" {
		return "FAIL the 911 call is not at the trunk"
	}
	e.trunkReply(inv, "180 Ringing", "tt"+sos.id, true)
	signal("established")
	if !waitFor("continue", 3*time.Minute) {
		return "FAIL no-continue-signal"
	}
	e.trunkReply(inv, "200 OK", "tt"+sos.id, true)
	ok := e.caller.recvMatching(3*time.Second, forCall(sos.id, isStatus("200")))
	return fmt.Sprintf("answered=%v", ok != "")
}

// keepSettle: an ordinary call rings while the last look before a restart runs, and a 911 call comes in that wait ("sos"); both are answered ("continue"). Then
// another ordinary call rings, and is told 503 by the stop.
func (e *env) keepSettle() string {
	ring := func(c *call, number string) string {
		e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), "", 1, nil, ""))
		inv := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("INVITE")))
		if inv != "" {
			e.trunkReply(inv, "180 Ringing", "tt"+c.id, true)
		}
		return inv
	}
	answered := func(c *call, inv string) bool {
		e.trunkReply(inv, "200 OK", "tt"+c.id, true)
		return e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("200"))) != ""
	}
	first := &call{id: "ksa", fromTag: "fksa", ip: e.ip}
	i1 := ring(first, "1000")
	if i1 == "" {
		return "FAIL the first call is not at the trunk"
	}
	signal("established")
	if !waitFor("sos", time.Minute) {
		return "FAIL no-sos-signal"
	}
	sos := &call{id: "kssos", fromTag: "fkssos", ip: e.ip}
	i2 := ring(sos, "911")
	if i2 == "" {
		return "FAIL the 911 call is not at the trunk"
	}
	signal("sos-rings")
	if !waitFor("continue", 3*time.Minute) {
		return "FAIL no-continue-signal"
	}
	out := fmt.Sprintf("first-answered=%v sos-answered=%v", answered(first, i1), answered(sos, i2))
	second := &call{id: "ksb", fromTag: "fksb", ip: e.ip}
	if ring(second, "1000") == "" {
		return "FAIL the second call is not at the trunk"
	}
	signal("second")
	got := e.caller.recvMatching(time.Minute, forCall(second.id, isStatus("503")))
	return out + fmt.Sprintf(" second-told-503=%v", got != "")
}

// keepCap: a trunk is full before the restart. After it a regular call is still over the cap, and a call to 911 still ends the newest regular one.
func (e *env) keepCap() string {
	for _, id := range []string{"kpa", "kpb"} {
		if _, _, ok := e.establish(id); !ok {
			return "FAIL establish " + id + ": " + e.estFail
		}
	}
	signal("established")
	if !waitFor("continue", 60*time.Second) {
		return "FAIL no-continue-signal"
	}
	_, m := e.invite("kpc")
	e.caller.send(sbcPort, m)
	res := "third=" + statusCode(e.caller.recvMatching(3*time.Second, forCall("kpc", func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 100") })))
	sos := &call{id: "kpsos", fromTag: "fkpsos", ip: e.ip}
	e.caller.send(sbcPort, sos.request("INVITE", fmt.Sprintf("sip:911@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	got := e.pump(3*time.Second, nil, map[string]string{})
	return res + fmt.Sprintf(" 911=%v ended-newest=%v ended-oldest=%v reason=%v", got.trunkFirst("INVITE ", "kpsos") != "", got.trunkFirst("BYE ", "kpb") != "" && got.callerFirst("BYE ", "kpb") != "",
		got.trunkFirst("BYE ", "kpa") != "", strings.HasPrefix(reasonOf(got.trunkFirst("BYE ", "kpb")), "preemption"))
}

// kamailioProcs are the processes of the signalling service that still run, the first one (its main process) first. A process that nobody waits for (the
// container has no init) is not one that runs.
func kamailioProcs() []int {
	var out []int
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		stat, err := os.ReadFile(d + "/stat") //nolint:gosec // a path of /proc
		if err != nil {
			continue
		}
		if _, rest, ok := strings.Cut(string(stat), " (kamailio) "); ok && !strings.HasPrefix(rest, "Z") {
			pid, _ := strconv.Atoi(filepath.Base(d))
			out = append(out, pid)
		}
	}
	slices.Sort(out)
	return out
}

// endKamailio ends the signalling service: "TERM" as systemd does at a restart, "KILL" every process at once (a crash of the whole), "WORKER" one process with a
// fault, on which Kamailio ends itself. It returns when no process is left.
func endKamailio(how string) string {
	ps := kamailioProcs()
	if len(ps) < 3 {
		return "FAIL not running"
	}
	t0 := time.Now()
	switch how {
	case "TERM":
		_ = syscall.Kill(ps[0], syscall.SIGTERM)
	case "KILL":
		for _, p := range ps {
			_ = syscall.Kill(p, syscall.SIGKILL)
		}
	case "WORKER":
		_ = syscall.Kill(ps[2], syscall.SIGSEGV)
	}
	for time.Since(t0) < 90*time.Second {
		if len(kamailioProcs()) == 0 {
			return fmt.Sprintf("gone after %v", time.Since(t0).Round(time.Millisecond))
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Sprintf("FAIL %d processes left", len(kamailioProcs()))
}

// awaitSBC waits until the SBC answers an OPTIONS, from a port of its own: the ports of the calls may be in use.
func awaitSBC(ip string) string {
	p, err := listen(ip, ip, 0)
	if err != nil {
		return "FAIL " + err.Error()
	}
	t0 := time.Now()
	for i := 0; time.Since(t0) < 60*time.Second; i++ {
		p.send(sbcPort, fmt.Sprintf("OPTIONS sip:%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s;rport;branch=z9hG4bKawait%d\r\nMax-Forwards: 70\r\nFrom: <sip:a@%s>;tag=a\r\nTo: <sip:%s>\r\nCall-ID: await%d\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
			ip, sbcPort, p.conn.LocalAddr(), i, ip, ip, i))
		if strings.HasPrefix(p.recv(50*time.Millisecond), "SIP/2.0 ") {
			return fmt.Sprintf("up after %v", time.Since(t0).Round(time.Millisecond))
		}
		time.Sleep(20 * time.Millisecond) // a port that nobody listens on answers at once
	}
	return "FAIL no answer"
}
