// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// refer is a call the trunk (the callee, a PBX) answers and then transfers: it sends a REFER, the caller reports progress with a NOTIFY, and the call is
// hung up. kind picks the headers of the REFER (and for "emergency" marks the call, for "notify-nul" spoils the NOTIFY's Event). The result says what each side got;
// "replay" is a 911 call transferred back through the SBC, followed by the transfer call and a second INVITE that shares only its branch; "expiry" is the same with a second REFER 4 s after the first, and the two INVITEs 4 s after that. "fips" is a 911 call (the caller is the ESInet, the trunk the PSAP) transferred with a code the ESInet looks up. "attended" holds a second call with the trunk and transfers the first onto it (Replaces); the caller then places the transfer call. "attended-list" is "attended" where the trunk says nothing to the transfer call and a spare destination listens on port 5091. "attended-retry" is "attended" where the trunk challenges the transfer call (401), the caller sends it again, and another call that replaces the same one follows, then one that dials 911 and names it too. "limit-fips" and "limit-code" are a 911 call and "limit-plain" an ordinary one, after which the caller dials the code (48201, a county FIPS code; 48000 for "limit-code", which is none) before the trunk's REFER names it and twice after: each attempt says "up" or the status it was refused with. A leak is the address of the network behind the trunk (10.1.2.3) anywhere in the REFER the caller got.
func (e *env) refer(kind string) string {
	mark := func(m string) string { return m }
	if kind == "emergency" {
		mark = func(m string) string {
			return strings.Replace(m, "Max-Forwards: 70\r\n", "Max-Forwards: 70\r\nPriority: psap-callback\r\n", 1)
		}
	}
	if kind == "fips" || kind == "replay" || kind == "expiry" || kind == "limit-fips" || kind == "limit-code" {
		mark = dial911
	}
	c, rr, ok := e.establishWith("rf1", mark)
	if !ok {
		return "FAIL establish"
	}
	const plain, by = "Refer-To: <sip:15559990000@10.1.2.3>\r\n", "Referred-By: <sip:pbxuser@10.1.2.3>\r\n"
	to := func(uri string) string { return "Refer-To: " + uri + "\r\n" + by }
	transfer := map[string]string{
		"number": plain + by, "replay": plain + by, "expiry": plain + by, "emergency": plain + by, "notify-nul": plain + by,
		"limit-fips": to("<sip:48201@10.1.2.3>"), "limit-plain": to("<sip:48201@10.1.2.3>"), "limit-code": to("<sip:48000@10.1.2.3>"),
		"911": to("<sip:911@10.1.2.3>"), "name": to("<sip:alice@10.1.2.3>"),
		"replaces": to("<sip:15559990000@10.1.2.3?Replaces=abc%3Bto-tag%3D1%3Bfrom-tag%3D2>"),
		"fips":     to("<sip:*48201%23@10.1.2.3>"),
		"attended": to("<sip:15559990000@10.1.2.3?Replaces=rf2%40probe%3Bto-tag%3Dfrf2%3Bfrom-tag%3Dttrf2>"),
		// white space before the colon, in both forms of the names
		"spaced":         "Refer-To : <sip:15559990000@10.1.2.3>\r\nReferred-By\t: <sip:pbxuser@10.1.2.3>\r\n",
		"spaced-compact": "r : <sip:15559990000@10.1.2.3>\r\nb : <sip:pbxuser@10.1.2.3>\r\n",
		"duplicate":      plain + "Refer-To : <sip:15550001111@10.1.2.3>\r\n",
		"duplicate-both": plain + "r: <sip:15550001111@10.1.2.3>\r\n",
		"nul":            "Refer-To: <sip:15559990000@10.1.2.3>\x00<sip:1@10.1.2.3>\r\n" + by,
		"nul-by":         plain + "Referred-By: <sip:pbxuser@10.1.2.3>\x00x\r\n",
		"upper":          "Refer-To: <SIP:15559990000@10.1.2.3>\r\nReferred-By: <Sip:pbxuser@10.1.2.3>\r\n",
	}[kind]
	if kind == "attended-list" || kind == "attended-retry" {
		transfer = to("<sip:15559990000@10.1.2.3?Replaces=rf2%40probe%3Bto-tag%3Dfrf2%3Bfrom-tag%3Dttrf2>")
	}
	attended := strings.HasPrefix(kind, "attended")
	var spare *peer
	if kind == "attended-list" {
		var err error
		if spare, err = listen(e.ip, e.ip, 5091); err != nil {
			return "FAIL listen"
		}
	}
	route := headers(e.lastTrunkInvite, "Record-Route")[0]
	if attended {
		if _, _, ok := e.establishWith("rf2", func(m string) string { return m }); !ok {
			return "FAIL establish-second"
		}
	}
	request := func(method string, cseq int, extra, body string) string {
		return fmt.Sprintf("%s sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKrf%d\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
			"From: <sip:callee@%s>;tag=ttrf1\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: %d %s\r\nContact: <sip:trunk@%s:%d>\r\n%sContent-Length: %d\r\n\r\n%s",
			method, e.ip, callerPort, e.ip, trunkPort, cseq, route, e.ip, e.ip, c.fromTag, c.id, cseq, method, e.ip, trunkPort, extra, len(body), body)
	}
	code := "48201"
	if kind == "limit-code" {
		code = "48000"
	}
	// a new call of the caller to the code: "up" when it reaches the trunk (which then refuses it, so it holds nothing), else the status
	dialCode := func(id string) string {
		n := &call{id: id, fromTag: "f" + id, ip: e.ip}
		e.caller.send(sbcPort, n.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", code, e.ip, sbcPort), "", 1, nil, ""))
		if inv := e.trunk.recvMatching(3*time.Second, func(m string) bool { return isRequest("INVITE")(m) && strings.Contains(m, id+"@probe") }); inv != "" {
			e.trunk.send(sbcPort, fixLength(strings.ReplaceAll(reply(inv, "486 Busy Here", "t"+id, false), "TRUNKIP", e.ip)))
			e.caller.recvMatching(3*time.Second, isStatus("486"))
			return "up"
		}
		final := e.caller.recvMatching(3*time.Second, func(m string) bool {
			return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") && strings.Contains(m, id+"@probe")
		})
		if f := strings.Fields(firstLine(final)); len(f) > 1 {
			return f[1]
		}
		return "none"
	}
	limit := strings.HasPrefix(kind, "limit-")
	before := ""
	if limit {
		before = dialCode("lim1")
	}
	e.trunk.send(sbcPort, request("REFER", 10, transfer, ""))
	got := e.caller.recvMatching(3*time.Second, isRequest("REFER"))
	res := "refer_reached=false"
	if got != "" {
		res = fmt.Sprintf("refer_reached=true refer_to=%s referred_by=%s", strings.Join(headers(got, "Refer-To"), "|"), strings.Join(headers(got, "Referred-By"), "|"))
		head, _, _ := strings.Cut(got, "\r\n\r\n")
		res += fmt.Sprintf(" refer_leak=%v", strings.Contains(head, "10.1.2.3"))
		e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(got, "202 Accepted", "", false), "TRUNKIP", e.ip)))
	}
	status := e.trunk.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && strings.Contains(m, "CSeq: 10 REFER") })
	res += " status=" + strings.ReplaceAll(firstLine(status), " ", "_")

	if limit {
		res += fmt.Sprintf(" before=%s first=%s second=%s", before, dialCode("lim2"), dialCode("lim3"))
		res += " call_up=" + fmt.Sprint(e.trunkHangsUp(c, rr) == "OK")
		return res
	}

	if attended && got != "" {
		// the transfer call of the caller: it reaches the trunk that holds the replaced call, and can only replace
		t := &call{id: "rf3", fromTag: "frf3", ip: e.ip}
		e.caller.send(sbcPort, t.request("INVITE", fmt.Sprintf("sip:15559990000@%s:%d", e.ip, sbcPort), "", 1, nil, "Replaces: rf2@probe;to-tag=frf2;from-tag=ttrf2\r\n"))
		inv := e.trunk.recvMatching(3*time.Second, func(m string) bool { return isRequest("INVITE")(m) && strings.Contains(m, "rf3@probe") })
		res += fmt.Sprintf(" transfer_reached=%v", inv != "")
		if inv != "" {
			res += fmt.Sprintf(" require=%s replaces=%s", strings.Join(headers(inv, "Require"), "|"), strings.Join(headers(inv, "Replaces"), "|"))
			answer := map[string]string{"attended": "486 Busy Here", "attended-retry": "401 Unauthorized"}[kind]
			if answer != "" {
				e.trunk.send(sbcPort, fixLength(strings.ReplaceAll(reply(inv, answer, "ttrf3", false), "TRUNKIP", e.ip)))
			}
		}
		if spare != nil {
			// longer than the 3 s a destination has to say anything before a call moves on
			res += fmt.Sprintf(" spare_reached=%v", spare.recvMatching(5*time.Second, isRequest("INVITE")) != "")
			if inv != "" {
				e.trunk.send(sbcPort, fixLength(strings.ReplaceAll(reply(inv, "486 Busy Here", "ttrf3", false), "TRUNKIP", e.ip)))
			}
		}
		if kind == "attended-retry" && inv != "" {
			e.caller.recvMatching(3*time.Second, isStatus("401"))
			const replaces = "Replaces: rf2@probe;to-tag=frf2;from-tag=ttrf2\r\n"
			other := &call{id: "rf5", fromTag: "frf5", ip: e.ip}
			sos := &call{id: "rf6", fromTag: "frf6", ip: e.ip}
			for _, next := range []struct {
				name, number string
				c            *call
				cseq         int
			}{{"retry", "15559990000", t, 2}, {"other", "15559990000", other, 1}, {"sos", "911", sos, 1}} {
				e.caller.send(sbcPort, next.c.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", next.number, e.ip, sbcPort), "", next.cseq, nil, replaces))
				again := e.trunk.recvMatching(3*time.Second, func(m string) bool { return isRequest("INVITE")(m) && strings.Contains(m, next.c.id+"@probe") })
				res += fmt.Sprintf(" %[1]s_reached=%[2]v %[1]s_require=%[3]s", next.name, again != "", strings.Join(headers(again, "Require"), "|"))
				if again != "" {
					e.trunk.send(sbcPort, fixLength(strings.ReplaceAll(reply(again, "486 Busy Here", "ttrf"+next.name, false), "TRUNKIP", e.ip)))
				}
			}
		}
	}

	if kind == "expiry" && got != "" {
		// a second transfer to the same number while the first one's call is still awaited, then time for the first to end
		time.Sleep(4 * time.Second)
		e.trunk.send(sbcPort, request("REFER", 11, transfer, ""))
		again := e.caller.recvMatching(3*time.Second, isRequest("REFER"))
		res += fmt.Sprintf(" second_reached=%v", again != "")
		if again != "" {
			e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(again, "202 Accepted", "", false), "TRUNKIP", e.ip)))
			e.trunk.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && strings.Contains(m, "CSeq: 11 REFER") })
		}
		time.Sleep(4 * time.Second)
	}

	if (kind == "replay" || kind == "expiry") && got != "" {
		t := &call{id: "rf3", fromTag: "frf3", ip: e.ip}
		first := t.request("INVITE", fmt.Sprintf("sip:15559990000@%s:%d", e.ip, sbcPort), "", 1, nil, "")
		second := strings.Replace(first, "rf3@probe", "rf4@probe", 1)
		second = strings.Replace(second, fmt.Sprintf("UDP %s:%d;", e.ip, callerPort), fmt.Sprintf("UDP %s:%d;", e.ip, callerPort+1), 1)
		for _, m := range []string{first, second} {
			e.caller.send(sbcPort, m)
			inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
			res += fmt.Sprintf(" transfer_reached=%v", inv != "")
			if inv != "" {
				e.trunk.send(sbcPort, fixLength(strings.ReplaceAll(reply(inv, "486 Busy Here", "ttrf3", false), "TRUNKIP", e.ip)))
			}
		}
	}

	// progress from the caller, with a header of the network behind it
	frag := "SIP/2.0 200 OK\r\nContact: <sip:x@10.9.9.9>\r\n"
	event := ""
	if kind == "notify-nul" {
		event = "\x00x"
	}
	nf := c.request("NOTIFY", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttrf1", 2, []string{rr},
		"Event: refer"+event+"\r\nSubscription-State: terminated;reason=noresource\r\nContent-Type: message/sipfrag;version=2.0\r\n")
	nf = fixLength(strings.TrimSuffix(nf, "\r\n\r\n") + "\r\n\r\n" + frag)
	e.caller.send(sbcPort, nf)
	n := e.trunk.recvMatching(3*time.Second, isRequest("NOTIFY"))
	res += fmt.Sprintf(" notify_reached=%v", n != "")
	if n != "" {
		_, body, _ := strings.Cut(n, "\r\n\r\n")
		res += fmt.Sprintf(" notify_status=%v notify_leak=%v", strings.HasPrefix(body, "SIP/2.0 200 "), strings.Contains(body, "10.9.9.9"))
		e.trunk.send(sbcPort, fixLength(strings.ReplaceAll(reply(n, "200 OK", "", false), "TRUNKIP", e.ip)))
	}
	res += " call_up=" + fmt.Sprint(e.trunkHangsUp(c, rr) == "OK")
	return res
}
