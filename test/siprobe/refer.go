// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// refer is a call the trunk (the callee, a PBX) answers and then transfers: it sends a REFER, the caller reports progress with a NOTIFY, and the call is
// hung up. kind picks the Refer-To (and for "emergency" marks the call). The result says what each side got.
func (e *env) refer(kind string) string {
	mark := func(m string) string { return m }
	if kind == "emergency" {
		mark = func(m string) string {
			return strings.Replace(m, "Max-Forwards: 70\r\n", "Max-Forwards: 70\r\nPriority: psap-callback\r\n", 1)
		}
	}
	c, rr, ok := e.establishWith("rf1", mark)
	if !ok {
		return "FAIL establish"
	}
	target := map[string]string{
		"number": "<sip:15559990000@10.1.2.3>", "emergency": "<sip:15559990000@10.1.2.3>", "911": "<sip:911@10.1.2.3>",
		"replaces": "<sip:15559990000@10.1.2.3?Replaces=abc%3Bto-tag%3D1%3Bfrom-tag%3D2>", "name": "<sip:alice@10.1.2.3>",
	}[kind]
	route := headers(e.lastTrunkInvite, "Record-Route")[0]
	request := func(method string, cseq int, extra, body string) string {
		return fmt.Sprintf("%s sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKrf%d\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
			"From: <sip:callee@%s>;tag=ttrf1\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: %d %s\r\nContact: <sip:trunk@%s:%d>\r\n%sContent-Length: %d\r\n\r\n%s",
			method, e.ip, callerPort, e.ip, trunkPort, cseq, route, e.ip, e.ip, c.fromTag, c.id, cseq, method, e.ip, trunkPort, extra, len(body), body)
	}
	e.trunk.send(sbcPort, request("REFER", 10, "Refer-To: "+target+"\r\nReferred-By: <sip:pbxuser@10.1.2.3>\r\n", ""))
	got := e.caller.recvMatching(3*time.Second, isRequest("REFER"))
	res := "refer_reached=false"
	if got != "" {
		res = fmt.Sprintf("refer_reached=true refer_to=%s referred_by=%s", strings.Join(headers(got, "Refer-To"), "|"), strings.Join(headers(got, "Referred-By"), "|"))
		e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(got, "202 Accepted", "", false), "TRUNKIP", e.ip)))
	}
	status := e.trunk.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && strings.Contains(m, "CSeq: 10 REFER") })
	res += " status=" + strings.ReplaceAll(firstLine(status), " ", "_")

	// progress from the caller, with a header of the network behind it
	frag := "SIP/2.0 200 OK\r\nContact: <sip:x@10.9.9.9>\r\n"
	nf := c.request("NOTIFY", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttrf1", 2, []string{rr},
		"Event: refer\r\nSubscription-State: terminated;reason=noresource\r\nContent-Type: message/sipfrag;version=2.0\r\n")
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
