// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// refer is a call the trunk (the callee, a PBX) answers and then transfers: it sends a REFER, the caller reports progress with a NOTIFY, and the call is
// hung up. kind picks the headers of the REFER (and for "emergency" marks the call, for "notify-nul" spoils the NOTIFY's Event). The result says what each side got;
// a leak is the address of the network behind the trunk (10.1.2.3) anywhere in the REFER the caller got.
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
	const plain, by = "Refer-To: <sip:15559990000@10.1.2.3>\r\n", "Referred-By: <sip:pbxuser@10.1.2.3>\r\n"
	to := func(uri string) string { return "Refer-To: " + uri + "\r\n" + by }
	transfer := map[string]string{
		"number": plain + by, "emergency": plain + by, "notify-nul": plain + by,
		"911": to("<sip:911@10.1.2.3>"), "name": to("<sip:alice@10.1.2.3>"),
		"replaces": to("<sip:15559990000@10.1.2.3?Replaces=abc%3Bto-tag%3D1%3Bfrom-tag%3D2>"),
		// white space before the colon, in both forms of the names
		"spaced":         "Refer-To : <sip:15559990000@10.1.2.3>\r\nReferred-By\t: <sip:pbxuser@10.1.2.3>\r\n",
		"spaced-compact": "r : <sip:15559990000@10.1.2.3>\r\nb : <sip:pbxuser@10.1.2.3>\r\n",
		"duplicate":      plain + "Refer-To : <sip:15550001111@10.1.2.3>\r\n",
		"duplicate-both": plain + "r: <sip:15550001111@10.1.2.3>\r\n",
		"nul":            "Refer-To: <sip:15559990000@10.1.2.3>\x00<sip:1@10.1.2.3>\r\n" + by,
		"nul-by":         plain + "Referred-By: <sip:pbxuser@10.1.2.3>\x00x\r\n",
		"upper":          "Refer-To: <SIP:15559990000@10.1.2.3>\r\nReferred-By: <Sip:pbxuser@10.1.2.3>\r\n",
	}[kind]
	route := headers(e.lastTrunkInvite, "Record-Route")[0]
	request := func(method string, cseq int, extra, body string) string {
		return fmt.Sprintf("%s sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKrf%d\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
			"From: <sip:callee@%s>;tag=ttrf1\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: %d %s\r\nContact: <sip:trunk@%s:%d>\r\n%sContent-Length: %d\r\n\r\n%s",
			method, e.ip, callerPort, e.ip, trunkPort, cseq, route, e.ip, e.ip, c.fromTag, c.id, cseq, method, e.ip, trunkPort, extra, len(body), body)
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
