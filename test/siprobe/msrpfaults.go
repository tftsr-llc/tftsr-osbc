// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// freezeRelay stops the MSRP relay where it is: it takes connections and answers nothing.
func freezeRelay() error {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		if comm, err := os.ReadFile("/proc/" + d.Name() + "/comm"); err == nil && strings.TrimSpace(string(comm)) == "osbc-msrp" {
			return syscall.Kill(pid, syscall.SIGSTOP)
		}
	}
	return fmt.Errorf("no relay process")
}

const mixedAudio = "m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"

// msrpHungAnswer: the relay stops answering after it took the offer. It prints how long the trunk's 200 took to reach the caller and the caller's BYE the trunk.
func (e *env) msrpHungAnswer() string {
	c := &call{id: "ha1", fromTag: "fha1", ip: e.ip, sdpBody: msrpDoc(e.ip, msrpCallerPort, "callersess", "active") + mixedAudio}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if _, w := relayed(bodyOf(inv), "callersess", msrpCallerPort); w != "" {
		return "FAIL the trunk's offer: " + w
	}
	if err := freezeRelay(); err != nil {
		return "FAIL " + err.Error()
	}
	start := time.Now()
	e.trunkReplyBody(inv, "200 OK", "ttha", msrpDoc(e.ip, msrpTrunkPort, "trunksess", "active")+"m=audio 45000 RTP/AVP 0\r\n")
	ok200 := e.caller.recvMatching(4*time.Second, isStatus("200"))
	took := time.Since(start)
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return "FAIL the caller got no 200"
	}
	if w := declined(bodyOf(ok200)); w != "" {
		return "FAIL the caller's answer: " + w
	}
	contact := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
	e.caller.send(sbcPort, c.request("ACK", contact, "ttha", 1, []string{rrs[0]}, ""))
	e.trunk.recvMatching(2*time.Second, isRequest("ACK"))
	start = time.Now()
	e.caller.send(sbcPort, c.request("BYE", contact, "ttha", 2, []string{rrs[0]}, ""))
	bye := e.trunk.recvMatching(4*time.Second, isRequest("BYE"))
	if bye == "" {
		return "FAIL the BYE did not arrive"
	}
	byeTook := time.Since(start)
	e.trunkReply(bye, "200 OK", "", false)
	return fmt.Sprintf("answer=%d bye=%d", took.Milliseconds(), byeTook.Milliseconds())
}

// msrpForked: an early answer under one tag has one text stream and the final answer, under another, a different one. The text ends; the trunk's later offers,
// which carry its own stream, are taken as any call's.
func (e *env) msrpForked() string {
	c := &call{id: "fk1", fromTag: "ffk1", ip: e.ip, sdpBody: msrpDoc(e.ip, msrpCallerPort, "callersess", "active") + mixedAudio}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the trunk saw no INVITE"
	}
	const audio = "m=audio 45000 RTP/AVP 0\r\n"
	e.trunkReplyBody(inv, "183 Session Progress", "early", msrpDoc(e.ip, msrpTrunkPort, "earlysess", "active")+audio)
	if e.caller.recvMatching(2*time.Second, isStatus("183")) == "" {
		return "FAIL the caller got no 183"
	}
	answer := msrpDoc(e.ip, msrpTrunkPort+1, "trunksess", "active") + audio
	e.trunkReplyBody(inv, "200 OK", "final", answer)
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return "FAIL the caller got no 200"
	}
	if w := declined(bodyOf(ok200)); w != "" {
		return "FAIL the caller's answer: " + w
	}
	contact := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
	e.caller.send(sbcPort, c.request("ACK", contact, "final", 1, []string{rrs[0]}, ""))
	e.trunk.recvMatching(2*time.Second, isRequest("ACK"))
	e.trunk.send(sbcPort, e.trunkInvite(inv, "final", answer))
	held := e.caller.recvMatching(3*time.Second, isRequest("INVITE"))
	if held == "" {
		return "FAIL the trunk's re-INVITE did not arrive: " + firstLine(e.trunk.recvMatching(time.Second, isStatus("4")))
	}
	if w := declined(bodyOf(held)); w != "" {
		return "FAIL the trunk's re-INVITE at the caller: " + w
	}
	return "OK"
}

// msrpTrunkText: the trunk's 200 has a message stream the caller's offer did not (late: the INVITE had no offer at all, so the trunk's 200 is the offer).
func (e *env) msrpTrunkText(late bool) string {
	c := &call{id: "tt1", fromTag: "ftt1", ip: e.ip}
	inv := c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, "")
	if late {
		head, _, _ := strings.Cut(inv, "\r\n\r\n")
		inv = fixLength(strings.Replace(head, "\r\nContent-Type: application/sdp", "", 1) + "\r\n\r\n")
	}
	e.caller.send(sbcPort, inv)
	got := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if got == "" {
		return "FAIL the trunk saw no INVITE"
	}
	e.trunkReplyBody(got, "200 OK", "tttt", "v=0\r\no=- 2 2 IN IP4 "+e.ip+"\r\ns=-\r\nc=IN IP4 "+e.ip+"\r\nt=0 0\r\nm=audio 45000 RTP/AVP 0\r\nm=message 9 TCP/MSRP *\r\n")
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	if ok200 == "" || !strings.Contains(bodyOf(ok200), "m=audio ") {
		return "FAIL the caller got no audio: " + firstLine(ok200)
	}
	return "OK"
}
