// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// Calls that move from one node of a pair to the other while they stand: the caller and the trunk of a call that was set up through the SBC of this container
// go on with the SBC whose address is in the file /work/moved-to, as they do when the virtual address moves.

// moveTo makes the caller and the trunk speak with the SBC at ip, and gives the Route of the call that goes with it.
func (e *env) moveTo(ip, rr string) string {
	old := e.caller.ip
	e.caller.ip, e.trunk.ip = ip, ip
	return strings.ReplaceAll(rr, old, ip)
}

// waitMove waits for the test to move the calls: the address of the other SBC.
func waitMove() (string, bool) {
	if !waitFor("moved", 200*time.Second) {
		return "", false
	}
	b, err := os.ReadFile(workDir + "/moved-to") //nolint:gosec // a file of the test's own directory
	_ = os.Remove(workDir + "/moved")
	return strings.TrimSpace(string(b)), err == nil
}

// dial911 makes the number called the emergency number.
func dial911(m string) string { return strings.Replace(m, "sip:15551234567@", "sip:911@", 1) }

// movedCall is a call to 911 that is set up here and goes on through the other node. by says how it ends there: "caller" and "trunk" hang up, "sbc" waits for the BYEs the other
// node sends. "back-" before it moves the call a second time, back to this node.
func (e *env) movedCall(by string) string {
	by, back := strings.CutPrefix(by, "back-")
	c, rr, ok := e.establishWith("mv1", dial911)
	if !ok {
		return "FAIL establish: " + e.estFail
	}
	signal("established")
	moves := 1
	if back {
		moves = 2
	}
	for i := range moves {
		ip, ok := waitMove()
		if !ok {
			return "FAIL not-moved"
		}
		rr = e.moveTo(ip, rr)
		signal(fmt.Sprintf("moved-%d", i+1))
	}
	switch by {
	case "caller":
		return e.byeWorks(c, rr)
	case "trunk":
		return e.trunkHangsUp(c, rr)
	}
	return e.byesFromTheSBC()
}

// movedRinging is a call that rings when its node is lost: the trunk answers to the other one.
func (e *env) movedRinging() string {
	_, invite := e.invite("mvr1")
	e.caller.send(sbcPort, dial911(invite))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL no-invite"
	}
	e.trunkReply(inv, "180 Ringing", "ttmvr1", true)
	if e.caller.recvMatching(3*time.Second, isStatus("180")) == "" {
		return "FAIL no-ringing"
	}
	signal("established")
	ip, ok := waitMove()
	if !ok {
		return "FAIL not-moved"
	}
	e.moveTo(ip, "")
	e.trunkReply(inv, "200 OK", "ttmvr1", true)
	if e.caller.recvMatching(2*time.Second, isStatus("200")) != "" {
		return "answered"
	}
	return "not-answered"
}
