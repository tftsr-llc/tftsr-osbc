// SPDX-License-Identifier: AGPL-3.0-only

package main

// Number rules (docs/CONFIG.md): what the trunk is dialled.
//
//	num:NUMBER:caller    the caller (the address of the trunk "carrier-a") dials NUMBER
//	num:NUMBER:attacker  the attacker (127.0.0.1, admitted by the classification rule "lab") dials NUMBER
//
// The result is "user=DIGITS" with the user part of the Request-URI the trunk got, or "user=none" when no INVITE came, and the reply the caller saw.

import (
	"fmt"
	"strings"
	"time"
)

func (e *env) numberScenario(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, "num:")
	if !ok {
		return "", false
	}
	number, from, _ := strings.Cut(rest, ":")
	c := &call{id: "nm" + number + from, fromTag: "fnm" + number, ip: e.ip}
	msg := c.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), "", 1, nil, "")
	src := e.caller
	if from == "attacker" {
		src = e.attack
	}
	src.send(sbcPort, msg)
	// the SBC repeats the INVITE of an earlier call to the trunk: only this call's own counts
	inv := e.trunk.recvMatching(1500*time.Millisecond, func(m string) bool {
		return isRequest("INVITE")(m) && strings.Contains(m, "Call-ID: "+c.id+"@")
	})
	if inv == "" {
		return "user=none", true
	}
	line, _, _ := strings.Cut(inv, "\r\n")
	uri := strings.Fields(line)[1]
	user, _, _ := strings.Cut(strings.TrimPrefix(uri, "sip:"), "@")
	return "user=" + user, true
}
