// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// replayed has a call to 911 stand while a stranger sends an INVITE with the same Call-ID, From tag, CSeq and branch (whoever saw the INVITE knows them) to a number that nobody routes, twice, and then ends the call.
func (e *env) replayed() string {
	var sent string
	c, rr, ok := e.establishWith("rp1", func(m string) string {
		sent = strings.Replace(m, "sip:15551234567@", "sip:911@", 1)
		return sent
	})
	if !ok {
		return "FAIL establish: " + e.estFail
	}
	var got []string
	for range 2 {
		e.attack.send(sbcPort, strings.Replace(sent, "sip:911@", "sip:777@", 1))
		got = append(got, firstLine(e.attack.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 100") })))
	}
	return fmt.Sprintf("replies=%q bye=%s", got, e.byeWorks(c, rr))
}
