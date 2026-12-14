// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// i3-ids:CASE sends one emergency call whose Call-Info headers are as the case says, and prints the Call-Info values (one per header line, joined
// by " | ") of the INVITE the trunk receives, so a test sees which identifiers the SBC kept and which it made (docs/I3-LOGGING.md).
const (
	i3Callid   = "<urn:emergency:uid:callid:abcdef0123456789:bcf.example.com>;purpose=emergency-CallId"
	i3Incident = "<urn:emergency:uid:incidentid:0123456789abcdef:esrp.example.com>;purpose=emergency-IncidentId"
)

var i3Cases = map[string][]string{
	"none":    nil,
	"other":   {"<https://x.example.com/i>;purpose=info"},
	"valid":   {"Call-Info: " + i3Callid, "Call-Info: " + i3Incident},
	"upper":   {"Call-Info: " + strings.ToUpper(i3Callid), "Call-Info: " + strings.ToUpper(i3Incident)},
	"one":     {"Call-Info: <https://x.example.com/i>;purpose=info, " + i3Callid + ", " + i3Incident},
	"callid":  {"Call-Info: " + i3Callid},
	"short":   {"Call-Info: <urn:emergency:uid:callid:abc123:bcf.example.com>;purpose=emergency-CallId", "Call-Info: <urn:emergency:uid:incidentid:inc789:bcf.example.com>;purpose=emergency-IncidentId"},
	"toolong": {"Call-Info: <urn:emergency:uid:callid:" + strings.Repeat("a", 33) + ":bcf.example.com>;purpose=emergency-CallId"},
	"badfqdn": {"Call-Info: <urn:emergency:uid:callid:abcdef0123456789:bcf.example.com/x>;purpose=emergency-CallId"},
	"wrong":   {"Call-Info: <urn:emergency:uid:callid:abcdef0123456789:bcf.example.com>;purpose=emergency-IncidentId"},
	"testsos": nil, // a test call: the Request-URI is urn:service:test.sos
}

func (e *env) i3IDs(name string) string {
	lines, ok := i3Cases[name]
	if !ok {
		return "ERROR unknown case " + name
	}
	t, err := e.lostTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	id := "i3" + strconv.FormatInt(time.Now().UnixNano()%1000000000000, 10)
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	extra := ""
	for _, l := range lines {
		if !strings.HasPrefix(l, "Call-Info: ") {
			l = "Call-Info: " + l
		}
		extra += l + "\r\n"
	}
	extra += "Geolocation: <geo:10,1>\r\nGeolocation-Routing: yes\r\n"
	ruri := "urn:service:sos"
	if name == "testsos" {
		ruri = "urn:service:test.sos"
	}
	e.caller.send(sbcPort, c.request("INVITE", ruri, "", 1, nil, extra))
	trunk, inv := t.invite(id, 6*time.Second)
	if inv == "" {
		return "trunk=none status=" + status(e.caller.recvMatching(time.Second, finalFor(id)))
	}
	return fmt.Sprintf("trunk=%s callinfo=%s", trunk, strings.Join(headers(inv, "Call-Info"), " | "))
}
