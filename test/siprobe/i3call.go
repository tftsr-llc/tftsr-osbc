// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/capture"
)

// i3-call:CASE makes one whole call (INVITE, 180, 200, ACK, BYE, 200) while it listens where the i3 logging service would (127.0.0.1:8097), and prints as
// JSON the copies the SBC sent there, each decoded as the service decodes it (docs/I3-LOGGING.md).
const i3Port = 8097

// i3Copy is what the test sees of one copy.
type i3Copy struct {
	Dir, CallID, IncidentID, Peer, SIPCallID, SIP string
}

type i3Result struct {
	Failed string // the step of the call that did not happen, or ""
	ID     string // the Call-ID of the call
	Bad    int    // datagrams that did not decode
	Copies []i3Copy
}

func (e *env) i3Call(name string) string {
	sink, err := listen("127.0.0.1", e.ip, i3Port)
	if err != nil {
		return "ERROR " + err.Error()
	}
	t, err := e.lostTrunks()
	if err != nil {
		return "ERROR " + err.Error()
	}
	id := "i3c" + strconv.FormatInt(time.Now().UnixNano()%1000000000000, 10)
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	r := i3Result{ID: id + "@probe"}
	ruri, extra := "urn:service:sos", "Geolocation: <geo:10,1>\r\nGeolocation-Routing: yes\r\n"
	switch name {
	case "test":
		ruri = "urn:service:test.sos"
	case "plain":
		ruri, extra = fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), ""
	case "large": // longer than what a capture feed copies
		extra += "X-Filler: " + strings.Repeat("a", 3000) + "\r\nX-Filler2: " + strings.Repeat("b", 3000) + "\r\nX-Filler3: " + strings.Repeat("c", 3000) + "\r\n"
	}
	r.Failed = e.i3Dialog(t, c, ruri, extra)
	for {
		m := sink.recv(500 * time.Millisecond)
		if m == "" {
			break
		}
		d, err := capture.Decode([]byte(m))
		if err != nil {
			r.Bad++
			continue
		}
		r.Copies = append(r.Copies, i3Copy{Dir: string(d.Direction), CallID: d.CallID, IncidentID: d.IncidentID, Peer: d.Peer, SIPCallID: d.SIPCallID, SIP: d.SIP})
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "ERROR " + err.Error()
	}
	return string(b)
}

// i3Dialog is the call; it returns the step that failed.
func (e *env) i3Dialog(t *lostTrunks, c *call, ruri, extra string) string {
	tag := "tt" + c.id
	e.caller.send(sbcPort, c.request("INVITE", ruri, "", 1, nil, extra))
	name, inv := t.invite(c.id, 6*time.Second)
	if inv == "" {
		return "no INVITE at a trunk: " + status(e.caller.recvMatching(time.Second, finalFor(c.id)))
	}
	trunk := t.peers[name]
	say := func(req, st string) {
		trunk.send(sbcPort, fixLength(strings.ReplaceAll(reply(req, st, tag, true), "TRUNKIP", e.ip)))
	}
	say(inv, "180 Ringing")
	if e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("180"))) == "" {
		return "no 180 at the caller"
	}
	say(inv, "200 OK")
	ok := e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("200")))
	rrs := headers(ok, "Record-Route")
	if len(rrs) == 0 {
		return "no 200 at the caller"
	}
	target := fmt.Sprintf("sip:trunk@%s:%d", e.ip, t.ports[name])
	e.caller.send(sbcPort, c.request("ACK", target, tag, 1, rrs[:1], ""))
	if trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("ACK"))) == "" {
		return "no ACK at the trunk"
	}
	e.caller.send(sbcPort, c.request("BYE", target, tag, 2, rrs[:1], ""))
	bye := trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("BYE")))
	if bye == "" {
		return "no BYE at the trunk"
	}
	trunk.send(sbcPort, fixLength(reply(bye, "200 OK", "", false)))
	if e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("200"))) == "" {
		return "no 200 for the BYE"
	}
	return ""
}
