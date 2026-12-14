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

// i3SecondAddress is a second address the test gives the container, for a trunk that sends from more than one.
const i3SecondAddress = "10.219.0.9"

// i3Copy is what the test sees of one copy.
type i3Copy struct {
	Dir, Kind, Cause, CallID, IncidentID, Peer, SIPCallID, SIP string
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
	c := &call{id: id, fromTag: "f" + id, ip: e.ip, i3Case: name}
	r := i3Result{ID: id + "@probe"}
	ruri, extra := "urn:service:sos", "Geolocation: <geo:10,1>\r\nGeolocation-Routing: yes\r\n"
	switch name {
	case "test":
		ruri = "urn:service:test.sos"
	case "retry": // behind an element that gives the call its identifier: the same one on the retry
		extra += "Call-Info: " + i3Callid + "\r\n"
	case "nolocation": // nothing to route by: the default trunk
		extra = ""
	case "plain":
		ruri, extra = fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), ""
	case "large": // longer than what a capture feed copies
		extra += "X-Filler: " + strings.Repeat("a", 3000) + "\r\nX-Filler2: " + strings.Repeat("b", 3000) + "\r\nX-Filler3: " + strings.Repeat("c", 3000) + "\r\n"
	}
	// the port is read all through the call: a socket buffer that fills would lose copies for a reason that is not the SBC's
	var got []string
	done, read := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(read)
		for {
			if m := sink.recv(500 * time.Millisecond); m != "" {
				got = append(got, m)
				continue
			}
			select {
			case <-done:
				return
			default:
			}
		}
	}()
	r.Failed = e.i3Dialog(t, c, ruri, extra, name == "secondsource", name == "busy" || name == "reuse", name == "cancel", func(target, tag string, route []string) { e.i3Intrude(name, c, target, tag, route) })
	close(done)
	<-read
	for _, m := range got {
		if strings.HasPrefix(m, "{") { // an event the LoST sidecar made, whole
			var ev struct {
				LogEventType, Direction, CallID, IncidentID, CallIDSIP, IPAddressPort string
			}
			if err := json.Unmarshal([]byte(m), &ev); err != nil {
				r.Bad++
				continue
			}
			r.Copies = append(r.Copies, i3Copy{Dir: ev.Direction, Kind: ev.LogEventType, CallID: ev.CallID, IncidentID: ev.IncidentID, Peer: ev.IPAddressPort,
				SIPCallID: ev.CallIDSIP, SIP: m})
			continue
		}
		d, err := capture.Decode([]byte(m))
		if err != nil {
			r.Bad++
			continue
		}
		r.Copies = append(r.Copies, i3Copy{Dir: string(d.Direction), Kind: d.Kind, Cause: d.Cause, CallID: d.CallID, IncidentID: d.IncidentID, Peer: d.Peer, SIPCallID: d.SIPCallID, SIP: d.SIP})
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "ERROR " + err.Error()
	}
	return string(b)
}

// i3Dialog is the call; it returns the step that failed.
func (e *env) i3Dialog(t *lostTrunks, c *call, ruri, extra string, second, busy, cancel bool, during func(target, tag string, route []string)) string {
	tag := "tt" + c.id
	var alt *peer // the second address of the trunk a call by location goes to
	if c.i3Case == "failover" {
		var err error
		if alt, err = listen(e.ip, e.ip, psapBPort+2); err != nil {
			return err.Error()
		}
	}
	if c.i3Case == "retry" { // first an offer the SBC refuses once it has admitted the call: two SDPs
		const b = "bnd2"
		part := "--" + b + "\r\nContent-Type: application/sdp\r\n\r\n" + sdp(c.ip, 40000) + "\r\n"
		bad := c.request("INVITE", ruri, "", 1, nil, extra)
		head, _, _ := strings.Cut(bad, "\r\nContent-Type: application/sdp")
		body := part + part + "--" + b + "--\r\n"
		e.caller.send(sbcPort, head+"\r\nContent-Type: multipart/mixed;boundary="+b+"\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
		if got := e.caller.recvMatching(5*time.Second, finalFor(c.id)); !strings.HasPrefix(got, "SIP/2.0 488") {
			return "the first offer was not refused: " + status(got)
		}
		e.caller.send(sbcPort, c.request("ACK", ruri, "", 1, nil, ""))
		time.Sleep(time.Second)
	}
	if c.i3Case == "full" { // another emergency call holds the only place on the trunk the location leads to
		h := &call{id: c.id + "h", fromTag: "h" + c.id, ip: c.ip, branch: 300}
		e.caller.send(sbcPort, h.request("INVITE", ruri, "", 1, nil, extra))
		_, hinv := t.invite(h.id, 6*time.Second)
		if hinv == "" {
			return "no INVITE for the holding call"
		}
		t.peers["psap-b"].send(sbcPort, fixLength(strings.ReplaceAll(reply(hinv, "200 OK", "th", true), "TRUNKIP", e.ip)))
		if e.caller.recvMatching(3*time.Second, forCall(h.id, isStatus("200"))) == "" {
			return "no 200 for the holding call"
		}
	}
	e.caller.send(sbcPort, c.request("INVITE", ruri, "", 1, nil, extra))
	if c.i3Case == "refused" { // the SBC cannot take the call (the test stopped its media relay)
		if got := e.caller.recvMatching(10*time.Second, finalFor(c.id)); !strings.HasPrefix(got, "SIP/2.0 503") {
			return "not refused: " + status(got)
		}
		e.caller.send(sbcPort, c.request("ACK", ruri, "", 1, nil, ""))
		return ""
	}
	name, inv := t.invite(c.id, 6*time.Second)
	if inv == "" {
		return "no INVITE at a trunk: " + status(e.caller.recvMatching(time.Second, finalFor(c.id)))
	}
	trunk := t.peers[name]
	say := func(req, st string) {
		trunk.send(sbcPort, fixLength(strings.ReplaceAll(reply(req, st, tag, true), "TRUNKIP", e.ip)))
	}
	if c.i3Case == "moved" { // the trunk refuses before ringing: the call moves to the default trunk, which is busy
		say(inv, "503 Service Unavailable")
		second := t.peers["carrier-a"].recvMatching(4*time.Second, forCall(c.id, isRequest("INVITE")))
		if second == "" {
			return "no INVITE at the default trunk"
		}
		t.peers["carrier-a"].send(sbcPort, fixLength(reply(second, "486 Busy Here", tag, false)))
		if e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("486"))) == "" {
			return "no 486 at the caller"
		}
		e.caller.send(sbcPort, c.request("ACK", ruri, tag, 1, nil, ""))
		time.Sleep(time.Second)
		return ""
	}
	if alt != nil { // the trunk's first address refuses, its second is busy
		say(inv, "503 Service Unavailable")
		second := alt.recvMatching(4*time.Second, forCall(c.id, isRequest("INVITE")))
		if second == "" {
			return "no INVITE at the second address"
		}
		alt.send(sbcPort, fixLength(reply(second, "486 Busy Here", tag, false)))
		if e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("486"))) == "" {
			return "no 486 at the caller"
		}
		e.caller.send(sbcPort, c.request("ACK", ruri, tag, 1, nil, ""))
		time.Sleep(time.Second)
		return ""
	}
	if c.i3Case == "held" { // the SBC is told to end the call (the test does it); its BYEs are not answered, and the caller hangs up too
		say(inv, "200 OK")
		ok := e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("200")))
		rrs := headers(ok, "Record-Route")
		if len(rrs) == 0 {
			return "no 200 at the caller"
		}
		target := fmt.Sprintf("sip:trunk@%s:%d", e.ip, t.ports[name])
		e.caller.send(sbcPort, c.request("ACK", target, tag, 1, rrs[:1], ""))
		if e.caller.recvMatching(20*time.Second, forCall(c.id, isRequest("BYE"))) == "" {
			return "the SBC did not end the call"
		}
		time.Sleep(time.Second)
		e.caller.send(sbcPort, c.request("BYE", target, tag, 2, rrs[:1], ""))
		time.Sleep(2 * time.Second)
		return ""
	}
	if cancel { // the caller gives up while it rings
		say(inv, "180 Ringing")
		if e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("180"))) == "" {
			return "no 180 at the caller"
		}
		c.branch-- // a CANCEL has the branch of its INVITE
		e.caller.send(sbcPort, c.request("CANCEL", ruri, "", 1, nil, ""))
		cancelled := trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("CANCEL")))
		if cancelled == "" {
			return "no CANCEL at the trunk"
		}
		trunk.send(sbcPort, fixLength(reply(cancelled, "200 OK", tag, false)))
		say(inv, "487 Request Terminated")
		if e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("487"))) == "" {
			return "no 487 at the caller"
		}
		e.caller.send(sbcPort, c.request("ACK", ruri, tag, 1, nil, ""))
		time.Sleep(time.Second)
		return ""
	}
	if busy { // the trunk refuses the call
		say(inv, "486 Busy Here")
		if e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("486"))) == "" {
			return "no 486 at the caller"
		}
		e.caller.send(sbcPort, c.request("ACK", ruri, tag, 1, nil, ""))
		time.Sleep(time.Second)
		if c.i3Case == "reuse" { // the caller then places an ordinary call with the same Call-ID and tag
			c.branch += 400
			number := fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort)
			e.caller.send(sbcPort, c.request("INVITE", number, "", 5, nil, ""))
			plain := t.peers["carrier-a"].recvMatching(4*time.Second, forCall(c.id, isRequest("INVITE")))
			if plain == "" {
				return "no INVITE for the ordinary call: " + status(e.caller.recvMatching(time.Second, finalFor(c.id)))
			}
			t.peers["carrier-a"].send(sbcPort, fixLength(reply(plain, "486 Busy Here", "tp", false)))
			e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("486")))
			e.caller.send(sbcPort, c.request("ACK", number, "tp", 5, nil, ""))
			time.Sleep(time.Second)
		}
		return ""
	}
	say(inv, "180 Ringing")
	if e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("180"))) == "" {
		return "no 180 at the caller"
	}
	if second { // the trunk answers from another of its configured addresses
		other, err := listen(i3SecondAddress, e.ip, 5099)
		if err != nil {
			return err.Error()
		}
		other.send(sbcPort, fixLength(strings.ReplaceAll(reply(inv, "200 OK", tag, true), "TRUNKIP", e.ip)))
	} else {
		say(inv, "200 OK")
	}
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
	during(target, tag, rrs[:1])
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

// i3Intrude is what a case does while the call is up; every message of it carries X-Probe with the case's name, so the test tells them from the call's own.
func (e *env) i3Intrude(name string, c *call, target, tag string, route []string) {
	mark := "X-Probe: " + name + "\r\n"
	switch name {
	case "flood": // far more messages under the Call-ID than any call sends in a second
		for i := range 200 {
			e.caller.send(sbcPort, c.request("OPTIONS", target, tag, 10+i, route, mark))
		}
		// into another second, so the hang-up is counted on its own
		time.Sleep(2 * time.Second)
	case "forged": // the Call-ID is known to someone who is not in the call
		for i := range 5 {
			// the right tags from another address
			e.attack.send(sbcPort, strings.Replace(c.request("OPTIONS", target, tag, 10+i, nil, "X-Probe: forged-address\r\n"), "branch=z9hG4bK", "branch=z9hG4bKfa", 1))
			// the call's address with a tag of its own
			other := &call{id: c.id, fromTag: "evil", ip: c.ip, branch: 100 + i}
			e.caller.send(sbcPort, other.request("OPTIONS", target, "", 20+i, nil, "X-Probe: forged-tag\r\n"))
		}
		time.Sleep(time.Second)
	case "second": // another caller uses the Call-ID while the call is up
		other := &call{id: c.id, fromTag: "second", ip: c.ip, branch: 200}
		e.caller.send(sbcPort, other.request("INVITE", "urn:service:sos", "", 1, nil, "Geolocation: <geo:10,1>\r\n"+mark))
		time.Sleep(time.Second)
	}
}
