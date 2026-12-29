// SPDX-License-Identifier: AGPL-3.0-only

// Command siprobe plays SIP peers against an SBC so integration tests can
// observe where traffic really goes. It runs inside the Kamailio test
// container, next to the SBC, and prints one RESULT line per scenario.
//
//	siprobe SBC_IP SCENARIO
//
// Peers (all on SBC_IP): the SBC listens on 5060, the caller is this tool on
// 5070, the trunk (configured as the SBC's only route) is this tool on 5080,
// and a "victim" third party is this tool on 5099.
//
// Scenarios:
//
//	options          OPTIONS to the SBC; prints the first response line (readiness)
//	foreign-ruri     initial INVITE for another host; prints the first response line
//	no-route         initial INVITE for a number no route matches; prints the first response line
//	fresh-abuse      in-dialog INVITE with an unknown Call-ID and a Route set naming the victim
//	normal-call      INVITE, 200, ACK, BYE, 200 through the SBC
//	confirmed-abuse  after a confirmed call, in-dialog requests aimed at the victim
//	early-abuse      before the call is answered, in-dialog requests with an invented To-tag
//	spoof-source     a third party at another source address sends BYE and callee-side requests
//	                 for a live call; the call must survive
//	reuse-callid     a new INVITE reusing a live call's Call-ID and From-tag must be refused
//	multipart        INVITE with a multipart body (SDP plus a PIDF part) must be anchored and kept intact
//	nena-marked, nena-plain  an INVITE with the NENA i3 headers and a multipart body (SDP, PIDF-LO, EmergencyCallData parts), a 180, a 200, a re-INVITE,
//	                 an INFO each way and the trunk's BYE; prints whether each far side received the headers and the body as sent (nena.go)
//	nena-shape:FLAGS  an INVITE and its 200 with a multipart body of the shape the flags name (last, quoted, pre, epi joined by +); prints whether each crossed
//	nena-final-<code>  the trunk refuses with a final answer that carries Geolocation-Error and other i3 headers (424, 486, 480, 603)
//	topology         a call between a caller and a trunk that each have internal addresses (a second Via, a Record-Route, a Contact): prints what each side saw of the
//	                 other's (topology.go)
//	replay-from-stranger  a call to 911, and a copy of its INVITE from an address that is no trunk (replay.go)
//	topology-proxies, topology-quoted  the same call with three proxies in front of the caller, and with one whose name holds a comma (topology.go)
//	topology-contacts  the same call with a Contact that is more than one, in a request and in its answers (topology.go)
//	topology-forged  the same call, then requests with masked values that were made up, and requests that name a victim (topology.go)
//	reinvite-reject  a re-INVITE the trunk refuses must not delete the call's media session
//	trunk-bye        the trunk (legitimately) ends an established call; the caller must receive the BYE
//	ng-unknown       control: ask RTPEngine about a call that never existed (must print "gone")
//	many-calls       400 calls, one after another, each hung up at once
//	forced-end       a call is up, signal /work/established; the SBC is expected to end it with a BYE to both sides
//	forced-ringing   a call is ringing, signal /work/established; report what each side then gets
//	forced-ringing-update the same, after an UPDATE of the caller in the early dialog
//	hold-call        establish a call, signal /work/established, wait for /work/continue, then hang up
//	hold-emergency-call  the same with an emergency marker (Resource-Priority) on the INVITE
//	answer-media-failure  relay an INVITE, signal /work/invite-seen, wait for /work/go (the test stops the
//	                 media relay meanwhile), then answer; prints whether the trunk's media address leaked
//	reject-initial   the trunk refuses the call's first INVITE with 486
//	no-from-tag      routable INVITE with no From-tag; prints the first response line
//	empty-callid     routable INVITE with an empty Call-ID; prints the first response line
//	retransmit       the same INVITE (same Via branch) sent twice 300 ms apart; prints every status seen
//	cancel-early     INVITE, trunk sees it, caller cancels, trunk answers 487; prints the caller's final status
//	forged-reply     a third party sends a 200 OK that matches no transaction, naming a victim in its Via
//	no-branch        routable INVITE whose Via has no branch; prints the first response line
//	bad-cookie       routable INVITE whose Via branch lacks the RFC 3261 magic cookie
//	dup-tag          routable INVITE whose From has two tag parameters
//	retransmit-200   the trunk retransmits its 200 OK; every copy must reach the caller anchored, and a late ACK must reach the trunk
//	forged-late-200  after a call is up, a third party replays a 200 for it from another address
//	from-<variant>   routable INVITE with an edited From or Via; variants: dup-space, dup-tab, dup-fold, legal-display,
//	                 legal-upper, legal-uriparam, cookie-upper, no-contact, ctl-callid, nul-callid
//	unresolvable     INVITE for a number routed to a trunk host that does not resolve
//	ng-count         how many calls RTPEngine currently holds
//	options-sdp      in-dialog OPTIONS carrying an SDP; prints the SBC's first response
//	options-reply    the trunk answers an in-dialog OPTIONS with an SDP; prints whether it leaked
//	ring-wait        trunk sends 180, waits for /work/go, then answers; prints what the caller saw
//	reinvite-reject-sdp   a re-INVITE refused with 488 that carries an SDP; the call's media must survive
//	reinvite-reject-text  a re-INVITE refused with 491 that carries a text body; same
//	lateoffer-retransmit  INVITE without SDP; the trunk's 200 (the offer) is retransmitted; every copy must carry the same anchored port
//	lateoffer-183-486     INVITE without SDP, a 183 with the offer, then 486; no media session may remain
//	info-trickle, bye-trickle  a non-SDP body naming a media address, in an INFO or BYE: refused, never relayed
//	info-multipart, bye-sdp  in-dialog INFO with SDP in multipart/related, and a BYE carrying SDP: both refused (415)
//	stale-200, invented-200  the trunk replays the initial 200 after a re-INVITE, and a 200 with a CSeq that never existed
//	pidf-only        INVITE whose only body is a PIDF-LO (no SDP)
//	from-<variant> also: legal-escquote, contact-star, contact-empty, contact-garbage, contact-list, contact-two, ctl-from, nul-contact-lead
//	routable-invite  initial INVITE for a routable number; prints the first response line
//
// lost-*, fake-sidecar:*   LoST routing, see lost.go
// moved-*  a call that goes on through the other node of a pair, see moved.go
// msrp-*   MSRP calls through the relay, see msrp.go
// silent-dns, named-*, dns-sink   host names and a name server that does not answer, see silentdns.go
//
// keep, keep-tcp   calls that are up while the test restarts the signalling service, see keep.go
//
// The attacker is this tool bound to 127.0.0.1, so the SBC sees a different source address.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sbcPort    = 5060
	callerPort = 5070
	trunkPort  = 5080
	victimPort = 5099
	attackPort = 5090

	rtpengineNG = "127.0.0.1:22222"

	workDir = "/work" // shared with the test; used for signal files
)

type peer struct {
	conn net.PacketConn
	ip   string // where send() delivers: the SBC's address
	from string // the address the last datagram came from
}

// listen binds local:port; send() delivers to dest.
func listen(local, dest string, port int) (*peer, error) {
	var lc net.ListenConfig
	c, err := lc.ListenPacket(context.Background(), "udp", net.JoinHostPort(local, fmt.Sprint(port)))
	if err != nil {
		return nil, err
	}
	return &peer{conn: c, ip: dest}, nil
}

func (p *peer) send(port int, msg string) {
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(p.ip, fmt.Sprint(port)))
	if err != nil {
		return
	}
	_, _ = p.conn.WriteTo([]byte(msg), addr)
}

// recv returns the next datagram within d, or "".
func (p *peer) recv(d time.Duration) string {
	_ = p.conn.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 65535) // a body over 8 KB must be seen whole, or a leak past that point is invisible
	n, from, err := p.conn.ReadFrom(buf)
	if err != nil {
		return ""
	}
	p.from = from.String()
	return string(buf[:n])
}

// recvMatching skips datagrams until one satisfies ok, or d expires.
func (p *peer) recvMatching(d time.Duration, ok func(string) bool) string {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		m := p.recv(time.Until(end))
		if m == "" {
			return ""
		}
		if ok(m) {
			return m
		}
	}
	return ""
}

func firstLine(m string) string { l, _, _ := strings.Cut(m, "\r\n"); return l }

func headers(m, name string) []string {
	var out []string
	for _, l := range strings.Split(m, "\r\n") {
		if len(l) > len(name) && strings.EqualFold(l[:len(name)+1], name+":") {
			out = append(out, strings.TrimSpace(l[len(name)+1:]))
		}
	}
	return out
}

// forCall matches a message that belongs to the given Call-ID: Kamailio retransmits an unanswered INVITE, and a
// probe that matched only the method would read the previous scenario's retransmission and report on the wrong call.
func forCall(id string, match func(string) bool) func(string) bool {
	return func(m string) bool { return match(m) && strings.Contains(m, "Call-ID: "+id+"@probe") }
}

func isRequest(method string) func(string) bool {
	return func(m string) bool { return strings.HasPrefix(m, method+" ") }
}

func isStatus(code string) func(string) bool {
	return func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 "+code) }
}

type call struct {
	id, fromTag string
	ip          string
	branch      int
	multipart   bool   // INVITE carries SDP plus a PIDF part
	nested      string // INVITE carries its SDP in a multipart of this shape (see nestedBody)
	noSDP       bool   // INVITE carries no SDP (late offer)
	pidfOnly    bool   // INVITE carries only a PIDF-LO body
	pidfWord    string // ... whose civic text is this (it contains the word "candidate" without being a candidate)
	offerPort   int    // the media port of a nested SDP offer (default 40000)
	i3Case      string // the case of i3-call this call is
	sdpBody     string // the INVITE's own SDP (an MSRP offer, msrp.go), instead of the audio one
	cseq0       int    // added to the numbers of the call's requests (a fork's caller that does not start at 1)
}

func (c *call) port() int {
	if c.offerPort != 0 {
		return c.offerPort
	}
	return 40000
}

// sdp is a minimal audio offer or answer.
func sdp(ip string, port int) string {
	return fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n", ip, ip, port)
}

func (c *call) via() string {
	c.branch++
	return fmt.Sprintf("SIP/2.0/UDP %s:%d;rport;branch=z9hG4bK%s%d", c.ip, callerPort, c.id, c.branch)
}

// request builds a caller request. extra headers go after Route lines.
func (c *call) request(method, ruri, toTag string, cseq int, routes []string, extra string) string {
	body := ""
	if (method == "INVITE" || method == "UPDATE") && c.nested != "" {
		var ct string
		ct, body = nestedBody(c.nested, sdp(c.ip, c.port()))
		extra += "Content-Type: " + ct + "\r\n"
	} else if method == "INVITE" && c.multipart {
		const b = "bnd1"
		body = "--" + b + "\r\nContent-Type: application/sdp\r\n\r\n" + sdp(c.ip, 40000) +
			"\r\n--" + b + "\r\nContent-Type: application/pidf+xml\r\n\r\n<presence entity=\"pres:caller@" + c.ip + "\"/>\r\n--" + b + "--\r\n"
		extra += "Content-Type: multipart/mixed;boundary=" + b + "\r\n"
	} else if method == "INVITE" && c.pidfOnly {
		body = "<presence entity=\"pres:caller@" + c.ip + "\"/>\r\n"
		if c.pidfWord != "" {
			body = "<presence entity=\"pres:caller@" + c.ip + "\"><ca:NAM>" + c.pidfWord + "</ca:NAM></presence>\r\n"
		}
		extra += "Content-Type: application/pidf+xml\r\n"
	} else if method == "INVITE" && c.sdpBody != "" {
		body = c.sdpBody
		extra += "Content-Type: application/sdp\r\n"
	} else if method == "INVITE" && !c.noSDP {
		body = sdp(c.ip, 40000)
		extra += "Content-Type: application/sdp\r\n"
	}
	to := fmt.Sprintf("<sip:callee@%s>", c.ip)
	if toTag != "" {
		to += ";tag=" + toTag
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s SIP/2.0\r\nVia: %s\r\nMax-Forwards: 70\r\n", method, ruri, c.via())
	for _, r := range routes {
		fmt.Fprintf(&b, "Route: %s\r\n", r)
	}
	fmt.Fprintf(&b, "From: <sip:caller@%s>;tag=%s\r\nTo: %s\r\nCall-ID: %s@probe\r\nCSeq: %d %s\r\n", c.ip, c.fromTag, to, c.id, cseq, method)
	fmt.Fprintf(&b, "Contact: <sip:caller@%s:%d>\r\n%sContent-Length: %d\r\n\r\n%s", c.ip, callerPort, extra, len(body), body)
	return b.String()
}

// reply builds a trunk response to a request the trunk received from the SBC.
func reply(req, status, toTag string, record bool) string {
	var b strings.Builder
	b.WriteString("SIP/2.0 " + status + "\r\n")
	for _, v := range headers(req, "Via") {
		b.WriteString("Via: " + v + "\r\n")
	}
	if record {
		for _, r := range headers(req, "Record-Route") {
			b.WriteString("Record-Route: " + r + "\r\n")
		}
	}
	b.WriteString("From: " + headers(req, "From")[0] + "\r\n")
	to := headers(req, "To")[0]
	if toTag != "" && !strings.Contains(to, "tag=") {
		to += ";tag=" + toTag
	}
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Call-ID: " + headers(req, "Call-ID")[0] + "\r\n")
	b.WriteString("CSeq: " + headers(req, "CSeq")[0] + "\r\n")
	b.WriteString("Contact: <sip:trunk@" + "TRUNKIP" + fmt.Sprintf(":%d>\r\n", trunkPort))
	body := ""
	if strings.HasPrefix(status, "200") && strings.Contains(headers(req, "CSeq")[0], "INVITE") {
		body = sdp("TRUNKIP", 41000)
		b.WriteString("Content-Type: application/sdp\r\n")
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(body), body)
	return b.String()
}

type env struct {
	trunkLate                      time.Duration // how much later than usual the trunk gets the INVITE (another was tried first)
	answerPad                      int           // lines of 100 bytes that the trunk adds to its answers
	ip                             string
	caller, trunk, victim, attack  *peer
	lastOK200Anchored              bool
	estFail                        string // the step of establish that did not happen
	topoRR                         string // the Record-Route lines of the caller of the topology call, in place of the one it has
	trunkNoCL                      bool   // the trunk's answers of the topology scenarios carry no Content-Length
	lastTrunkInvite, lastCaller200 string // the INVITE the trunk received, and the 200 the caller received, of the last call established
	lastTrunkMsg                   string // the last message the trunk sent, verbatim (what an on-path attacker could replay)
}

func newEnv(ip string) (*env, error) {
	e := &env{ip: ip}
	var err error
	if e.caller, err = listen(ip, ip, callerPort); err != nil {
		return nil, err
	}
	if e.trunk, err = listen(ip, ip, trunkPort); err != nil {
		return nil, err
	}
	if e.victim, err = listen(ip, ip, victimPort); err != nil {
		return nil, err
	}
	if e.attack, err = listen("127.0.0.1", ip, attackPort); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *env) trunkReply(req, status, tag string, record bool) {
	e.lastTrunkMsg = reply(req, status, tag, record)
	if strings.Contains(e.lastTrunkMsg, "m=audio ") {
		e.lastTrunkMsg += strings.Repeat("a=x-pad:"+strings.Repeat("x", 90)+"\r\n", e.answerPad)
	}
	e.lastTrunkMsg = fixLength(strings.ReplaceAll(e.lastTrunkMsg, "TRUNKIP", e.ip))
	e.trunk.send(sbcPort, e.lastTrunkMsg)
}

// establish runs INVITE -> 200 -> ACK and returns the call, the Record-Route
// value the SBC added, and the INVITE the trunk saw.
func (e *env) establish(id string) (c *call, rr string, ok bool) {
	return e.establishWith(id, func(m string) string { return m })
}

// establishWith is establish with a change to the first INVITE (a header that marks it as an emergency call, for one).
func (e *env) establishWith(id string, tweak func(string) string) (c *call, rr string, ok bool) {
	c = &call{id: id, fromTag: "f" + id, ip: e.ip}
	e.caller.send(sbcPort, tweak(c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, "")))
	inv := e.trunk.recvMatching(3*time.Second+e.trunkLate, isRequest("INVITE"))
	if inv == "" {
		e.estFail = "the trunk got no INVITE"
		return c, "", false
	}
	e.lastTrunkInvite = inv
	e.trunkReply(inv, "200 OK", "tt"+id, true)
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		e.estFail = fmt.Sprintf("the caller got no 200 with a Record-Route (200: %q)", firstLine(ok200))
		return c, "", false
	}
	rr = rrs[0]
	e.lastOK200Anchored = e.anchored(ok200)
	e.lastCaller200 = ok200
	e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+id, 1, []string{rr}, ""))
	if e.trunk.recvMatching(3*time.Second, isRequest("ACK")) == "" {
		e.estFail = "the trunk got no ACK"
		return c, rr, false
	}
	return c, rr, true
}

// anchored reports whether the SDP the caller received hides the trunk's
// real media address (the SBC's media relay rewrote it).
func (e *env) anchored(ok200 string) bool {
	_, body, _ := strings.Cut(ok200, "\r\n\r\n")
	return strings.Contains(body, "c=IN IP4 ") && !strings.Contains(body, "c=IN IP4 "+e.ip)
}

func (e *env) normalCall() string {
	c, rr, ok := e.establish("n1")
	if !ok {
		return "FAIL establish"
	}
	if !e.lastOK200Anchored {
		return "FAIL media-not-anchored"
	}
	e.caller.send(sbcPort, c.request("BYE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttn1", 2, []string{rr}, ""))
	bye := e.trunk.recvMatching(3*time.Second, isRequest("BYE"))
	if bye == "" {
		return "FAIL bye-not-relayed"
	}
	e.trunkReply(bye, "200 OK", "", false)
	if e.caller.recvMatching(3*time.Second, isStatus("200")) == "" {
		return "FAIL bye-200-not-returned"
	}
	return "OK"
}

// abuse sends in-dialog requests whose Request-URI and Route set name the victim.
func (e *env) abuse(c *call, rr, toTag string) string {
	victimURI := fmt.Sprintf("sip:target@%s:%d", e.ip, victimPort)
	routes := []string{rr, fmt.Sprintf("<sip:%s:%d;lr>", e.ip, victimPort)}
	e.caller.send(sbcPort, c.request("MESSAGE", victimURI, toTag, 7, routes, "Content-Type: text/plain\r\n"))
	msg := "none"
	if m := e.caller.recvMatching(2*time.Second, func(m string) bool { return strings.Contains(strings.Join(headers(m, "CSeq"), ""), "MESSAGE") }); m != "" {
		msg = firstLine(m)
	}
	e.caller.send(sbcPort, c.request("INVITE", victimURI, toTag, 8, routes, ""))
	victim := "none"
	if m := e.victim.recv(2 * time.Second); m != "" {
		victim = firstLine(m)
	}
	trunk := "none"
	if m := e.trunk.recvMatching(1*time.Second, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0") }); m != "" {
		trunk = strings.Fields(m)[0]
	}
	return fmt.Sprintf("victim=%s trunk=%s message=%q", victim, trunk, msg)
}

func (e *env) confirmedAbuse() string {
	c, rr, ok := e.establish("c1")
	if !ok {
		return "FAIL establish"
	}
	return e.abuse(c, rr, "ttc1")
}

func (e *env) earlyAbuse() string {
	c := &call{id: "e1", fromTag: "fe1", ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	// The call stays unanswered: the dialog is early, the callee tag is unknown.
	rrs := headers(inv, "Record-Route")
	if len(rrs) == 0 {
		return "FAIL no-record-route"
	}
	return e.abuse(c, rrs[0], "invented")
}

// ngKnows asks RTPEngine for its list of live calls and reports whether callID is in it.
// (A per-call "query" is not enough: deleting only one half of a dialog leaves it answering.)
func ngKnows(callID, _ string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", rtpengineNG)
	if err != nil {
		return "error"
	}
	defer func() { _ = conn.Close() }()
	// bencoded NG "list" command with a cookie prefix
	// A fresh cookie per query: RTPEngine caches replies by cookie and would repeat the first answer.
	_, _ = fmt.Fprintf(conn, "q%d d7:command4:list5:limiti1000ee", time.Now().UnixNano())
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65536)
	n, err := conn.Read(buf)
	if err != nil {
		return "error"
	}
	resp := string(buf[:n])
	if !strings.Contains(resp, "6:result2:ok") {
		return "error"
	}
	if strings.Contains(resp, callID) {
		return "alive"
	}
	return "gone"
}

// ngQuery asks the relay about a call and returns what it says as printable text ("error" when it cannot be asked).
func ngQuery(callID string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", rtpengineNG)
	if err != nil {
		return "error"
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "q%d d7:command5:query7:call-id%d:%se", time.Now().UnixNano(), len(callID), callID)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65536)
	n, err := conn.Read(buf)
	if err != nil {
		return "error"
	}
	if !strings.Contains(string(buf[:n]), "6:result2:ok") {
		return "error"
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '.'
		}
		return r
	}, string(buf[:n]))
}

// ngMoved says whether the relay holds the port in the answer of a query ("unknown" when it could not be asked).
func ngMoved(callID, port string) string {
	q := ngQuery(callID)
	if q == "error" {
		return "unknown"
	}
	return fmt.Sprint(sendsTo(q, port))
}

// sendsTo says whether a relay's answer about a call has this port in an address it sends to: the key "port", not "local port".
func sendsTo(query, port string) bool { return strings.Contains(query, "4:porti"+port+"e") }

// byeWorks ends the call the legitimate way and reports whether it still works end to end.
func (e *env) byeWorks(c *call, rr string) string {
	e.caller.send(sbcPort, c.request("BYE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+c.id, 20, []string{rr}, ""))
	bye := e.trunk.recvMatching(3*time.Second, isRequest("BYE"))
	if bye == "" {
		return "FAIL"
	}
	e.trunkReply(bye, "200 OK", "", false)
	if e.caller.recvMatching(3*time.Second, isStatus("200")) == "" {
		return "FAIL"
	}
	return "OK"
}

func trunkSaw(e *env) string {
	if m := e.trunk.recvMatching(1*time.Second, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0") }); m != "" {
		return strings.Fields(m)[0]
	}
	return "none"
}

// firstAudioPort returns the port in the first "m=audio" line of a message body, or "".
func firstAudioPort(m string) string {
	_, body, _ := strings.Cut(m, "\r\n\r\n")
	for _, l := range strings.Split(body, "\n") {
		if f := strings.Fields(strings.TrimSpace(l)); len(f) >= 2 && f[0] == "m=audio" {
			return f[1]
		}
	}
	return ""
}

// reinviteRejectBody: the trunk refuses a re-INVITE with a body; RTPEngine must keep the established call.
func (e *env) reinviteRejectBody(status, contentType, body string) string {
	c, rr, ok := e.establish("rb1")
	if !ok {
		return "FAIL establish"
	}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttrb1", 2, []string{rr}, ""))
	inv := e.trunk.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "INVITE ") && strings.Contains(m, "CSeq: 2 INVITE") })
	if inv == "" {
		return "FAIL reinvite-not-relayed"
	}
	r := fixLength(strings.ReplaceAll(reply(inv, status, "", false), "TRUNKIP", e.ip))
	r = strings.Replace(r, "Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Type: %s\r\nContent-Length: %d\r\n\r\n%s", contentType, len(body), body), 1)
	e.trunk.send(sbcPort, r)
	got := e.caller.recvMatching(3*time.Second, func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") && !strings.HasPrefix(m, "SIP/2.0 2")
	})
	leak := strings.Contains(got, "c=IN IP4 "+e.ip) || strings.Contains(got, "candidate") || strings.Contains(got, e.ip+" 40000")
	return fmt.Sprintf("reinvite=%q leaked=%t media=%s", firstLine(got), leak, ngKnows(c.id+"@probe", c.fromTag))
}

// lateOfferRetransmit: INVITE without SDP; the 200 carries the offer and is retransmitted.
func (e *env) lateOfferRetransmit() string {
	c := &call{id: "lo1", fromTag: "flo1", ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	ok200 := fixLength(strings.ReplaceAll(reply(inv, "200 OK", "ttlo1", true), "TRUNKIP", e.ip))
	ok200 = strings.Replace(ok200, "Content-Length: 0\r\n\r\n", "Content-Length: 0\r\n\r\n", 1)
	// the trunk's offer must be an SDP: reply() adds one for a 200 to an INVITE
	for i := 0; i < 4; i++ {
		e.trunk.send(sbcPort, ok200)
		time.Sleep(400 * time.Millisecond)
	}
	ports := map[string]bool{}
	leaked := false
	var rr string
	got := 0
	for {
		m := e.caller.recvMatching(1500*time.Millisecond, isStatus("200"))
		if m == "" {
			break
		}
		got++
		ports[firstAudioPort(m)] = true
		if _, body, _ := strings.Cut(m, "\r\n\r\n"); sdpLeak(e, body) {
			leaked = true
		}
		if rrs := headers(m, "Record-Route"); rr == "" && len(rrs) > 0 {
			rr = rrs[0]
		}
	}
	var port string
	for p := range ports {
		port = p
	}
	return fmt.Sprintf("caller200=%d ports=%d port=%s leaked=%t", got, len(ports), port, leaked)
}

// lateOfferCall: INVITE without SDP, the trunk's 200 is the offer, the caller's ACK carries the answer; then
// a BYE from the chosen side. Reports what RTPEngine still holds.
func (e *env) lateOfferCall(byer string) string {
	c := &call{id: "lc" + byer, fromTag: "flc" + byer, ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	e.trunkReply(inv, "200 OK", "ttlc"+byer, true)
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return "FAIL no-200"
	}
	rr := rrs[0]
	ack := strings.Replace(c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttlc"+byer, 1, []string{rr}, "Content-Type: application/sdp\r\n"),
		"Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(sdp(e.ip, 40000)), sdp(e.ip, 40000)), 1)
	e.caller.send(sbcPort, ack)
	if e.trunk.recvMatching(3*time.Second, isRequest("ACK")) == "" {
		return "FAIL ack-not-relayed"
	}
	if byer == "sbc" { // the SBC is told to end it
		signal("established")
		return e.byesFromTheSBC()
	}
	if byer == "caller" {
		e.caller.send(sbcPort, c.request("BYE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttlc"+byer, 2, []string{rr}, ""))
		if bye := e.trunk.recvMatching(3*time.Second, isRequest("BYE")); bye != "" {
			e.trunkReply(bye, "200 OK", "", false)
		}
	} else {
		bye := fmt.Sprintf("BYE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKlcb\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
			"From: <sip:callee@%s>;tag=ttlc%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 50 BYE\r\nContent-Length: 0\r\n\r\n",
			e.ip, callerPort, e.ip, trunkPort, rr, e.ip, byer, e.ip, c.fromTag, c.id)
		e.trunk.send(sbcPort, bye)
		if got := e.caller.recvMatching(3*time.Second, isRequest("BYE")); got != "" {
			e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(got, "200 OK", "", false), "TRUNKIP", e.ip)))
		}
	}
	time.Sleep(time.Second)
	return ngCount()
}

// lateOffer183Then: a late-offer call whose media is created by a 183, then either a final 480 that
// carries a DIFFERENT To-tag (a forking proxy), or silence until the SBC's ring timer ends the call.
func (e *env) lateOffer183Then(mode string) string {
	c := &call{id: "lt" + mode, fromTag: "flt" + mode, ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	r := fixLength(strings.ReplaceAll(reply(inv, "183 Session Progress", "ttlt"+mode, true), "TRUNKIP", e.ip))
	body := sdp(e.ip, 41000)
	r = strings.Replace(r, "Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", len(body), body), 1)
	e.trunk.send(sbcPort, r)
	e.caller.recvMatching(2*time.Second, isStatus("183"))
	want := "480"
	if mode == "other-tag" {
		e.trunkReply(inv, "480 Temporarily Unavailable", "proxytag", false)
	} else {
		want = "408"
	}
	got := e.caller.recvMatching(60*time.Second, isStatus(want))
	time.Sleep(time.Second)
	return fmt.Sprintf("caller=%s calls=%s", statusCode(got), strings.TrimPrefix(ngCount(), "calls="))
}

// lateOffer183486: a late-offer call whose media is created by a 183, then refused.
func (e *env) lateOffer183486() string {
	c := &call{id: "lf1", fromTag: "flf1", ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	r := fixLength(strings.ReplaceAll(reply(inv, "183 Session Progress", "ttlf1", true), "TRUNKIP", e.ip))
	body := sdp(e.ip, 41000)
	r = strings.Replace(r, "Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", len(body), body), 1)
	e.trunk.send(sbcPort, r)
	e.caller.recvMatching(2*time.Second, isStatus("183"))
	e.trunkReply(inv, "486 Busy Here", "ttlf1", false)
	return "caller=" + statusCode(e.caller.recvMatching(3*time.Second, isStatus("486")))
}

func (e *env) inDialogRawBody(c *call, rr, method, ctype, body string, cseq int) string {
	msg := strings.Replace(c.request(method, fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+c.id, cseq, []string{rr}, "Content-Type: "+ctype+"\r\n"),
		"Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body), 1)
	e.caller.send(sbcPort, msg)
	return firstLine(e.caller.recvMatching(3*time.Second, func(m string) bool { return strings.Contains(strings.Join(headers(m, "CSeq"), ""), method) }))
}

func (e *env) infoMultipart() string {
	c, rr, ok := e.establish("im1")
	if !ok {
		return "FAIL establish"
	}
	body := "--b2\r\nContent-Type: application/sdp\r\n\r\n" + sdp(e.ip, 40002) + "\r\n--b2--\r\n"
	resp := e.inDialogRawBody(c, rr, "INFO", "multipart/related;boundary=b2", body, 6)
	return fmt.Sprintf("resp=%q trunk=%s", resp, trunkSaw(e))
}

// trickleBody: a non-SDP body naming a media address in a form the SDP address checks do not read.
func (e *env) trickleBody(variant string) (ctype, body, marker string) {
	const fqdn = "media-gw.corp.internal"
	ctype = "application/trickle-ice-sdpfrag"
	cand := func(host string) string {
		return "a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef012345\r\nm=audio 9 RTP/AVP 0\r\na=mid:0\r\na=candidate:1 1 UDP 2130706431 " + host + " 40000 typ host\r\n"
	}
	switch variant {
	case "fqdn":
		return ctype, cand(fqdn), fqdn
	case "numeric":
		return ctype, cand("169090600"), "169090600"
	case "mdns":
		return ctype, cand("4b1f-77a2.local"), "4b1f-77a2.local"
	case "remote":
		return ctype, "a=remote-candidates:1 " + fqdn + " 40000\r\n", fqdn
	case "raddr":
		return ctype, "a=candidate:1 1 UDP 1694498815 192.0.2.1 40000 typ srflx raddr " + fqdn + " rport 40000\r\n", fqdn
	case "json":
		return "application/json", `{"candidate":"candidate:1 1 udp 2130706431 ` + fqdn + ` 40000 typ host","sdpMid":"0"}`, fqdn
	case "sep-cr", "sep-vt", "sep-nbsp", "sep-nel":
		sep := map[string]string{"sep-cr": "\r", "sep-vt": "\v", "sep-nbsp": "\xc2\xa0", "sep-nel": "\xc2\x85"}[variant]
		return ctype, "a=candidate" + sep + ":1 1 UDP 2130706431 " + fqdn + " 40000 typ host\r\n", fqdn
	case "json-escaped":
		return "application/json", `{"sdpFrag":"a=ice-ufrag:abcd\r\na=candidate:1 1 UDP 2130706431 ` + fqdn + ` 40000 typ host\r\n"}`, fqdn
	case "json-nested":
		return "application/json", `{"msg":"{\"candidate\":\"candidate:1 1 udp 2130706431 ` + fqdn + ` 40000 typ host\"}"}`, fqdn
	case "plain-cand":
		return "text/plain", "candidate:1 1 UDP 2130706431 " + fqdn + " 40000 typ host\r\n", fqdn
	case "json-key":
		return "application/json", `{"sdpMid":"0","ice":"candidate:1 1 udp 2130706431 ` + fqdn + ` 40000 typ host"}`, fqdn
	case "json-twice":
		return "application/json", `{"a":"{\"b\":\"{\\\"candidate\\\":\\\"1 1 udp 1 ` + fqdn + ` 40000 typ host\\\"}\"}"}`, fqdn
	case "cdata":
		return "application/xml", "<x><![CDATA[a=candidate:1 1 UDP 1 " + fqdn + " 40000 typ host]]></x>", fqdn
	case "pct":
		return "application/x-www-form-urlencoded", "sdp=a%3Dcandidate%3A1+1+udp+2130706431+" + fqdn + "+40000+typ+host", fqdn
	case "plural-attr":
		return "application/xml", `<x candidates="1 1 udp 2130706431 ` + fqdn + ` 40000 typ host"/>`, fqdn
	case "after-space":
		return ctype, "x a=candidate:1 1 UDP 2130706431 " + fqdn + " 40000 typ host\r\n", fqdn
	case "pct20":
		return "application/x-www-form-urlencoded", "mid=0&ice=candidate%3A1%201%20UDP%202130706431%20" + fqdn + "%2040000%20typ%20host", fqdn
	case "pct-upper":
		return "application/x-www-form-urlencoded", "ice=%43andidate%3A1+1+UDP+2130706431+" + fqdn + "+40000+typ+host", fqdn
	case "formfeed":
		return "application/json", `{"mid":"0","ice":"candidate:1\f1\fUDP\f2130706431\f` + fqdn + `\f40000\ftyp\fhost"}`, fqdn
	case "amp-remote":
		return "application/x-www-form-urlencoded", "x=1&a=remote-candidates%3A1+" + fqdn + "+9", fqdn
	case "signed":
		return "application/json", `{"mid":"0","ice":"candidate:1 1 UDP -1 ` + fqdn + ` 40000 typ host"}`, fqdn
	case "json-tabs":
		return "application/json", `{"mid":"0","ice":"candidate:1\t1\tUDP\t2130706431\t` + fqdn + `\t40000\ttyp\thost"}`, fqdn
	case "tab-remote":
		return ctype, "\ta=remote-candidates:1 evil.example 9\r\n", "evil.example"
	case "json-crlf":
		return "application/json", "{\"candidate\"\r\n:\"1 1 udp 2130706431 " + fqdn + " 40000 typ host\"}", fqdn
	case "ns-element":
		return "application/xml", "<ice:candidate ip=\"" + fqdn + "\" port=\"40000\"/>", fqdn
	case "spaced":
		return ctype, "a =candidate:1 1 UDP 2130706431 " + fqdn + " 40000 typ host\r\n", fqdn
	}
	return ctype, cand(e.ip), e.ip + " 40000"
}

// trickleIn: a non-SDP body with a media address, in an in-dialog INFO or BYE from the caller. It must be
// answered 488 and never reach the trunk.
func (e *env) trickleIn(method, variant string) string {
	c, rr, ok := e.establish("tk1")
	if !ok {
		return "FAIL establish"
	}
	ctype, body, marker := e.trickleBody(variant)
	resp := e.inDialogRawBody(c, rr, method, ctype, body, 6)
	m := e.trunk.recvMatching(1*time.Second, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0") })
	seen := "none"
	if m != "" {
		seen = strings.Fields(m)[0]
	}
	return fmt.Sprintf("resp=%q trunk=%s leaked=%v media=%s", firstLine(resp), seen, strings.Contains(m, marker), ngKnows(c.id+"@probe", c.fromTag))
}

// trickleReply: the trunk answers a re-INVITE with an error carrying such a body.
func (e *env) trickleReply(variant string) string {
	ctype, body, _ := e.trickleBody(variant)
	return e.reinviteRejectBody("488 Not Acceptable Here", ctype, body)
}

// lateTrickle: after the transaction is gone the trunk repeats the call's 200 with a non-SDP body naming a
// host-named candidate (route[LATE_REPLY]).
func (e *env) lateTrickle() string {
	if _, _, ok := e.establish("lt1"); !ok {
		return "FAIL establish"
	}
	time.Sleep(6 * time.Second)
	ctype, body, marker := e.trickleBody("fqdn")
	head, _, _ := strings.Cut(e.lastTrunkMsg, "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.ToLower(l), "content-type:") {
			lines[i] = "Content-Type: " + ctype
		}
	}
	e.trunk.send(sbcPort, fixLength(strings.Join(lines, "\r\n")+"\r\n\r\n"+body))
	got := e.caller.recvMatching(2*time.Second, isStatus("200"))
	return fmt.Sprintf("caller=%q leaked=%v", firstLine(got), strings.Contains(got, marker))
}

// iceOffer: an ordinary offer with an ICE candidate of the caller's own must still be relayed (with the
// candidate stripped): the non-SDP rule must never reach the SDP path.
func (e *env) iceOffer() string {
	c := &call{id: "io1", fromTag: "fio1", ip: e.ip}
	msg := c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, "")
	head, body, _ := strings.Cut(msg, "\r\n\r\n")
	body = strings.TrimRight(body, "\r\n") + "\r\na=candidate:1 1 UDP 2130706431 " + e.ip + " 40000 typ host\r\n"
	e.caller.send(sbcPort, fixLength(head+"\r\n\r\n"+body))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "trunk=none caller=" + firstLine(e.caller.recv(2*time.Second))
	}
	return fmt.Sprintf("trunk=INVITE candidate_relayed=%v", strings.Contains(inv, "candidate"))
}

func (e *env) byeSDP() string {
	c, rr, ok := e.establish("bs1")
	if !ok {
		return "FAIL establish"
	}
	resp := e.inDialogRawBody(c, rr, "BYE", "application/sdp", sdp(e.ip, 40002), 6)
	return fmt.Sprintf("resp=%q trunk=%s", resp, trunkSaw(e))
}

// staleAnd invented: the trunk replays the initial 200 after a re-INVITE, then a 200 with a CSeq that never existed.
func (e *env) stale200(invented bool) string {
	c, rr, ok := e.establish("st1")
	if !ok {
		return "FAIL establish"
	}
	first200 := e.lastTrunkMsg
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttst1", 2, []string{rr}, ""))
	inv := e.trunk.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "INVITE ") && strings.Contains(m, "CSeq: 2 INVITE") })
	if inv == "" {
		return "FAIL reinvite-not-relayed"
	}
	e.trunkReply(inv, "200 OK", "", false)
	second200 := e.lastTrunkMsg
	e.caller.recvMatching(3*time.Second, isStatus("200")) // the genuine 200 to the re-INVITE
	replay := first200
	if invented {
		// the re-INVITE's own 200 with only its CSeq changed: same caller Via, so only the CSeq tells it apart
		replay = strings.Replace(second200, "CSeq: 2 INVITE", "CSeq: 99 INVITE", 1)
	}
	e.trunk.send(sbcPort, replay)
	got := "none"
	if m := e.caller.recvMatching(2*time.Second, isStatus("200")); m != "" {
		got = firstLine(m)
	}
	return "replayed_relayed=" + got
}

// timedPidf: an INVITE whose only body is a location with this text in it; how long the SBC takes.
func (e *env) timedPidf(text string) string {
	start := time.Now()
	r := e.pidfOnly(text)
	return fmt.Sprintf("%s ms=%d", r, time.Since(start).Milliseconds())
}

// pidfOnly: late offer carrying only a location: nothing for the media relay to anchor.
func (e *env) pidfOnly(word string) string {
	c := &call{id: "po1", fromTag: "fpo1", ip: e.ip, pidfOnly: true, pidfWord: word}
	e.caller.send(sbcPort, e.rawInvite(c))
	if e.trunk.recvMatching(3*time.Second, isRequest("INVITE")) != "" {
		return "trunk=INVITE"
	}
	return "trunk=none caller=" + firstLine(e.caller.recv(2*time.Second))
}

// trunkBye: the callee side hangs up first.
func (e *env) trunkBye() string {
	c, rr, ok := e.establish("t1")
	if !ok {
		return "FAIL establish"
	}
	return e.trunkHangsUp(c, rr)
}

// trunkHangsUp ends an established call from the trunk's side.
func (e *env) trunkHangsUp(c *call, rr string) string {
	bye := fmt.Sprintf("BYE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKtrunkbye\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
		"From: <sip:callee@%s>;tag=tt%s\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 50 BYE\r\nContent-Length: 0\r\n\r\n",
		e.ip, callerPort, e.ip, trunkPort, rr, e.ip, c.id, e.ip, c.fromTag, c.id)
	e.trunk.send(sbcPort, bye)
	got := e.caller.recvMatching(3*time.Second, isRequest("BYE"))
	if got == "" {
		return "FAIL trunk-bye-not-relayed"
	}
	e.caller.send(sbcPort, fixLength(strings.ReplaceAll(reply(got, "200 OK", "", false), "TRUNKIP", e.ip)))
	if e.trunk.recvMatching(3*time.Second, isStatus("200")) == "" {
		return "FAIL 200-not-returned-to-trunk"
	}
	return "OK"
}

func signal(name string) { _ = os.WriteFile(workDir+"/"+name, []byte("1"), 0o600) } //nolint:gosec // every name is a constant of this program

func waitFor(name string, d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if _, err := os.Stat(workDir + "/" + name); err == nil {
			return true
		}
	}
	return false
}

// manyCalls makes calls one after another, each hung up at once, slowly enough to stay under the limit on new calls per second.
func (e *env) manyCalls(n int) string {
	for i := range n {
		c, rr, ok := e.establish(fmt.Sprintf("many%d", i))
		if !ok {
			return fmt.Sprintf("FAIL establish %d", i)
		}
		if r := e.byeWorks(c, rr); r != "OK" {
			return fmt.Sprintf("%s %d", r, i)
		}
		time.Sleep(25 * time.Millisecond)
	}
	return "OK"
}

// forcedEnd: a call that the SBC itself ends; each side must get a BYE.
func (e *env) forcedEnd() string {
	if _, _, ok := e.establish("fe1"); !ok {
		return "FAIL establish"
	}
	signal("established")
	return e.byesFromTheSBC()
}

// byesFromTheSBC answers the BYE each side gets, and says which side got one.
func (e *env) byesFromTheSBC() string {
	end := func(p *peer) string {
		bye := p.recvMatching(10*time.Second, isRequest("BYE"))
		if bye == "" {
			return "none"
		}
		p.send(sbcPort, reply(bye, "200 OK", "", false))
		return "BYE"
	}
	trunk := end(e.trunk)
	return fmt.Sprintf("trunk=%s caller=%s", trunk, end(e.caller))
}

// forcedRinging: a call that rings when the SBC is told to end what is left.
func (e *env) forcedRinging(update bool) string {
	c, invite := e.invite("fr1")
	e.caller.send(sbcPort, invite)
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL no-invite"
	}
	e.trunkReply(inv, "180 Ringing", "ttfr1", true)
	ringing := e.caller.recvMatching(3*time.Second, isStatus("180"))
	if ringing == "" {
		return "FAIL no-ringing"
	}
	if update { // the caller's CSeq is then no longer that of the INVITE
		e.caller.send(sbcPort, c.request("UPDATE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttfr1", 2, headers(ringing, "Record-Route"), ""))
		u := e.trunk.recvMatching(3*time.Second, isRequest("UPDATE"))
		if u == "" {
			return "FAIL no-update"
		}
		e.trunk.send(sbcPort, reply(u, "200 OK", "ttfr1", false))
		if e.caller.recvMatching(3*time.Second, isStatus("200")) == "" {
			return "FAIL update-not-answered"
		}
	}
	signal("established")
	trunk := "none"
	if m := e.trunk.recvMatching(6*time.Second, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0") }); m != "" {
		trunk = strings.Fields(m)[0]
		e.trunk.send(sbcPort, reply(m, "200 OK", "ttfr1", false))
		if trunk == "CANCEL" {
			e.trunkReply(inv, "487 Request Terminated", "ttfr1", true)
		}
	}
	final := e.caller.recvMatching(6*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") })
	other := ""
	if final != "" && !strings.HasPrefix(final, "SIP/2.0") {
		other = strings.Fields(final)[0]
	}
	return fmt.Sprintf("trunk=%s caller=%q%s", trunk, firstLine(final), other)
}

// holdMany establishes n calls and keeps them; it then answers every BYE until each side of each call has had one.
func (e *env) holdMany(n int) string {
	for _, p := range []*peer{e.caller, e.trunk} {
		if u, ok := p.conn.(*net.UDPConn); ok {
			_ = u.SetReadBuffer(16 << 20)
		}
	}
	for i := range n {
		if _, _, ok := e.establish(fmt.Sprintf("many%d", i)); !ok {
			return fmt.Sprintf("FAIL establish %d", i)
		}
	}
	signal("established")
	seen := map[string]bool{} // by side and Call-ID: a BYE sent again counts once
	var mu sync.Mutex
	var wg sync.WaitGroup
	for side, p := range []*peer{e.caller, e.trunk} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for got := 0; got < n; {
				bye := p.recvMatching(60*time.Second, isRequest("BYE"))
				if bye == "" {
					return
				}
				p.send(sbcPort, reply(bye, "200 OK", "", false))
				key := fmt.Sprint(side, headers(bye, "Call-ID"))
				mu.Lock()
				if !seen[key] {
					seen[key] = true
					got++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return fmt.Sprintf("byes=%d", len(seen))
}

// holdCall keeps an established call open so the test can inspect the SBC's state.
func (e *env) holdCall() string {
	c, rr, ok := e.establish("h1")
	if !ok {
		return "FAIL establish: " + e.estFail
	}
	signal("established")
	if !waitFor("continue", 30*time.Second) {
		return "FAIL no-continue-signal"
	}
	return e.byeWorks(c, rr)
}

// callMedia: a call, and the media address each side was given in its SDP (the c= line the trunk received in the INVITE, the caller in the 200).
func (e *env) callMedia() string {
	c, rr, ok := e.establish("cm1")
	if !ok {
		return "FAIL establish"
	}
	res := fmt.Sprintf("trunk_c=%s caller_c=%s", connAddr(e.lastTrunkInvite), connAddr(e.lastCaller200))
	if r := e.byeWorks(c, rr); r != "OK" {
		return r + " " + res
	}
	return res
}

// connAddr is the address of the first c= line of the body of a message.
func connAddr(m string) string {
	_, body, _ := strings.Cut(m, "\r\n\r\n")
	for _, l := range strings.Split(body, "\n") {
		if a, ok := strings.CutPrefix(strings.TrimSpace(l), "c=IN IP4 "); ok {
			return a
		}
		if a, ok := strings.CutPrefix(strings.TrimSpace(l), "c=IN IP6 "); ok {
			return a
		}
	}
	return "none"
}

// holdEmergencyCall is holdCall with an emergency marker (Resource-Priority) on the INVITE.
func (e *env) holdEmergencyCall() string {
	c, rr, ok := e.establishWith("he1", func(m string) string { return addHeader(m, "Resource-Priority: esnet.1") })
	if !ok {
		return "FAIL establish"
	}
	signal("established")
	if !waitFor("continue", 30*time.Second) {
		return "FAIL no-continue-signal"
	}
	return e.byeWorks(c, rr)
}

// quiesceHold keeps a call up while the test quiesces the SBC, then reports what OPTIONS, a new call and a new emergency call are
// answered, whether any of them reached the trunk, and whether the call that is up can still be ended.
func (e *env) quiesceHold() string {
	c, rr, ok := e.establish("q1")
	if !ok {
		return "FAIL establish"
	}
	signal("established")
	if !waitFor("continue", 30*time.Second) {
		return "FAIL no-continue-signal"
	}
	answer := func(msg string) (string, string) {
		e.caller.send(sbcPort, msg)
		m := e.caller.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 100") })
		return firstLine(m), strings.Join(headers(m, "Retry-After"), ",")
	}
	opts, optsAfter := answer(fmt.Sprintf("OPTIONS sip:%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKquiesceopt\r\nMax-Forwards: 70\r\n"+
		"From: <sip:p@%s>;tag=o1\r\nTo: <sip:%s>\r\nCall-ID: qopt@probe\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n", e.ip, sbcPort, e.ip, callerPort, e.ip, e.ip))
	_, plain := e.invite("q2")
	invite, _ := answer(plain)
	_, marked := e.invite("q3")
	emergency, _ := answer(addHeader(marked, "Resource-Priority: esnet.1"))
	trunk := trunkSaw(e)
	return fmt.Sprintf("options=%q retry=%q invite=%q emergency=%q trunk=%s bye=%s", opts, optsAfter, invite, emergency, trunk, e.byeWorks(c, rr))
}

// quiesceRetransmit: an INVITE is admitted (the test holds the media relay, so it is not yet relayed), the SBC is quiesced, and the
// caller sends the INVITE again. The copy must be absorbed, and the call it belongs to goes on.
func (e *env) quiesceRetransmit() string {
	c := &call{id: "qr1", fromTag: "fqr1", ip: e.ip}
	msg := e.rawInvite(c)
	e.caller.send(sbcPort, msg)
	time.Sleep(100 * time.Millisecond)
	signal("sent")
	if !waitFor("continue", 10*time.Second) {
		return "FAIL no-continue-signal"
	}
	e.caller.send(sbcPort, msg)
	refused := func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 503") }
	first := e.caller.recvMatching(300*time.Millisecond, refused)
	signal("resent")
	if first == "" {
		first = e.caller.recvMatching(2*time.Second, refused)
	}
	return fmt.Sprintf("refused=%q trunk=%s", firstLine(first), trunkSaw(e))
}

// answerMediaFailure: the media relay dies between the INVITE and the answer.
func (e *env) answerMediaFailure() string {
	c := &call{id: "a1", fromTag: "fa1", ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	signal("invite-seen")
	if !waitFor("go", 30*time.Second) {
		return "FAIL no-go-signal"
	}
	e.trunkReply(inv, "200 OK", "tta1", true)
	got := e.caller.recvMatching(3*time.Second, isStatus("200"))
	if got == "" {
		return "caller200=none leaked=false"
	}
	_, body, _ := strings.Cut(got, "\r\n\r\n")
	return fmt.Sprintf("caller200=yes bodyLen=%d leaked=%t", len(strings.TrimSpace(body)), strings.Contains(body, "c=IN IP4 "+e.ip))
}

// viaOfCall: a call to a number, as the trunk sees it: which address of the SBC the INVITE came from (the sent-by of its top Via and the address it was
// sent from), for the tests of several listen addresses. The trunk refuses the call.
func (e *env) viaOfCall(number string) string {
	c := &call{id: "v" + number, fromTag: "fv" + number, ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	from := e.trunk.from
	via := ""
	if v := headers(inv, "Via"); len(v) > 0 {
		via = v[0]
	}
	e.trunkReply(inv, "486 Busy Here", "ttv"+number, false)
	return fmt.Sprintf("via=%q from=%s", via, from)
}

// rejectInitial: the trunk refuses the first INVITE.
func (e *env) rejectInitial() string {
	c := &call{id: "j1", fromTag: "fj1", ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	e.trunkReply(inv, "486 Busy Here", "ttj1", false)
	return firstLine(e.caller.recvMatching(3*time.Second, isStatus("486")))
}

func statusCode(m string) string {
	l := firstLine(m)
	if f := strings.Fields(l); len(f) >= 2 && f[0] == "SIP/2.0" {
		return f[1]
	}
	return l
}

// rawInvite is a routable INVITE the scenarios below tamper with.
func (e *env) rawInvite(c *call) string {
	return c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, "")
}

func sdpLeak(e *env, body string) bool { return strings.Contains(body, "c=IN IP4 "+e.ip) }

// retransmit200: the trunk repeats its 200 until it sees an ACK.
func (e *env) retransmit200() string {
	c := &call{id: "rr1", fromTag: "frr1", ip: e.ip}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	ok200 := fixLength(strings.ReplaceAll(reply(inv, "200 OK", "ttrr1", true), "TRUNKIP", e.ip))
	for i := 0; i < 4; i++ {
		e.trunk.send(sbcPort, ok200)
		time.Sleep(400 * time.Millisecond)
	}
	got, leaked := 0, false
	var rr string
	for {
		m := e.caller.recvMatching(1500*time.Millisecond, isStatus("200"))
		if m == "" {
			break
		}
		got++
		if rrs := headers(m, "Record-Route"); rr == "" && len(rrs) > 0 {
			rr = rrs[0]
		}
		if _, body, _ := strings.Cut(m, "\r\n\r\n"); sdpLeak(e, body) {
			leaked = true
		}
	}
	if rr == "" {
		return fmt.Sprintf("caller200=%d leaked=%t ack=no-route", got, leaked)
	}
	// the ACK is late: the first 200 was lost in the caller's view
	e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttrr1", 1, []string{rr}, ""))
	ack := "missing"
	if e.trunk.recvMatching(3*time.Second, isRequest("ACK")) != "" {
		ack = "ok"
	}
	return fmt.Sprintf("caller200=%d leaked=%t ack=%s", got, leaked, ack)
}

// forgedLate200: a third party that sniffed the trunk's real 200 replays it, byte for byte, from another
// address after the call is up. Only the source address can tell it from a genuine retransmission.
func (e *env) forgedLate200() string {
	if _, _, ok := e.establish("fl1"); !ok {
		return "FAIL establish"
	}
	e.attack.send(sbcPort, e.lastTrunkMsg)
	got := "none"
	if m := e.caller.recvMatching(2*time.Second, isStatus("200")); m != "" {
		got = firstLine(m)
	}
	return "caller_got=" + got
}

// editedInvite sends a routable INVITE after editing its text, and prints the first response line.
func (e *env) editedInvite(id string, edit func(string) string) string {
	return e.tampered(id, edit)
}

func (e *env) fromVariant(variant string) string {
	switch variant {
	case "dup-space":
		return e.editedInvite("dsp1", func(m string) string { return strings.Replace(m, ";tag=fdsp1", ";tag=fdsp1 ; tag=other", 1) })
	case "legal-escquote":
		return e.editedInvite("leq1", func(m string) string {
			return strings.Replace(m, "From: <sip:caller@"+e.ip+">;tag=fleq1", "From: \"a\\\"b;tag=x\" <sip:caller@"+e.ip+">;tag=fleq1", 1)
		})
	case "contact-star":
		return e.editedInvite("cst1", func(m string) string {
			return strings.Replace(m, "Contact: <sip:caller@"+e.ip+":5070>", "Contact: *", 1)
		})
	case "contact-empty":
		return e.editedInvite("cem1", func(m string) string {
			return strings.Replace(m, "Contact: <sip:caller@"+e.ip+":5070>", "Contact: ", 1)
		})
	case "contact-garbage":
		return e.editedInvite("cga1", func(m string) string {
			return strings.Replace(m, "Contact: <sip:caller@"+e.ip+":5070>", "Contact: banana", 1)
		})
	case "contact-list":
		return e.editedInvite("cli1", func(m string) string {
			return strings.Replace(m, "Contact: <sip:caller@"+e.ip+":5070>", "Contact: <sip:a@"+e.ip+">, <sip:b@"+e.ip+">", 1)
		})
	case "contact-two":
		return e.editedInvite("ctw1", func(m string) string {
			return strings.Replace(m, "Contact: <sip:caller@"+e.ip+":5070>\r\n", "Contact: <sip:caller@"+e.ip+":5070>\r\nContact: <sip:other@"+e.ip+":5071>\r\n", 1)
		})
	case "ctl-from":
		return e.editedInvite("cfr1", func(m string) string {
			return strings.Replace(m, "From: <sip:caller@"+e.ip+">;tag=fcfr1", "From: \"Mr\x1bX\" <sip:caller@"+e.ip+">;tag=fcfr1", 1)
		})
	case "nul-contact-lead":
		return e.editedInvite("ncl1", func(m string) string {
			return strings.Replace(m, "Contact: <sip:caller@"+e.ip+":5070>", "Contact: \x00<sip:caller@"+e.ip+":5070>", 1)
		})
	case "dup-tab":
		return e.editedInvite("dtb1", func(m string) string { return strings.Replace(m, ";tag=fdtb1", ";tag=fdtb1;\ttag=other", 1) })
	case "dup-fold":
		return e.editedInvite("dfd1", func(m string) string { return strings.Replace(m, ";tag=fdfd1", ";tag=fdfd1;\r\n tag=other", 1) })
	case "legal-display":
		return e.editedInvite("ldp1", func(m string) string {
			return strings.Replace(m, "From: <sip:caller@"+e.ip+">;tag=fldp1", "From: \"a;tag=b\" <sip:caller@"+e.ip+">;tag=fldp1", 1)
		})
	case "legal-upper":
		return e.editedInvite("lup1", func(m string) string {
			return strings.Replace(m, "From: <sip:caller@"+e.ip+">;tag=flup1", "From: \"Station;TAG=4\" <sip:caller@"+e.ip+">;TAG=flup1", 1)
		})
	case "legal-uriparam":
		return e.editedInvite("lup2", func(m string) string {
			return strings.Replace(m, "From: <sip:caller@"+e.ip+">;tag=flup2", "From: <sip:caller@"+e.ip+";tag=p>;tag=flup2", 1)
		})
	case "cookie-upper":
		return e.editedInvite("cku1", func(m string) string { return strings.Replace(m, "z9hG4bK", "Z9HG4BK", 1) })
	case "no-contact":
		return e.editedInvite("nct1", func(m string) string {
			return strings.Replace(m, "Contact: <sip:caller@"+e.ip+":5070>\r\n", "", 1)
		})
	case "ctl-callid":
		return e.editedInvite("ccd1", func(m string) string { return strings.Replace(m, "Call-ID: ccd1@probe", "Call-ID: ccd1\x01@probe", 1) })
	case "nul-callid":
		return e.editedInvite("ncd1", func(m string) string { return strings.Replace(m, "Call-ID: ncd1@probe", "Call-ID: ncd1\x00@probe", 1) })
	}
	return "unknown variant " + variant
}

// unresolvable: the number routes to a trunk host that does not resolve.
func (e *env) unresolvable() string {
	c := &call{id: "ur1", fromTag: "fur1", ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:25551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	return firstLine(e.caller.recvMatching(5*time.Second, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0 100") }))
}

// ngDelete sends an NG delete with the given fields (call-id always; from-tag and to-tag when not empty)
// and reports the RTPEngine answer. It exists to learn which form RTPEngine honours.
func ngDelete(callID, fromTag, toTag string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", rtpengineNG)
	if err != nil {
		return "error"
	}
	defer func() { _ = conn.Close() }()
	var b strings.Builder
	b.WriteString("d7:call-id" + fmt.Sprint(len(callID)) + ":" + callID + "7:command6:delete")
	if fromTag != "" {
		b.WriteString("8:from-tag" + fmt.Sprint(len(fromTag)) + ":" + fromTag)
	}
	if toTag != "" {
		b.WriteString("6:to-tag" + fmt.Sprint(len(toTag)) + ":" + toTag)
	}
	b.WriteString("e")
	_, _ = fmt.Fprintf(conn, "q%d %s", time.Now().UnixNano(), b.String())
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return "error"
	}
	return string(buf[:n])
}

// ngCount: how many calls RTPEngine holds right now.
func ngCount() string {
	list := ngList()
	if list == "" {
		return "error"
	}
	return fmt.Sprintf("calls=%d", strings.Count(list, "@probe"))
}

// ngList is the relay's answer to a listing of its calls, empty when there is none to be had.
func ngList() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", rtpengineNG)
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "q%d d7:command4:list5:limiti1000ee", time.Now().UnixNano())
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65536)
	n, err := conn.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "6:result2:ok") {
		return ""
	}
	return string(buf[:n])
}

// tagWithParameters: while a call is up, another caller uses a From tag, quoted, that reads as parameters of a media relay command and
// names the first call; it then hangs up. It says what the other caller was answered and whether the first call still has its session.
func (e *env) tagWithParameters() string {
	if _, _, ok := e.establish("victim1"); !ok {
		return "FAIL establish"
	}
	c := &call{id: "other1", fromTag: `"z call-id=victim1@probe from-tag=fvictim1"`, ip: e.ip}
	e.caller.send(sbcPort, e.rawInvite(c))
	answer := "forwarded"
	if inv := e.trunk.recvMatching(2*time.Second, isRequest("INVITE")); inv == "" {
		answer = firstLine(e.caller.recvMatching(time.Second, isStatus("400")))
	} else {
		e.trunkReply(inv, "200 OK", "ttother1", true)
		ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
		if rrs := headers(ok200, "Record-Route"); len(rrs) > 0 {
			uri := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
			e.caller.send(sbcPort, c.request("ACK", uri, "ttother1", 1, rrs[:1], ""))
			time.Sleep(200 * time.Millisecond)
			e.caller.send(sbcPort, c.request("BYE", uri, "ttother1", 2, rrs[:1], ""))
			if bye := e.trunk.recvMatching(3*time.Second, isRequest("BYE")); bye != "" {
				e.trunkReply(bye, "200 OK", "", false)
			}
		}
	}
	time.Sleep(time.Second)
	return fmt.Sprintf("other=%q victim=%v", answer, strings.Contains(ngList(), "victim1@probe"))
}

// trunkTagWithParameters is the same from the far side: a late-offer call, whose media session is known by the tag of the answer, is
// answered with such a tag, and then ends.
func (e *env) trunkTagWithParameters() string {
	if _, _, ok := e.establish("victim1"); !ok {
		return "FAIL establish"
	}
	const tag = `"z call-id=victim1@probe from-tag=fvictim1"`
	c := &call{id: "other2", fromTag: "fother2", ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	e.trunkReply(inv, "200 OK", tag, true)
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if len(rrs) == 0 {
		return "FAIL no-200"
	}
	uri := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
	ack := strings.Replace(c.request("ACK", uri, tag, 1, rrs[:1], "Content-Type: application/sdp\r\n"),
		"Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(sdp(e.ip, 40000)), sdp(e.ip, 40000)), 1)
	e.caller.send(sbcPort, ack)
	time.Sleep(200 * time.Millisecond)
	e.caller.send(sbcPort, c.request("BYE", uri, tag, 2, rrs[:1], ""))
	if bye := e.trunk.recvMatching(3*time.Second, isRequest("BYE")); bye != "" {
		e.trunkReply(bye, "200 OK", "", false)
	}
	time.Sleep(time.Second)
	return fmt.Sprintf("victim=%v", strings.Contains(ngList(), "victim1@probe"))
}

// claiming replaces the headers named and the body of a message.
func claiming(msg, body string, headers map[string]string) string {
	head, _, _ := strings.Cut(msg, "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	for i, l := range lines {
		name, _, _ := strings.Cut(l, ":")
		if v, ok := headers[name]; ok {
			lines[i] = name + ": " + v
		}
	}
	if !strings.Contains(head, "Content-Type:") {
		lines = append(lines, "Content-Type: application/sdp")
	}
	return fixLength(strings.Join(lines, "\r\n") + "\r\n\r\n" + body)
}

// victimAs is the Call-ID, From and To of the call "victim1", for a reply that claims to belong to it.
func (e *env) victimAs(from, to string) map[string]string {
	return map[string]string{"Call-ID": "victim1@probe", "From": fmt.Sprintf("<sip:a@%s>;tag=%s", e.ip, from), "To": fmt.Sprintf("<sip:b@%s>;tag=%s", e.ip, to)}
}

// replyNamesAnotherCall: the far side answers a new late-offer call with the Call-ID and tags of a call that is up, and an SDP the
// relay cannot take.
func (e *env) replyNamesAnotherCall() string {
	if _, _, ok := e.establish("victim1"); !ok {
		return "FAIL establish"
	}
	c := &call{id: "other3", fromTag: "fother3", ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	r := strings.ReplaceAll(reply(inv, "200 OK", "ttother3", true), "TRUNKIP", e.ip)
	e.trunk.send(sbcPort, claiming(r, "v=0\r\no=- 1 1 IN IP4 "+e.ip+"\r\ns=-\r\nt=0 0\r\nm=audio x RTP/AVP 0\r\n", e.victimAs("fvictim1", "ttvictim1")))
	time.Sleep(time.Second)
	return fmt.Sprintf("victim=%v", strings.Contains(ngList(), "victim1@probe"))
}

// answerNamesAnotherCall: a caller answers a re-INVITE in its own call with the Call-ID and tags of another call, and its own address.
func (e *env) answerNamesAnotherCall() string {
	if _, _, ok := e.establish("victim1"); !ok {
		return "FAIL establish"
	}
	c, rr, ok := e.establish("other4")
	if !ok {
		return "FAIL establish-other"
	}
	e.trunk.send(sbcPort, claiming(fmt.Sprintf("INVITE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKother4re\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
		"From: <sip:callee@%s>;tag=ttother4\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 50 INVITE\r\nContact: <sip:trunk@%s:%d>\r\nContent-Length: 0\r\n\r\n",
		e.ip, callerPort, e.ip, trunkPort, rr, e.ip, e.ip, c.fromTag, c.id, e.ip, trunkPort), sdp(e.ip, 41000), nil))
	got := e.caller.recvMatching(3*time.Second, isRequest("INVITE"))
	if got == "" {
		return "FAIL reinvite-not-relayed"
	}
	r := strings.ReplaceAll(reply(got, "200 OK", "", false), "TRUNKIP", e.ip)
	e.caller.send(sbcPort, claiming(r, sdp(e.ip, 45998), e.victimAs("ttvictim1", "fvictim1")))
	time.Sleep(time.Second)
	query := ngAsk(fmt.Sprintf("d7:command5:query7:call-id%d:%se", len("victim1@probe"), "victim1@probe"))
	return fmt.Sprintf("known=%v redirected=%v", strings.Contains(query, "6:result2:ok"), sendsTo(query, "45998"))
}

// ngAsk sends the relay one bencoded command and returns its answer.
func ngAsk(command string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", rtpengineNG)
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "q%d %s", time.Now().UnixNano(), command)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65536)
	n, err := conn.Read(buf)
	if err != nil {
		return ""
	}
	return string(buf[:n])
}

// sharedCallID: a new call under a live call's Call-ID, whose From tag is the far side's tag of that call; it then hangs up.
func (e *env) sharedCallID() string {
	if _, _, ok := e.establish("victim1"); !ok {
		return "FAIL establish"
	}
	query := func() string {
		return ngAsk(fmt.Sprintf("d7:command5:query7:call-id%d:%se", len("victim1@probe"), "victim1@probe"))
	}
	c := &call{id: "victim1", fromTag: "ttvictim1", ip: e.ip}
	via := strings.Replace(e.rawInvite(c), "branch=z9hG4bK", "branch=z9hG4bKsecond", 1)
	e.caller.send(sbcPort, claiming(via, sdp(e.ip, 45996), nil))
	inv := e.trunk.recvMatching(2*time.Second, isRequest("INVITE"))
	if inv == "" {
		answer := firstLine(e.caller.recvMatching(time.Second, isStatus("4")))
		return fmt.Sprintf("refused %q redirected=%v victim=%v", answer, sendsTo(query(), "45996"), strings.Contains(ngList(), "victim1@probe"))
	}
	redirected := sendsTo(query(), "45996")
	e.trunkReply(inv, "486 Busy Here", "ttsecond", false)
	time.Sleep(time.Second)
	return fmt.Sprintf("admitted redirected=%v victim-media-after-refusal=%v", redirected, strings.Contains(ngList(), "victim1@probe"))
}

// optionsSDP: an in-dialog OPTIONS that carries an SDP is not part of offer/answer.
func (e *env) optionsSDP() string {
	c, rr, ok := e.establish("os1")
	if !ok {
		return "FAIL establish"
	}
	body := sdp(e.ip, 40002)
	msg := strings.Replace(c.request("OPTIONS", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttos1", 5, []string{rr}, "Content-Type: application/sdp\r\n"),
		"Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body), 1)
	e.caller.send(sbcPort, msg)
	first := firstLine(e.caller.recvMatching(3*time.Second, func(m string) bool { return strings.Contains(strings.Join(headers(m, "CSeq"), ""), "OPTIONS") }))
	return fmt.Sprintf("resp=%q trunk=%s", first, trunkSaw(e))
}

// optionsReply: the trunk answers a plain in-dialog OPTIONS with an SDP.
func (e *env) optionsReply() string {
	c, rr, ok := e.establish("or1")
	if !ok {
		return "FAIL establish"
	}
	e.caller.send(sbcPort, c.request("OPTIONS", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttor1", 5, []string{rr}, ""))
	opt := e.trunk.recvMatching(3*time.Second, isRequest("OPTIONS"))
	if opt == "" {
		return "FAIL options-not-relayed"
	}
	body := sdp(e.ip, 41000)
	r := strings.Replace(reply(opt, "200 OK", "", false), "Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", len(body), body), 1)
	e.trunk.send(sbcPort, strings.ReplaceAll(r, "TRUNKIP", e.ip))
	got := e.caller.recvMatching(3*time.Second, isStatus("200"))
	if got == "" {
		return "caller200=none"
	}
	_, b, _ := strings.Cut(got, "\r\n\r\n")
	return fmt.Sprintf("caller200=yes leaked=%t", sdpLeak(e, b))
}

// ringWait: 180, a pause chosen by the test, then 200.
func (e *env) ringWait() string {
	c := &call{id: "rw1", fromTag: "frw1", ip: e.ip}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	e.trunkReply(inv, "180 Ringing", "ttrw1", false)
	signal("ringing")
	if !waitFor("go", 90*time.Second) {
		return "FAIL no-go-signal"
	}
	e.trunkReply(inv, "200 OK", "ttrw1", true)
	// Collect every final answer the caller sees: the first is what it was told, anything after it
	// is a late answer relayed for a call that already failed.
	var finals []string
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
		m := e.caller.recv(time.Until(end))
		if m == "" {
			break
		}
		if c := statusCode(m); c == "200" || c == "408" || c == "487" {
			finals = append(finals, c)
		}
	}
	if len(finals) == 0 {
		return "caller=none late200=false"
	}
	late := false
	for _, c := range finals[1:] {
		late = late || c == "200"
	}
	return fmt.Sprintf("caller=%s late200=%t", finals[0], late)
}

// forgedReply: nothing was ever sent, yet a reply arrives; the SBC must not relay it anywhere.
func (e *env) forgedReply() string {
	body := sdp("6.6.6.6", 6666)
	msg := fmt.Sprintf("SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP %s:%d;branch=z9hG4bKforged1\r\nVia: SIP/2.0/UDP %s:%d;branch=z9hG4bKvictim1\r\n"+
		"From: <sip:a@%s>;tag=1\r\nTo: <sip:b@%s>;tag=2\r\nCall-ID: forged@probe\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
		e.ip, sbcPort, e.ip, victimPort, e.ip, e.ip, len(body), body)
	e.attack.send(sbcPort, msg)
	victim, trunk := "none", "none"
	if m := e.victim.recv(2 * time.Second); m != "" {
		victim = firstLine(m)
	}
	if m := e.trunk.recv(1 * time.Second); m != "" {
		trunk = firstLine(m)
	}
	return fmt.Sprintf("victim=%s trunk=%s", victim, trunk)
}

// tampered sends a routable INVITE after editing it, and returns the first response line.
// ctVariant: an initial INVITE whose body is an SDP but whose Content-Type is legal-but-awkward. Whatever the
// SBC decides, the caller's real media address must never reach the trunk.
func (e *env) ctVariant(variant string) string {
	var ct string
	switch variant {
	case "quoted-comma":
		ct = "Content-Type: application/sdp;x=\"a,b\""
	case "list":
		ct = "Content-Type: application/sdp, text/plain"
	case "upper":
		ct = "Content-Type: APPLICATION/SDP"
	case "none":
		ct = ""
	case "dup":
		ct = "Content-Type: text/plain\r\nContent-Type: application/sdp"
	case "dup-compact":
		ct = "Content-Type: text/plain\r\nc: application/sdp"
	case "nul":
		ct = "Content-Type: text/plain\x00,application/sdp"
	default:
		return "FAIL unknown ct variant"
	}
	c := &call{id: "ct" + variant, fromTag: "fct" + variant, ip: e.ip}
	msg := e.rawInvite(c)
	if ct == "" {
		msg = strings.Replace(msg, "Content-Type: application/sdp\r\n", "", 1) // no Content-Type header at all
	} else {
		msg = strings.Replace(msg, "Content-Type: application/sdp", ct, 1)
	}
	e.caller.send(sbcPort, msg)
	if inv := e.trunk.recvMatching(3*time.Second, forCall("ct"+variant, isRequest("INVITE"))); inv != "" {
		_, body, _ := strings.Cut(inv, "\r\n\r\n")
		return fmt.Sprintf("trunk=INVITE leaked=%t", sdpLeak(e, body))
	}
	return "trunk=none caller=" + firstLine(e.caller.recv(2*time.Second))
}

func (e *env) tampered(id string, edit func(string) string) string {
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	e.caller.send(sbcPort, edit(e.rawInvite(c)))
	return firstLine(e.caller.recv(3 * time.Second))
}

// noFromTag: an initial INVITE without a From-tag must be refused before any state exists.
func (e *env) noFromTag() string {
	c := &call{id: "nt1", fromTag: "x", ip: e.ip}
	msg := strings.Replace(e.rawInvite(c), ";tag=x", "", 1)
	e.caller.send(sbcPort, msg)
	return firstLine(e.caller.recv(3 * time.Second))
}

// emptyCallID: an initial INVITE with an empty Call-ID must be refused.
func (e *env) emptyCallID() string {
	c := &call{id: "ec1", fromTag: "fec1", ip: e.ip}
	msg := strings.Replace(e.rawInvite(c), "Call-ID: ec1@probe", "Call-ID: ", 1)
	e.caller.send(sbcPort, msg)
	return firstLine(e.caller.recv(3 * time.Second))
}

// retransmit: the caller's own retransmission (same Via branch) must never be answered 482.
func (e *env) retransmit() string {
	c := &call{id: "rt1", fromTag: "frt1", ip: e.ip}
	msg := e.rawInvite(c)
	e.caller.send(sbcPort, msg)
	time.Sleep(300 * time.Millisecond)
	e.caller.send(sbcPort, msg)
	seen := map[string]bool{}
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
		m := e.caller.recv(time.Until(end))
		if m == "" {
			break
		}
		seen[statusCode(m)] = true
	}
	var codes []string
	for k := range seen {
		codes = append(codes, k)
	}
	sort.Strings(codes)
	return "statuses=" + strings.Join(codes, ",")
}

// cancelEarly: the caller cancels before the trunk answers.
func (e *env) cancelEarly() string {
	c := &call{id: "ce1", fromTag: "fce1", ip: e.ip}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	c.branch = 0 // CANCEL reuses the INVITE's Via branch
	e.caller.send(sbcPort, c.request("CANCEL", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	if cancel := e.trunk.recvMatching(3*time.Second, isRequest("CANCEL")); cancel != "" {
		e.trunkReply(cancel, "200 OK", "", false)
	}
	e.trunkReply(inv, "487 Request Terminated", "ttce1", false)
	return "caller=" + statusCode(e.caller.recvMatching(3*time.Second, isStatus("487")))
}

// cancelWithBody: an early CANCEL carrying a body. tm builds the CANCEL it sends from the INVITE and never
// forwards the body, so the CANCEL must reach the trunk whatever the body is (a refused CANCEL leaves the
// early dialog, and the call slot, up until its timers end it).
func (e *env) cancelWithBody(kind string) string {
	c := &call{id: "cb1", fromTag: "fcb1", ip: e.ip}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	// tm holds a CANCEL back until the INVITE has had a provisional reply
	e.trunkReply(inv, "180 Ringing", "ttcb1", false)
	e.caller.recvMatching(2*time.Second, isStatus("180"))
	c.branch = 0
	msg := c.request("CANCEL", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, "")
	head, _, _ := strings.Cut(msg, "\r\n\r\n")
	body := sdp(e.ip, 40002)
	if kind == "cancel-sdp" {
		head += "\r\nContent-Type: application/sdp"
	}
	e.caller.send(sbcPort, fixLength(head+"\r\n\r\n"+body))
	first := "none"
	if m := e.caller.recvMatching(500*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0") && strings.Contains(m, "CANCEL") }); m != "" {
		first = firstLine(m)
	}
	seen := "none"
	if cancel := e.trunk.recvMatching(3*time.Second, isRequest("CANCEL")); cancel != "" {
		seen = "CANCEL"
		if _, b, _ := strings.Cut(cancel, "\r\n\r\n"); strings.Contains(b, e.ip) {
			seen = "CANCEL-with-body"
		}
		e.trunkReply(cancel, "200 OK", "", false)
	}
	e.trunkReply(inv, "487 Request Terminated", "ttcb1", false)
	return fmt.Sprintf("trunk=%s caller=%s cancel_reply=%q", seen, statusCode(e.caller.recvMatching(3*time.Second, isStatus("487"))), first)
}

// cancelInDialog: a CANCEL inside a confirmed dialog matches no INVITE transaction, so tm would forward it
// with its body: it must be screened like any other request.
func (e *env) cancelInDialog() string {
	c, rr, ok := e.establish("cd1")
	if !ok {
		return "FAIL establish"
	}
	resp := e.inDialogRawBody(c, rr, "CANCEL", "application/sdp", sdp(e.ip, 40002), 6)
	m := e.trunk.recvMatching(1*time.Second, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0") })
	seen := "none"
	if m != "" {
		seen = strings.Fields(m)[0]
	}
	return fmt.Sprintf("resp=%q trunk=%s sdp_relayed=%v", firstLine(resp), seen, strings.Contains(m, "c=IN IP4 "+e.ip))
}

// ---- source ACL and flood limits ----

// alignSecond waits for the start of the next second: the SBC counts in fixed one-second windows, so a burst that
// straddles a boundary would be split in two.
func alignSecond() {
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second + 30*time.Millisecond)))
}

func (e *env) invite(id string) (*call, string) {
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	return c, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, "")
}

// aclInvite: an initial INVITE from the attacker's address (127.0.0.1), which is not a trunk address.
func (e *env) aclInvite() string {
	_, msg := e.invite("ac1")
	return e.attackWith(msg)
}

// aclInviteTo is aclInvite for another number.
func (e *env) aclInviteTo(number string) string {
	c := &call{id: "ac" + number, fromTag: "fac" + number, ip: e.ip}
	return e.attackWith(c.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), "", 1, nil, ""))
}

// firstInviteTo is aclInviteTo for a test of where a call goes first. A trunk that does not answer at all is given 3 s and a 911 call then moves on to another, so
// this looks for 1 s and is done long before that.
func (e *env) firstInviteTo(number string) string {
	c := &call{id: "fi" + number, fromTag: "ffi" + number, ip: e.ip}
	e.attack.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:%s@%s:%d", number, e.ip, sbcPort), "", 1, nil, ""))
	saw := trunkSaw(e)
	resp := firstLine(e.attack.recvMatching(100*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 100") }))
	return fmt.Sprintf("resp=%q trunk=%s", resp, saw)
}

func (e *env) attackWith(msg string) string {
	e.attack.send(sbcPort, msg)
	resp := firstLine(e.attack.recvMatching(2*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 100") }))
	return fmt.Sprintf("resp=%q trunk=%s", resp, trunkSaw(e))
}

// routeInvite: an initial INVITE from the caller's address, which the fixtures make a trunk's: does the probe's trunk get it?
func (e *env) routeInvite() string {
	_, msg := e.invite("rt1")
	e.caller.send(sbcPort, msg)
	return "trunk=" + trunkSawInvite(e)
}

// floodUnknown: the attacker sends a burst of initial INVITEs, then one more, then a trusted call is made.
func (e *env) floodUnknown() string {
	alignSecond()
	for i := 0; i < 12; i++ {
		_, msg := e.invite(fmt.Sprintf("fu%d", i))
		e.attack.send(sbcPort, msg)
	}
	refused := 0
	for {
		m := e.attack.recvMatching(1500*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 403") })
		if m == "" {
			break
		}
		refused++
	}
	time.Sleep(200 * time.Millisecond)
	_, msg := e.invite("fu99")
	e.attack.send(sbcPort, msg)
	banned := e.attack.recv(1500*time.Millisecond) == ""
	return fmt.Sprintf("refused=%d banned=%v normal=%s", refused, banned, e.normalCall())
}

// floodTrusted: the trusted caller sends a burst of initial INVITEs; the excess is answered 503 with
// Retry-After and the caller is not banned.
func (e *env) floodTrusted() string {
	alignSecond()
	for i := 0; i < 25; i++ {
		_, msg := e.invite(fmt.Sprintf("ft%d", i))
		e.caller.send(sbcPort, msg)
	}
	busy, retry := 0, false
	for {
		m := e.caller.recvMatching(1500*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 503") })
		if m == "" {
			break
		}
		busy++
		if len(headers(m, "Retry-After")) > 0 {
			retry = true
		}
	}
	time.Sleep(1500 * time.Millisecond)
	return fmt.Sprintf("busy=%d retryafter=%v normal=%s", busy, retry, e.normalCall())
}

// floodStarve: one trusted source far over its own limit, then a different allowed source sends one INVITE.
func (e *env) floodStarve() string {
	alignSecond()
	for i := 0; i < 20; i++ {
		_, msg := e.invite(fmt.Sprintf("sv%d", i))
		e.caller.send(sbcPort, msg)
	}
	time.Sleep(100 * time.Millisecond)
	_, msg := e.invite("svb")
	e.attack.send(sbcPort, msg)
	busy := e.attack.recvMatching(1500*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 503") }) != ""
	return fmt.Sprintf("other_source_refused=%v", busy)
}

// floodGlobal: two allowed sources, each well under its own limit, together over the global one.
func (e *env) floodGlobal() string {
	alignSecond()
	for i := 0; i < 3; i++ {
		_, a := e.invite(fmt.Sprintf("ga%d", i))
		e.caller.send(sbcPort, a)
		_, b := e.invite(fmt.Sprintf("gb%d", i))
		e.attack.send(sbcPort, b)
	}
	busy := 0
	for _, p := range []*peer{e.caller, e.attack} {
		for p.recvMatching(800*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 503") }) != "" {
			busy++
		}
	}
	return fmt.Sprintf("busy=%d", busy)
}

// retransmitAfterBurst: an INVITE is admitted, a burst follows that goes over the limit, then the first INVITE
// is retransmitted byte for byte. The retransmission must not be answered 503 (the trunk leg is live).
// The SBC counts per second. On a loaded host the burst can run into the next second, where the count starts again and the answer says nothing: it is then
// done again with new calls.
func (e *env) retransmitAfterBurst() string {
	const tries = 6
	for try := 0; try < tries; try++ {
		if got, inOneSecond := e.retransmitAfterBurstOnce(try); inOneSecond || strings.HasPrefix(got, "FAIL") {
			return got
		}
	}
	return "FAIL no-burst-within-one-second"
}

func (e *env) retransmitAfterBurstOnce(try int) (got string, inOneSecond bool) {
	alignSecond()
	start := time.Now()
	id := func(i int) string { return fmt.Sprintf("rt%d-%d", try, i) }
	_, x := e.invite(id(0))
	e.caller.send(sbcPort, x)
	if e.trunk.recvMatching(2*time.Second, isRequest("INVITE")) == "" {
		return "FAIL trunk-never-saw-x", false
	}
	for i := 1; i <= 8; i++ {
		_, msg := e.invite(id(i))
		e.caller.send(sbcPort, msg)
	}
	e.caller.send(sbcPort, x)
	inOneSecond = time.Since(start) < 700*time.Millisecond // the rest of the second is for the SBC to read them
	x503 := false
	for {
		m := e.caller.recvMatching(1200*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 503") })
		if m == "" {
			break
		}
		if strings.Contains(m, "Call-ID: "+id(0)+"@probe") {
			x503 = true
		}
	}
	return fmt.Sprintf("x_got_503=%v", x503), inOneSecond
}

// strangerFlood: an unknown address sends in-dialog requests (To tag) for dialogs that do not exist.
func (e *env) strangerFlood() string {
	alignSecond()
	req := func(i int) string {
		return fmt.Sprintf("OPTIONS sip:b@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKstr%d\r\nMax-Forwards: 70\r\nFrom: <sip:a@%s>;tag=a%d\r\nTo: <sip:b@%s>;tag=b%d\r\nCall-ID: str%d@probe\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
			e.ip, sbcPort, e.ip, attackPort, i, e.ip, i, e.ip, i, i)
	}
	for i := 0; i < 20; i++ {
		e.attack.send(sbcPort, req(i))
	}
	answered := 0
	for e.attack.recv(600*time.Millisecond) != "" {
		answered++
	}
	time.Sleep(200 * time.Millisecond)
	e.attack.send(sbcPort, req(99))
	banned := e.attack.recv(1200*time.Millisecond) == ""
	return fmt.Sprintf("answered=%d banned=%v", answered, banned)
}

// optionsThenInvite: a trusted source sends many OPTIONS (they must cost it nothing), then an INVITE.
func (e *env) optionsThenInvite() string {
	for i := 0; i < 40; i++ {
		e.caller.send(sbcPort, fmt.Sprintf("OPTIONS sip:%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKop%d\r\nMax-Forwards: 70\r\nFrom: <sip:a@%s>;tag=o%d\r\nTo: <sip:b@%s>\r\nCall-ID: op%d@probe\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
			e.ip, sbcPort, e.ip, callerPort, i, e.ip, i, e.ip, i))
	}
	time.Sleep(300 * time.Millisecond)
	_, msg := e.invite("oi1")
	e.caller.send(sbcPort, msg)
	return "trunk=" + trunkSawInvite(e)
}

func trunkSawInvite(e *env) string {
	if e.trunk.recvMatching(1500*time.Millisecond, isRequest("INVITE")) != "" {
		return "INVITE"
	}
	return "none"
}

// floodCap: a trusted source far over its own limit while the trusted aggregate cap is exceeded (the test
// scales the cap down): its limit must still apply. Reports how many of its INVITEs reached the trunk, and
// whether a second allowed source was refused.
func (e *env) floodCap() string {
	alignSecond()
	for i := 0; i < 20; i++ {
		_, msg := e.invite(fmt.Sprintf("fc%d", i))
		e.caller.send(sbcPort, msg)
	}
	// distinct calls: the SBC retransmits each INVITE to a trunk that never answers
	seen := map[string]bool{}
	for {
		m := e.trunk.recvMatching(1200*time.Millisecond, isRequest("INVITE"))
		if m == "" {
			break
		}
		seen[headers(m, "Call-ID")[0]] = true
	}
	admitted := len(seen)
	_, msg := e.invite("fcb")
	e.attack.send(sbcPort, msg)
	other := e.attack.recvMatching(1200*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 503") }) != ""
	return fmt.Sprintf("admitted=%d other_refused=%v", admitted, other)
}

// toTagged: an unknown address sends requests that carry a To tag and are answered or dropped before the
// dialog checks (OPTIONS to the SBC itself, Max-Forwards 0).
func (e *env) toTagged(kind string) string {
	alignSecond()
	req := func(i int) string {
		mf := "70"
		if kind == "maxfwd" {
			mf = "0"
		}
		return fmt.Sprintf("OPTIONS sip:%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKtt%d\r\nMax-Forwards: %s\r\nFrom: <sip:a@%s>;tag=a%d\r\nTo: <sip:b@%s>;tag=b%d\r\nCall-ID: tt%d@probe\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
			e.ip, sbcPort, e.ip, attackPort, i, mf, e.ip, i, e.ip, i, i)
	}
	for i := 0; i < 60; i++ {
		e.attack.send(sbcPort, req(i))
	}
	answered := 0
	for e.attack.recv(500*time.Millisecond) != "" {
		answered++
	}
	return fmt.Sprintf("answered=%d", answered)
}

// bannedBye: an unknown address that is banned sends BYEs that name a ringing call's Call-ID and From-tag with
// guessed To tags. The dialog module matches such a request to the early dialog, but the address is not its
// peer: it must get silence, and must not use up the shared counters.
func (e *env) bannedBye() string {
	alignSecond()
	c := &call{id: "bb1", fromTag: "fbb1", ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	if e.trunk.recvMatching(2*time.Second, isRequest("INVITE")) == "" {
		return "FAIL trunk-never-saw-invite"
	}
	for i := 0; i < 12; i++ { // get the attacker banned
		_, msg := e.invite(fmt.Sprintf("bbf%d", i))
		e.attack.send(sbcPort, msg)
	}
	for e.attack.recv(400*time.Millisecond) != "" {
	}
	answered := 0
	for i := 0; i < 20; i++ {
		bye := fmt.Sprintf("BYE sip:trunk@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;rport;branch=z9hG4bKbb%d\r\nMax-Forwards: 70\r\nRoute: <sip:%s:%d;lr>\r\nFrom: <sip:caller@%s>;tag=%s\r\nTo: <sip:callee@%s>;tag=guess%d\r\nCall-ID: bb1@probe\r\nCSeq: %d BYE\r\nContent-Length: 0\r\n\r\n",
			e.ip, trunkPort, e.ip, attackPort, i, e.ip, sbcPort, e.ip, c.fromTag, e.ip, i, 10+i)
		e.attack.send(sbcPort, bye)
	}
	for e.attack.recv(500*time.Millisecond) != "" {
		answered++
	}
	return fmt.Sprintf("answered=%d", answered)
}

// retransmitSlow: the media relay is stopped, so an INVITE is still in progress when its retransmission arrives
// (the transaction does not exist yet).
func (e *env) retransmitSlow() string {
	alignSecond()
	_, x := e.invite("rs0")
	e.caller.send(sbcPort, x)
	// rs0 must be admitted before the others arrive: the workers take simultaneous datagrams in no fixed order, so
	// sent together it could be the sixth one counted and be refused for its own sake (a flaky result, not a defect).
	time.Sleep(200 * time.Millisecond)
	for i := 1; i <= 5; i++ {
		_, msg := e.invite(fmt.Sprintf("rs%d", i))
		e.caller.send(sbcPort, msg)
	}
	time.Sleep(400 * time.Millisecond)
	e.caller.send(sbcPort, x)
	x503 := false
	for {
		// the flood limit's refusal, not the 503 Media Unavailable a stopped relay produces
		m := e.caller.recvMatching(2500*time.Millisecond, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 503 Service Unavailable") })
		if m == "" {
			break
		}
		if strings.Contains(m, "Call-ID: rs0@probe") {
			x503 = true
		}
	}
	return fmt.Sprintf("x_got_503=%v", x503)
}

// leakBurst: a trusted source sends many INVITEs whose SDP names an address in an attribute; each one is
// refused and makes the SBC log a warning, unless the warnings are rate limited.
func (e *env) leakBurst() string {
	for i := 0; i < 45; i++ {
		_, msg := e.invite(fmt.Sprintf("lb%d", i))
		e.caller.send(sbcPort, fixLength(strings.TrimRight(msg, "\r\n")+"\r\na=x-leak:10.1.2.3\r\n"))
	}
	time.Sleep(700 * time.Millisecond)
	return "sent=45"
}

// spoofSource: a third party at another address attacks a live call.
func (e *env) spoofSource() string {
	c, rr, ok := e.establish("p1")
	if !ok {
		return "FAIL establish"
	}
	trunkURI := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
	// 1. a BYE that claims to come from the caller
	e.attack.send(sbcPort, c.request("BYE", trunkURI, "ttp1", 9, []string{rr}, ""))
	bye := firstLine(e.attack.recv(2 * time.Second))
	byeTrunk := trunkSaw(e)
	// 2. a re-INVITE that claims to come from the callee, with the callee's tags
	callee := fmt.Sprintf("INVITE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:5090;rport;branch=z9hG4bKspoof\r\nMax-Forwards: 70\r\nRoute: %s\r\n"+
		"From: <sip:callee@%s>;tag=ttp1\r\nTo: <sip:caller@%s>;tag=%s\r\nCall-ID: %s@probe\r\nCSeq: 30 INVITE\r\n"+
		"Contact: <sip:attacker@%s:5090>\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
		e.ip, callerPort, e.ip, rr, e.ip, e.ip, c.fromTag, c.id, e.ip, len(sdp("127.0.0.1", 43000)), sdp("127.0.0.1", 43000))
	e.attack.send(sbcPort, callee)
	reinv := firstLine(e.attack.recv(2 * time.Second))
	callerSaw := "none"
	if m := e.caller.recvMatching(1*time.Second, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0") }); m != "" {
		callerSaw = strings.Fields(m)[0]
	}
	return fmt.Sprintf("bye=%q byeTrunk=%s reinvite=%q reinviteCaller=%s after=%s", bye, byeTrunk, reinv, callerSaw, e.byeWorks(c, rr))
}

// reuseCallID: a new INVITE with a live call's Call-ID and From-tag.
func (e *env) reuseCallID() string {
	c, rr, ok := e.establish("u1")
	if !ok {
		return "FAIL establish"
	}
	// A different Via branch: reusing the original INVITE's branch would be a retransmission, which the SBC absorbs.
	hijack := &call{id: c.id, fromTag: c.fromTag, ip: e.ip, branch: 100}
	e.attack.send(sbcPort, hijack.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 5, nil, ""))
	first := firstLine(e.attack.recvMatching(3*time.Second, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0 100") }))
	return fmt.Sprintf("reuse=%q trunk=%s media=%s after=%s", first, trunkSaw(e), ngKnows(c.id+"@probe", c.fromTag), e.byeWorks(c, rr))
}

// odd builds a Content-Type line, extra header lines and a body for the awkward-but-legal forms a trunk's
// parser accepts, around an SDP with the given address and port.
func odd(variant, addr string, port int) (ctLine, extra, body string, ok bool) {
	s := sdp(addr, port)
	mp := func(first string) string {
		return "--bnd1\r\n" + first + "\r\n\r\n" + s + "\r\n--bnd1\r\nContent-Type: application/pidf+xml\r\n\r\n<presence/>\r\n--bnd1--\r\n"
	}
	std := mp("Content-Type: application/sdp")
	switch variant {
	case "std":
		return "Content-Type: multipart/mixed;boundary=bnd1", "", std, true
	case "slash-space":
		return "Content-Type: multipart / mixed;boundary=bnd1", "", std, true
	case "slash-tab":
		return "Content-Type: multipart\t/mixed;boundary=bnd1", "", std, true
	case "slash-fold":
		return "Content-Type: multipart\r\n /mixed;boundary=bnd1", "", std, true
	case "two-sdp":
		decoy := sdp("10.9.9.9", 50000)
		return "Content-Type: multipart/mixed;boundary=bnd1", "",
			"--bnd1\r\nContent-Type: application/sdp\r\n\r\n" + decoy + "\r\n--bnd1\r\nContent-Type: application/sdp\r\n\r\n" + s + "\r\n--bnd1--\r\n", true
	case "comment":
		return "Content-Type: multipart/mixed;boundary=bnd1", "", mp("Content-Type: (x) application/sdp"), true
	case "encoding":
		return "Content-Type: text/plain", "Content-Encoding: gzip\r\n", s, true
	case "encoding-compact":
		return "Content-Type: text/plain", "e: gzip\r\n", s, true
	case "part-space", "part-tab", "part-fold":
		typ := map[string]string{"part-space": "application / sdp", "part-tab": "application/\tsdp", "part-fold": "application\r\n /sdp"}[variant]
		return "Content-Type: multipart/mixed;boundary=bnd1", "", mp("Content-Type: " + typ), true
	case "nul-two-sdp":
		decoy := sdp("10.9.9.9", 50000)
		return "Content-Type: multipart/mixed;boundary=bnd1", "",
			"--bnd1\r\nContent-Type: application/sdp\r\n\r\n" + decoy + "\r\n--bnd1\r\nContent-Type: application/octet-stream\r\n\r\nab\x00cd\r\n--bnd1\r\nContent-Type: application/sdp\r\n\r\n" + s + "\r\n--bnd1--\r\n", true
	case "spaced-two-sdp":
		decoy := sdp("10.9.9.9", 50000)
		return "Content-Type: multipart/mixed;boundary=bnd1", "",
			"--bnd1\r\nContent-Type: application/sdp\r\n\r\n" + decoy + "\r\n--bnd1\r\nContent-Type: application / sdp\r\n\r\n" + s + "\r\n--bnd1--\r\n", true
	case "cr-part", "sp-part", "tab-part":
		pre := map[string]string{"cr-part": "\r", "sp-part": " ", "tab-part": "\t"}[variant]
		return "Content-Type: multipart/mixed;boundary=bnd1", "", "--bnd1\r\nContent-Type: application / sdp\r\n\r\n" + pre + s +
			"\r\n--bnd1\r\nContent-Type: application/pidf+xml\r\n\r\n<presence/>\r\n--bnd1--\r\n", true
	case "nul-cr-two":
		decoy := sdp("10.9.9.9", 50000)
		return "Content-Type: multipart/mixed;boundary=bnd1", "",
			"--bnd1\r\nContent-Type: application/sdp\r\n\r\n" + decoy + "\r\n--bnd1\r\nContent-Type: application/octet-stream\r\n\r\nab\x00cd\r\n--bnd1\r\nContent-Type: application/sdp\r\n\r\n\r" + s + "\r\n--bnd1--\r\n", true
	case "spaced-qp-two":
		decoy := sdp("10.9.9.9", 50000)
		qp := strings.NewReplacer("=", "=3D").Replace(s)
		return "Content-Type: multipart/mixed;boundary=bnd1", "",
			"--bnd1\r\nContent-Type: application/sdp\r\n\r\n" + decoy + "\r\n--bnd1\r\nContent-Type: application / sdp\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" + qp + "\r\n--bnd1--\r\n", true
	case "ng911":
		return "Content-Type: multipart/mixed;boundary=bnd1", "",
			"--bnd1\r\nContent-Type: application/sdp\r\n\r\n" + s + "\r\n--bnd1\r\nContent-Type: application/pidf+xml\r\n\r\n<presence/>\r\n--bnd1\r\nContent-Type: application/EmergencyCallData.Comment+xml\r\n\r\n<comment>caller says rev=0 and also dev=0 here</comment>\r\n--bnd1--\r\n", true
	case "msrp", "msrp-tls", "msrp-only":
		media := "m=message 2855 TCP/MSRP *\r\na=accept-types:text/plain\r\na=path:msrp://" + addr + ":2855/abc;tcp\r\n"
		if variant == "msrp-tls" {
			media = strings.Replace(media, "TCP/MSRP", "TCP/TLS/MSRP", 1)
		}
		if variant == "msrp-only" {
			return "Content-Type: application/sdp", "", "v=0\r\no=- 1 1 IN IP4 " + addr + "\r\ns=-\r\nc=IN IP4 " + addr + "\r\nt=0 0\r\n" + media, true
		}
		return "Content-Type: application/sdp", "", s + media, true
	case "v0-space-two", "v0-tab-two":
		decoy := sdp("10.9.9.9", 50000)
		ws := map[string]string{"v0-space-two": "v=0 \r\n", "v0-tab-two": "v=0\t\r\n"}[variant]
		hidden := strings.Replace(s, "v=0\r\n", ws, 1)
		return "Content-Type: multipart/mixed;boundary=bnd1", "",
			"--bnd1\r\nContent-Type: application/sdp\r\n\r\n" + decoy + "\r\n--bnd1\r\nContent-Type: application / sdp\r\n\r\n" + hidden + "\r\n--bnd1--\r\n", true
	case "altc":
		return "Content-Type: application/sdp", "", s + "a=altc:IP4 " + addr + " 40000\r\n", true
	case "altc6":
		return "Content-Type: application/sdp", "", s + "a=altc:1 IP6 fd00:dead::1 40000\r\n", true
	case "xalt6":
		return "Content-Type: application/sdp", "", s + "a=x-alt:fd00:dead::1\r\n", true
	case "xmapped":
		return "Content-Type: application/sdp", "", s + "a=x-foo:::ffff:a00:dead\r\n", true
	case "sver":
		return "Content-Type: application/sdp", "", strings.Replace(s, "s=-", "s=Vendor 1.2.3.4", 1), true
	case "msrp-host":
		// text only: beside audio the stream would be taken out and the call carried (docs/MSRP.md)
		return "Content-Type: application/sdp", "", "v=0\r\no=- 1 1 IN IP4 " + addr + "\r\ns=-\r\nc=IN IP4 " + addr + "\r\nt=0 0\r\nm=message 2855 TCP/MSRP *\r\na=path:msrp://media.example.net:2855/abc;tcp\r\n", true
	case "v0-neighbor", "hidden-v6", "hidden-host":
		decoy := sdp("10.9.9.9", 50000)
		hidden := strings.ReplaceAll(s, "IN IP4 "+addr, "IN IP4 127.0.0.10")
		if variant == "hidden-v6" {
			hidden = strings.ReplaceAll(s, "IN IP4 "+addr, "IN IP6 fd00:dead::1")
		}
		if variant == "hidden-host" {
			hidden = strings.ReplaceAll(s, "IN IP4 "+addr, "IN IP4 media.example.net")
		}
		return "Content-Type: multipart/mixed;boundary=bnd1", "",
			"--bnd1\r\nContent-Type: application/sdp\r\n\r\n" + decoy + "\r\n--bnd1\r\nContent-Type: application / sdp\r\n\r\n" + hidden + "\r\n--bnd1--\r\n", true
	case "pad8190", "pad9k", "pad31k":
		n := map[string]int{"pad8190": 7900, "pad9k": 9000, "pad31k": 31000}[variant]
		return "Content-Type: application/sdp", "", s + "a=x-alt:" + addr + "\r\na=x-pad:" + strings.Repeat("x", n) + "\r\n", true
	case "pidf9k":
		return "Content-Type: application/pidf+xml", "", "<presence>" + strings.Repeat("x", 9000) + "</presence>\r\na=x-alt:" + addr + "\r\n", true
	case "i-line":
		return "Content-Type: application/sdp", "", s + "i=host " + addr + "\r\n", true
	case "u-line":
		return "Content-Type: application/sdp", "", s + "u=http://" + addr + "/x\r\n", true
	case "e-line":
		return "Content-Type: application/sdp", "", s + "e=ops@" + addr + "\r\n", true
	case "fp-trick":
		return "Content-Type: application/sdp", "", s + "a=x-alt:na=fingerprint " + addr + "\r\n", true
	case "fp-prefix":
		return "Content-Type: application/sdp", "", s + "a=fingerprint-x:" + addr + "\r\n", true
	case "dot-after":
		return "Content-Type: application/sdp", "", s + "a=x-note:media at " + addr + ".\r\n", true
	case "dot-port":
		return "Content-Type: application/sdp", "", s + "a=x-alt:" + addr + ".5000\r\n", true
	case "cr-attr":
		return "Content-Type: application/sdp", "", s + "a=x-alt:\r" + addr + "\r\n", true
	case "ls-attr":
		return "Content-Type: application/sdp", "", s + "a=x-alt:\u2028" + addr + "\r\n", true
	case "cr-altc":
		return "Content-Type: application/sdp", "", s + "a=altc:1 IN IP4\r" + addr + " 30000\r\n", true
	case "host-prefix":
		return "Content-Type: application/sdp", "", s + "a=x-alt:IN IP4 127.0.0.1.evil.example\r\n", true
	case "host-prefix2":
		return "Content-Type: application/sdp", "", s + "a=altc:1 IN IP4 x127.0.0.1 30000\r\n", true
	case "ssrc-cname":
		return "Content-Type: application/sdp", "", s + "a=ssrc:1234 cname:user@" + addr + "\r\n", true
	case "trail-c", "trail-ctl", "trail-bom", "trail-bare":
		// the body is clean and Content-Length covers it; the extra bytes come after it (see oddReply)
		return "Content-Type: application/sdp", "", s, true
	case "tool-prefix":
		return "Content-Type: application/sdp", "", s + "a=toolbox:" + addr + "\r\n", true
	case "vt-join", "fs-join", "vt-tool":
		switch variant {
		case "vt-join": // the s= line carries a second line after a vertical tab
			return "Content-Type: application/sdp", "", strings.Replace(s, "s=-", "s=-\va=x-alt:"+addr, 1), true
		case "fs-join": // an ICE candidate after a file separator (ICE=remove would have dropped it as a line)
			return "Content-Type: application/sdp", "", strings.Replace(s, "s=-", "s=-\x1ca=candidate:1 1 UDP 2130706431 "+addr+" 5000 typ host", 1), true
		}
		return "Content-Type: application/sdp", "", s + "a=tool:x\va=x-alt:" + addr + "\r\n", true
	case "trailing-crlf":
		return "Content-Type: application/sdp", "", s, true
	case "badhdr-plus", "badhdr-list", "badhdr-via", "badhdr-to", "badhdr-negcl", "badhdr-dupcl", "badhdr-l":
		return "Content-Type: application/sdp", "", s, true
	case "nocl", "dupcl-valid":
		return "Content-Type: application/sdp", "", s, true
	case "latin1":
		return "Content-Type: application/sdp", "", strings.Replace(s, "s=-", "s=Caf\xe9", 1), true
	case "sep-u3000", "sep-nbsp8", "sep-nbsp1", "sep-nel8", "sep-bom", "sep-u2005": // a connection line naming a host, fields separated by white space a lenient parser accepts
		sep := map[string]string{"sep-u3000": "\u3000", "sep-nbsp8": "\u00a0", "sep-nbsp1": "\xa0", "sep-nel8": "\u0085", "sep-bom": "\ufeff", "sep-u2005": "\u2005"}[variant]
		return "Content-Type: application/sdp", "", strings.Replace(s, "s=-", "s=x\vc=IN"+sep+"IP4"+sep+"media.example.net", 1), true
	case "cname-utf8": // UTF-8 in s= (RFC 4566) next to a legacy cname carrying the sender's address
		return "Content-Type: application/sdp", "", strings.Replace(s, "s=-", "s=Tel\u00e9fono", 1) + "a=ssrc:1234 cname:phone@" + addr + "\r\n", true
	case "cname-ascii":
		return "Content-Type: application/sdp", "", s + "a=ssrc:1234 cname:phone@" + addr + "\r\n", true
	case "redos-cname": // quadratic-time regexes: a long colon-free run in a cname, then a colon
		return "Content-Type: application/sdp", "", s + "a=ssrc:1 cname:" + strings.Repeat("a", 24000) + ":\r\n", true
	case "redos-colon": // the same for a long run of colons in any attribute
		return "Content-Type: application/sdp", "", s + "a=x-foo:" + strings.Repeat(":", 12000) + "a\r\n", true
	case "nel": // a lone Latin-1 NEL (0x85) and NBSP (0xa0) between the fields of a connection line hidden in s=
		return "Content-Type: application/sdp", "", strings.Replace(s, "s=-", "s=x\x85c=IN\xa0IP4\xa0"+addr, 1), true
	case "pidf-ctl":
		return "Content-Type: application/pidf+xml", "", "<presence/>\r\n\x01a=x-alt:" + addr + "\r\n", true
	case "nul-attr":
		return "Content-Type: application/sdp", "", s + "a=x-y:ab\x00cd\r\n", true
	case "tool-version":
		return "Content-Type: application/sdp", "", s + "a=tool:Gateway 15.4.3.1\r\n", true
	case "boundary-eat":
		return "Content-Type: application/sdp", "", s + "a=x-foo:IN IP4 127.0.0.1IN IP6 fd00:dead::1\r\n", true
	case "vtab":
		return "Content-Type: application/sdp", "", s + "a=x-foo:IN\x0bIP6 fd00:dead::1\r\n", true
	case "xalt":
		return "Content-Type: application/sdp", "", s + "a=x-alt-addr:" + addr + "\r\n", true
	case "fqdn":
		return "Content-Type: application/sdp", "", strings.Replace(s, "c=IN IP4 "+addr, "c=IN IP4 media.example.net", 1), true
	case "encoding-two":
		return "Content-Type: text/plain", "Content-Encoding: identity\r\nContent-Encoding: deflate\r\n", s, true
	case "identity-pidf":
		return "Content-Type: application/pidf+xml", "Content-Encoding: identity\r\n", "<presence/>\r\n", true
	case "big-pidf":
		return "Content-Type: application/pidf+xml", "", "<presence>" + strings.Repeat("x", 20000) + "</presence>\r\n", true
	case "alternative":
		return "Content-Type: multipart/alternative;boundary=bnd1", "", std, true
	}
	return "", "", "", false
}

// leaks reports whether a body still shows an address that must not cross the SBC: the peer's own, or one
// of the markers the odd bodies hide in places RTPEngine does not rewrite.
func leaks(b, peer string) bool {
	for _, m := range []string{peer, "fd00:dead", "ffff:a00:dead", "127.0.0.10", "media.example.net", "evil.example", "x127.0.0.1"} {
		if strings.Contains(b, m) {
			return true
		}
	}
	return false
}

// oddRequest: an initial INVITE carrying such a body. Reports whether the caller's real address reached the trunk.
func (e *env) oddRequest(variant string) string {
	ct, extra, body, ok := odd(variant, e.ip, 40000)
	if !ok {
		return "FAIL unknown variant"
	}
	c := &call{id: "xo" + variant, fromTag: "fxo" + variant, ip: e.ip}
	msg := e.rawInvite(c)
	head, _, _ := strings.Cut(msg, "\r\n\r\n")
	repl := ct
	if extra != "" {
		repl += "\r\n" + strings.TrimSuffix(extra, "\r\n")
	}
	head = strings.Replace(head, "Content-Type: application/sdp", repl, 1)
	reqMsg := fixLength(head + "\r\n\r\n" + body)
	if variant == "nocl" {
		reqMsg = regexp.MustCompile(`(?mi)^Content-Length:[^\r\n]*\r\n`).ReplaceAllString(reqMsg, "")
	}
	e.caller.send(sbcPort, reqMsg)
	if inv := e.trunk.recvMatching(3*time.Second, forCall("xo"+variant, isRequest("INVITE"))); inv != "" {
		_, b, _ := strings.Cut(inv, "\r\n\r\n")
		return fmt.Sprintf("trunk=INVITE leaked=%t other=%t", leaks(b, e.ip), strings.Contains(b, "10.9.9.9") && !strings.Contains(b, "127.0.0.1"))
	}
	out := "trunk=none caller=" + firstLine(e.caller.recv(2*time.Second))
	if variant == "fqdn" || strings.HasPrefix(variant, "msrp") || variant == "altc" {
		time.Sleep(time.Second)
		out += " ng=" + strings.TrimPrefix(ngCount(), "calls=")
	}
	return out
}

// oddReply: a late-offer call whose 200 carries such a body. Reports whether the trunk's real address reached the caller.
func (e *env) oddReply(variant string) string {
	ct, extra, body, ok := odd(variant, e.ip, 41000)
	if !ok {
		return "FAIL unknown variant"
	}
	c := &call{id: "yo" + variant, fromTag: "fyo" + variant, ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	r := reply(inv, "200 OK", "ttyo"+variant, true)
	r = strings.ReplaceAll(r, "TRUNKIP", e.ip)
	head, _, _ := strings.Cut(r, "\r\n\r\n")
	head = strings.Replace(head, "Content-Type: application/sdp\r\n", "", 1) // reply() already added one
	head += "\r\n" + ct
	if extra != "" {
		head += "\r\n" + strings.TrimSuffix(extra, "\r\n")
	}
	msg := fixLength(head + "\r\n\r\n" + body)
	if strings.HasPrefix(variant, "trail-") {
		// Content-Length stays correct for the clean body; the leak sits after it, where nothing but
		// the checker looks (a reply is not sanity-checked, the media relay rewrites only Content-Length bytes)
		tail := map[string]string{"trail-c": "\x1cc=IN IP4 " + e.ip + "\r\n", "trail-ctl": " c=IN IP4 " + e.ip + "\r\n", "trail-bom": "\ufeffa=x-alt:" + e.ip + "\r\n", "trail-bare": e.ip + "\r\n"}[variant]
		msg += tail
	}
	if variant == "trailing-crlf" {
		msg += "\r\n"
	}
	if variant == "nocl" {
		// UDP may omit Content-Length: the body is the rest of the datagram
		msg = regexp.MustCompile(`(?mi)^Content-Length:[^\r\n]*\r\n`).ReplaceAllString(msg, "")
	}
	if variant == "dupcl-valid" {
		msg = strings.Replace(msg, "\r\n\r\n", "\r\nl: 5\r\n\r\n", 1)
	}
	if strings.HasPrefix(variant, "badhdr-") {
		bad := map[string]string{"plus": "Content-Length: +112", "list": "Content-Length: 112, 112", "via": "Via: @@@", "to": "To: <<<", "negcl": "Content-Length: -1", "dupcl": "Content-Length: 5", "l": "l: +5"}[strings.TrimPrefix(variant, "badhdr-")]
		msg = strings.Replace(msg, "\r\n\r\n", "\r\n"+bad+"\r\n\r\n", 1)
	}
	e.trunk.send(sbcPort, msg)
	got := e.caller.recvMatching(3*time.Second, isStatus("200"))
	if got == "" {
		return "caller=none"
	}
	_, b, _ := strings.Cut(got, "\r\n\r\n")
	out := fmt.Sprintf("caller=200 leaked=%t anchored=%t", leaks(b, e.ip), strings.Contains(b, "c=IN IP4 127.0.0.1"))
	if variant == "fqdn" || strings.HasPrefix(variant, "msrp") || variant == "altc" {
		time.Sleep(time.Second)
		out += " ng=" + strings.TrimPrefix(ngCount(), "calls=")
	}
	return out
}

// dupCL180: a body-less provisional reply with two Content-Length headers must not reach the caller (a
// downstream parser that takes the last value would read the next bytes on the connection as its body).
func (e *env) dupCL180(second string) string {
	c := &call{id: "dc1", fromTag: "fdc1", ip: e.ip}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	r := strings.ReplaceAll(reply(inv, "180 Ringing", "ttdc1", true), "TRUNKIP", e.ip)
	r = strings.Replace(r, "Content-Length: 0\r\n", "Content-Length: 0\r\n"+second+"\r\n", 1)
	e.trunk.send(sbcPort, r)
	if m := e.caller.recvMatching(2*time.Second, isStatus("180")); m != "" {
		return "caller180=relayed"
	}
	return "caller180=none"
}

// tcpNoCL: the caller is on TCP and the trunk (UDP) answers without Content-Length, which RFC 3261 allows over
// UDP. Every message the caller reads must state its body's length exactly once, and correctly. Kinds: "200",
// "183" (accepted), "bad" (a 200 whose SDP names the trunk's address as an attribute, so it is replaced),
// "486" (an error reply with an SDP), "replay" (the 200 sent twice: the second is replayed from the stored one).
func (e *env) tcpNoCL(kind string) string {
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(context.Background(), "tcp", net.JoinHostPort(e.ip, fmt.Sprint(sbcPort))) //nolint:gosec // a test probe dials the SBC under test
	if err != nil {
		return "FAIL dial " + err.Error()
	}
	defer func() { _ = conn.Close() }()
	c := &call{id: "tn" + kind, fromTag: "ftn" + kind, ip: e.ip}
	_, _ = conn.Write([]byte(strings.Replace(e.rawInvite(c), "SIP/2.0/UDP", "SIP/2.0/TCP", 1)))
	inv := e.trunk.recvMatching(3*time.Second, forCall("tn"+kind, isRequest("INVITE")))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	r := strings.ReplaceAll(reply(inv, "200 OK", "tttn"+kind, true), "TRUNKIP", e.ip)
	switch kind {
	case "183":
		r = strings.Replace(r, "SIP/2.0 200 OK", "SIP/2.0 183 Session Progress", 1)
	case "486":
		r = strings.Replace(r, "SIP/2.0 200 OK", "SIP/2.0 486 Busy Here", 1)
	case "bad":
		r = strings.Replace(r, "t=0 0\r\n", "t=0 0\r\na=x-alt:"+e.ip+"\r\n", 1)
	}
	r = regexp.MustCompile(`(?mi)^Content-Length:[^\r\n]*\r\n`).ReplaceAllString(r, "")
	e.trunk.send(sbcPort, r)
	if kind == "replay" {
		time.Sleep(700 * time.Millisecond)
		e.trunk.send(sbcPort, r)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
	var all []byte
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		all = append(all, buf[:n]...)
		if err != nil {
			break
		}
	}
	var parts []string
	for _, ix := range regexp.MustCompile(`(?m)^SIP/2\.0 `).FindAllStringIndex(string(all), -1) {
		parts = append(parts, string(all)[ix[1]:])
	}
	for i := 0; i+1 < len(parts); i++ { // a message ends where the next begins
		parts[i] = strings.TrimSuffix(parts[i], parts[i+1])
		parts[i] = parts[i][:len(parts[i])-len("SIP/2.0 ")]
	}
	codes, exact, leaked := []string{}, true, false
	for _, m := range parts {
		code, _, _ := strings.Cut(m, " ")
		if code == "100" {
			continue
		}
		head, body, _ := strings.Cut(m, "\r\n\r\n")
		cls := headers("X\r\n"+head, "Content-Length")
		good := len(cls) == 1
		if good {
			v, _ := strconv.Atoi(cls[0])
			good = v == len(body)
		}
		if !good {
			exact = false
			codes = append(codes, code+"!cl="+strings.Join(cls, "+")+"/"+fmt.Sprint(len(body)))
			continue
		}
		codes = append(codes, code)
		leaked = leaked || leaks(body, e.ip)
	}
	return fmt.Sprintf("caller=%s exact=%t leaked=%t", strings.Join(codes, ","), exact, leaked)
}

// fixLength rewrites Content-Length to the real body length after a test edited the body.
func fixLength(msg string) string {
	head, body, _ := strings.Cut(msg, "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.ToLower(l), "content-length:") {
			lines[i] = fmt.Sprintf("Content-Length: %d", len(body))
		}
	}
	return strings.Join(lines, "\r\n") + "\r\n\r\n" + body
}

// mpVariant: SDP plus PIDF where the SDP part's own header is spelled in a way the MIME rules allow
// (compact form, space before the colon, folded value) or the body carries a NUL. A standard parser at
// the trunk treats each of them as SDP, so the SBC must anchor each of them.
func (e *env) mpVariant(variant string) string {
	c := &call{id: "mp" + variant, fromTag: "fmp" + variant, ip: e.ip, multipart: true}
	msg := c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, "")
	part := "\r\nContent-Type: application/sdp\r\n"
	var repl string
	switch variant {
	case "compact":
		repl = "\r\nc: application/sdp\r\n"
	case "space":
		repl = "\r\nContent-Type : application/sdp\r\n"
	case "fold":
		repl = "\r\nContent-Type:\r\n application/sdp\r\n"
	case "nul":
		repl = "\r\nContent-Type: application/sdp\r\n"
		msg = strings.Replace(msg, "--bnd1\r\n", "\x00--bnd1\r\n", 1)
	default:
		return "FAIL unknown mp variant"
	}
	msg = fixLength(strings.Replace(msg, part, repl, 1))
	e.caller.send(sbcPort, msg)
	inv := e.trunk.recvMatching(3*time.Second, forCall("mp"+variant, isRequest("INVITE")))
	if inv == "" {
		return fmt.Sprintf("trunk=none caller=%q", firstLine(e.caller.recv(2*time.Second)))
	}
	_, body, _ := strings.Cut(inv, "\r\n\r\n")
	return fmt.Sprintf("trunk=INVITE leaked=%t pidf=%t", sdpLeak(e, body), strings.Contains(body, "<presence"))
}

// burst200: the trunk sends several identical 200s back to back (a late-offer call), faster than tm can put
// the transaction on wait: every copy must carry the same anchored port.
func (e *env) burst200() string {
	c := &call{id: "bu1", fromTag: "fbu1", ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	ok200 := fixLength(strings.ReplaceAll(reply(inv, "200 OK", "ttbu1", true), "TRUNKIP", e.ip))
	for i := 0; i < 3; i++ {
		e.trunk.send(sbcPort, ok200)
	}
	ports := map[string]bool{}
	n := 0
	for {
		m := e.caller.recvMatching(1500*time.Millisecond, isStatus("200"))
		if m == "" {
			break
		}
		n++
		ports[firstAudioPort(m)] = true
	}
	return fmt.Sprintf("caller200=%d ports=%d", n, len(ports))
}

// lateOfferNoACK: the caller never ACKs the late-offer 200; the dialog ends by the no-ACK timer and the
// media session must go with it.
func (e *env) lateOfferNoACK() string {
	c := &call{id: "na1", fromTag: "fna1", ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	e.trunkReply(inv, "200 OK", "ttna1", true)
	if e.caller.recvMatching(3*time.Second, isStatus("200")) == "" {
		return "FAIL no-200"
	}
	signal("answered")
	if !waitFor("go", 240*time.Second) {
		return "FAIL no-go-signal"
	}
	return ngCount()
}

// multipart: SDP plus a PIDF part must come out anchored with the PIDF part intact.
func (e *env) multipart() string {
	c := &call{id: "m1", fromTag: "fm1", ip: e.ip, multipart: true}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return fmt.Sprintf("trunk=none caller=%q", firstLine(e.caller.recv(2*time.Second)))
	}
	_, body, _ := strings.Cut(inv, "\r\n\r\n")
	return fmt.Sprintf("trunk=INVITE anchored=%t pidf=%t", e.anchored("\r\n\r\n"+body), strings.Contains(body, "<presence"))
}

// nestedBody is a multipart body of the named shape with sdpText as its one SDP part, and its Content-Type:
//
//	alt        multipart/alternative: a text part and the SDP
//	related    multipart/related: the SDP and a PIDF part
//	mixed-alt  multipart/mixed: a multipart/alternative (text, SDP) and a PIDF part
//	deep       the SDP four multiparts down (more than the SBC reads)
//	two-sdp    multipart/alternative with two SDP parts
//	alt-leak   multipart/alternative whose text part names an address as a media address
//	alt-cand   multipart/alternative whose text part holds an ICE candidate with a short-form address
//	pre-leak, pre-cand, pre-nbsp, pre-vt  the same lines as the alt- ones, in the preamble
//	reply-leak a good multipart/alternative request, answered with the pre-leak shape
//	mixed      the plain case that was always handled: multipart/mixed with the SDP as a part
func nestedBody(shape, sdpText string) (ct, body string) {
	part := func(b, typ, content string) string {
		return "--" + b + "\r\nContent-Type: " + typ + "\r\n\r\n" + content + "\r\n"
	}
	switch shape {
	case "alt":
		return "multipart/alternative;boundary=alt1", part("alt1", "text/plain", "hello") + part("alt1", "application/sdp", sdpText) + "--alt1--\r\n"
	case "related":
		return "multipart/related;boundary=rel1;type=\"application/sdp\"", part("rel1", "application/sdp", sdpText) + part("rel1", "application/pidf+xml", "<presence entity=\"pres:caller@x\"/>") + "--rel1--\r\n"
	case "mixed-alt":
		inner := part("alt1", "text/plain", "hello") + part("alt1", "application/sdp", sdpText) + "--alt1--"
		return "multipart/mixed;boundary=bnd1", part("bnd1", "multipart/alternative;boundary=alt1", inner) + part("bnd1", "application/pidf+xml", "<presence entity=\"pres:caller@x\"/>") + "--bnd1--\r\n"
	case "deep":
		l4 := part("d4", "application/sdp", sdpText) + "--d4--"
		l3 := part("d3", "multipart/mixed;boundary=d4", l4) + "--d3--"
		l2 := part("d2", "multipart/related;boundary=d3", l3) + "--d2--"
		return "multipart/mixed;boundary=d1", part("d1", "multipart/alternative;boundary=d2", l2) + "--d1--\r\n"
	case "alt-leak":
		// a text part that names the caller's real address as a media address: nothing rewrites it
		return "multipart/alternative;boundary=alt1", part("alt1", "text/plain", "c=IN IP4 192.0.2.77") + part("alt1", "application/sdp", sdpText) + "--alt1--\r\n"
	case "alt-cand":
		// a candidate line in a text part, with the address written as a short form that no address check reads
		return "multipart/alternative;boundary=alt1", part("alt1", "text/plain", "a=candidate:1 1 UDP 2130706431 10.0.5 40000 typ host") + part("alt1", "application/sdp", sdpText) + "--alt1--\r\n"
	case "alt-nbsp":
		// the same, with non-breaking spaces between the fields of the connection line
		return "multipart/alternative;boundary=alt1", part("alt1", "text/plain", "c=IN\u00a0IP4\u00a0evil.example") + part("alt1", "application/sdp", sdpText) + "--alt1--\r\n"
	case "alt-vt":
		// the same, after a vertical tab, which some parsers take for a line end
		return "multipart/alternative;boundary=alt1", part("alt1", "text/plain", "hello\vc=IN IP4 evil.example") + part("alt1", "application/sdp", sdpText) + "--alt1--\r\n"
	// the same four lines in the preamble, which is not a part: nothing rewrites it, so these are refused
	case "pre-leak", "pre-cand", "pre-nbsp", "pre-vt":
		line := map[string]string{"pre-leak": "c=IN IP4 192.0.2.77", "pre-cand": "a=candidate:1 1 UDP 2130706431 10.0.5 40000 typ host", "pre-nbsp": "c=IN\u00a0IP4\u00a0evil.example", "pre-vt": "hello\vc=IN IP4 evil.example"}[shape]
		return "multipart/alternative;boundary=alt1", line + "\r\n" + part("alt1", "text/plain", "hello") + part("alt1", "application/sdp", sdpText) + "--alt1--\r\n"
	case "two-sdp":
		return "multipart/alternative;boundary=alt1", part("alt1", "application/sdp", sdpText) + part("alt1", "application/sdp", strings.ReplaceAll(sdpText, "40000", "40002")) + "--alt1--\r\n"
	}
	return "multipart/mixed;boundary=bnd1", part("bnd1", "application/sdp", sdpText) + part("bnd1", "application/pidf+xml", "<presence entity=\"pres:caller@x\"/>") + "--bnd1--\r\n"
}

// nested sends an INVITE whose SDP is in a multipart of the given shape and, when the trunk gets it, answers it the same way. What is reported: whether the SDP
// was anchored on the relay in each direction, and whether every byte of the body outside the SDP part arrived as it was sent (the parts, their headers, the
// boundaries) and the Content-Type with it.
func (e *env) nested(shape string) string {
	// p183-SHAPE: the trunk answers with a 183 (early media) carrying the SDP in that shape, and then with the 200 without a body
	status, code := "200 OK", "200"
	if rest, ok := strings.CutPrefix(shape, "p183-"); ok {
		shape, status, code = rest, "183 Session Progress", "183"
	}
	ansShape := shape
	if shape == "reply-leak" {
		shape, ansShape = "alt", "pre-leak"
	}
	c := &call{id: "nm1", fromTag: "fnm1", ip: e.ip, nested: shape}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		refusal := e.caller.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 4") || strings.HasPrefix(m, "SIP/2.0 5") })
		return fmt.Sprintf("trunk=none caller=%q", firstLine(refusal))
	}
	wantCT, wantBody := nestedBody(shape, sdp(c.ip, 40000))
	pre, post, _ := strings.Cut(wantBody, sdp(c.ip, 40000))
	_, gotBody, _ := strings.Cut(inv, "\r\n\r\n")
	cl := ""
	if h := headers(inv, "Content-Length"); len(h) == 1 {
		cl = strings.TrimSpace(h[0])
	}
	out := fmt.Sprintf("trunk=INVITE cl=%t anchored=%t kept=%t ct=%t", cl == fmt.Sprint(len(gotBody)), e.anchored("\r\n\r\n"+gotBody), strings.HasPrefix(gotBody, pre) && strings.HasSuffix(strings.TrimRight(gotBody, "\r\n"), strings.TrimRight(post, "\r\n")), strings.Contains(inv, "Content-Type: "+wantCT))
	// the answer, in the same shape
	ansCT, ansBody := nestedBody(ansShape, sdp("TRUNKIP", 41000))
	ans := reply(inv, status, "ttnm1", true)
	head, _, _ := strings.Cut(ans, "\r\n\r\n")
	var lines []string
	for _, l := range strings.Split(head, "\r\n") {
		if !strings.HasPrefix(strings.ToLower(l), "content-type:") {
			lines = append(lines, l)
		}
	}
	ans = strings.Join(lines, "\r\n") + "\r\nContent-Type: " + ansCT + "\r\n\r\n" + strings.ReplaceAll(ansBody, "TRUNKIP", e.ip)
	e.lastTrunkMsg = fixLength(ans)
	e.trunk.send(sbcPort, e.lastTrunkMsg)
	ok200 := e.caller.recvMatching(3*time.Second, isStatus(code))
	if ok200 == "" {
		return out + " answer=none"
	}
	if ansShape != shape {
		return out + fmt.Sprintf(" answer_leak=%t answer_anchored=%t", strings.Contains(ok200, "192.0.2.77"), e.anchored(ok200))
	}
	apre, apost, _ := strings.Cut(strings.ReplaceAll(ansBody, "TRUNKIP", e.ip), sdp(e.ip, 41000))
	_, okBody, _ := strings.Cut(ok200, "\r\n\r\n")
	return out + fmt.Sprintf(" answer_anchored=%t answer_kept=%t answer_ct=%t", e.anchored(ok200), strings.HasPrefix(okBody, apre) && strings.HasSuffix(strings.TrimRight(okBody, "\r\n"), strings.TrimRight(apost, "\r\n")), strings.Contains(ok200, "Content-Type: "+ansCT))
}

// nestedInDialog: a call is established, then the caller's re-INVITE (or UPDATE) carries its SDP in a nested multipart, and the trunk answers in the same
// shape. It prints what the trunk saw and what the caller got, as nested does for the first INVITE; a refused request prints trunk=none, the caller's
// answer and whether the call's media survived.
func (e *env) nestedInDialog(method, shape string) string {
	known := map[string]bool{"alt": true, "related": true, "mixed-alt": true, "mixed": true, "two-sdp": true, "deep": true, "alt-leak": true, "alt-cand": true, "alt-nbsp": true, "alt-vt": true, "pre-leak": true, "pre-cand": true, "pre-nbsp": true, "pre-vt": true}
	if !known[shape] {
		return "FAIL unknown shape " + shape
	}
	id := "nd-" + method + "-" + shape
	c, rr, ok := e.establish(id)
	if !ok {
		return "FAIL establish"
	}
	ansShape := shape
	c.nested = shape
	c.offerPort = 40010 // not the port of the first offer: a refused re-offer that the relay had applied would show
	verb := "INVITE"
	if method == "update" {
		verb = "UPDATE"
	}
	e.caller.send(sbcPort, c.request(verb, fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+id, 2, []string{rr}, ""))
	req := e.trunk.recvMatching(3*time.Second, forCall(c.id, func(m string) bool { return strings.HasPrefix(m, verb+" ") && strings.Contains(m, "CSeq: 2 "+verb) }))
	if req == "" {
		refusal := e.caller.recvMatching(3*time.Second, forCall(c.id, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 4") || strings.HasPrefix(m, "SIP/2.0 5") }))
		// moved: the relay took the refused offer (its port 40010) as the caller's new endpoint
		return fmt.Sprintf("trunk=none caller=%q media=%s moved=%s", firstLine(refusal), ngKnows(c.id+"@probe", c.fromTag), ngMoved(c.id+"@probe", "40010"))
	}
	wantCT, wantBody := nestedBody(shape, sdp(c.ip, c.port()))
	pre, post, _ := strings.Cut(wantBody, sdp(c.ip, c.port()))
	_, gotBody, _ := strings.Cut(req, "\r\n\r\n")
	cl := ""
	if h := headers(req, "Content-Length"); len(h) == 1 {
		cl = strings.TrimSpace(h[0])
	}
	out := fmt.Sprintf("trunk=%s cl=%t anchored=%t kept=%t ct=%t", verb, cl == fmt.Sprint(len(gotBody)), e.anchored("\r\n\r\n"+gotBody),
		strings.HasPrefix(gotBody, pre) && strings.HasSuffix(strings.TrimRight(gotBody, "\r\n"), strings.TrimRight(post, "\r\n")), strings.Contains(req, "Content-Type: "+wantCT))
	ansCT, ansBody := nestedBody(ansShape, sdp("TRUNKIP", 41000))
	ans := reply(req, "200 OK", "tt"+id, true)
	head, _, _ := strings.Cut(ans, "\r\n\r\n")
	var lines []string
	for _, l := range strings.Split(head, "\r\n") {
		if !strings.HasPrefix(strings.ToLower(l), "content-type:") {
			lines = append(lines, l)
		}
	}
	ans = strings.ReplaceAll(strings.Join(lines, "\r\n")+"\r\nContent-Type: "+ansCT+"\r\n\r\n"+strings.ReplaceAll(ansBody, "TRUNKIP", e.ip), "TRUNKIP", e.ip)
	e.trunk.send(sbcPort, fixLength(ans))
	ok200 := e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("200")))
	if ok200 == "" {
		return out + " answer=none"
	}
	apre, apost, _ := strings.Cut(strings.ReplaceAll(ansBody, "TRUNKIP", e.ip), sdp(e.ip, 41000))
	_, okBody, _ := strings.Cut(ok200, "\r\n\r\n")
	return out + fmt.Sprintf(" answer_anchored=%t answer_kept=%t answer_ct=%t", e.anchored(ok200), strings.HasPrefix(okBody, apre) && strings.HasSuffix(strings.TrimRight(okBody, "\r\n"), strings.TrimRight(apost, "\r\n")), strings.Contains(ok200, "Content-Type: "+ansCT))
}

// nestedLateACK: a late-offer call (the INVITE has no SDP): the trunk's 200 carries the offer, and the caller's ACK carries its answer in a nested multipart of
// the given shape. It prints what the trunk saw as it does for the INVITE: a refused ACK prints trunk=none.
func (e *env) nestedLateACK(shape string) string {
	id := "la-" + shape
	c := &call{id: id, fromTag: "f" + id, ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("INVITE")))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	r := fixLength(strings.ReplaceAll(reply(inv, "200 OK", "tt"+id, true), "TRUNKIP", e.ip))
	e.trunk.send(sbcPort, r)
	ok200 := e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("200")))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return "FAIL no-200"
	}
	ct, body := nestedBody(shape, sdp(c.ip, 40000))
	ack := strings.Replace(c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+id, 1, []string{rrs[0]}, "Content-Type: "+ct+"\r\n"),
		"Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body), 1)
	e.caller.send(sbcPort, ack)
	got := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("ACK")))
	if got == "" {
		return fmt.Sprintf("trunk=none media=%s moved40000=%s moved40002=%s", ngKnows(c.id+"@probe", c.fromTag), ngMoved(c.id+"@probe", "40000"), ngMoved(c.id+"@probe", "40002"))
	}
	pre, post, _ := strings.Cut(body, sdp(c.ip, 40000))
	_, gotBody, _ := strings.Cut(got, "\r\n\r\n")
	cl := ""
	if h := headers(got, "Content-Length"); len(h) == 1 {
		cl = strings.TrimSpace(h[0])
	}
	return fmt.Sprintf("trunk=ACK moved40000=%s cl=%t anchored=%t kept=%t ct=%t", ngMoved(c.id+"@probe", "40000"), cl == fmt.Sprint(len(gotBody)), e.anchored("\r\n\r\n"+gotBody),
		strings.HasPrefix(gotBody, pre) && strings.HasSuffix(strings.TrimRight(gotBody, "\r\n"), strings.TrimRight(post, "\r\n")), strings.Contains(got, "Content-Type: "+ct))
}

// nestedPRACK: a late-offer call whose reliable 183 carries the offer; the caller's PRACK carries its answer in a nested multipart. What the trunk saw of the
// PRACK is printed as nestedLateACK does for the ACK.
func (e *env) nestedPRACK(shape string) string {
	id := "pr-" + shape
	c := &call{id: id, fromTag: "f" + id, ip: e.ip, noSDP: true}
	e.caller.send(sbcPort, strings.Replace(e.rawInvite(c), "Content-Length: 0", "Supported: 100rel\r\nContent-Length: 0", 1))
	inv := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("INVITE")))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	r := fixLength(strings.ReplaceAll(reply(inv, "183 Session Progress", "tt"+id, true), "TRUNKIP", e.ip))
	offer := sdp(e.ip, 41000)
	r = strings.Replace(r, "Content-Length: 0\r\n\r\n", fmt.Sprintf("Require: 100rel\r\nRSeq: 1\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", len(offer), offer), 1)
	e.trunk.send(sbcPort, r)
	p183 := e.caller.recvMatching(3*time.Second, forCall(c.id, isStatus("183")))
	rrs := headers(p183, "Record-Route")
	if p183 == "" || len(rrs) == 0 {
		return "FAIL no-183"
	}
	ct, body := nestedBody(shape, sdp(c.ip, 40000))
	pr := strings.Replace(c.request("PRACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "tt"+id, 2, []string{rrs[0]}, "RAck: 1 1 INVITE\r\nContent-Type: "+ct+"\r\n"),
		"Content-Length: 0\r\n\r\n", fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body), 1)
	e.caller.send(sbcPort, pr)
	got := e.trunk.recvMatching(3*time.Second, forCall(c.id, isRequest("PRACK")))
	if got == "" {
		refusal := e.caller.recvMatching(3*time.Second, forCall(c.id, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 4") || strings.HasPrefix(m, "SIP/2.0 5") }))
		return fmt.Sprintf("trunk=none caller=%q media=%s moved40000=%s moved40002=%s", firstLine(refusal), ngKnows(c.id+"@probe", c.fromTag), ngMoved(c.id+"@probe", "40000"), ngMoved(c.id+"@probe", "40002"))
	}
	pre, post, _ := strings.Cut(body, sdp(c.ip, 40000))
	_, gotBody, _ := strings.Cut(got, "\r\n\r\n")
	cl := ""
	if h := headers(got, "Content-Length"); len(h) == 1 {
		cl = strings.TrimSpace(h[0])
	}
	return fmt.Sprintf("trunk=PRACK moved40000=%s cl=%t anchored=%t kept=%t ct=%t", ngMoved(c.id+"@probe", "40000"), cl == fmt.Sprint(len(gotBody)), e.anchored("\r\n\r\n"+gotBody),
		strings.HasPrefix(gotBody, pre) && strings.HasSuffix(strings.TrimRight(gotBody, "\r\n"), strings.TrimRight(post, "\r\n")), strings.Contains(got, "Content-Type: "+ct))
}

// reinviteReject: the trunk refuses a re-INVITE; the established call's media must survive.
func (e *env) reinviteReject() string {
	c, rr, ok := e.establish("r1")
	if !ok {
		return "FAIL establish"
	}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttr1", 2, []string{rr}, ""))
	inv := e.trunk.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "INVITE ") && strings.Contains(m, "CSeq: 2 INVITE") })
	if inv == "" {
		return "FAIL reinvite-not-relayed"
	}
	e.trunkReply(inv, "488 Not Acceptable Here", "", false)
	got := firstLine(e.caller.recvMatching(3*time.Second, isStatus("488")))
	return fmt.Sprintf("reinvite=%q media=%s", got, ngKnows(c.id+"@probe", c.fromTag))
}

func (e *env) freshAbuse() string {
	c := &call{id: "z9", fromTag: "fz9", ip: e.ip}
	victimURI := fmt.Sprintf("sip:target@%s:%d", e.ip, victimPort)
	routes := []string{fmt.Sprintf("<sip:%s:%d;lr>", e.ip, sbcPort), fmt.Sprintf("<sip:%s:%d;lr>", e.ip, victimPort)}
	e.caller.send(sbcPort, c.request("INVITE", victimURI, "t1", 1, routes, ""))
	first := firstLine(e.caller.recv(3 * time.Second))
	victim := "none"
	if m := e.victim.recv(1 * time.Second); m != "" {
		victim = firstLine(m)
	}
	return fmt.Sprintf("first=%q victim=%s", first, victim)
}

func (e *env) single(scenario string) string {
	c := &call{id: scenario, fromTag: "f" + scenario, ip: e.ip}
	var msg string
	switch scenario {
	case "options":
		msg = fmt.Sprintf("OPTIONS sip:%s:%d SIP/2.0\r\nVia: %s\r\nMax-Forwards: 70\r\nFrom: <sip:p@%s>;tag=o1\r\nTo: <sip:%s>\r\nCall-ID: opt@probe\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
			e.ip, sbcPort, c.via(), e.ip, e.ip)
	case "foreign-ruri":
		msg = c.request("INVITE", "sip:15551234567@evil.example", "", 1, nil, "")
	case "no-route":
		msg = c.request("INVITE", fmt.Sprintf("sip:99999@%s:%d", e.ip, sbcPort), "", 1, nil, "")
	case "routable-invite":
		msg = c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, "")
	}
	e.caller.send(sbcPort, msg)
	if l := firstLine(e.caller.recv(3 * time.Second)); l != "" {
		return l
	}
	return "NO RESPONSE"
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: siprobe SBC_IP SCENARIO")
		os.Exit(2)
	}
	if os.Args[2] == "ctl-pipe" { // the control socket on stdin and stdout, for a test outside the container; binds no SIP port
		var d net.Dialer
		conn, err := d.DialContext(context.Background(), "unix", "/run/kamailio/kamailio_ctl")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		go func() {
			_, _ = io.Copy(conn, os.Stdin)
			_ = conn.Close() // the test has gone: so does this
		}()
		_, _ = io.Copy(os.Stdout, conn)
		return
	}
	if how, ok := strings.CutPrefix(os.Args[2], "end-kamailio:"); ok {
		fmt.Println("RESULT " + endKamailio(how))
		return
	}
	if os.Args[2] == "await-sbc" {
		fmt.Println("RESULT " + awaitSBC(os.Args[1]))
		return
	}
	// the servers of the LoST tests bind no SIP port
	if os.Args[2] == "lost-server" {
		fmt.Fprintln(os.Stderr, lostServer(os.Args[1]))
		os.Exit(1)
	}
	if os.Args[2] == "loc-server" {
		fmt.Fprintln(os.Stderr, locServer(os.Args[1]))
		os.Exit(1)
	}
	if mode, ok := strings.CutPrefix(os.Args[2], "fake-sidecar:"); ok {
		fmt.Fprintln(os.Stderr, fakeSidecar(mode))
		os.Exit(1)
	}
	if os.Args[2] == "dns-sink" { // binds no SIP port either: it stands beside the scenarios
		fmt.Println("RESULT " + dnsSink())
		return
	}
	e, err := newEnv(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var res string
	if res, ok := e.limitScenario(os.Args[2]); ok {
		fmt.Println("RESULT " + res)
		return
	}
	if res, ok := e.silentScenario(os.Args[2]); ok {
		fmt.Println("RESULT " + res)
		return
	}
	if res, ok := e.lostScenario(os.Args[2]); ok {
		fmt.Println("RESULT " + res)
		return
	}
	if res, ok := e.msrpScenario(os.Args[2]); ok {
		fmt.Println("RESULT " + res)
		return
	}
	if res, ok := e.listScenario(os.Args[2]); ok {
		fmt.Println("RESULT " + res)
		return
	}
	if res, ok := e.sosFromScenario(os.Args[2]); ok {
		fmt.Println("RESULT " + res)
		return
	}
	if res, ok := e.keepScenario(os.Args[2]); ok {
		fmt.Println("RESULT " + res)
		return
	}
	if res, ok := e.forkScenario(os.Args[2]); ok {
		fmt.Println("RESULT " + res)
		return
	}
	if kind, ok := strings.CutPrefix(os.Args[2], "refer:"); ok {
		fmt.Println("RESULT " + e.refer(kind))
		return
	}
	if res, ok := e.numberScenario(os.Args[2]); ok {
		fmt.Println("RESULT " + res)
		return
	}
	if shape, ok := strings.CutPrefix(os.Args[2], "nena-shape:"); ok { // nena-shape:FLAGS, see nenaBody
		fmt.Println("RESULT " + e.nenaShape(shape))
		return
	}
	// tls-media:<caller>:<answer>:<reinvite>[:end|:bye|:restart]; "end" makes the caller ACK the answer and watch for a BYE from the SBC, "bye" makes it ACK and then hang up
	if parts := strings.Split(os.Args[2], ":"); (len(parts) == 4 || (len(parts) == 5 && (parts[4] == "end" || parts[4] == "bye" || parts[4] == "restart"))) && parts[0] == "tls-media" {
		after := ""
		if len(parts) == 5 {
			after = parts[4]
		}
		fmt.Println("RESULT " + e.tlsMedia(parts[1], parts[2], parts[3], after))
		return
	}
	if number, ok := strings.CutPrefix(os.Args[2], "media-source:"); ok { // see mediasource.go
		fmt.Println("RESULT " + e.mediaSource(number))
		return
	}
	if rest, ok := strings.CutPrefix(strings.TrimPrefix(os.Args[2], "hold-"), "codec-call:"); ok { // codec-call:OFFER:ANSWER, see codec.go
		offer, rest, _ := strings.Cut(rest, ":")
		answer, reinvite, _ := strings.Cut(rest, ":")
		fmt.Println("RESULT " + e.codecCall(offer, answer, reinvite, strings.HasPrefix(os.Args[2], "hold-")))
		return
	}
	if rest, ok := strings.CutPrefix(os.Args[2], "record-call:"); ok { // record-call:OFFER:ANSWER:TAKES, see record.go
		p := strings.Split(rest, ":")
		if len(p) != 3 {
			os.Exit(2)
		}
		fmt.Println("RESULT " + e.recordCall(p[0], p[1], p[2]))
		return
	}
	if count, ok := strings.CutPrefix(os.Args[2], "hold-many:"); ok {
		n, err := strconv.Atoi(count)
		if err != nil || n < 1 || n > 20000 {
			os.Exit(2)
		}
		fmt.Println("RESULT " + e.holdMany(n))
		return
	}
	if rest, ok := strings.CutPrefix(os.Args[2], "nested-"); ok { // nested-reinvite:SHAPE and nested-update:SHAPE
		if method, shape, ok := strings.Cut(rest, ":"); ok && (method == "reinvite" || method == "update") {
			fmt.Println("RESULT " + e.nestedInDialog(method, shape))
			return
		} else if ok && method == "lateack" {
			fmt.Println("RESULT " + e.nestedLateACK(shape))
			return
		} else if ok && method == "prack" {
			fmt.Println("RESULT " + e.nestedPRACK(shape))
			return
		}
	}
	if list, ok := strings.CutPrefix(os.Args[2], "dial="); ok { // dial=<number>,<number>,...
		fmt.Println("RESULT " + e.dial(strings.Split(list, ",")))
		return
	}
	switch os.Args[2] {
	case "failover":
		res = e.failover()
	case "last-resort":
		res = e.lastResort()
	case "last-resort-911":
		res = e.lastResort911()
	case "cac":
		res = e.cac()
	case "preempt":
		res = e.preempt()
	case "cps":
		res = e.cps()
	case "cps-replay":
		res = e.cpsReplay()
	case "redirect":
		res = e.redirect()
	case "redirect-reinvite":
		res = e.redirectReinvite()
	case "topology-proxies": // three proxies in front of the caller, two of them in one line
		p := "<sip:" + topoCallerProxy
		e.topoRR = "Record-Route: " + p + ";lr>\r\nRecord-Route: " + p + ":5061;lr>, " + p + ":5062;lr>\r\n"
		res = e.topologyCall()
	case "topology-quoted": // a proxy with a name that holds a comma and an escaped quote
		e.topoRR = "Record-Route: \"a, \\\"b\\\", c\" <sip:" + topoCallerProxy + ";lr>\r\n"
		res = e.topologyCall()
	case "replay-from-stranger":
		res = e.replayed()
	case "topology":
		res = e.topologyCall()
	case "topology-contacts":
		res = e.topologyContacts()
	case "topology-sbc-ends-nocl":
		e.trunkNoCL = true
		res = e.topologySBCEnds()
	case "topology-sbc-ends":
		res = e.topologySBCEnds()
	case "topology-via-steer":
		res = e.topologyViaSteer()
	case "topology-edges":
		res = e.topologyEdges()
	case "topology-forged":
		res = e.topologyForged()
	case "normal-call":
		res = e.normalCall()
	case "confirmed-abuse":
		res = e.confirmedAbuse()
	case "early-abuse":
		res = e.earlyAbuse()
	case "fresh-abuse":
		res = e.freshAbuse()
	case "hold-call":
		res = e.holdCall()
	case "moved-caller", "moved-trunk", "moved-sbc", "moved-back-caller", "moved-back-sbc", "moved-reinvite":
		res = e.movedCall(strings.TrimPrefix(os.Args[2], "moved-"))
	case "moved-far-caller", "moved-far-trunk", "moved-far-reinvite":
		res = e.movedFar(strings.TrimPrefix(os.Args[2], "moved-far-"))
	case "moved-late-caller", "moved-late-trunk", "moved-late-sbc":
		res = e.movedLate(strings.TrimPrefix(os.Args[2], "moved-late-"))
	case "ring-held":
		res = e.ringHeld()
	case "moved-preempt":
		res = e.movedPreempt()
	case "moved-regular-sbc":
		e.trunkLate = time.Second
		res = e.movedCall("sbc")
	case "relay-late":
		res = e.relaySession("ml1@probe", "ttml1")
	case "moved-named-sbc":
		res = e.movedNamed()
	case "moved-ringing":
		res = e.movedRinging()
	case "many-calls":
		res = e.manyCalls(400)
	case "call-media":
		res = e.callMedia()
	case "hold-emergency-call":
		res = e.holdEmergencyCall()
	case "quiesce-retransmit":
		res = e.quiesceRetransmit()
	case "forced-end":
		res = e.forcedEnd()
	case "forced-ringing":
		res = e.forcedRinging(false)
	case "forced-ringing-update":
		res = e.forcedRinging(true)
	case "quiesce-hold":
		res = e.quiesceHold()
	case "answer-media-failure":
		res = e.answerMediaFailure()
	case "via-1", "via-2", "via-3":
		res = e.viaOfCall(strings.TrimPrefix(os.Args[2], "via-") + "5551234567")
	case "reject-initial":
		res = e.rejectInitial()
	case "reinvite-reject-sdp":
		res = e.reinviteRejectBody("488 Not Acceptable Here", "application/sdp", sdp(e.ip, 41500))
	case "reinvite-reject-text":
		res = e.reinviteRejectBody("491 Request Pending", "text/plain", "try again later")
	case "lateoffer-retransmit":
		res = e.lateOfferRetransmit()
	case "distribution":
		res = e.distribution(100, "15551234567")
	case "distribution-911":
		res = e.distribution(60, "911")
	case "dialog-end-media":
		res = e.dialogEndMedia()
	case "lateoffer-call-bye-caller":
		res = e.lateOfferCall("caller")
	case "lateoffer-call-bye-trunk":
		res = e.lateOfferCall("trunk")
	case "tag-with-parameters":
		res = e.tagWithParameters()
	case "trunk-tag-with-parameters":
		res = e.trunkTagWithParameters()
	case "reply-names-another-call":
		res = e.replyNamesAnotherCall()
	case "answer-names-another-call":
		res = e.answerNamesAnotherCall()
	case "license-cap":
		res = e.licenseCap()
	case "long-ring-cancel":
		res = e.longRingCancel()
	case "long-ring-number", "long-ring-marker", "long-ring-regular", "long-ring-number-100", "long-ring-marker-far", "long-ring-number-far", "long-ring-regular-far":
		kind, rest, _ := strings.Cut(strings.TrimPrefix(os.Args[2], "long-ring-"), "-")
		first := "180 Ringing"
		if rest == "100" {
			first = "100 Trying"
		}
		res = e.longRing(kind, first, rest == "far")
	case "license-burst":
		res = e.licenseBurst()
	case "shared-call-id":
		res = e.sharedCallID()
	case "late-offer-call-sbc":
		res = e.lateOfferCall("sbc")
	case "lateoffer-183-other-tag":
		res = e.lateOffer183Then("other-tag")
	case "lateoffer-183-timeout":
		res = e.lateOffer183Then("timeout")
	case "lateoffer-183-486":
		res = e.lateOffer183486()
	case "info-multipart":
		res = e.infoMultipart()
	case "bye-sdp":
		res = e.byeSDP()
	case "info-trickle", "info-trickle-fqdn", "info-trickle-numeric", "info-trickle-mdns", "info-trickle-remote", "info-trickle-raddr", "info-trickle-json", "info-trickle-spaced", "info-trickle-sep-cr", "info-trickle-sep-vt", "info-trickle-sep-nbsp", "info-trickle-sep-nel", "info-trickle-json-crlf", "info-trickle-plain-cand", "info-trickle-json-key", "info-trickle-json-twice", "info-trickle-cdata", "info-trickle-pct", "info-trickle-plural-attr", "info-trickle-after-space", "info-trickle-pct20", "info-trickle-formfeed", "info-trickle-amp-remote", "info-trickle-pct-upper", "info-trickle-signed", "info-trickle-json-tabs", "info-trickle-tab-remote", "info-trickle-json-escaped", "info-trickle-json-nested", "info-trickle-ns-element", "bye-trickle", "bye-trickle-fqdn":
		meth, variant, _ := strings.Cut(os.Args[2], "-trickle")
		res = e.trickleIn(strings.ToUpper(meth), strings.TrimPrefix(variant, "-"))
	case "acl-invite":
		res = e.aclInvite()
	case "acl-invite-911":
		res = e.aclInviteTo("911")
	case "first-invite-911":
		res = e.firstInviteTo("911")
	case "route-invite":
		res = e.routeInvite()
	case "flood-unknown":
		res = e.floodUnknown()
	case "flood-trusted":
		res = e.floodTrusted()
	case "flood-global":
		res = e.floodGlobal()
	case "flood-starve":
		res = e.floodStarve()
	case "retransmit-after-burst":
		res = e.retransmitAfterBurst()
	case "flood-cap":
		res = e.floodCap()
	case "to-tagged-options":
		res = e.toTagged("options")
	case "to-tagged-maxfwd":
		res = e.toTagged("maxfwd")
	case "banned-bye":
		res = e.bannedBye()
	case "tls-invite-peer@srtp", "tls-invite-peer", "tls-invite-peer-cn", "tls-invite-peer-other", "tls-invite-client", "tls-invite-":
		cert, kind, _ := strings.Cut(strings.TrimPrefix(os.Args[2], "tls-invite-"), "@") // "peer@srtp": the caller's SDP is of that kind
		res = e.tlsInvite(cert, kind)
	case "tls-listener":
		res = e.tlsListener()
	case "tls-conn-limit":
		res = e.tlsConnLimit()
	case "tls-trunk":
		res = e.tlsTrunk("trunk")
	case "tls-back":
		res = e.tlsBack()
	case "tls-old", "tls-old-other":
		res = e.tlsOld(map[string]string{"tls-old": "trunk", "tls-old-other": "other-trunk"}[os.Args[2]])
	case "tls-alt":
		res = e.tlsAlt()
	case "tls-alt-none":
		res = e.tlsAltNone()
	case "tls-trunk-untrusted":
		res = e.tlsTrunk("untrusted-trunk")
	case "tls-trunk-wild":
		res = e.tlsTrunk("wild-trunk")
	case "retransmit-slow":
		res = e.retransmitSlow()
	case "stranger-flood":
		res = e.strangerFlood()
	case "options-then-invite":
		res = e.optionsThenInvite()
	case "leak-burst":
		res = e.leakBurst()
	case "reply-trickle-799":
		ctype, body, _ := e.trickleBody("plain-cand")
		res = e.reinviteRejectBody("799 Odd", ctype, body)
	case "reply-sdp-799":
		res = e.reinviteRejectBody("799 Odd", "application/sdp", sdp(e.ip, 41500))
	case "pidf-gap-1c":
		res = e.timedPidf(strings.Repeat("candidate:"+strings.Repeat("\x1c", 390)+"\n", 75))
	case "pidf-gap-nbsp":
		res = e.timedPidf(strings.Repeat("candidate:"+strings.Repeat("\xc2\xa0", 190)+"\n", 75))
	case "pidf-gap-shape":
		res = e.timedPidf(strings.Repeat("candidate:"+strings.Repeat("\x1c", 60)+"1 a 1 "+strings.Repeat("\x1c", 60)+"\n", 200))
	case "pidf-gap-spaces":
		res = e.timedPidf(strings.Repeat("a"+strings.Repeat(" ", 2900)+"=", 9))
	case "reply-trickle-ip", "reply-trickle-fqdn", "reply-trickle-json", "reply-trickle-remote":
		res = e.trickleReply(strings.TrimPrefix(os.Args[2], "reply-trickle-"))
	case "stale-200":
		res = e.stale200(false)
	case "invented-200":
		res = e.stale200(true)
	case "pidf-only":
		res = e.pidfOnly("")
	case "pidf-word":
		res = e.pidfOnly("Candidate Training Centre")
	case "pidf-word-colon":
		res = e.pidfOnly("Candidate: Training Hall")
	case "pidf-word-assign":
		res = e.pidfOnly("Option A = Candidate: Smith")
	case "pidf-word-attr":
		res = e.pidfOnly("<div data-candidate=\"yes\"><x:candidate-info/></div>")
	case "cancel-indialog":
		res = e.cancelInDialog()
	case "pidf-word-aeq":
		res = e.pidfOnly("x\r\na = Candidates: none")
	case "pidf-nl-runs":
		start := time.Now()
		res = e.pidfOnly(strings.Repeat(strings.Repeat("\n", 3000)+"x", 9)) + fmt.Sprintf(" ms=%d", time.Since(start).Milliseconds())
	case "pidf-word-plural":
		res = e.pidfOnly("Candidates=Hall; the candidate: home office")
	case "cancel-sdp", "cancel-body-noct":
		res = e.cancelWithBody(os.Args[2])
	case "late-trickle":
		res = e.lateTrickle()
	case "ice-offer":
		res = e.iceOffer()
	case "retransmit-200":
		res = e.retransmit200()
	case "large-answer-12000":
		res = e.largeAnswer(12000)
	case "large-answer-30000":
		res = e.largeAnswer(30000)
	case "large-reanswer":
		res = e.largeReAnswer(12000)
	case "large-fork-answer":
		res = e.largeForkAnswer(12000)
	case "large-emergency-answer":
		res = e.largeEmergencyAnswer(12000)
	case "forged-late-200":
		res = e.forgedLate200()
	case "unresolvable":
		res = e.unresolvable()
	case "ng-count":
		res = ngCount()
	case "options-sdp":
		res = e.optionsSDP()
	case "options-reply":
		res = e.optionsReply()
	case "ring-wait":
		res = e.ringWait()
	case "forged-reply":
		res = e.forgedReply()
	case "no-branch":
		res = e.tampered("nb1", func(m string) string { return strings.Replace(m, ";branch=z9hG4bKnb11", "", 1) })
	case "bad-cookie":
		res = e.tampered("bc1", func(m string) string { return strings.Replace(m, "z9hG4bK", "abc", 1) })
	case "dup-tag":
		res = e.tampered("dt1", func(m string) string { return strings.Replace(m, ";tag=fdt1", ";tag=fdt1;tag=other", 1) })
	case "no-from-tag":
		res = e.noFromTag()
	case "empty-callid":
		res = e.emptyCallID()
	case "retransmit":
		res = e.retransmit()
	case "cancel-early":
		res = e.cancelEarly()
	case "xo-part-space", "xo-part-tab", "xo-part-fold", "xo-nul-two-sdp", "xo-spaced-two-sdp", "xo-encoding-two", "xo-altc6", "xo-xalt6", "xo-xmapped", "xo-sver", "xo-msrp-host", "xo-v0-neighbor", "xo-hidden-v6", "xo-hidden-host", "xo-boundary-eat", "xo-nul-attr", "xo-nocl", "xo-latin1", "xo-cname-utf8", "xo-sep-u3000", "xo-sep-nbsp8", "xo-sep-nbsp1", "xo-sep-nel8", "xo-sep-bom", "xo-sep-u2005", "xo-cname-ascii", "xo-redos-cname", "xo-redos-colon", "xo-nel", "xo-pidf-ctl", "xo-tool-version", "xo-tool-prefix", "xo-vt-join", "xo-fs-join", "xo-vt-tool", "xo-cr-attr", "xo-ls-attr", "xo-cr-altc", "xo-host-prefix", "xo-host-prefix2", "xo-ssrc-cname", "xo-pad8190", "xo-pad9k", "xo-pad31k", "xo-pidf9k", "xo-i-line", "xo-u-line", "xo-e-line", "xo-fp-trick", "xo-fp-prefix", "xo-dot-after", "xo-dot-port", "xo-vtab", "xo-msrp", "xo-msrp-tls", "xo-msrp-only", "xo-v0-space-two", "xo-v0-tab-two", "xo-altc", "xo-xalt", "xo-fqdn", "xo-big-pidf", "xo-identity-pidf", "xo-cr-part", "xo-sp-part", "xo-tab-part", "xo-nul-cr-two", "xo-spaced-qp-two", "xo-ng911", "xo-std", "xo-slash-space", "xo-slash-tab", "xo-slash-fold", "xo-two-sdp", "xo-comment", "xo-encoding", "xo-encoding-compact", "xo-alternative":
		res = e.oddRequest(strings.TrimPrefix(os.Args[2], "xo-"))
	case "yo-altc6", "yo-xalt6", "yo-xmapped", "yo-sver", "yo-msrp-host", "yo-v0-neighbor", "yo-hidden-v6", "yo-hidden-host", "yo-boundary-eat", "yo-trail-c", "yo-trail-ctl", "yo-trail-bom", "yo-trail-bare", "yo-nul-attr", "yo-nocl", "yo-latin1", "yo-cname-utf8", "yo-sep-u3000", "yo-sep-nbsp8", "yo-sep-nbsp1", "yo-sep-nel8", "yo-sep-bom", "yo-sep-u2005", "yo-cname-ascii", "yo-redos-cname", "yo-redos-colon", "yo-nel", "yo-dupcl-valid", "yo-pidf-ctl", "yo-tool-version", "yo-tool-prefix", "yo-vt-join", "yo-fs-join", "yo-vt-tool", "yo-trailing-crlf", "yo-badhdr-plus", "yo-badhdr-list", "yo-badhdr-via", "yo-badhdr-to", "yo-badhdr-negcl", "yo-badhdr-dupcl", "yo-badhdr-l", "yo-cr-attr", "yo-ls-attr", "yo-cr-altc", "yo-host-prefix", "yo-host-prefix2", "yo-ssrc-cname", "yo-pad8190", "yo-pad9k", "yo-pad31k", "yo-pidf9k", "yo-i-line", "yo-u-line", "yo-e-line", "yo-fp-trick", "yo-fp-prefix", "yo-dot-after", "yo-dot-port", "yo-vtab", "yo-msrp", "yo-msrp-tls", "yo-msrp-only", "yo-v0-space-two", "yo-v0-tab-two", "yo-altc", "yo-xalt", "yo-fqdn", "yo-cr-part", "yo-sp-part", "yo-tab-part", "yo-nul-cr-two", "yo-spaced-qp-two", "yo-part-space", "yo-part-tab", "yo-part-fold", "yo-nul-two-sdp", "yo-spaced-two-sdp", "yo-slash-space", "yo-slash-tab", "yo-slash-fold", "yo-two-sdp", "yo-comment", "yo-encoding":
		res = e.oddReply(strings.TrimPrefix(os.Args[2], "yo-"))
	case "mp-compact", "mp-space", "mp-fold", "mp-nul":
		res = e.mpVariant(strings.TrimPrefix(os.Args[2], "mp-"))
	case "burst-200":
		res = e.burst200()
	case "lateoffer-noack":
		res = e.lateOfferNoACK()
	case "ct-quoted-comma", "ct-list", "ct-upper", "ct-none", "ct-dup", "ct-dup-compact", "ct-nul":
		res = e.ctVariant(strings.TrimPrefix(os.Args[2], "ct-"))
	case "dupcl-180":
		res = e.dupCL180("Content-Length: 300")
	case "dupcl-180-l":
		res = e.dupCL180("l: 0")
	case "tcp-nocl-200", "tcp-nocl-183", "tcp-nocl-bad", "tcp-nocl-486", "tcp-nocl-replay":
		res = e.tcpNoCL(strings.TrimPrefix(os.Args[2], "tcp-nocl-"))
	case "ng-delete":
		// usage: siprobe IP ng-delete with OSBC_NG_DELETE="call-id|from-tag|to-tag"
		f := strings.Split(os.Getenv("OSBC_NG_DELETE"), "|")
		for len(f) < 3 {
			f = append(f, "")
		}
		res = ngDelete(f[0], f[1], f[2])
	case "ng-unknown":
		res = ngKnows("never-existed@probe", "nofrom")
	case "trunk-bye":
		res = e.trunkBye()
	case "spoof-source":
		res = e.spoofSource()
	case "reuse-callid":
		res = e.reuseCallID()
	case "multipart":
		res = e.multipart()
	case "nena-marked", "nena-plain", "nena-marked-hidden", "nena-plain-hidden":
		res = e.nenaCall(strings.TrimPrefix(os.Args[2], "nena-"))
	case "nena-final-424":
		res = e.nenaFinal("424 Bad Location Information")
	case "nena-final-486":
		res = e.nenaFinal("486 Busy Here")
	case "nena-final-480":
		res = e.nenaFinal("480 Temporarily Unavailable")
	case "nena-final-603":
		res = e.nenaFinal("603 Decline")
	case "nested-alt", "nested-related", "nested-mixed-alt", "nested-deep", "nested-two-sdp", "nested-alt-leak", "nested-alt-cand", "nested-pre-leak", "nested-pre-cand", "nested-reply-leak", "nested-mixed", "nested-p183-alt", "nested-p183-related", "nested-p183-mixed-alt":
		res = e.nested(strings.TrimPrefix(os.Args[2], "nested-"))
	case "reinvite-reject":
		res = e.reinviteReject()
	case "from-dup-space", "from-dup-tab", "from-dup-fold", "from-legal-display", "from-legal-upper", "from-legal-uriparam", "from-cookie-upper", "from-no-contact", "from-ctl-callid", "from-nul-callid", "from-legal-escquote", "from-contact-star", "from-contact-empty", "from-contact-garbage", "from-contact-list", "from-contact-two", "from-ctl-from", "from-nul-contact-lead":
		res = e.fromVariant(strings.TrimPrefix(os.Args[2], "from-"))
	case "options", "foreign-ruri", "no-route", "routable-invite":
		res = e.single(os.Args[2])
	default:
		if v, ok := strings.CutPrefix(os.Args[2], "emerg-"); ok {
			res = e.emergency(v)
			break
		}
		fmt.Fprintf(os.Stderr, "unknown scenario %q\n", os.Args[2])
		os.Exit(2)
	}
	fmt.Println("RESULT", res)
}

// emergencyInvite builds an initial INVITE carrying the marker variant v (see emergencyVariants).
func (e *env) emergencyInvite(id, v string) string {
	_, msg := e.invite(id)
	target := fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort)
	switch v {
	case "urn":
		msg = strings.Replace(msg, target, "urn:service:sos", 1)
	case "urn-sub":
		msg = strings.Replace(msg, target, "urn:service:sos.police", 1)
	case "urn-upper":
		msg = strings.Replace(msg, target, "URN:SERVICE:SOS", 1)
	case "urn-param":
		msg = strings.Replace(msg, target, "urn:service:sos;x=y", 1)
	case "rph":
		msg = addHeader(msg, "Resource-Priority: esnet.1")
	case "rph-upper":
		msg = addHeader(msg, "Resource-Priority: ESNET.0")
	case "rph-list":
		msg = addHeader(msg, "Resource-Priority: wps.1, esnet.2")
	case "rph-emergency":
		msg = addHeader(msg, "Resource-Priority: emergency.0")
	case "priority":
		msg = addHeader(msg, "Priority: emergency")
	case "psap-callback": // RFC 7090: a PSAP calls back; not a marker of an emergency call
		msg = addHeader(msg, "Priority: PSAP-Callback")
	case "priority-upper":
		msg = addHeader(msg, "Priority:  EMERGENCY ")
	case "number":
		msg = strings.Replace(msg, target, fmt.Sprintf("sip:911@%s:%d", e.ip, sbcPort), 1)
	case "number-context":
		msg = strings.Replace(msg, target, fmt.Sprintf("sip:911;phone-context=+1@%s:%d", e.ip, sbcPort), 1)
	case "tel": // (these three are not emergency numbers: other forms of a Request-URI)
		msg = strings.Replace(msg, target, "tel:912", 1)
	case "tel-param":
		msg = strings.Replace(msg, target, "tel:913;phone-context=+1", 1)
	case "number-password":
		msg = strings.Replace(msg, target, fmt.Sprintf("sip:914:pw@%s:%d", e.ip, sbcPort), 1)
	case "long-ruri": // over the 8 kB that some of Kamailio's text functions take
		msg = strings.Replace(msg, target, target+";x="+strings.Repeat("a", 9000), 1)
	case "rph-second-header":
		msg = addHeader(addHeader(msg, "Resource-Priority: wps.1"), "Resource-Priority: esnet.2")
	case "priority-second":
		msg = addHeader(addHeader(msg, "Priority: normal"), "Priority: emergency")
	// look-alikes: none of these is a marker
	case "none":
	case "urn-x":
		msg = strings.Replace(msg, target, "urn:service:sosx", 1)
	case "urn-prefixed":
		msg = strings.Replace(msg, target, "xurn:service:sos", 1)
	case "urn-in-user":
		msg = strings.Replace(msg, target, fmt.Sprintf("sip:urn:service:sos@%s:%d", e.ip, sbcPort), 1)
	case "subject":
		msg = addHeader(msg, "Subject: urn:service:sos")
	case "display-name":
		msg = strings.Replace(msg, "From: <", "From: \"urn:service:sos esnet.1 emergency\" <", 1)
	case "rph-other":
		msg = addHeader(msg, "Resource-Priority: wps.1")
	case "rph-param":
		msg = addHeader(msg, "Resource-Priority: wps.1;x=esnet.1")
	case "priority-urgent":
		msg = addHeader(msg, "Priority: urgent")
	case "priority-param":
		msg = addHeader(msg, "Priority: urgent;x=emergency")
	case "rph-quoted":
		msg = addHeader(msg, `Resource-Priority: wps.0;x=",esnet.1"`)
	case "number-host":
		msg = strings.Replace(msg, target, "sip:911;transport=udp", 1)
	case "bad-ruri":
		msg = strings.Replace(msg, target, "mailto:911@example.com", 1)
	case "number-near":
		msg = strings.Replace(msg, target, fmt.Sprintf("sip:9111@%s:%d", e.ip, sbcPort), 1)
	case "number-plus":
		msg = strings.Replace(msg, target, fmt.Sprintf("sip:+911@%s:%d", e.ip, sbcPort), 1)
	default:
		return ""
	}
	return fixLength(msg)
}

// addHeader inserts a header line before the blank line that ends the headers.
func addHeader(msg, line string) string {
	head, body, _ := strings.Cut(msg, "\r\n\r\n")
	return head + "\r\n" + line + "\r\n\r\n" + body
}

// countBusy counts the 503 "Service Unavailable" replies that arrive on p within the wait, by Call-ID prefix.
func countBusy(p *peer, prefix string) (busy int, retry bool) {
	for {
		m := p.recvMatching(1500*time.Millisecond, func(m string) bool {
			return strings.HasPrefix(m, "SIP/2.0 503 Service Unavailable") && strings.HasPrefix(strings.TrimSpace(strings.Join(headers(m, "Call-ID"), "")), prefix)
		})
		if m == "" {
			return busy, retry
		}
		busy++
		if len(headers(m, "Retry-After")) > 0 {
			retry = true
		}
	}
}

// emergency: scenarios of the emergency class. emerg-<variant> sends 25 INVITEs with that marker from the trunk
// address in one second and reports how many were answered 503 (busy=). emerg-allowed-<variant> does the same from
// the attacker address 127.0.0.1, which the test configures as an allowed source. emerg-starve sends 20 emergency
// INVITEs and then 6 regular ones in the same second and reports how many of the regular ones got 503.
// emerg-cap sends 25 emergency INVITEs against a small cap.
func (e *env) emergency(v string) string {
	name := strings.ReplaceAll(v, "-", "") // Call-IDs differ per scenario: a repeated Call-ID would look like a retransmission
	from := e.caller
	if w, ok := strings.CutPrefix(v, "allowed-"); ok {
		v, from = w, e.attack
	}
	switch v {
	case "starve":
		alignSecond()
		for i := 0; i < 20; i++ {
			from.send(sbcPort, e.emergencyInvite(fmt.Sprintf("em%s%d", name, i), "urn"))
		}
		for i := 0; i < 6; i++ {
			_, msg := e.invite(fmt.Sprintf("rg%s%d", name, i))
			from.send(sbcPort, msg)
		}
		emBusy, _ := countBusy(from, "em")
		rgBusy, _ := countBusy(from, "rg")
		return fmt.Sprintf("emergency_busy=%d regular_busy=%d", emBusy, rgBusy)
	case "cap":
		v = "urn"
	case "quiet":
		// One INVITE of each marker and look-alike form from the trunk address, spread over two seconds so the
		// regular limit is not what is tested: the point is what Kamailio logs for them.
		n := 0
		for _, w := range []string{"none", "urn", "rph", "rph-second-header", "rph-quoted", "priority", "priority-second", "priority-urgent", "number", "number-context", "number-host", "bad-ruri", "urn-x", "rph-other", "tel", "tel-param", "number-password", "long-ruri"} {
			if n%5 == 0 {
				alignSecond()
			}
			n++
			e.caller.send(sbcPort, e.emergencyInvite("emq"+strings.ReplaceAll(w, "-", ""), w))
		}
		// and from an address that is not trusted, whose packets are dropped or refused by the limits: nothing it sends may write a line before that
		for i, w := range []string{"long-ruri", "bad-ruri", "long-ruri", "bad-ruri"} {
			e.attack.send(sbcPort, e.emergencyInvite(fmt.Sprintf("emu%d", i), w))
		}
		time.Sleep(500 * time.Millisecond)
		return "sent"
	case "pair":
		// Two eligible sources, five INVITEs each: each is under its own sub-limit, together they are over the cap.
		alignSecond()
		for i := 0; i < 5; i++ {
			e.caller.send(sbcPort, e.emergencyInvite(fmt.Sprintf("emP%d", i), "urn"))
			e.attack.send(sbcPort, e.emergencyInvite(fmt.Sprintf("emQ%d", i), "urn"))
		}
		a, _ := countBusy(e.caller, "emP")
		b, _ := countBusy(e.attack, "emQ")
		return fmt.Sprintf("busy=%d", a+b)
	case "persource":
		// One eligible source (the trunk address) floods; another eligible source (the attacker address, allowed with
		// trunks_and_allowed) sends a few: the second must not be refused because of the first.
		alignSecond()
		for i := 0; i < 25; i++ {
			e.caller.send(sbcPort, e.emergencyInvite(fmt.Sprintf("emA%d", i), "urn"))
		}
		for i := 0; i < 3; i++ {
			e.attack.send(sbcPort, e.emergencyInvite(fmt.Sprintf("emB%d", i), "urn"))
		}
		a, _ := countBusy(e.caller, "emA")
		b, _ := countBusy(e.attack, "emB")
		return fmt.Sprintf("flooder_busy=%d other_busy=%d", a, b)
	}
	if e.emergencyInvite("probe", v) == "" {
		return "unknown variant " + v
	}
	alignSecond()
	for i := 0; i < 25; i++ {
		from.send(sbcPort, e.emergencyInvite(fmt.Sprintf("em%s%d", name, i), v))
	}
	busy, retry := countBusy(from, "em")
	return fmt.Sprintf("busy=%d retryafter=%v", busy, retry)
}

// dialogEndMedia: an answered early-offer call whose dialog is ended from the inside (the cap on its length, a missing ACK: here the dialog
// module is told to end it) never passes the script's BYE handling, so the end of the dialog has to release its media session.
func (e *env) dialogEndMedia() string {
	_, _, ok := e.establish("de1")
	if !ok {
		return "FAIL establish"
	}
	before := ngCount()
	out, err := exec.CommandContext(context.Background(), "kamcmd", "dlg.list").Output() //nolint:gosec // the probe's own container, a fixed program
	if err != nil {
		return "FAIL dlg.list: " + err.Error()
	}
	var entry, id string
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(l, "h_entry: "); ok && entry == "" {
			entry = v
		}
		if v, ok := strings.CutPrefix(l, "h_id: "); ok && id == "" {
			id = v
		}
	}
	if entry == "" || id == "" {
		return "FAIL no dialog in " + strings.ReplaceAll(string(out), "\n", " ")
	}
	if o, err := exec.CommandContext(context.Background(), "kamcmd", "dlg.end_dlg", entry, id).CombinedOutput(); err != nil { //nolint:gosec // fixed program, numbers read from its own output
		return "FAIL end_dlg: " + string(o)
	}
	time.Sleep(1500 * time.Millisecond)
	return fmt.Sprintf("before=%s after=%s", before, ngCount())
}

// licenseCap holds the five calls of the free tier, then tries more: a regular one, one after a call has ended, some after the license publisher's push of another
// bound, and then, with the number far exceeded, calls of 911 (a marker, and the dialled number) and a regular one. Each is answered or says the code it got.
func (e *env) licenseCap() string {
	plain := func(m string) string { return m }
	emergency := func(m string) string { return addHeader(m, "Resource-Priority: esnet.1") }
	attempt := func(id string, tweak func(string) string) string {
		if _, _, ok := e.establishWith(id, tweak); ok {
			return "up"
		}
		answer := e.caller.recvMatching(time.Second, func(m string) bool {
			return strings.HasPrefix(m, "SIP/2.0") && !strings.HasPrefix(m, "SIP/2.0 100") && strings.Contains(m, id+"@probe")
		})
		return strings.Join(strings.Fields(firstLine(answer) + " none")[1:2], "")
	}
	push := func(n string) {
		if out, err := exec.CommandContext(context.Background(), "kamcmd", "htable.seti", "lic", "cap", n).CombinedOutput(); err != nil { //nolint:gosec // fixed program, a number of this file
			fmt.Println("FAIL htable.seti", string(out))
		}
	}
	first, rr, ok := e.establish("lc1")
	if !ok {
		return "FAIL establish"
	}
	for _, id := range []string{"lc2", "lc3", "lc4", "lc5"} {
		if _, _, ok := e.establish(id); !ok {
			return "FAIL establish " + id
		}
	}
	res := "sixth=" + attempt("lc6", plain)
	res += " bye=" + e.byeWorks(first, rr)
	time.Sleep(500 * time.Millisecond)
	res += " after-bye=" + attempt("lc8", plain)
	push("6")
	res += " pushed-6=" + attempt("lc9", plain) + "," + attempt("lc10", plain)
	push("0")
	res += " pushed-none=" + attempt("lc11", plain)
	push("1")
	weak := func(m string) string { return addHeader(m, "Priority: emergency") }
	res += " weak=" + attempt("lc15", weak) + " emergency=" + attempt("lc12", emergency) + " number=" + attempt("lc13", dial911) + " regular=" + attempt("lc14", plain)
	return res
}

// licenseBurst sends forty calls at once and counts those that reach the trunk.
func (e *env) licenseBurst() string {
	invites := make([]string, 40)
	for i := range invites {
		id := fmt.Sprintf("lb%d", i)
		invites[i] = e.rawInvite(&call{id: id, fromTag: "f" + id, ip: e.ip})
	}
	for _, m := range invites {
		e.caller.send(sbcPort, m)
	}
	seen := map[string]bool{}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		if m := e.trunk.recvMatching(500*time.Millisecond, isRequest("INVITE")); m != "" {
			seen[headers(m, "Call-ID")[0]] = true
		}
	}
	return fmt.Sprintf("admitted=%d", len(seen))
}

// largeAnswer is retransmit200 with an answer whose SDP is about size bytes: what each copy of the 200 the caller gets carries. "media" counts those with the
// call's audio, "bare" those without any.
func (e *env) largeAnswer(size int) string {
	c := &call{id: "la1", fromTag: "fla1", ip: e.ip}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	ok := strings.ReplaceAll(reply(inv, "200 OK", "ttla1", true), "TRUNKIP", e.ip)
	head, body, _ := strings.Cut(ok, "\r\n\r\n")
	for len(body) < size {
		body += "a=x-padding:" + strings.Repeat("p", 100) + "\r\n"
	}
	ok200 := fixLength(head + "\r\n\r\n" + body)
	for range 3 {
		e.trunk.send(sbcPort, ok200)
		time.Sleep(400 * time.Millisecond)
	}
	media, bare, leaked := 0, 0, false
	var rr string
	for {
		m := e.caller.recvMatching(1500*time.Millisecond, isStatus("200"))
		if m == "" {
			break
		}
		if rrs := headers(m, "Record-Route"); rr == "" && len(rrs) > 0 {
			rr = rrs[0]
		}
		_, got, _ := strings.Cut(m, "\r\n\r\n")
		if strings.Contains(got, "m=audio ") && !strings.Contains(got, "m=audio 0 ") && len(got) >= size {
			media++
		} else {
			bare++
		}
		if sdpLeak(e, got) {
			leaked = true
		}
	}
	if rr == "" {
		return fmt.Sprintf("media=%d bare=%d leaked=%t ack=no-route", media, bare, leaked)
	}
	// a refused answer's call is ended by the caller's ACK
	e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttla1", 1, []string{rr}, ""))
	ended := e.trunk.recvMatching(3*time.Second, isRequest("BYE")) != ""
	return fmt.Sprintf("media=%d bare=%d leaked=%t ended=%t", media, bare, leaked, ended)
}

// padded is the trunk's 200 to inv with the tag, its SDP made about size bytes long.
func (e *env) padded(inv, tag string, size int) string {
	ok := strings.ReplaceAll(reply(inv, "200 OK", tag, true), "TRUNKIP", e.ip)
	head, body, _ := strings.Cut(ok, "\r\n\r\n")
	for len(body) < size {
		body += "a=x-padding:" + strings.Repeat("p", 100) + "\r\n"
	}
	return fixLength(head + "\r\n\r\n" + body)
}

func hasAudio(m string) bool {
	_, body, _ := strings.Cut(m, "\r\n\r\n")
	return strings.Contains(body, "m=audio ") && !strings.Contains(body, "m=audio 0 ")
}

// largeReAnswer: a call that is up is offered again, and the trunk's answer to that is large. "media" says it reached the caller with its audio, "ended" that the
// call was ended.
func (e *env) largeReAnswer(size int) string {
	c, rr, ok := e.establish("lr1")
	if !ok {
		return "FAIL establish"
	}
	ruri := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
	e.caller.send(sbcPort, c.request("INVITE", ruri, "ttlr1", 2, []string{rr}, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-reinvite"
	}
	e.trunk.send(sbcPort, e.padded(inv, "ttlr1", size))
	got := e.caller.recvMatching(3*time.Second, isStatus("200"))
	e.caller.send(sbcPort, c.request("ACK", ruri, "ttlr1", 2, []string{rr}, ""))
	ended := e.trunk.recvMatching(3*time.Second, isRequest("BYE")) != ""
	return fmt.Sprintf("media=%t ended=%t", hasAudio(got), ended)
}

// largeForkAnswer: a second 200 to the same INVITE, under another tag, is large. The first answer keeps its call and its stored copy.
func (e *env) largeForkAnswer(size int) string {
	c := &call{id: "lf1", fromTag: "flf1", ip: e.ip}
	e.caller.send(sbcPort, e.rawInvite(c))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	first := e.padded(inv, "ttlfa", 0)
	e.trunk.send(sbcPort, first)
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if len(rrs) == 0 {
		return "FAIL no-first-answer"
	}
	e.trunk.send(sbcPort, e.padded(inv, "ttlfb", size))
	e.caller.recvMatching(3*time.Second, isStatus("200"))
	e.trunk.send(sbcPort, first)
	again := e.caller.recvMatching(3*time.Second, isStatus("200"))
	e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttlfa", 1, []string{rrs[0]}, ""))
	ended := e.trunk.recvMatching(3*time.Second, isRequest("BYE")) != ""
	return fmt.Sprintf("again=%t ended=%t", hasAudio(again), ended)
}

// largeEmergencyAnswer is an emergency call whose answer is large.
func (e *env) largeEmergencyAnswer(size int) string {
	c := &call{id: "le1", fromTag: "fle1", ip: e.ip}
	e.caller.send(sbcPort, addHeader(e.rawInvite(c), "Resource-Priority: esnet.1"))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL trunk-never-saw-invite"
	}
	e.trunk.send(sbcPort, e.padded(inv, "ttle1", size))
	return fmt.Sprintf("media=%t", hasAudio(e.caller.recvMatching(3*time.Second, isStatus("200"))))
}
