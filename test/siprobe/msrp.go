// SPDX-License-Identifier: AGPL-3.0-only

package main

// MSRP calls through the SBC (docs/MSRP.md): a caller and a trunk that speak MSRP, the relay between them. The caller and the trunk are this tool, at one address (the
// container's), so what is looked at is what the descriptions say and which paths and ports are in them, not who the address is.
//
//	msrps-call          msrp-call with TLS on both legs, the certificates from the files beside the probe (/work): caller, trunk and the relay's authority
//	msrps-wrong-cert    the same, the trunk's leg reached with the caller's certificate: the relay must not take it
//	msrp-call           a call with an MSRP stream: the descriptions each side gets name only the relay, a text crosses each way, the hang-up ends the session
//	msrp-status         the INVITE with an MSRP stream: prints the first final status and whether the trunk saw the INVITE
//	msrp-mixed          audio and MSRP in one offer with no text set up: the audio call is made, the trunk sees no MSRP, the caller's stream is declined
//	                    (port 0), and it stays declined through a hold from each side; -multipart: the SDP beside a PIDF-LO
//	msrp-bad-answer     the trunk answers with a role the offer does not allow: the caller must get no MSRP, and the call must end
//	msrp-cancel         the caller cancels before the trunk answers
//	msrp-reinvite       an established call is re-offered, with audio and with MSRP: both refused

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

const (
	msrpCallerPort = 7000
	msrpTrunkPort  = 7100
)

func (e *env) msrpScenario(name string) (string, bool) {
	switch name {
	case "msrp-call":
		return e.msrpCall(false, ""), true
	case "msrps-call":
		return e.msrpCall(true, "trunk"), true
	case "msrps-wrong-cert":
		return e.msrpCall(true, "caller"), true
	case "msrp-status":
		return e.msrpStatus(), true
	case "msrp-mixed":
		return e.msrpMixed(false), true
	case "msrp-mixed-multipart":
		return e.msrpMixed(true), true
	case "msrp-mixed-relayed":
		return e.msrpMixedRelayed(), true
	case "msrp-moved":
		return e.msrpMoved(true, true), true
	case "msrp-moved-from-text":
		return e.msrpMoved(true, false), true
	case "msrp-moved-to-text":
		return e.msrpMoved(false, true), true
	case "msrp-hung":
		return e.msrpHung(), true
	case "msrp-hung-answer":
		return e.msrpHungAnswer(), true
	case "msrp-forked":
		return e.msrpForked(), true
	case "msrp-unasked-text":
		return e.msrpTrunkText(false), true
	case "msrp-late-text":
		return e.msrpTrunkText(true), true
	case "msrp-early-text":
		return e.msrpEarlyText(), true
	case "msrp-bad-answer":
		return e.msrpBadAnswer(), true
	case "msrp-cancel":
		return e.msrpCancel(), true
	case "msrp-reinvite":
		return e.msrpReinvite(), true
	}
	return "", false
}

func msrpDoc(ip string, port int, session, setup string) string {
	return msrpDocOf(false, ip, port, session, setup)
}

func msrpDocOf(secure bool, ip string, port int, session, setup string) string {
	return msrp.SDP{SessID: "1", SessVer: "1"}.Render(ip, port, msrp.URI{Secure: secure, Host: ip, Port: port, Session: session}, setup, []string{"text/plain"})
}

// msrpCertDir holds the test's certificates, placed beside the probe.
const msrpCertDir = "/work/"

// msrpDialTLS connects with the certificate of the side as, trusting the relay's authority.
func msrpDialTLS(as, host string, port int, me, to msrp.URI) (*msrpPeer, error) {
	cert, err := tls.LoadX509KeyPair(msrpCertDir+as+".crt", msrpCertDir+as+".key")
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(msrpCertDir + "relay-ca.pem")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: &tls.Config{RootCAs: pool, ServerName: host, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	c, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		return nil, err
	}
	return &msrpPeer{conn: c, r: bufio.NewReader(c), me: me, to: to}, nil
}

// msrpPeer is one end of an MSRP connection to the relay.
type msrpPeer struct {
	conn net.Conn
	r    *bufio.Reader
	me   msrp.URI
	to   msrp.URI
	n    int
}

func msrpDial(host string, port int, me, to msrp.URI) (*msrpPeer, error) {
	c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(context.Background(), "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		return nil, err
	}
	return &msrpPeer{conn: c, r: bufio.NewReader(c), me: me, to: to}, nil
}

func (m *msrpPeer) send(msgID, body string) error {
	m.n++
	f := &msrp.Frame{TID: fmt.Sprintf("p%s%d", m.me.Session, m.n), Method: "SEND", Flag: '$'}
	f.Set("To-Path", m.to.String())
	f.Set("From-Path", m.me.String())
	f.Set("Message-ID", msgID)
	if body != "" {
		f.Set("Byte-Range", fmt.Sprintf("1-%d/%d", len(body), len(body)))
		f.Set("Content-Type", "text/plain")
		f.Body = []byte(body)
	}
	_ = m.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := f.WriteTo(m.conn)
	return err
}

func (m *msrpPeer) read() (*msrp.Frame, error) {
	_ = m.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	return msrp.ReadFrame(m.r, msrp.DefaultLimits)
}

// bind connects the leg: the empty SEND, and the relay's 200.
func (m *msrpPeer) bind() error {
	if err := m.send("bind"+m.me.Session, ""); err != nil {
		return err
	}
	f, err := m.read()
	if err != nil {
		return err
	}
	if f.Status != 200 {
		return fmt.Errorf("bind answered %d", f.Status)
	}
	return nil
}

// trunkBody replies to a request of the SBC with a body of the trunk's own.
func (e *env) trunkReplyBody(req, status, tag, body string) {
	r := strings.ReplaceAll(reply(req, status, tag, true), "TRUNKIP", e.ip)
	head, _, _ := strings.Cut(r, "\r\n\r\n")
	if body != "" && !strings.Contains(head, "Content-Type:") { // reply() gives only a 200 its type
		head += "\r\nContent-Type: application/sdp"
	}
	e.lastTrunkMsg = fixLength(head + "\r\n\r\n" + body)
	e.trunk.send(sbcPort, e.lastTrunkMsg)
}

func (e *env) msrpInvite(id string, offer string) (c *call, inv string) {
	c = &call{id: id, fromTag: "f" + id, ip: e.ip, sdpBody: offer}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	return c, ""
}

// msrpCall is a whole call; secure makes it MSRPS, the trunk's leg reached with the certificate of trunkAs.
func (e *env) msrpCall(secure bool, trunkAs string) string {
	c, _ := e.msrpInvite("ms1", msrpDocOf(secure, e.ip, msrpCallerPort, "callersess", "active"))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the trunk saw no INVITE: " + firstLine(e.caller.recvMatching(time.Second, isStatus("4")))
	}
	toTrunk, err := msrp.ParseSDP(bodyOf(inv))
	if err != nil {
		return "FAIL the trunk's offer: " + err.Error()
	}
	// what the trunk is offered names the relay and nothing of the caller
	if b := bodyOf(inv); strings.Contains(b, "callersess") || strings.Contains(b, fmt.Sprint(":", msrpCallerPort)) || strings.Contains(b, fmt.Sprint(" ", msrpCallerPort, " ")) {
		return "FAIL the caller's path is in the trunk's offer: " + b
	}
	if toTrunk.Setup != "passive" || toTrunk.Port == msrpCallerPort || len(toTrunk.Path) != 1 {
		return fmt.Sprintf("FAIL the trunk's offer: %+v", toTrunk)
	}
	if toTrunk.Secure != secure {
		return fmt.Sprintf("FAIL the trunk's offer is secure=%v", toTrunk.Secure)
	}
	e.trunkReplyBody(inv, "200 OK", "ttms1", msrpDocOf(secure, e.ip, msrpTrunkPort, "trunksess", "active"))
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return "FAIL the caller got no 200"
	}
	toCaller, err := msrp.ParseSDP(bodyOf(ok200))
	if err != nil {
		return "FAIL the caller's answer: " + err.Error()
	}
	if b := bodyOf(ok200); strings.Contains(b, "trunksess") || strings.Contains(b, fmt.Sprint(":", msrpTrunkPort)) || strings.Contains(b, fmt.Sprint(" ", msrpTrunkPort, " ")) {
		return "FAIL the trunk's path is in the caller's answer: " + b
	}
	if toCaller.Setup != "passive" || len(toCaller.Path) != 1 || toCaller.Path[0] == toTrunk.Path[0] {
		return fmt.Sprintf("FAIL the caller's answer: %+v", toCaller)
	}
	rr := rrs[0]
	e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttms1", 1, []string{rr}, ""))
	if e.trunk.recvMatching(3*time.Second, isRequest("ACK")) == "" {
		return "FAIL the trunk got no ACK"
	}

	if toCaller.Secure != secure {
		return fmt.Sprintf("FAIL the caller's answer is secure=%v", toCaller.Secure)
	}
	callerMe := msrp.URI{Secure: secure, Host: e.ip, Port: msrpCallerPort, Session: "callersess"}
	trunkMe := msrp.URI{Secure: secure, Host: e.ip, Port: msrpTrunkPort, Session: "trunksess"}
	dialCaller, dialTrunk := msrpDial, msrpDial
	if secure {
		dialCaller = func(h string, p int, me, to msrp.URI) (*msrpPeer, error) { return msrpDialTLS("caller", h, p, me, to) }
		dialTrunk = func(h string, p int, me, to msrp.URI) (*msrpPeer, error) { return msrpDialTLS(trunkAs, h, p, me, to) }
	}
	cp, err := dialCaller(e.ip, toCaller.Port, callerMe, toCaller.Path[0])
	if err != nil {
		return "FAIL the caller cannot connect: " + err.Error()
	}
	tp, err := dialTrunk(e.ip, toTrunk.Port, trunkMe, toTrunk.Path[0])
	if err != nil {
		return "FAIL the trunk cannot connect: " + err.Error()
	}
	if err := cp.bind(); err != nil {
		return "FAIL caller bind: " + err.Error()
	}
	if err := tp.bind(); err != nil {
		if secure && trunkAs != "trunk" {
			return "REFUSED"
		}
		return "FAIL trunk bind: " + err.Error()
	}
	// caller to trunk
	if err := cp.send("m1", "help, I am at 12 Main"); err != nil {
		return "FAIL " + err.Error()
	}
	got, err := tp.read()
	if err != nil || string(got.Body) != "help, I am at 12 Main" || got.Get("To-Path") != trunkMe.String() || got.Get("From-Path") != toTrunk.Path[0].String() {
		return fmt.Sprintf("FAIL at the trunk: %v %+v", err, got)
	}
	// trunk to caller
	if err := tp.send("m2", "send a unit"); err != nil {
		return "FAIL " + err.Error()
	}
	var back *msrp.Frame
	for i := 0; i < 2; i++ { // the 200 of the first message may come first
		if back, err = cp.read(); err != nil || back.Method == "SEND" {
			break
		}
	}
	if err != nil || back == nil || string(back.Body) != "send a unit" || back.Get("To-Path") != callerMe.String() || back.Get("From-Path") != toCaller.Path[0].String() {
		return fmt.Sprintf("FAIL at the caller: %v %+v", err, back)
	}

	e.caller.send(sbcPort, c.request("BYE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttms1", 2, []string{rr}, ""))
	bye := e.trunk.recvMatching(3*time.Second, isRequest("BYE"))
	if bye == "" {
		return "FAIL the BYE did not arrive"
	}
	e.trunkReply(bye, "200 OK", "", false)
	if e.caller.recvMatching(3*time.Second, isStatus("200")) == "" {
		return "FAIL no 200 to the BYE"
	}
	// the session ends with the call: the connections close
	_ = cp.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := cp.r.ReadByte(); err == nil || strings.Contains(err.Error(), "timeout") {
		return fmt.Sprintf("FAIL the caller's connection stays: %v", err)
	}
	return "OK"
}

// msrpStatus offers an MSRP stream and prints the first final status and whether the trunk saw the INVITE.
func (e *env) msrpStatus() string {
	offer := msrpDoc(e.ip, msrpCallerPort, "callersess", "active")
	e.msrpInvite("ms2", offer)
	st := ""
	for _, m := range []string{e.caller.recvMatching(4*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") })} {
		st = firstLine(m)
	}
	trunk := "none"
	if e.trunk.recvMatching(500*time.Millisecond, isRequest("INVITE")) != "" {
		trunk = "saw"
	}
	return fmt.Sprintf("status=%q trunk=%s", st, trunk)
}

// msrpBadAnswer: the relay offered passive, so a trunk that answers passive too has no way to connect. The caller gets an answer without media, and the call is ended.
func (e *env) msrpBadAnswer() string {
	c, _ := e.msrpInvite("ms3", msrpDoc(e.ip, msrpCallerPort, "callersess", "active"))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the trunk saw no INVITE"
	}
	e.trunkReplyBody(inv, "200 OK", "ttms3", msrpDoc(e.ip, msrpTrunkPort, "trunksess", "passive"))
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return "FAIL the caller got no 200"
	}
	b := bodyOf(ok200)
	empty := strings.Contains(b, "IN IP4 0.0.0.0") && !strings.Contains(b, "m=")
	e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttms3", 1, []string{rrs[0]}, ""))
	e.trunk.recvMatching(2*time.Second, isRequest("ACK"))
	// the SBC ends a call whose answer it refused: a BYE to each side
	byeTrunk := e.trunk.recvMatching(4*time.Second, isRequest("BYE")) != ""
	byeCaller := e.caller.recvMatching(4*time.Second, isRequest("BYE")) != ""
	return fmt.Sprintf("empty=%v bye-trunk=%v bye-caller=%v", empty, byeTrunk, byeCaller)
}

func (e *env) msrpCancel() string {
	c, _ := e.msrpInvite("ms4", msrpDoc(e.ip, msrpCallerPort, "callersess", "active"))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the trunk saw no INVITE"
	}
	e.caller.send(sbcPort, c.request("CANCEL", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	if cx := e.trunk.recvMatching(3*time.Second, isRequest("CANCEL")); cx != "" {
		e.trunkReply(cx, "200 OK", "", false)
	}
	e.trunkReply(inv, "487 Request Terminated", "ttms4", false)
	st := firstLine(e.caller.recvMatching(3*time.Second, isStatus("487")))
	return "status=" + st
}

func (e *env) msrpReinvite() string {
	c, _ := e.msrpInvite("ms5", msrpDoc(e.ip, msrpCallerPort, "callersess", "active"))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the trunk saw no INVITE"
	}
	e.trunkReplyBody(inv, "200 OK", "ttms5", msrpDoc(e.ip, msrpTrunkPort, "trunksess", "active"))
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return "FAIL the caller got no 200"
	}
	rr := rrs[0]
	e.caller.send(sbcPort, c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttms5", 1, []string{rr}, ""))
	e.trunk.recvMatching(2*time.Second, isRequest("ACK"))
	out := ""
	for i, body := range []string{"", msrpDoc(e.ip, msrpCallerPort, "callersess", "active")} {
		c.sdpBody = body // "" is the audio offer the tool makes by default
		e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort), "ttms5", 2+i, []string{rr}, ""))
		st := firstLine(e.caller.recvMatching(3*time.Second, func(m string) bool { return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") }))
		reached := e.trunk.recvMatching(300*time.Millisecond, isRequest("INVITE")) != ""
		out += fmt.Sprintf("%q reached=%v ", st, reached)
	}
	return strings.TrimSpace(out)
}

const (
	msrpAudioAnswer = "v=0\r\no=- 2 2 IN IP4 TRUNKIP\r\ns=-\r\n" + msrpTrunkWords + "c=IN IP4 TRUNKIP\r\nt=0 0\r\nm=audio 45000 RTP/AVP 0\r\n"
	msrpCallerWords = "i=München – €€ 🚑\r\n"
	msrpTrunkWords  = "i=Notruf – Leitstelle Köln\r\n"
	msrpDeclined    = "m=message 0 TCP/MSRP *\r\nc=IN IP4 0.0.0.0\r\n"
)

// declined says what is wrong with a description the caller was given: it must have the text stream declined in its place, before the audio.
func declined(b string) string {
	at := strings.Index(b, msrpDeclined)
	if a := strings.Index(b, "m=audio "); at < 0 || a < 0 || at > a || strings.Contains(b, "msrp://") || strings.Count(b, "m=message ") != 1 {
		return fmt.Sprintf("%q", b)
	}
	return ""
}

// trunkInvite is a re-INVITE of the trunk in the dialog of the INVITE it was given.
func (e *env) trunkInvite(inv, tag, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "INVITE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;branch=z9hG4bKtre%s\r\nMax-Forwards: 70\r\n", e.ip, callerPort, e.ip, trunkPort, tag)
	for _, r := range headers(inv, "Record-Route") {
		fmt.Fprintf(&b, "Route: %s\r\n", r)
	}
	fmt.Fprintf(&b, "From: %s;tag=%s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: 1 INVITE\r\nContact: <sip:trunk@%s:%d>\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
		headers(inv, "To")[0], tag, headers(inv, "From")[0], headers(inv, "Call-ID")[0], e.ip, trunkPort, len(body), body)
	return b.String()
}

// msrpMixed: audio and MSRP in one offer where no text can be set up. The audio call is made as any other, and the text stream is declined.
func (e *env) msrpMixed(multipart bool) string {
	offer := strings.Replace(msrpDoc(e.ip, msrpCallerPort, "callersess", "active"), "s=-\r\n", "s=-\r\n"+msrpCallerWords, 1) + "m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
	c := &call{id: "mx1", fromTag: "fmx1", ip: e.ip, sdpBody: offer}
	ruri := fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort)
	inviteMsg := c.request("INVITE", ruri, "", 1, nil, "")
	if multipart {
		const bnd = "mxb"
		body := "--" + bnd + "\r\nContent-Type: application/sdp\r\n\r\n" + offer + "\r\n--" + bnd + "\r\nContent-Type: application/pidf+xml\r\n\r\n<presence entity=\"pres:a@example.org\"/>\r\n--" + bnd + "--\r\n"
		head, _, _ := strings.Cut(inviteMsg, "\r\n\r\n")
		inviteMsg = fixLength(strings.Replace(head, "Content-Type: application/sdp", "Content-Type: multipart/mixed;boundary="+bnd, 1) + "\r\n\r\n" + body)
	}
	e.caller.send(sbcPort, inviteMsg)
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the trunk saw no INVITE: " + firstLine(e.caller.recvMatching(time.Second, func(m string) bool { return !strings.HasPrefix(m, "SIP/2.0 100") }))
	}
	if b := bodyOf(inv); strings.Contains(b, "message ") || strings.Contains(b, "msrp://") || !strings.Contains(b, "m=audio ") || !strings.Contains(b, msrpCallerWords) || (multipart && !strings.Contains(b, "<presence ")) {
		return "FAIL the trunk's offer: " + fmt.Sprintf("%q", b)
	}
	answer := strings.ReplaceAll(msrpAudioAnswer, "TRUNKIP", e.ip)
	e.trunkReplyBody(inv, "200 OK", "ttmx", answer)
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return "FAIL the caller got no 200"
	}
	if w := declined(bodyOf(ok200)); w != "" || !strings.Contains(bodyOf(ok200), msrpTrunkWords) {
		return "FAIL the caller's answer: " + fmt.Sprintf("%q", bodyOf(ok200))
	}
	rr := rrs[0]
	inDialog := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
	e.caller.send(sbcPort, c.request("ACK", inDialog, "ttmx", 1, []string{rr}, ""))
	if e.trunk.recvMatching(2*time.Second, isRequest("ACK")) == "" {
		return "FAIL the trunk got no ACK"
	}
	// a hold from the caller
	c.sdpBody = offer + "a=sendonly\r\n"
	e.caller.send(sbcPort, c.request("INVITE", inDialog, "ttmx", 2, []string{rr}, ""))
	re := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if re == "" || strings.Contains(bodyOf(re), "message ") || !strings.Contains(bodyOf(re), "a=sendonly") {
		return fmt.Sprintf("FAIL the caller's hold at the trunk: %q", bodyOf(re))
	}
	e.trunkReplyBody(re, "200 OK", "ttmx", answer)
	okHold := e.caller.recvMatching(3*time.Second, isStatus("200"))
	if w := declined(bodyOf(okHold)); w != "" {
		return "FAIL the answer to the hold: " + w
	}
	e.caller.send(sbcPort, c.request("ACK", inDialog, "ttmx", 2, []string{rr}, ""))
	e.trunk.recvMatching(2*time.Second, isRequest("ACK"))
	// a hold from the trunk, which was never offered the text stream: the caller's side keeps its place
	e.trunk.send(sbcPort, e.trunkInvite(inv, "ttmx", answer+"a=sendonly\r\n"))
	held := e.caller.recvMatching(3*time.Second, isRequest("INVITE"))
	if w := declined(bodyOf(held)); w != "" {
		return "FAIL the trunk's hold at the caller: " + w
	}
	e.trunkReply(held, "100 Trying", "", false) // only to stop the retransmissions while the answer is made
	back := reply(held, "200 OK", "", false)
	head, _, _ := strings.Cut(back, "\r\n\r\n")
	e.caller.send(sbcPort, fixLength(head+"\r\n\r\n"+"v=0\r\no=- 1 2 IN IP4 "+e.ip+"\r\ns=-\r\nc=IN IP4 "+e.ip+"\r\nt=0 0\r\n"+msrpDeclined+"m=audio 40000 RTP/AVP 0\r\na=recvonly\r\n"))
	okBack := e.trunk.recvMatching(3*time.Second, isStatus("200"))
	if b := bodyOf(okBack); okBack == "" || strings.Contains(b, "message ") || !strings.Contains(b, "m=audio ") {
		return fmt.Sprintf("FAIL the caller's answer at the trunk: %q", b)
	}
	return "OK"
}

// msrpEarlyText: the trunk's early answer has a message stream and its final one has none: what the trunk is sent afterwards has no place for one.
func (e *env) msrpEarlyText() string {
	c := &call{id: "et1", fromTag: "fet1", ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	inv := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if inv == "" {
		return "FAIL the trunk saw no INVITE"
	}
	answer := strings.ReplaceAll(msrpAudioAnswer, "TRUNKIP", e.ip)
	e.trunkReplyBody(inv, "183 Session Progress", "ttet", answer+"m=message 9 TCP/MSRP *\r\n")
	e.caller.recvMatching(2*time.Second, isStatus("183"))
	e.trunkReplyBody(inv, "200 OK", "ttet", answer)
	ok200 := e.caller.recvMatching(3*time.Second, isStatus("200"))
	rrs := headers(ok200, "Record-Route")
	if ok200 == "" || len(rrs) == 0 {
		return "FAIL the caller got no 200"
	}
	inDialog := fmt.Sprintf("sip:trunk@%s:%d", e.ip, trunkPort)
	e.caller.send(sbcPort, c.request("ACK", inDialog, "ttet", 1, []string{rrs[0]}, ""))
	e.trunk.recvMatching(2*time.Second, isRequest("ACK"))
	e.caller.send(sbcPort, c.request("INVITE", inDialog, "ttet", 2, []string{rrs[0]}, ""))
	re := e.trunk.recvMatching(3*time.Second, isRequest("INVITE"))
	if re == "" || strings.Contains(bodyOf(re), "m=message") {
		return fmt.Sprintf("FAIL the re-INVITE at the trunk: %q", bodyOf(re))
	}
	return "OK"
}
