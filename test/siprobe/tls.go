// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The certificates the TLS tests generate sit in /work/tls (see internal/render/tls_pki_integration_test.go).
const tlsDir = "/work/tls/"

const (
	tlsListenPort = 5061
	tlsTrunkPort  = 5071
	tlsTrunkName  = "pbx.test" // the SNI the SBC must send to the TLS trunk
)

func loadPool(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(tlsDir + file) //nolint:gosec // fixed names in the test's own directory
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no certificate", file)
	}
	return pool, nil
}

// tlsAttempt connects to the SBC's TLS listener and reports whether it was let in. A TLS 1.3 server reports a refused client
// certificate only after the client finished its handshake, so one request is sent and one read made: any TLS alert, from
// either step, is a refusal.
func (e *env) tlsAttempt(clientCert string, minV, maxV uint16) string {
	roots, err := loadPool("ca.pem")
	if err != nil {
		return "error:" + err.Error()
	}
	cfg := &tls.Config{RootCAs: roots, ServerName: e.ip, MinVersion: minV, MaxVersion: maxV} //nolint:gosec // the lowest versions are the thing under test
	if clientCert != "" {
		cert, err := tls.LoadX509KeyPair(tlsDir+clientCert+".crt", tlsDir+clientCert+".key")
		if err != nil {
			return "error:" + err.Error()
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	d := tls.Dialer{Config: cfg}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(e.ip, fmt.Sprint(tlsListenPort)))
	if err != nil {
		return "refused"
	}
	conn, ok := raw.(*tls.Conn)
	if !ok {
		return "error: not a TLS connection"
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	req := fmt.Sprintf("OPTIONS sip:%s SIP/2.0\r\nVia: SIP/2.0/TLS %s:5099;branch=z9hG4bKtls%d\r\nMax-Forwards: 70\r\nFrom: <sip:p@%s>;tag=t1\r\nTo: <sip:%s>\r\nCall-ID: tls%d@probe\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
		e.ip, e.ip, time.Now().UnixNano(), e.ip, e.ip, time.Now().UnixNano())
	if _, err := conn.Write([]byte(req)); err != nil {
		return "refused"
	}
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return fmt.Sprintf("accepted(v%x)", conn.ConnectionState().Version)
		}
		if strings.Contains(err.Error(), "remote error") || strings.Contains(err.Error(), "tls:") {
			return "refused"
		}
	}
	return fmt.Sprintf("accepted(v%x)", conn.ConnectionState().Version)
}

// tlsListener runs the client-side matrix against the listener.
func (e *env) tlsListener() string {
	return fmt.Sprintf("valid=%s nocert=%s rogue=%s tls11=%s tls12only=%s",
		e.tlsAttempt("client", tls.VersionTLS12, tls.VersionTLS13),
		e.tlsAttempt("", tls.VersionTLS12, tls.VersionTLS13),
		e.tlsAttempt("rogue-client", tls.VersionTLS12, tls.VersionTLS13),
		e.tlsAttempt("client", tls.VersionTLS10, tls.VersionTLS11),
		e.tlsAttempt("client", tls.VersionTLS12, tls.VersionTLS12))
}

// tlsInvite: an initial INVITE over TLS from 127.0.0.1, which is no trunk address, with the named client certificate (or none). The result is the
// first final answer the caller gets, if any, and what the trunk saw.
func (e *env) tlsInvite(clientCert, sdpKind string) string {
	roots, err := loadPool("ca.pem")
	if err != nil {
		return "error:" + err.Error()
	}
	cfg := &tls.Config{RootCAs: roots, ServerName: e.ip, MinVersion: tls.VersionTLS12}
	if clientCert != "" {
		cert, err := tls.LoadX509KeyPair(tlsDir+clientCert+".crt", tlsDir+clientCert+".key")
		if err != nil {
			return "error:" + err.Error()
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	d := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(e.ip, fmt.Sprint(tlsListenPort)))
	if err != nil {
		return "error:" + err.Error()
	}
	defer func() { _ = conn.Close() }()
	_, msg := e.invite("tl" + clientCert)
	if sdpKind != "" {
		msg = withBody(msg, mediaSDP(e.ip, 40000, sdpKind))
	}
	if _, err := conn.Write([]byte(strings.Replace(msg, "SIP/2.0/UDP", "SIP/2.0/TLS", 1))); err != nil {
		return "error:" + err.Error()
	}
	resp := ""
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for buf, got := make([]byte, 4096), ""; resp == ""; {
		n, err := conn.Read(buf)
		got += string(buf[:n])
		for _, l := range strings.Split(got, "\r\n") {
			if strings.HasPrefix(l, "SIP/2.0 ") && !strings.HasPrefix(l, "SIP/2.0 1") {
				resp = strings.ReplaceAll(l, " ", "_")
				break
			}
		}
		if err != nil {
			break
		}
	}
	// this call only: an earlier probe's unanswered INVITE is still being retransmitted to the trunk's address
	saw, proto := "none", ""
	if inv := e.trunk.recvMatching(1500*time.Millisecond, forCall("tl"+clientCert, isRequest("INVITE"))); inv != "" {
		saw = "INVITE"
		p, suites, _ := describeSDP(inv)
		proto = fmt.Sprintf(" trunk_proto=%s trunk_suites=%s", strings.ReplaceAll(p, "/", "_"), strings.Join(suites, ","))
	}
	return fmt.Sprintf("resp=%s trunk=%s%s", resp, saw, proto)
}

// trunkSrv plays a TLS trunk on the trunk port. The SBC probes a TLS trunk with an OPTIONS before it routes a call there (it
// reads the certificate's name from the answer), so the OPTIONS is answered here and every other message goes to onMsg.
type trunkSrv struct {
	ln     *net.TCPListener
	probed chan struct{} // closed when the first OPTIONS has been answered
	once   sync.Once
	shakes chan string // one entry per accepted connection: the outcome of its handshake
	mu     sync.Mutex
	conns  []net.Conn
}

// shutdown stops the stub for good: the listener and every connection it accepted (the SBC keeps its connection to a trunk open, so a
// stub that only stopped listening would go on answering on it).
func (s *trunkSrv) shutdown() {
	_ = s.ln.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		_ = c.Close()
	}
	s.conns = nil
}

func (e *env) newTrunk(cfg *tls.Config, onMsg func(conn *tls.Conn, msg string)) (*trunkSrv, error) {
	return e.newTrunkOn(tlsTrunkPort, cfg, onMsg)
}

// newTrunkOn is newTrunk on a port of its own: the TLS trunk with alternates has one stub for each address.
func (e *env) newTrunkOn(port int, cfg *tls.Config, onMsg func(conn *tls.Conn, msg string)) (*trunkSrv, error) {
	addr, err := net.ResolveTCPAddr("tcp", net.JoinHostPort(e.ip, fmt.Sprint(port)))
	if err != nil {
		return nil, err
	}
	ln, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &trunkSrv{ln: ln, probed: make(chan struct{}), shakes: make(chan string, 16)}
	go func() {
		for {
			_ = ln.SetDeadline(time.Now().Add(25 * time.Second))
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(e, raw, cfg, onMsg)
		}
	}()
	return s, nil
}

func (s *trunkSrv) serve(e *env, raw net.Conn, base *tls.Config, onMsg func(conn *tls.Conn, msg string)) {
	s.mu.Lock()
	s.conns = append(s.conns, raw)
	s.mu.Unlock()
	var sni string
	cfg := base.Clone()
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		sni = h.ServerName
		return nil, nil
	}
	conn := tls.Server(raw, cfg)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
	buf := make([]byte, 8192)
	first := true
	for {
		n, err := conn.Read(buf) // the first read runs the handshake
		if n == 0 && err != nil {
			if first {
				s.shakes <- "connection=failed"
			}
			return
		}
		if first {
			first = false
			st := conn.ConnectionState()
			cn := ""
			if len(st.PeerCertificates) > 0 {
				cn = st.PeerCertificates[0].Subject.CommonName
			}
			s.shakes <- fmt.Sprintf("connection=ok sni=%s client_cn=%s version=%x", sni, cn, st.Version)
		}
		msg := string(buf[:n])
		if strings.HasPrefix(msg, "OPTIONS ") {
			ok := strings.ReplaceAll(reply(msg, "200 OK", "", false), "TRUNKIP", e.ip)
			_, _ = conn.Write([]byte(fixLength(ok)))
			s.once.Do(func() { close(s.probed) })
			continue
		}
		onMsg(conn, msg)
	}
}

// waitProbed waits for the SBC's pre-flight to have been answered, then a moment for the SBC to act on the answer.
func (s *trunkSrv) waitProbed(d time.Duration) bool {
	select {
	case <-s.probed:
		time.Sleep(900 * time.Millisecond)
		return true
	case <-time.After(d):
		return false
	}
}

// handshake is the outcome of the first connection's handshake, or "connection=none".
func (s *trunkSrv) handshake() string {
	select {
	case r := <-s.shakes:
		return r
	case <-time.After(300 * time.Millisecond):
		return "connection=none"
	}
}

// tlsTrunk plays the TLS trunk: it listens with the named server certificate, demands a client certificate that the CA
// signed, answers the SBC's pre-flight, and reports what the SBC did when a call was then routed to it.
func (e *env) tlsTrunk(serverCert string) string {
	cert, err := tls.LoadX509KeyPair(tlsDir+serverCert+".crt", tlsDir+serverCert+".key")
	if err != nil {
		return "error:" + err.Error()
	}
	clients, err := loadPool("ca.pem")
	if err != nil {
		return "error:" + err.Error()
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients, MinVersion: tls.VersionTLS12}
	invite := make(chan struct{}, 1)
	srv, err := e.newTrunk(cfg, func(_ *tls.Conn, msg string) {
		if strings.HasPrefix(msg, "INVITE ") {
			select {
			case invite <- struct{}{}:
			default:
			}
		}
	})
	if err != nil {
		return "error:" + err.Error()
	}
	defer func() { _ = srv.ln.Close() }()
	srv.waitProbed(6 * time.Second)
	c := &call{id: "tt1", fromTag: "ftt1", ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	final := firstLine(e.caller.recvMatching(3*time.Second, func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 100") && !strings.HasPrefix(m, "SIP/2.0 18")
	}))
	if final == "" {
		final = "none"
	}
	hs := srv.handshake()
	got := false
	select {
	case <-invite:
		got = true
	case <-time.After(300 * time.Millisecond):
	}
	return fmt.Sprintf("%s invite=%v caller=%s", hs, got, strings.ReplaceAll(final, " ", "_"))
}

// tlsOld: the TLS trunk whose name moved shortly before DNS fell silent. The new address (the loopback) shows the trunk's certificate and leaves the INVITE without an
// answer; the old one (this container's) shows oldCert. It says which of them got the INVITE, in order, and what became of the call.
func (e *env) tlsOld(oldCert string) string {
	clients, err := loadPool("ca.pem")
	if err != nil {
		return "error:" + err.Error()
	}
	went := make(chan string, 16)
	var srvs []*trunkSrv
	for i, name := range []string{"new", "old"} {
		cert, err := tls.LoadX509KeyPair(tlsDir+[]string{"trunk", oldCert}[i]+".crt", tlsDir+[]string{"trunk", oldCert}[i]+".key")
		if err != nil {
			return "error:" + err.Error()
		}
		at := &env{ip: []string{"127.0.0.1", e.ip}[i]}
		srv, err := at.newTrunk(&tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients, MinVersion: tls.VersionTLS12}, func(c *tls.Conn, msg string) {
			if !strings.HasPrefix(msg, "INVITE ") {
				return
			}
			went <- name
			if name == "old" {
				_, _ = c.Write([]byte(reply(msg, "486 Busy Here", "told", false)))
			}
		})
		if err != nil {
			return "error:" + err.Error()
		}
		defer func() { _ = srv.ln.Close() }()
		srvs = append(srvs, srv)
	}
	srvs[0].waitProbed(20 * time.Second)
	srvs[1].waitProbed(12 * time.Second)
	time.Sleep(1500 * time.Millisecond) // the answer to the probe is on its way, on a busy host for longer than usual
	c := &call{id: "to1", fromTag: "fto1", ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	final := e.caller.recvMatching(8*time.Second, finalFor("to1"))
	var order []string
	for len(went) > 0 {
		order = append(order, <-went)
	}
	return fmt.Sprintf("went=%s final=%s", strings.Join(order, ","), status(final))
}

// tlsBack: a TLS trunk nobody was at comes back, and gets a call every half second for 17 s (its connection ends after 25 s). It answers each with a 486.
func (e *env) tlsBack() string {
	cert, err := tls.LoadX509KeyPair(tlsDir+"trunk.crt", tlsDir+"trunk.key")
	if err != nil {
		return "error:" + err.Error()
	}
	srv, err := e.newTrunk(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, func(c *tls.Conn, msg string) {
		if strings.HasPrefix(msg, "INVITE ") {
			_, _ = c.Write([]byte(reply(msg, "486 Busy Here", "tb", false)))
		}
	})
	if err != nil {
		return "error:" + err.Error()
	}
	defer func() { _ = srv.ln.Close() }()
	if !srv.waitProbed(20 * time.Second) {
		return "not probed"
	}
	time.Sleep(1500 * time.Millisecond)
	finals := map[string]int{}
	for i := range 34 {
		id := fmt.Sprintf("tb%d", i)
		c := &call{id: id, fromTag: "f" + id, ip: e.ip}
		e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
		finals[status(e.caller.recvMatching(3*time.Second, finalFor(id)))]++
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Sprintf("finals=%v", finals)
}

// tlsConnLimit opens many TCP connections to the TLS listener and never starts a handshake (a slow-loris against the
// accept path), then counts how many the SBC still holds open.
func (e *env) tlsConnLimit() string {
	var conns []net.Conn
	d := net.Dialer{Timeout: 2 * time.Second}
	for i := 0; i < 20; i++ {
		c, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort(e.ip, fmt.Sprint(tlsListenPort)))
		if err != nil {
			break
		}
		conns = append(conns, c)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	time.Sleep(700 * time.Millisecond)
	open := 0
	for _, c := range conns {
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				open++ // nothing sent and not closed: still held
			}
		}
	}
	return fmt.Sprintf("attempted=%d open=%d", len(conns), open)
}

// Media security scenarios: tls-media:CALLER:ANSWER:REINVITE. The caller offers rtp or srtp (SDES); the SBC offers the trunk
// what media_security says; the trunk (played here over TLS) answers with ANSWER and, if REINVITE is not "-", then sends a
// re-INVITE of its own with that kind of media. The result reports what each side saw.

// A throw-away key, assembled at run time (16 bytes of key and 14 of salt: ASCII text, not secret).
var srtpKey = base64.StdEncoding.EncodeToString([]byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123"))

// mediaSDP builds the SDP a probe party sends. kind is rtp, srtp, or one of the defective answers a trunk might give.
func mediaSDP(ip string, port int, kind string) string {
	head := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\n", ip, ip)
	audio := func(proto string, lines ...string) string {
		return fmt.Sprintf("m=audio %d %s 0\r\na=rtpmap:0 PCMU/8000\r\n", port, proto) + strings.Join(lines, "")
	}
	crypto := func(suite, params string) string {
		return "a=crypto:1 " + suite + " inline:" + srtpKey + params + "\r\n"
	}
	switch kind {
	case "srtp":
		return head + audio("RTP/SAVP", crypto("AES_CM_128_HMAC_SHA1_80", ""))
	case "unencrypted": // SRTP in name, protection switched off by session parameters (RFC 4568)
		return head + audio("RTP/SAVP", crypto("AES_CM_128_HMAC_SHA1_80", " UNENCRYPTED_SRTP UNENCRYPTED_SRTCP"))
	case "nocrypto":
		return head + audio("RTP/SAVP")
	case "suite32":
		return head + audio("RTP/SAVP", crypto("AES_CM_128_HMAC_SHA1_32", ""))
	case "decoy": // a rejected SRTP audio stream in front of a plain image stream
		return head + fmt.Sprintf("m=audio 0 RTP/SAVP 0\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:%s\r\nm=image %d udptl t38\r\n", srtpKey, port+2)
	case "dead": // the only stream is rejected (port 0): an answer with no media at all
		return head + "m=audio 0 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
	case "spaced": // fields separated by more than one space and a tab: still a plain stream
		return head + fmt.Sprintf("m=audio  %d\tRTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=x:m=audio 1 RTP/SAVP 0\r\n", port)
	}
	return head + audio("RTP/AVP")
}

// withBody replaces the SDP of a message and fixes its Content-Length.
func withBody(msg, body string) string {
	head, _, _ := strings.Cut(msg, "\r\n\r\n")
	var keep []string
	for _, l := range strings.Split(head, "\r\n") {
		if !strings.HasPrefix(strings.ToLower(l), "content-length:") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\r\n") + fmt.Sprintf("\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

// describeSDP reports the protocol of the first active media line and whether the SDP carries SDES keys (and which suites)
// and a DTLS fingerprint.
func describeSDP(msg string) (proto string, suites []string, fingerprint bool) {
	_, body, _ := strings.Cut(msg, "\r\n\r\n")
	for _, l := range strings.Split(body, "\r\n") {
		switch {
		case strings.HasPrefix(l, "m=audio "):
			if f := strings.Fields(l); len(f) >= 3 && proto == "" {
				proto = f[2]
			}
		case strings.HasPrefix(l, "a=crypto:"):
			if f := strings.Fields(l); len(f) >= 2 {
				suites = append(suites, f[1])
			}
		case strings.HasPrefix(l, "a=fingerprint:"):
			fingerprint = true
		}
	}
	return proto, suites, fingerprint
}

// tlsMedia plays the TLS trunk for one call.
func (e *env) tlsMedia(callerKind, answerKind, reinviteKind, after string) string {
	cert, err := tls.LoadX509KeyPair(tlsDir+"trunk.crt", tlsDir+"trunk.key")
	if err != nil {
		return "error:" + err.Error()
	}
	clients, err := loadPool("ca.pem")
	if err != nil {
		return "error:" + err.Error()
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients, MinVersion: tls.VersionTLS12}
	got := make(chan string, 1)
	var trunkBye atomic.Bool
	srv, err := e.newTrunk(cfg, func(conn *tls.Conn, inv string) {
		// a BYE may arrive in the same read as the ACK before it
		if i := strings.Index(inv, "BYE sip:"); i == 0 || (i > 0 && inv[i-1] == '\n') {
			trunkBye.Store(true)
			_, _ = conn.Write([]byte(fixLength(reply(inv[i:], "200 OK", "", false))))
			return
		}
		if !strings.HasPrefix(inv, "INVITE ") {
			return
		}
		proto, suites, fp := describeSDP(inv)
		// the trunk's Contact names the TLS listener, as a carrier's does: a BYE from the SBC comes back over TLS
		ok := strings.Replace(reply(inv, "200 OK", "tm1", true), fmt.Sprintf("<sip:trunk@TRUNKIP:%d>", trunkPort), fmt.Sprintf("<sip:trunk@TRUNKIP:%d;transport=tls>", tlsTrunkPort), 1)
		_, _ = conn.Write([]byte(fixLength(strings.ReplaceAll(withBody(ok, mediaSDP("TRUNKIP", 41000, answerKind)), "TRUNKIP", e.ip))))
		res := fmt.Sprintf("trunk_proto=%s trunk_suites=%s trunk_fingerprint=%v", strings.ReplaceAll(proto, "/", "_"), strings.Join(suites, ","), fp)
		if reinviteKind != "-" {
			time.Sleep(800 * time.Millisecond)
			to := headers(inv, "From")[0]
			from := headers(ok, "To")[0]
			var routes strings.Builder
			for _, r := range headers(inv, "Record-Route") {
				routes.WriteString("Route: " + r + "\r\n")
			}
			ri := fmt.Sprintf("INVITE sip:caller@%s:%d SIP/2.0\r\nVia: SIP/2.0/TLS %s:%d;branch=z9hG4bKre%d\r\nMax-Forwards: 70\r\n%sFrom: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: 100 INVITE\r\nContact: <sip:trunk@%s:%d;transport=tls>\r\nContent-Type: application/sdp\r\nContent-Length: 0\r\n\r\n",
				e.ip, callerPort, e.ip, tlsTrunkPort, time.Now().UnixNano()%100000, routes.String(), from, to, headers(inv, "Call-ID")[0], e.ip, tlsTrunkPort)
			_, _ = conn.Write([]byte(fixLength(withBody(ri, mediaSDP(e.ip, 41100, reinviteKind)))))
			rb := make([]byte, 4096)
			rn, _ := conn.Read(rb)
			status := firstLine(string(rb[:rn]))
			if status == "" {
				status = "none"
			}
			res += " reinvite_response=" + strings.ReplaceAll(status, " ", "_")
		}
		got <- res
	})
	if err != nil {
		return "error:" + err.Error()
	}
	defer func() { _ = srv.ln.Close() }()
	srv.waitProbed(6 * time.Second)
	c := &call{id: "ms1", fromTag: "fms1", ip: e.ip, noSDP: callerKind == "none"} // "none": a late-offer call, the answer is in the ACK
	inv := c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, "")
	if callerKind != "none" {
		inv = withBody(inv, mediaSDP(e.ip, 40000, callerKind))
	}
	e.caller.send(sbcPort, inv)
	// what the caller sees: the final answer, and (after a trunk re-INVITE) whether that request was relayed to it
	status, answer, relayed := "none", "", false
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); {
		m := e.caller.recv(500 * time.Millisecond)
		switch {
		case m == "":
		case strings.HasPrefix(m, "INVITE "):
			relayed = true
		case strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 100") && !strings.HasPrefix(m, "SIP/2.0 18") && answer == "":
			status, answer = firstLine(m), m
		}
		if reinviteKind == "-" && answer != "" {
			break
		}
	}
	res := "trunk=none"
	select {
	case res = <-got:
	case <-time.After(500 * time.Millisecond):
	}
	proto, suites, fp := describeSDP(answer)
	out := fmt.Sprintf("%s caller_status=%s caller_proto=%s caller_suites=%s caller_fingerprint=%v reinvite_relayed_to_caller=%v",
		res, strings.ReplaceAll(status, " ", "_"), strings.ReplaceAll(proto, "/", "_"), strings.Join(suites, ","), fp, relayed)
	if after != "" && strings.HasPrefix(status, "SIP/2.0 2") {
		// the caller acknowledges the answer and waits to see whether the SBC ends the call
		rrs := headers(answer, "Record-Route")
		if len(rrs) > 0 {
			ack := c.request("ACK", fmt.Sprintf("sip:trunk@%s:%d", e.ip, tlsTrunkPort), "tm1", 1, []string{rrs[0]}, "")
			if callerKind == "none" {
				ack = withBody(strings.Replace(ack, "Content-Length:", "Content-Type: application/sdp\r\nContent-Length:", 1), mediaSDP(e.ip, 40000, "rtp"))
			}
			e.caller.send(sbcPort, ack)
		}
		if after == "restart" {
			signal("established")
			if !waitFor("continue", 60*time.Second) {
				return out + " no-continue-signal"
			}
			after = "bye"
		}
		if after == "bye" {
			e.caller.send(sbcPort, c.request("BYE", fmt.Sprintf("sip:trunk@%s:%d", e.ip, tlsTrunkPort), "tm1", 2, []string{rrs[0]}, ""))
			time.Sleep(1500 * time.Millisecond)
			return out + fmt.Sprintf(" bye_to_trunk=%v", trunkBye.Load())
		}
		byeToCaller := e.caller.recvMatching(4*time.Second, isRequest("BYE")) != ""
		time.Sleep(1500 * time.Millisecond)
		out += fmt.Sprintf(" bye_to_caller=%v bye_to_trunk=%v", byeToCaller, trunkBye.Load())
	}
	return out
}
