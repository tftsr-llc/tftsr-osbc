// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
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

// tlsTrunk plays the TLS trunk: it listens with the named server certificate, demands a client certificate that the CA
// signed, and reports what the SBC did when a call was routed to it.
func (e *env) tlsTrunk(serverCert string) string {
	cert, err := tls.LoadX509KeyPair(tlsDir+serverCert+".crt", tlsDir+serverCert+".key")
	if err != nil {
		return "error:" + err.Error()
	}
	clients, err := loadPool("ca.pem")
	if err != nil {
		return "error:" + err.Error()
	}
	var sni string
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clients,
		MinVersion:   tls.VersionTLS12,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = h.ServerName
			return nil, nil
		},
	}
	addr, err := net.ResolveTCPAddr("tcp", net.JoinHostPort(e.ip, fmt.Sprint(tlsTrunkPort)))
	if err != nil {
		return "error:" + err.Error()
	}
	ln, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return "error:" + err.Error()
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 1)
	go func() {
		_ = ln.SetDeadline(time.Now().Add(8 * time.Second))
		raw, err := ln.Accept()
		if err != nil {
			got <- "connection=none"
			return
		}
		conn := tls.Server(raw, cfg)
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4096)
		n, err := conn.Read(buf) // runs the handshake
		if err != nil && n == 0 {
			got <- "connection=failed"
			return
		}
		st := conn.ConnectionState()
		cn := ""
		if len(st.PeerCertificates) > 0 {
			cn = st.PeerCertificates[0].Subject.CommonName
		}
		got <- fmt.Sprintf("connection=ok invite=%v sni=%s client_cn=%s version=%x",
			strings.HasPrefix(string(buf[:n]), "INVITE "), sni, cn, st.Version)
	}()
	c := &call{id: "tt1", fromTag: "ftt1", ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	res := <-got
	final := firstLine(e.caller.recvMatching(3*time.Second, func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 100") && !strings.HasPrefix(m, "SIP/2.0 18")
	}))
	if final == "" {
		final = "none"
	}
	return res + " caller=" + strings.ReplaceAll(final, " ", "_")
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
