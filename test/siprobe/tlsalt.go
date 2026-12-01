// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/tls"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

// The TLS trunk with an alternate address: two TLS stubs, the primary on tlsTrunkPort and the alternate on tlsAltPort, each answering the
// SBC's OPTIONS over the connection the SBC sets up with its own certificate. A stub that gets an INVITE counts it and answers 503
// (the failover trigger), so the order in which the stubs saw the call says where the SBC sent it.
const tlsAltPort = tlsTrunkPort + 1

type tlsStub struct {
	srv     *trunkSrv
	invites atomic.Int32
	order   chan string
}

func (e *env) startTLSStub(port int, serverCert, name string, order chan string) (*tlsStub, error) {
	cert, err := tls.LoadX509KeyPair(tlsDir+serverCert+".crt", tlsDir+serverCert+".key")
	if err != nil {
		return nil, err
	}
	clients, err := loadPool("ca.pem")
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients, MinVersion: tls.VersionTLS12}
	s := &tlsStub{order: order}
	srv, err := e.newTrunkOn(port, cfg, func(conn *tls.Conn, msg string) {
		if strings.HasPrefix(msg, "INVITE ") {
			s.invites.Add(1)
			select {
			case s.order <- name:
			default:
			}
			_, _ = conn.Write([]byte(fixLength(reply(msg, "503 Service Unavailable", "", false))))
		}
	})
	if err != nil {
		return nil, err
	}
	s.srv = srv
	return s, nil
}

func (s *tlsStub) close() { s.srv.shutdown() }

// tlsCall sends one call and says which stubs saw it, in order, and what the caller was told.
func (e *env) tlsCall(id string, order chan string) (seen, final string) {
	for len(order) > 0 {
		<-order
	}
	c := &call{id: id, fromTag: "f" + id, ip: e.ip}
	e.caller.send(sbcPort, c.request("INVITE", fmt.Sprintf("sip:15551234567@%s:%d", e.ip, sbcPort), "", 1, nil, ""))
	final = firstLine(e.caller.recvMatching(6*time.Second, func(m string) bool {
		return strings.HasPrefix(m, "SIP/2.0 ") && !strings.HasPrefix(m, "SIP/2.0 1") && strings.Contains(m, "Call-ID: "+id+"@probe")
	}))
	if final == "" {
		final = "none"
	}
	var seenList []string
	for len(order) > 0 {
		seenList = append(seenList, <-order)
	}
	if len(seenList) == 0 {
		seenList = []string{"nobody"}
	}
	return strings.Join(seenList, ">"), strings.ReplaceAll(final, " ", "_")
}

// tlsAlt: the primary's certificate names another server, the alternate's names the trunk. A call goes to the alternate only. Then the
// primary is replaced by one with the right certificate: a call goes to the primary first and, when it answers 503, to the alternate.
func (e *env) tlsAlt() string {
	order := make(chan string, 8)
	alt, err := e.startTLSStub(tlsAltPort, "trunk", "alt", order)
	if err != nil {
		return "error:" + err.Error()
	}
	defer func() { alt.close() }()
	pri, err := e.startTLSStub(tlsTrunkPort, "other-trunk", "pri", order)
	if err != nil {
		return "error:" + err.Error()
	}
	if !alt.srv.waitProbed(10*time.Second) || !pri.srv.waitProbed(10*time.Second) {
		return "error:the SBC did not probe both addresses"
	}
	time.Sleep(1500 * time.Millisecond) // the answers' event routes run a moment after the stub has answered
	seen1, final1 := e.tlsCall("ta1", order)

	pri.close()
	pri, err = e.startTLSStub(tlsTrunkPort, "trunk", "pri", order)
	if err != nil {
		return "error:" + err.Error()
	}
	defer pri.close()
	if !pri.srv.waitProbed(16 * time.Second) {
		return "error:the SBC did not probe the new primary"
	}
	time.Sleep(1500 * time.Millisecond)
	seen2, final2 := e.tlsCall("ta2", order)

	// The alternate is restarted and called at once, over a connection the failover itself must open (the SBC's old one is gone): the new
	// connection must carry the trunk's client certificate and name, or the stub never sees the call.
	alt.close()
	alt, err = e.startTLSStub(tlsAltPort, "trunk", "alt", order)
	if err != nil {
		return "error:" + err.Error()
	}
	seen3, final3 := e.tlsCall("ta3", order)
	return fmt.Sprintf("c1=%s caller1=%s c2=%s caller2=%s c3=%s caller3=%s", seen1, final1, seen2, final2, seen3, final3)
}

// tlsAltNone: both addresses answer, with a certificate that names another server than the trunk's: nobody gets the call.
func (e *env) tlsAltNone() string {
	order := make(chan string, 8)
	alt, err := e.startTLSStub(tlsAltPort, "trunk", "alt", order)
	if err != nil {
		return "error:" + err.Error()
	}
	defer alt.close()
	pri, err := e.startTLSStub(tlsTrunkPort, "trunk", "pri", order)
	if err != nil {
		return "error:" + err.Error()
	}
	defer pri.close()
	if !alt.srv.waitProbed(10*time.Second) || !pri.srv.waitProbed(10*time.Second) {
		return "error:the SBC did not probe both addresses"
	}
	time.Sleep(1500 * time.Millisecond)
	seen, final := e.tlsCall("tn1", order)
	return fmt.Sprintf("c1=%s caller1=%s", seen, final)
}
