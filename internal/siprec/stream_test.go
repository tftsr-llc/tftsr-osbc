// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// testPKI makes a CA and a certificate for 127.0.0.1 signed by it (usable by a server, and by a client).
type testPKI struct {
	ca   *x509.Certificate
	caPK *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newPKI(t *testing.T, name string) *testPKI {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &testPKI{ca: ca, caPK: k, pool: pool}
}

func (p *testPKI) leaf(t *testing.T, ips ...string) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	for _, ip := range ips {
		tpl.IPAddresses = append(tpl.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.ca, &k.PublicKey, p.caPK)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// streamRecorder is a recording server over TCP (or TLS, with cfg): it frames messages by Content-Length, answers the INVITE as told and logs what it gets.
type streamRecorder struct {
	mu       sync.Mutex
	got      []string
	status   string // "200", a failure line, "silent"
	addr     string
	chunked  bool // answers in pieces, to test the framing
	bigBody  bool // answers with a body that claims to be huge
	sdpIP    string
	byeAfter bool // sends a BYE of its own after the ACK
	l        net.Listener
	conns    []net.Conn
}

func newStreamRecorder(t *testing.T, status string, cfg *tls.Config) *streamRecorder {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if cfg != nil {
		l = tls.NewListener(l, cfg)
	}
	r := &streamRecorder{status: status, addr: l.Addr().String(), l: l, sdpIP: "127.0.0.1"}
	t.Cleanup(func() {
		_ = l.Close()
		r.mu.Lock()
		for _, c := range r.conns {
			_ = c.Close()
		}
		r.mu.Unlock()
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns = append(r.conns, c)
			r.mu.Unlock()
			go r.serve(c)
		}
	}()
	return r
}

func readFramed(br *bufio.Reader) (string, error) {
	var head strings.Builder
	clen := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", err
		}
		head.WriteString(line)
		if line == "\r\n" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "content-length") {
			clen, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	body := make([]byte, clen)
	for n := 0; n < clen; {
		m, err := br.Read(body[n:])
		if err != nil {
			return "", err
		}
		n += m
	}
	return head.String() + string(body), nil
}

func (r *streamRecorder) serve(c net.Conn) {
	br := bufio.NewReader(c)
	for {
		msg, err := readFramed(br)
		if err != nil {
			return
		}
		r.mu.Lock()
		r.got = append(r.got, msg)
		st := r.status
		r.mu.Unlock()
		method, _, _ := strings.Cut(msg, " ")
		if method == "ACK" {
			if r.byeAfter {
				_, _ = c.Write([]byte("BYE sip:siprec@x SIP/2.0\r\nVia: SIP/2.0/TCP rec;branch=z9hG4bKr\r\nFrom: <sip:rec>;tag=rectag\r\nTo: <sip:siprec>;tag=x\r\nCall-ID: " + callIDOf(r.first()) + "\r\nCSeq: 1 BYE\r\nContent-Length: 0\r\n\r\n"))
			}
			continue
		}
		if st == "silent" || method == "SIP/2.0" {
			continue
		}
		hdr := func(name string) string {
			for _, l := range strings.Split(msg, "\r\n") {
				if strings.HasPrefix(strings.ToLower(l), strings.ToLower(name)+":") {
					return l
				}
			}
			return ""
		}
		line, body := "200 OK", ""
		if method == "INVITE" {
			if st != "200" {
				line = st
			} else {
				body = "v=0\r\no=- 2 2 IN IP4 " + r.sdpIP + "\r\ns=-\r\nc=IN IP4 " + r.sdpIP + "\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\na=recvonly\r\n"
			}
		}
		to := hdr("To")
		if (st == "200" || method == "BYE") && !strings.Contains(to, "tag=") {
			to += ";tag=rectag"
		}
		resp := "SIP/2.0 " + line + "\r\n" + hdr("Via") + "\r\n" + hdr("From") + "\r\n" + to + "\r\n" + hdr("Call-ID") + "\r\n" + hdr("CSeq") + "\r\n"
		if body != "" {
			resp += "Contact: <sip:rec@" + r.addr + ";transport=tcp>\r\nContent-Type: application/sdp\r\n"
		}
		clen := len(body)
		if r.bigBody && method == "INVITE" {
			clen = 100 << 20
		}
		resp += "Content-Length: " + strconv.Itoa(clen) + "\r\n\r\n" + body
		if r.chunked {
			for i := 0; i < len(resp); i += 7 {
				_, _ = c.Write([]byte(resp[i:min(i+7, len(resp))]))
				time.Sleep(time.Millisecond)
			}
			continue
		}
		_, _ = c.Write([]byte(resp))
	}
}

func (r *streamRecorder) first() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.got) == 0 {
		return ""
	}
	return r.got[0]
}

func callIDOf(msg string) string {
	for _, l := range strings.Split(msg, "\r\n") {
		if strings.HasPrefix(l, "Call-ID:") {
			return strings.TrimSpace(strings.TrimPrefix(l, "Call-ID:"))
		}
	}
	return ""
}

func (r *streamRecorder) methods() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var m []string
	for _, g := range r.got {
		x, _, _ := strings.Cut(g, " ")
		m = append(m, x)
	}
	return m
}

func streamDialer(m Media, transport string, tc *tls.Config) *StreamDialer {
	return &StreamDialer{Media: m, Transport: transport, TLS: tc, Local: "127.0.0.1:0", FromURI: "sip:src@sbc.example", Timeout: 2 * time.Second,
		URI: func(server string) string { return "sip:rec@" + server }}
}

func TestTheStreamDialerOpensARecordingOverTCPAndEndsIt(t *testing.T) {
	rec := newStreamRecorder(t, "200", nil)
	m, n := fakeMedia(t)
	r, err := streamDialer(m, "tcp", nil).Start(context.Background(), rec.addr, withTags(sample()))
	if err != nil {
		t.Fatal(err)
	}
	if r.Server() != rec.addr {
		t.Fatalf("server %q", r.Server())
	}
	if err := r.End(); err != nil {
		t.Fatal(err)
	}
	got := rec.methods()
	if len(got) != 3 || got[0] != "INVITE" || got[1] != "ACK" || got[2] != "BYE" {
		t.Fatalf("the server saw %v", got)
	}
	if !strings.Contains(rec.first(), "Via: SIP/2.0/TCP ") {
		t.Fatalf("the INVITE does not say TCP:\n%s", rec.first())
	}
	if j := strings.Join(n.requests(), "|"); !strings.Contains(j, "unsubscribe") {
		t.Fatalf("the relay was never told to stop: %s", j)
	}
}

func TestTheStreamDialerOpensARecordingOverTLSAndChecksTheServer(t *testing.T) {
	pki := newPKI(t, "rec-ca")
	srv := &tls.Config{Certificates: []tls.Certificate{pki.leaf(t, "127.0.0.1")}, MinVersion: tls.VersionTLS12}
	rec := newStreamRecorder(t, "200", srv)
	m, _ := fakeMedia(t)
	r, err := streamDialer(m, "tls", &tls.Config{RootCAs: pki.pool, MinVersion: tls.VersionTLS12}).Start(context.Background(), rec.addr, withTags(sample()))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.End(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.first(), "Via: SIP/2.0/TLS ") {
		t.Fatalf("the INVITE does not say TLS:\n%s", rec.first())
	}
}

// A server whose certificate is not signed by the configured authority is not recorded at, and the copy of the media is stopped.
func TestAServerOfAnotherAuthorityIsRefusedOverTLS(t *testing.T) {
	good, other := newPKI(t, "good"), newPKI(t, "other")
	rec := newStreamRecorder(t, "200", &tls.Config{Certificates: []tls.Certificate{other.leaf(t, "127.0.0.1")}, MinVersion: tls.VersionTLS12})
	m, n := fakeMedia(t)
	if _, err := streamDialer(m, "tls", &tls.Config{RootCAs: good.pool, MinVersion: tls.VersionTLS12}).Start(context.Background(), rec.addr, withTags(sample())); err == nil {
		t.Fatal("a certificate of another authority was accepted")
	}
	if len(rec.methods()) != 0 {
		t.Fatalf("the metadata of a call went to an unverified server: %v", rec.methods())
	}
	if !strings.Contains(strings.Join(n.requests(), "|"), "unsubscribe") {
		t.Fatal("the relay still copies the media")
	}
}

// A certificate for another name is refused: the name is the one in the configuration.
func TestAServerCertificateForAnotherAddressIsRefused(t *testing.T) {
	pki := newPKI(t, "ca")
	rec := newStreamRecorder(t, "200", &tls.Config{Certificates: []tls.Certificate{pki.leaf(t, "192.0.2.99")}, MinVersion: tls.VersionTLS12})
	m, _ := fakeMedia(t)
	if _, err := streamDialer(m, "tls", &tls.Config{RootCAs: pki.pool, MinVersion: tls.VersionTLS12}).Start(context.Background(), rec.addr, withTags(sample())); err == nil {
		t.Fatal("a certificate for another address was accepted")
	}
}

// With a client certificate configured it is presented (a server that requires one is served).
func TestTheClientCertificateIsPresentedWhenOneIsConfigured(t *testing.T) {
	pki := newPKI(t, "ca")
	srv := &tls.Config{Certificates: []tls.Certificate{pki.leaf(t, "127.0.0.1")}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pki.pool, MinVersion: tls.VersionTLS12}
	rec := newStreamRecorder(t, "200", srv)
	m, _ := fakeMedia(t)
	if _, err := streamDialer(m, "tls", &tls.Config{RootCAs: pki.pool, MinVersion: tls.VersionTLS12}).Start(context.Background(), rec.addr, withTags(sample())); err == nil {
		t.Fatal("a server that wants a client certificate was served without one")
	}
	m2, _ := fakeMedia(t)
	r, err := streamDialer(m2, "tls", &tls.Config{RootCAs: pki.pool, Certificates: []tls.Certificate{pki.leaf(t, "127.0.0.1")}, MinVersion: tls.VersionTLS12}).Start(context.Background(), rec.addr, withTags(sample()))
	if err != nil {
		t.Fatal(err)
	}
	_ = r.End()
}

func TestAStreamServerThatRefusesIsAnErrorAndTheCopyIsStopped(t *testing.T) {
	rec := newStreamRecorder(t, "486 Busy Here", nil)
	m, n := fakeMedia(t)
	if _, err := streamDialer(m, "tcp", nil).Start(context.Background(), rec.addr, withTags(sample())); err == nil {
		t.Fatal("a 486 was taken as a recording")
	}
	if !strings.Contains(strings.Join(n.requests(), "|"), "unsubscribe") {
		t.Fatal("the relay still copies the media")
	}
}

func TestASilentStreamServerTimesOut(t *testing.T) {
	rec := newStreamRecorder(t, "silent", nil)
	m, _ := fakeMedia(t)
	d := streamDialer(m, "tcp", nil)
	d.Timeout = 600 * time.Millisecond
	start := time.Now()
	if _, err := d.Start(context.Background(), rec.addr, withTags(sample())); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("silence: %v after %v", err, time.Since(start))
	}
}

// An answer that comes in pieces is read whole.
func TestAnAnswerInPiecesIsReadWhole(t *testing.T) {
	rec := newStreamRecorder(t, "200", nil)
	rec.chunked = true
	m, _ := fakeMedia(t)
	r, err := streamDialer(m, "tcp", nil).Start(context.Background(), rec.addr, withTags(sample()))
	if err != nil {
		t.Fatal(err)
	}
	_ = r.End()
}

// A body that claims to be larger than a SIP message may be is refused, not read.
func TestAnAnswerWithAHugeBodyIsRefused(t *testing.T) {
	rec := newStreamRecorder(t, "200", nil)
	rec.bigBody = true
	m, _ := fakeMedia(t)
	if _, err := streamDialer(m, "tcp", nil).Start(context.Background(), rec.addr, withTags(sample())); err == nil {
		t.Fatal("a 100 MiB body was waited for")
	}
}

// The media goes only where the server signalled from.
func TestAStreamAnswerThatSendsTheMediaElsewhereIsRefused(t *testing.T) {
	rec := newStreamRecorder(t, "200", nil)
	rec.sdpIP = "192.0.2.77"
	m, n := fakeMedia(t)
	if _, err := streamDialer(m, "tcp", nil).Start(context.Background(), rec.addr, withTags(sample())); err == nil {
		t.Fatal("media to a third party was accepted")
	}
	if got := rec.methods(); got[len(got)-1] != "BYE" {
		t.Fatalf("the session was not ended: %v", got)
	}
	if !strings.Contains(strings.Join(n.requests(), "|"), "unsubscribe") {
		t.Fatal("the relay still copies the media")
	}
}

// The server's own BYE ends the recording: Lost is closed and the copy of the media is stopped.
func TestTheServersByeEndsAStreamRecording(t *testing.T) {
	rec := newStreamRecorder(t, "200", nil)
	rec.byeAfter = true
	m, n := fakeMedia(t)
	r, err := streamDialer(m, "tcp", nil).Start(context.Background(), rec.addr, withTags(sample()))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-r.(interface{ Lost() <-chan struct{} }).Lost():
	case <-time.After(2 * time.Second):
		t.Fatal("the server's BYE was not noticed")
	}
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(strings.Join(n.requests(), "|"), "unsubscribe") {
		if time.Now().After(deadline) {
			t.Fatal("the relay still copies the media")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = r.End()
}

// A connection that drops with no BYE is a lost recording too: nothing can be sent on it.
func TestAStreamRecordingWhoseConnectionDropsIsLost(t *testing.T) {
	rec := newStreamRecorder(t, "200", nil)
	m, _ := fakeMedia(t)
	r, err := streamDialer(m, "tcp", nil).Start(context.Background(), rec.addr, withTags(sample()))
	if err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	for _, c := range rec.conns {
		_ = c.Close()
	}
	rec.mu.Unlock()
	select {
	case <-r.(interface{ Lost() <-chan struct{} }).Lost():
	case <-time.After(2 * time.Second):
		t.Fatal("a dropped connection was not noticed")
	}
	_ = r.End()
}

func TestTheStreamDialerNeedsATLSConfigurationForTLS(t *testing.T) {
	m, _ := fakeMedia(t)
	if _, err := streamDialer(m, "tls", nil).Start(context.Background(), "127.0.0.1:1", withTags(sample())); err == nil {
		t.Fatal("tls with no configuration was tried")
	}
	if _, err := streamDialer(m, "carrier-pigeon", nil).Start(context.Background(), "127.0.0.1:1", withTags(sample())); err == nil {
		t.Fatal("an unknown transport was tried")
	}
}

func writePEM(t *testing.T, dir, name, typ string, der []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The files of the service's TLS context make the configuration the dialer connects with: the authorities only (never the system's), the identity if any.
func TestTheTLSConfigurationComesFromTheServicesFiles(t *testing.T) {
	pki := newPKI(t, "ca")
	dir := t.TempDir()
	ca := writePEM(t, dir, "ca.pem", "CERTIFICATE", pki.ca.Raw)
	leaf := pki.leaf(t, "127.0.0.1")
	crt := writePEM(t, dir, "c.crt", "CERTIFICATE", leaf.Certificate[0])
	kder, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key := writePEM(t, dir, "c.key", "PRIVATE KEY", kder)
	cfg, err := TLSConfig(ca, crt, key)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RootCAs == nil || len(cfg.Certificates) != 1 || cfg.MinVersion < tls.VersionTLS12 || cfg.InsecureSkipVerify {
		t.Fatalf("%+v", cfg)
	}
	if cfg, err = TLSConfig(ca, "", ""); err != nil || len(cfg.Certificates) != 0 {
		t.Fatalf("no identity: %+v %v", cfg, err)
	}
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := TLSConfig(empty, "", ""); err == nil {
		t.Error("a file with no certificate was taken as the authorities")
	}
	if _, err := TLSConfig(filepath.Join(dir, "missing.pem"), "", ""); err == nil {
		t.Error("a missing file")
	}
	if _, err := TLSConfig(ca, crt, empty); err == nil {
		t.Error("a key that is not one")
	}
}

// The dialer of a configuration: udp is the datagram one, tcp and tls the stream one.
func TestTheDialerFollowsTheTransportOfTheConfiguration(t *testing.T) {
	m, _ := fakeMedia(t)
	base := ServiceConfig{Local: "127.0.0.1:0", FromURI: "sip:siprec@x", TimeoutSeconds: 3}
	if _, ok := mustDialer(t, base, m).(*UDPDialer); !ok {
		t.Error("the default is udp")
	}
	base.Transport = "tcp"
	if d, ok := mustDialer(t, base, m).(*StreamDialer); !ok || d.Transport != "tcp" {
		t.Errorf("tcp: %#v", d)
	}
}

func mustDialer(t *testing.T, c ServiceConfig, m Media) Dialer {
	t.Helper()
	d, err := NewDialer(c, m, nil)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// openConns is how many connections of the server are still open (a read on a closed peer gives EOF at once).
func (r *streamRecorder) peersOpen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.conns {
		_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
			n++
		}
	}
	return n
}

// A recording the server ended, or whose connection dropped, gives its connection back: a process that records for months must not run out of descriptors.
func TestTheConnectionIsClosedWhenTheServerEndsTheRecording(t *testing.T) {
	rec := newStreamRecorder(t, "200", nil)
	rec.byeAfter = true
	m, _ := fakeMedia(t)
	r, err := streamDialer(m, "tcp", nil).Start(context.Background(), rec.addr, withTags(sample()))
	if err != nil {
		t.Fatal(err)
	}
	<-r.(interface{ Lost() <-chan struct{} }).Lost()
	deadline := time.Now().Add(2 * time.Second)
	for rec.peersOpen() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the connection of a recording that is over is still open")
		}
	}
}

// A write that times out must not leave the connection with a deadline in the past: the BYE at the end of a long call is still sent.
func TestALongRecordingStillSendsItsBye(t *testing.T) {
	old := streamWriteTimeout
	streamWriteTimeout = 50 * time.Millisecond
	t.Cleanup(func() { streamWriteTimeout = old })
	rec := newStreamRecorder(t, "200", nil)
	m, _ := fakeMedia(t)
	r, err := streamDialer(m, "tcp", nil).Start(context.Background(), rec.addr, withTags(sample()))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := r.End(); err != nil {
		t.Fatal(err)
	}
	if got := rec.methods(); got[len(got)-1] != "BYE" {
		t.Fatalf("the server saw %v", got)
	}
}

// The name a server is checked by is its own, whatever the configuration of the dialer holds.
func TestTheServerNameIsAlwaysThatOfTheServer(t *testing.T) {
	pki := newPKI(t, "ca")
	rec := newStreamRecorder(t, "200", &tls.Config{Certificates: []tls.Certificate{pki.leaf(t, "127.0.0.1")}, MinVersion: tls.VersionTLS12})
	m, _ := fakeMedia(t)
	if _, err := streamDialer(m, "tls", &tls.Config{RootCAs: pki.pool, ServerName: "other.example", MinVersion: tls.VersionTLS12}).Start(context.Background(), rec.addr, withTags(sample())); err != nil {
		t.Fatalf("a configured name replaced the server's: %v", err)
	}
}
