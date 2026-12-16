// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"
)

// pki is a test authority.
type pki struct {
	t    *testing.T
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newPKI(t *testing.T, name string) *pki {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	p := x509.NewCertPool()
	p.AddCert(c)
	return &pki{t: t, cert: c, key: k, pool: p}
}

// leaf issues a certificate for the addresses, valid from nb to na, for server and client use.
func (p *pki) leaf(ips []string, nb, na time.Time) tls.Certificate {
	p.t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		p.t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "peer"},
		NotBefore: nb, NotAfter: na, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	for _, s := range ips {
		tpl.IPAddresses = append(tpl.IPAddresses, net.ParseIP(s))
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.cert, &k.PublicKey, p.key)
	if err != nil {
		p.t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func (p *pki) good(ips ...string) tls.Certificate {
	return p.leaf(ips, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
}

// tlsRig is a relay with a plain and a TLS listener.
type tlsRig struct {
	*rig
	taddr string
	srv   *pki // authority of the relay's own certificate
}

func newTLSRig(t *testing.T, cfg Config) *tlsRig {
	t.Helper()
	srv := newPKI(t, "relay-ca")
	cfg.TLS = &TLSConfig{Certificate: srv.good("127.0.0.1", "127.0.0.9")}
	g := newRig(t, cfg)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = g.relay.ServeTLS(ln) }()
	return &tlsRig{rig: g, taddr: ln.Addr().String(), srv: srv}
}

func (g *tlsRig) local() URI {
	return URI{Secure: true, Host: "127.0.0.9", Port: int(netip.MustParseAddrPort(g.taddr).Port())}
}

// dialTLS connects to the relay's TLS listener, presenting cert and trusting the relay's authority.
func (g *tlsRig) dialTLS(me, to URI, cert *tls.Certificate) *endpoint {
	g.t.Helper()
	cc := &tls.Config{RootCAs: g.srv.pool, ServerName: "127.0.0.9", MinVersion: tls.VersionTLS12}
	if cert != nil {
		cc.Certificates = []tls.Certificate{*cert}
	}
	raw, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", g.taddr)
	if err != nil {
		g.t.Fatal(err)
	}
	c := tls.Client(raw, cc)
	g.t.Cleanup(func() { _ = c.Close() })
	return &endpoint{t: g.t, conn: c, r: bufio.NewReader(c), me: me, to: to}
}

func secureURI(port int, sess string) URI {
	return URI{Secure: true, Host: "127.0.0.1", Port: port, Session: sess}
}

// securePair opens a session whose two legs are secure and accept, each verified by its own authority.
func (g *tlsRig) securePair(a, b *pki) (*Session, URI, URI) {
	g.t.Helper()
	cu, tu := secureURI(40001, "callersess"), secureURI(40002, "trunksess")
	s, err := g.relay.Open(
		LegSpec{Local: g.local(), Accept: true, Peer: []URI{cu}, Allow: lo(), Roots: a.pool},
		LegSpec{Local: g.local(), Accept: true, Peer: []URI{tu}, Allow: lo(), Roots: b.pool},
	)
	if err != nil {
		g.t.Fatal(err)
	}
	return s, cu, tu
}

func TestASecureLegTakesAPeerWhoseCertificateChainsToItsAuthority(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca, cb := newPKI(t, "caller-ca"), newPKI(t, "trunk-ca")
	s, cu, tu := g.securePair(ca, cb)
	cc, tc := ca.good("127.0.0.1"), cb.good("127.0.0.1")
	caller := g.dialTLS(cu, s.Local(0), &cc)
	trunk := g.dialTLS(tu, s.Local(1), &tc)
	caller.bind()
	trunk.bind()
	caller.write(caller.text("m1", "hello"))
	got := trunk.read()
	if got.Method != "SEND" || string(got.Body) != "hello" {
		t.Fatalf("not delivered: %+v", got)
	}
}

func TestASecureLegRefusesACertificateOfAnotherAuthority(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca, cb, other := newPKI(t, "caller-ca"), newPKI(t, "trunk-ca"), newPKI(t, "stranger")
	s, cu, _ := g.securePair(ca, cb)
	bad := other.good("127.0.0.1")
	e := g.dialTLS(cu, s.Local(0), &bad)
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil {
		t.Fatalf("answered: %+v", f)
	}
	if st := g.relay.Stats(); st.RefusedTLS == 0 {
		t.Fatalf("not counted: %+v", st)
	}
}

func TestASecureLegRefusesTheOtherLegsAuthority(t *testing.T) {
	// the caller's certificate is good for the trunk's leg's authority only if it chains there: each leg has its own
	g := newTLSRig(t, testConfig())
	ca, cb := newPKI(t, "caller-ca"), newPKI(t, "trunk-ca")
	s, _, tu := g.securePair(ca, cb)
	fromCaller := ca.good("127.0.0.1")
	e := g.dialTLS(tu, s.Local(1), &fromCaller)
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil {
		t.Fatalf("answered: %+v", f)
	}
}

func TestASecureLegRefusesACertificateThatNamesAnotherAddress(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca, cb := newPKI(t, "caller-ca"), newPKI(t, "trunk-ca")
	s, cu, _ := g.securePair(ca, cb)
	bad := ca.good("192.0.2.77") // a certificate of the right authority, for another host
	e := g.dialTLS(cu, s.Local(0), &bad)
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil {
		t.Fatalf("answered: %+v", f)
	}
	if st := g.relay.Stats(); st.RefusedTLS == 0 {
		t.Fatalf("not counted: %+v", st)
	}
}

func TestASecureLegRefusesAnExpiredCertificate(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca, cb := newPKI(t, "caller-ca"), newPKI(t, "trunk-ca")
	s, cu, _ := g.securePair(ca, cb)
	old := ca.leaf([]string{"127.0.0.1"}, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	e := g.dialTLS(cu, s.Local(0), &old)
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil {
		t.Fatalf("answered: %+v", f)
	}
}

func TestASecureLegRefusesAPeerWithNoCertificate(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca, cb := newPKI(t, "caller-ca"), newPKI(t, "trunk-ca")
	s, cu, _ := g.securePair(ca, cb)
	e := g.dialTLS(cu, s.Local(0), nil)
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil {
		t.Fatalf("answered: %+v", f)
	}
}

func TestAPlainConnectionToASecureLegIsRefused(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca, cb := newPKI(t, "caller-ca"), newPKI(t, "trunk-ca")
	s, cu, _ := g.securePair(ca, cb)
	// the plain listener, the secure leg's session identifier
	e := g.dial(cu, URI{Host: "127.0.0.9", Port: g.rig.local().Port, Session: s.Local(0).Session})
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil && f.Status == 200 {
		t.Fatalf("a plain connection took a secure leg: %+v", f)
	}
}

func TestASecureConnectionToAPlainLegIsRefused(t *testing.T) {
	g := newTLSRig(t, testConfig())
	cu, tu := URI{Host: "127.0.0.1", Port: 40001, Session: "callersess"}, URI{Host: "127.0.0.1", Port: 40002, Session: "trunksess"}
	s, err := g.relay.Open(
		LegSpec{Local: g.rig.local(), Accept: true, Peer: []URI{cu}, Allow: lo()},
		LegSpec{Local: g.rig.local(), Accept: true, Peer: []URI{tu}, Allow: lo()},
	)
	if err != nil {
		t.Fatal(err)
	}
	any := g.srv.good("127.0.0.1")
	e := g.dialTLS(cu, s.Local(0), &any)
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil && f.Status == 200 {
		t.Fatalf("a secure connection took a plain leg: %+v", f)
	}
}

func TestASecureLegNeedsTheRelaysCertificateAndAnAuthority(t *testing.T) {
	ca := newPKI(t, "ca")
	cu := secureURI(40001, "a")
	// no certificate of the relay's own
	g := newRig(t, testConfig())
	_, err := g.relay.Open(
		LegSpec{Local: URI{Secure: true, Host: "127.0.0.9", Port: 2855}, Accept: true, Peer: []URI{cu}, Allow: lo(), Roots: ca.pool},
		LegSpec{Local: g.local(), Accept: true, Allow: lo()},
	)
	if err == nil {
		t.Fatal("a secure leg was opened with no certificate to present")
	}
	// a certificate, but no authority for the peer
	h := newTLSRig(t, testConfig())
	_, err = h.relay.Open(
		LegSpec{Local: h.local(), Accept: true, Peer: []URI{cu}, Allow: lo()},
		LegSpec{Local: h.rig.local(), Accept: true, Allow: lo()},
	)
	if err == nil {
		t.Fatal("a secure leg was opened with no authority to verify the peer")
	}
}

func TestAPeerPathThatIsNotSecureIsRefusedOnASecureLeg(t *testing.T) {
	h := newTLSRig(t, testConfig())
	ca := newPKI(t, "ca")
	_, err := h.relay.Open(
		LegSpec{Local: h.local(), Accept: true, Peer: []URI{{Host: "127.0.0.1", Port: 40001, Session: "a"}}, Allow: lo(), Roots: ca.pool},
		LegSpec{Local: h.rig.local(), Accept: true, Allow: lo()},
	)
	if err == nil {
		t.Fatal("a secure leg took a peer path that is plain")
	}
}

// peerServer is a TLS server a relay can connect out to; it hands every connection to f.
func peerServer(t *testing.T, cert tls.Certificate, f func(net.Conn)) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tl := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12})
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go f(c)
		}
	}()
	return ln.Addr().String()
}

func TestARelayConnectsOutToASecurePeerThatProvesItself(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca := newPKI(t, "caller-ca")
	got := make(chan string, 1)
	addr := peerServer(t, ca.good("127.0.0.1"), func(c net.Conn) {
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(wait))
		f, err := ReadFrame(bufio.NewReader(c), DefaultLimits)
		if err != nil {
			got <- "read: " + err.Error()
			return
		}
		got <- f.Method
	})
	ap := netip.MustParseAddrPort(addr)
	peer := URI{Secure: true, Host: "127.0.0.1", Port: int(ap.Port()), Session: "callersess"}
	cb := newPKI(t, "trunk-ca")
	_, err := g.relay.Open(
		LegSpec{Local: g.local(), Accept: false, Peer: []URI{peer}, Allow: lo(), Roots: ca.pool},
		LegSpec{Local: g.local(), Accept: true, Allow: lo(), Roots: cb.pool},
	)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		if m != "SEND" {
			t.Fatalf("the peer got %q", m)
		}
	case <-time.After(wait):
		t.Fatal("the relay did not connect")
	}
}

func TestARelayDoesNotConnectOutToASecurePeerOfAnotherAuthority(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca, stranger := newPKI(t, "caller-ca"), newPKI(t, "stranger")
	reached := make(chan struct{}, 1)
	addr := peerServer(t, stranger.good("127.0.0.1"), func(c net.Conn) {
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(wait))
		if _, err := ReadFrame(bufio.NewReader(c), DefaultLimits); err == nil {
			reached <- struct{}{}
		}
	})
	peer := URI{Secure: true, Host: "127.0.0.1", Port: int(netip.MustParseAddrPort(addr).Port()), Session: "callersess"}
	cb := newPKI(t, "trunk-ca")
	_, err := g.relay.Open(
		LegSpec{Local: g.local(), Accept: false, Peer: []URI{peer}, Allow: lo(), Roots: ca.pool},
		LegSpec{Local: g.local(), Accept: true, Allow: lo(), Roots: cb.pool},
	)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-reached:
		t.Fatal("the relay sent a frame to a peer that is not the one the authority vouches for")
	case <-time.After(time.Second):
	}
	if st := g.relay.Stats(); st.DialFailed == 0 {
		t.Fatalf("the failed connection is not counted: %+v", st)
	}
}

func TestARelayDoesNotConnectOutToASecurePeerWhoseCertificateNamesAnotherAddress(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca := newPKI(t, "caller-ca")
	reached := make(chan struct{}, 1)
	addr := peerServer(t, ca.good("192.0.2.77"), func(c net.Conn) {
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(wait))
		if _, err := ReadFrame(bufio.NewReader(c), DefaultLimits); err == nil {
			reached <- struct{}{}
		}
	})
	peer := URI{Secure: true, Host: "127.0.0.1", Port: int(netip.MustParseAddrPort(addr).Port()), Session: "callersess"}
	cb := newPKI(t, "trunk-ca")
	if _, err := g.relay.Open(
		LegSpec{Local: g.local(), Accept: false, Peer: []URI{peer}, Allow: lo(), Roots: ca.pool},
		LegSpec{Local: g.local(), Accept: true, Allow: lo(), Roots: cb.pool},
	); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reached:
		t.Fatal("the relay sent a frame to a peer whose certificate does not name its address")
	case <-time.After(time.Second):
	}
}

func TestTheRelayOffersNoProtocolOlderThanTLS12(t *testing.T) {
	g := newTLSRig(t, testConfig())
	raw, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", g.taddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	old := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11, MinVersion: tls.VersionTLS10}) //nolint:gosec // the test asks for a protocol the relay must refuse
	_ = old.SetDeadline(time.Now().Add(wait))
	if err := old.HandshakeContext(context.Background()); err == nil {
		t.Fatal("a handshake of TLS 1.1 succeeded")
	}
}

func TestServeTLSWithNoCertificateIsAnError(t *testing.T) {
	g := newRig(t, testConfig())
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.relay.ServeTLS(ln); err == nil {
		t.Fatal("ServeTLS ran with no certificate")
	}
}

func (p *pki) usable(use ...x509.ExtKeyUsage) tls.Certificate {
	p.t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		p.t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "peer"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: use,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}, p.cert, &k.PublicKey, p.key)
	if err != nil {
		p.t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// Public authorities issue certificates for servers only: a PSAP that connects to the relay with one is taken. A certificate for something else is not.
func TestAPeerThatConnectsMayHaveACertificateForServersButNotForSomethingElse(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca, cb := newPKI(t, "caller-ca"), newPKI(t, "trunk-ca")
	s, cu, tu := g.securePair(ca, cb)
	server, mail := ca.usable(x509.ExtKeyUsageServerAuth), cb.usable(x509.ExtKeyUsageEmailProtection)
	g.dialTLS(cu, s.Local(0), &server).bind()
	e := g.dialTLS(tu, s.Local(1), &mail)
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil {
		t.Fatalf("answered: %+v", f)
	}
}

// Closing a TLS connection says goodbye to the peer, and a peer that does not read must not make whoever closes wait for it.
func TestClosingASecureConnectionDoesNotWaitForThePeer(t *testing.T) {
	ca := newPKI(t, "ca")
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	srv := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{ca.good("127.0.0.1")}, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true})
	cli := tls.Client(b, &tls.Config{RootCAs: ca.pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	done := make(chan error, 1)
	go func() { done <- cli.HandshakeContext(context.Background()) }()
	if err := srv.HandshakeContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	start := time.Now() // nothing reads the pipe from here on
	closeConn(srv)
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("closing took %s", d)
	}
}
