// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// selfSigned writes a certificate and its key for 127.0.0.1 and returns their paths and the certificate for the client to trust.
func selfSigned(t *testing.T, keyMode os.FileMode) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "osbc-test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "api.crt"), filepath.Join(dir, "api.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { //nolint:gosec // a certificate is public
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyFile, keyMode); err != nil { //nolint:gosec // the test sets the mode under test
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(c)
	return certFile, keyFile, pool
}

func TestACertificateIsLoadedOnlyWithAPrivateKeyFile(t *testing.T) {
	cert, key, _ := selfSigned(t, 0o600)
	if _, err := LoadCertificate(cert, key); err != nil {
		t.Fatalf("a good pair: %v", err)
	}
	for name, mode := range map[string]os.FileMode{"readable by its group (Kamailio's group reads /etc/osbc)": 0o640, "readable by others": 0o644, "group writable": 0o660, "world writable": 0o602} {
		c, k, _ := selfSigned(t, mode)
		if _, err := LoadCertificate(c, k); err == nil {
			t.Errorf("a key %s was accepted", name)
		}
	}
	link := filepath.Join(t.TempDir(), "link.key")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertificate(cert, link); err == nil {
		t.Error("a key that is a symlink was accepted")
	}
	if _, err := LoadCertificate(cert, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing key was accepted")
	}
}

func startTLS(t *testing.T, h http.Handler) (addr string, pool *x509.CertPool, stop func()) {
	t.Helper()
	cert, key, pool := selfSigned(t, 0o600)
	c, err := LoadCertificate(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listenLocal()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, NewHTTPServer(h, c, nil)) }()
	return ln.Addr().String(), pool, func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}
}

func TestTheServerSpeaksHTTPSOnlyAndTLS12OrNewer(t *testing.T) {
	h := newHarness(t)
	addr, pool, stop := startTLS(t, h.srv)
	defer stop()
	client := func(cfg *tls.Config) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	}
	resp, err := get(client(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}), "https://"+addr+"/v1/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil || resp.StatusCode != 200 || doc["openapi"] != "3.1.0" {
		t.Errorf("%d %v %.200s", resp.StatusCode, err, b)
	}
	if resp.TLS.Version < tls.VersionTLS12 {
		t.Errorf("TLS version %x", resp.TLS.Version)
	}
	// a client that offers only TLS 1.1 gets no connection
	old := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11} //nolint:gosec // a client offering only old versions is the point of the test
	if r, err := get(client(old), "https://"+addr+"/v1/openapi.json"); err == nil {
		_ = r.Body.Close()
		t.Error("a TLS 1.1 client was served")
	}
	// plain HTTP is not answered as HTTP
	if r, err := get(&http.Client{Timeout: 3 * time.Second}, "http://"+addr+"/v1/openapi.json"); err == nil {
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode == 200 || strings.Contains(string(b), "openapi") {
			t.Errorf("plain HTTP was served: %d", r.StatusCode)
		}
	}
}

func TestTheServerHasTimeoutsAndLimits(t *testing.T) {
	cert, key, _ := selfSigned(t, 0o600)
	c, _ := LoadCertificate(cert, key)
	s := NewHTTPServer(http.NotFoundHandler(), c, nil)
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 || s.MaxHeaderBytes > 1<<17 {
		t.Errorf("a missing timeout or limit: %+v", s)
	}
	if s.TLSConfig == nil || s.TLSConfig.MinVersion < tls.VersionTLS12 || len(s.TLSConfig.Certificates) != 1 {
		t.Errorf("TLS config %+v", s.TLSConfig)
	}
}

func TestServeStopsGracefullyWhenTheContextEnds(t *testing.T) {
	cert, key, pool := selfSigned(t, 0o600)
	c, _ := LoadCertificate(cert, key)
	ln, _ := listenLocal()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ln, NewHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }), c, nil))
	}()
	cl := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	r, err := get(cl, "https://"+ln.Addr().String()+"/")
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("%v", err)
	}
	_ = r.Body.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("a graceful stop returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after the context ended")
	}
	if _, err := dialLocal(ln.Addr().String()); err == nil {
		t.Error("the listener is still open")
	}
}

func listenLocal() (net.Listener, error) {
	return (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
}

func dialLocal(addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: time.Second}
	return d.DialContext(context.Background(), "tcp", addr)
}

// get makes a GET request and returns the response with its body still open for the caller to read and close.
func get(c *http.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req) //nolint:bodyclose // the callers close it
}

// fakeConn and fakeListener give the guard connections from addresses of the test's choosing.
type fakeConn struct {
	net.Conn
	remote net.Addr
	closed *bool
	local  net.Addr // nil: 10.0.0.5:443
}

func (c *fakeConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 443}
}

func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }
func (c *fakeConn) Close() error {
	*c.closed = true
	return nil
}

type fakeListener struct {
	net.Listener
	conns chan net.Conn
}

func (l *fakeListener) Close() error { return nil }

func (l *fakeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

func (l *fakeListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func TestTheListenerClosesConnectionsFromOutsideTheAccessListBeforeAnyHandshake(t *testing.T) {
	var outsideClosed, insideClosed bool
	mk := func(addr string, closed *bool) net.Conn {
		a, _ := net.ResolveTCPAddr("tcp", addr)
		return &fakeConn{remote: a, closed: closed}
	}
	fl := &fakeListener{conns: make(chan net.Conn, 4)}
	fl.conns <- mk("203.0.113.9:4000", &outsideClosed)
	fl.conns <- mk("[2001:db8::1]:4000", new(bool))
	fl.conns <- mk("10.1.2.3:4000", &insideClosed)
	g := NewConnLimit([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, 0).Listener(fl)
	c, err := g.Accept()
	if err != nil || c.RemoteAddr().String() != "10.1.2.3:4000" {
		t.Fatalf("%v %v", c, err)
	}
	if !outsideClosed {
		t.Error("a connection from outside the list was not closed at accept")
	}
	if insideClosed {
		t.Error("a connection from inside the list was closed")
	}
}

func TestTheListenerLimitsHowManyConnectionsAreOpen(t *testing.T) {
	fl := &fakeListener{conns: make(chan net.Conn, 8)}
	var closed [5]bool
	mk := func(i int) net.Conn {
		a, _ := net.ResolveTCPAddr("tcp", "10.1.2.3:4000")
		return &fakeConn{remote: a, closed: &closed[i]}
	}
	for i := 0; i < 4; i++ {
		fl.conns <- mk(i)
	}
	g := NewConnLimit([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, 2).Listener(fl)
	c1, _ := g.Accept()
	c2, _ := g.Accept()
	if c1 == nil || c2 == nil {
		t.Fatal("the first two must be accepted")
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = c1.Close() // a slot is free again, and one more connection arrives
		fl.conns <- mk(4)
	}()
	c3, _ := g.Accept() // the third and fourth are closed at once, the fifth arrives after a slot freed
	if c3 == nil {
		t.Fatal("no connection after a slot was freed")
	}
	if !closed[2] || !closed[3] {
		t.Errorf("connections over the limit were kept: %v", closed)
	}
	if closed[4] {
		t.Error("the connection that arrived after a slot was freed was closed")
	}
	_ = c2.Close()
	_ = c3.Close()
}

func TestTheServerSpeaksHTTP11Only(t *testing.T) {
	h := newHarness(t)
	addr, pool, stop := startTLS(t, h.srv)
	defer stop()
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}}, ForceAttemptHTTP2: true}}
	r, err := get(cl, "https://"+addr+"/v1/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	if r.ProtoMajor != 1 || r.TLS.NegotiatedProtocol == "h2" {
		t.Errorf("proto %s, ALPN %q: many streams on one connection are not offered", r.Proto, r.TLS.NegotiatedProtocol)
	}
}

func TestOneSourceCannotTakeEveryConnectionSlot(t *testing.T) {
	fl := &fakeListener{conns: make(chan net.Conn, 16)}
	var closed [8]bool
	mk := func(i int, addr string) net.Conn {
		a, _ := net.ResolveTCPAddr("tcp", addr)
		return &fakeConn{remote: a, closed: &closed[i]}
	}
	// three connections from one address (the limit per address is 2), then one from another
	fl.conns <- mk(0, "10.1.1.1:1")
	fl.conns <- mk(1, "10.1.1.1:2")
	fl.conns <- mk(2, "10.1.1.1:3")
	fl.conns <- mk(3, "10.9.9.9:1")
	g := newConnLimit([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, 100, 2).Listener(fl)
	a, _ := g.Accept()
	b, _ := g.Accept()
	c, _ := g.Accept() // the third of the first address is closed, the fourth connection is accepted
	if a == nil || b == nil || c == nil {
		t.Fatal("accepts")
	}
	if !closed[2] || closed[0] || closed[1] || closed[3] {
		t.Errorf("closed: %v", closed)
	}
	if c.RemoteAddr().String() != "10.9.9.9:1" {
		t.Errorf("the other address was not served: %s", c.RemoteAddr())
	}
	_ = a.Close() // a slot of the first address is free again
	fl.conns <- mk(4, "10.1.1.1:4")
	d, _ := g.Accept()
	if d == nil || closed[4] {
		t.Error("a connection after a slot was freed was refused")
	}
}

func TestNoAnswerToOPTIONSStarIsGivenOutsideThePipeline(t *testing.T) {
	cert, key, _ := selfSigned(t, 0o600)
	c, _ := LoadCertificate(cert, key)
	if s := NewHTTPServer(http.NotFoundHandler(), c, nil); !s.DisableGeneralOptionsHandler {
		t.Error("the general OPTIONS handler answers outside the pipeline, without the security headers")
	}
}

// The management address of a pair is a second listener of the same service: the caps are the service's, not each listener's.
func TestTwoListenersOfTheServiceShareOneLimitOfConnections(t *testing.T) {
	mk := func(addr string, closed *bool) net.Conn {
		a, _ := net.ResolveTCPAddr("tcp", addr)
		return &fakeConn{remote: a, closed: closed}
	}
	allow := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	accept := func(l net.Listener) net.Conn {
		t.Helper()
		c, err := l.Accept()
		if err != nil || c == nil {
			t.Fatalf("%v %v", c, err)
		}
		return c
	}
	t.Run("per source", func(t *testing.T) {
		first, second := &fakeListener{conns: make(chan net.Conn, 8)}, &fakeListener{conns: make(chan net.Conn, 8)}
		b := newConnLimit(allow, 100, 2)
		one, two := b.Listener(first), b.Listener(second)
		var over, freed bool
		first.conns <- mk("10.1.1.1:1", new(bool))
		second.conns <- mk("10.1.1.1:2", new(bool))
		held := accept(one)
		accept(two)
		second.conns <- mk("10.1.1.1:3", &over)
		second.conns <- mk("10.2.2.2:1", new(bool)) // another source has its own share
		if c := accept(two); c.RemoteAddr().String() != "10.2.2.2:1" || !over {
			t.Errorf("a source over its share on both listeners together: %s, closed %v", c.RemoteAddr(), over)
		}
		_ = held.Close() // what one listener gives back the other may use
		second.conns <- mk("10.1.1.1:4", &freed)
		if c := accept(two); c.RemoteAddr().String() != "10.1.1.1:4" || freed {
			t.Error("a place that was given back was not there for the other listener")
		}
	})
	t.Run("in all", func(t *testing.T) {
		first, second := &fakeListener{conns: make(chan net.Conn, 8)}, &fakeListener{conns: make(chan net.Conn, 8)}
		b := newConnLimit(allow, 2, 16)
		one, two := b.Listener(first), b.Listener(second)
		first.conns <- mk("10.1.1.1:1", new(bool))
		first.conns <- mk("10.1.1.2:1", new(bool))
		accept(one)
		accept(one)
		var over bool
		second.conns <- mk("10.1.1.3:1", &over)
		close(second.conns)
		if c, err := two.Accept(); err == nil || !over {
			t.Errorf("a connection over the limit of the service was let in: %v %v", c, over)
		}
	})
}

// The access list need not have the SBC itself: what comes from the address it goes to is the SBC (its console asks whether the interface answers). Another address of it is not.
func TestTheSBCReachesItsOwnInterface(t *testing.T) {
	addr := func(s string) net.Addr { a, _ := net.ResolveTCPAddr("tcp", s); return a }
	b := NewConnLimit([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, 0)
	for _, c := range []struct {
		remote, local string
		ok            bool
	}{
		{"10.0.0.5:4000", "10.0.0.5:443", true},
		{"[2001:db8::5]:4000", "[2001:db8::5]:443", true},
		{"10.0.0.6:4000", "10.0.0.5:443", false},
		{"127.0.0.1:4000", "10.0.0.5:443", false},
		{"198.51.100.9:4000", "10.0.0.5:443", true},
	} {
		if _, ok := b.permitted(&fakeConn{remote: addr(c.remote), local: addr(c.local), closed: new(bool)}); ok != c.ok {
			t.Errorf("%s to %s: %v", c.remote, c.local, ok)
		}
	}
}
