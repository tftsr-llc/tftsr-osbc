// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"bufio"
	"crypto/x509"
	"net"
	"net/netip"
	"testing"
	"time"
)

// revoke says that the certificate with this serial number is revoked.
func revoke(serial string) func([]*x509.Certificate) bool {
	return func(chain []*x509.Certificate) bool { return chain[0].SerialNumber.String() == serial }
}

func serialOf(t *testing.T, der []byte) string {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c.SerialNumber.String()
}

func TestARevokedPeerThatConnectsIsRefusedAndAnotherOfTheAuthorityIsNot(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca, cb := newPKI(t, "caller-ca"), newPKI(t, "trunk-ca")
	bad, good := ca.good("127.0.0.1"), ca.good("127.0.0.1")
	cu, tu := secureURI(40001, "callersess"), secureURI(40002, "trunksess")
	s, err := g.relay.Open(
		LegSpec{Local: g.local(), Accept: true, Peer: []URI{cu}, Allow: lo(), Roots: ca.pool, Revoked: revoke(serialOf(t, bad.Certificate[0]))},
		LegSpec{Local: g.local(), Accept: true, Peer: []URI{tu}, Allow: lo(), Roots: cb.pool},
	)
	if err != nil {
		t.Fatal(err)
	}
	e := g.dialTLS(cu, s.Local(0), &bad)
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil {
		t.Fatalf("answered: %+v", f)
	}
	if st := g.relay.Stats(); st.RefusedTLS == 0 {
		t.Fatalf("not counted: %+v", st)
	}
	g.dialTLS(cu, s.Local(0), &good).bind()
}

func TestARelayDoesNotConnectOutToARevokedPeer(t *testing.T) {
	g := newTLSRig(t, testConfig())
	ca, cb := newPKI(t, "caller-ca"), newPKI(t, "trunk-ca")
	cert := ca.good("127.0.0.1")
	reached := make(chan struct{}, 1)
	addr := peerServer(t, cert, func(c net.Conn) {
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(wait))
		if _, err := ReadFrame(bufio.NewReader(c), DefaultLimits); err == nil {
			reached <- struct{}{}
		}
	})
	peer := URI{Secure: true, Host: "127.0.0.1", Port: int(netip.MustParseAddrPort(addr).Port()), Session: "callersess"}
	if _, err := g.relay.Open(
		LegSpec{Local: g.local(), Accept: false, Peer: []URI{peer}, Allow: lo(), Roots: ca.pool, Revoked: revoke(serialOf(t, cert.Certificate[0]))},
		LegSpec{Local: g.local(), Accept: true, Allow: lo(), Roots: cb.pool},
	); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reached:
		t.Fatal("the relay sent a frame to a revoked peer")
	case <-time.After(time.Second):
	}
	if st := g.relay.Stats(); st.DialFailed == 0 {
		t.Fatalf("not counted: %+v", st)
	}
}

func TestTheCallInterfaceGivesEachLegItsOwnRevocationCheck(t *testing.T) {
	g := newTLSRig(t, testConfig())
	caller, psap := newPKI(t, "caller-ca"), newPKI(t, "psap-ca")
	cc, tc := caller.good("127.0.0.1"), psap.good("127.0.0.1")
	for name, opt := range map[string]struct {
		callers func([]*x509.Certificate) bool
		trunks  map[string]func([]*x509.Certificate) bool
		leg     int
	}{
		"the caller's": {callers: revoke(serialOf(t, cc.Certificate[0])), leg: 0},
		"the trunk's":  {trunks: map[string]func([]*x509.Certificate) bool{"psap": revoke(serialOf(t, tc.Certificate[0]))}, leg: 1},
	} {
		c := secureCallsWith(t, g, caller, psap, func(o *ControlOptions) { o.CallerRevoked, o.TrunkRevoked = opt.callers, opt.trunks })
		r := post(t, c.srv.URL+"/v1/calls", secureHeaders(), secureOffer("active"), "application/sdp")
		if r.code != 200 {
			t.Fatalf("%s: %d %q", name, r.code, r.body)
		}
		a := post(t, c.srv.URL+"/v1/calls/"+r.session+"/answer", nil, secureAnswer("active"), "application/sdp")
		if a.code != 200 {
			t.Fatalf("%s: %d %q", name, a.code, a.body)
		}
		toTrunk, err := ParseSDP(r.body)
		if err != nil {
			t.Fatal(err)
		}
		toCaller, err := ParseSDP(a.body)
		if err != nil {
			t.Fatal(err)
		}
		uris := []URI{{Secure: true, Host: "127.0.0.1", Port: 40001, Session: "callerSession1"}, {Secure: true, Host: "127.0.0.2", Port: 40002, Session: "trunkSession1"}}
		to := []URI{toCaller.Path[0], toTrunk.Path[0]}
		before := g.relay.Stats().RefusedTLS
		cert := &cc
		if opt.leg == 1 {
			cert = &tc
		}
		e := c.dialTLS(uris[opt.leg], to[opt.leg], cert)
		e.write(e.request("SEND", "Message-ID", "b"))
		if f, err := e.readErr(wait); err == nil {
			t.Fatalf("%s: answered: %+v", name, f)
		}
		if g.relay.Stats().RefusedTLS == before {
			t.Errorf("%s: not counted", name)
		}
	}
}

// With an intermediate in the ca_file there are two chains, and only the longer one can show that the intermediate was revoked.
func TestOneRevokedChainIsEnoughToRefuse(t *testing.T) {
	short, long := []*x509.Certificate{{}}, []*x509.Certificate{{}, {}}
	revoked := func(c []*x509.Certificate) bool { return len(c) == 2 }
	if notRevoked(revoked, [][]*x509.Certificate{short, long}) == nil {
		t.Error("a peer with a revoked chain was taken for its other chain")
	}
	if err := notRevoked(revoked, [][]*x509.Certificate{short}); err != nil {
		t.Error(err)
	}
}
