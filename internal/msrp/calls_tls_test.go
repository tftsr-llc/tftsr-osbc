// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"bufio"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// secureCalls is a relay with the call interface and a secure side: the caller's authority is the relay's, each trunk context has its own.
type secureCalls struct {
	*tlsRig
	srv    *httptest.Server
	caller *pki
	psap   *pki
}

func newSecureCalls(t *testing.T) *secureCalls {
	t.Helper()
	return secureCallsWith(t, newTLSRig(t, testConfig()), newPKI(t, "caller-ca"), newPKI(t, "psap-ca"), nil)
}

func secureCallsWith(t *testing.T, g *tlsRig, caller, psap *pki, mut func(*ControlOptions)) *secureCalls {
	t.Helper()
	opt := ControlOptions{
		Port: g.rig.local().Port, SecurePort: g.local().Port,
		CallerRoots: caller.pool, TrunkRoots: map[string]*x509.CertPool{"psap": psap.pool},
	}
	if mut != nil {
		mut(&opt)
	}
	srv := httptest.NewServer(ControlWith(g.relay, opt))
	t.Cleanup(srv.Close)
	return &secureCalls{tlsRig: g, srv: srv, caller: caller, psap: psap}
}

func secureOffer(setup string) string {
	return strings.NewReplacer("TCP/MSRP", "TCP/TLS/MSRP", "msrp://", "msrps://").Replace(callerOffer(setup))
}

func secureAnswer(setup string) string {
	return strings.NewReplacer("TCP/MSRP", "TCP/TLS/MSRP", "msrp://", "msrps://").Replace(trunkAnswer(setup))
}

func secureHeaders() map[string]string {
	return with(with(offerHeaders(), "X-Trunk-Allow", "127.0.0.1"), "X-Trunk-TLS", "psap")
}

func TestASecureCallCrossesWithEachLegVerifiedByItsOwnAuthority(t *testing.T) {
	c := newSecureCalls(t)
	r := post(t, c.srv.URL+"/v1/calls", secureHeaders(), secureOffer("active"), "application/sdp")
	if r.code != 200 {
		t.Fatalf("%d %q", r.code, r.body)
	}
	toTrunk, err := ParseSDP(r.body)
	if err != nil || !toTrunk.Secure || !toTrunk.Path[0].Secure || toTrunk.Port != c.local().Port || toTrunk.Path[0].Port != c.local().Port {
		t.Fatalf("%+v %v in %q", toTrunk, err, r.body)
	}
	a := post(t, c.srv.URL+"/v1/calls/"+r.session+"/answer", nil, secureAnswer("active"), "application/sdp")
	if a.code != 200 {
		t.Fatalf("%d %q", a.code, a.body)
	}
	toCaller, err := ParseSDP(a.body)
	if err != nil || !toCaller.Secure || !toCaller.Path[0].Secure || toCaller.Port != c.local().Port {
		t.Fatalf("%+v %v in %q", toCaller, err, a.body)
	}
	callerURI := URI{Secure: true, Host: "127.0.0.1", Port: 40001, Session: "callerSession1"}
	trunkURI := URI{Secure: true, Host: "127.0.0.2", Port: 40002, Session: "trunkSession1"}
	cc, tc := c.caller.good("127.0.0.1"), c.psap.good("127.0.0.1")
	caller, trunk := c.dialTLS(callerURI, toCaller.Path[0], &cc), c.dialTLS(trunkURI, toTrunk.Path[0], &tc)
	caller.bind()
	trunk.bind()
	caller.write(caller.text("m1", "help"))
	if got := trunk.read(); got.Method != "SEND" || string(got.Body) != "help" {
		t.Fatalf("at the trunk: %+v", got)
	}
	trunk.write(trunk.text("m2", "what is the address"))
	if got := caller.read(); got.Method != "SEND" || string(got.Body) != "what is the address" {
		t.Fatalf("at the caller: %+v", got)
	}
}

func TestEachSideOfASecureCallNeedsItsOwnAuthority(t *testing.T) {
	c := newSecureCalls(t)
	r := post(t, c.srv.URL+"/v1/calls", secureHeaders(), secureOffer("active"), "application/sdp")
	toTrunk, _ := ParseSDP(r.body)
	a := post(t, c.srv.URL+"/v1/calls/"+r.session+"/answer", nil, secureAnswer("active"), "application/sdp")
	toCaller, _ := ParseSDP(a.body)
	// the trunk's leg takes no certificate of the caller's authority, nor the caller's leg one of the trunk's
	fromCaller, fromTrunk := c.caller.good("127.0.0.1"), c.psap.good("127.0.0.1")
	e := c.dialTLS(URI{Secure: true, Host: "127.0.0.2", Port: 40002, Session: "trunkSession1"}, toTrunk.Path[0], &fromCaller)
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil {
		t.Fatalf("the trunk's leg took the caller's certificate: %+v", f)
	}
	e = c.dialTLS(URI{Secure: true, Host: "127.0.0.1", Port: 40001, Session: "callerSession1"}, toCaller.Path[0], &fromTrunk)
	e.write(e.request("SEND", "Message-ID", "b"))
	if f, err := e.readErr(wait); err == nil {
		t.Fatalf("the caller's leg took the trunk's certificate: %+v", f)
	}
}

func TestASecureCallWhereTheCallerIsPassiveIsConnectedToOverTLS(t *testing.T) {
	c := newSecureCalls(t)
	got := make(chan string, 1)
	addr := peerServer(t, c.caller.good("127.0.0.1"), func(conn net.Conn) {
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(wait))
		f, err := ReadFrame(bufio.NewReader(conn), DefaultLimits)
		if err != nil {
			got <- "read: " + err.Error()
			return
		}
		got <- f.Method
	})
	offer := strings.ReplaceAll(secureOffer("passive"), "127.0.0.1:40001", addr)
	offer = strings.ReplaceAll(offer, "m=message 40001", "m=message "+addr[strings.LastIndex(addr, ":")+1:])
	r := post(t, c.srv.URL+"/v1/calls", secureHeaders(), offer, "application/sdp")
	if r.code != 200 {
		t.Fatalf("%d %q", r.code, r.body)
	}
	a := post(t, c.srv.URL+"/v1/calls/"+r.session+"/answer", nil, secureAnswer("active"), "application/sdp")
	if a.code != 200 {
		t.Fatalf("%d %q", a.code, a.body)
	}
	select {
	case m := <-got:
		if m != "SEND" {
			t.Fatalf("the caller got %q", m)
		}
	case <-time.After(wait):
		t.Fatal("the relay did not connect to the caller")
	}
}

func TestASecureOfferNeedsASecureTrunkAndAPlainOneAPlainTrunk(t *testing.T) {
	c := newSecureCalls(t)
	for name, tc := range map[string]struct {
		hdr   map[string]string
		offer string
	}{
		"a secure offer to a trunk with no TLS context":  {without(secureHeaders(), "X-Trunk-TLS"), secureOffer("active")},
		"a plain offer to a trunk with a TLS context":    {secureHeaders(), callerOffer("active")},
		"a context the relay does not know":              {with(secureHeaders(), "X-Trunk-TLS", "other"), secureOffer("active")},
		"a context name that is not a name":              {with(secureHeaders(), "X-Trunk-TLS", "psap, other"), secureOffer("active")},
		"a context name of a shape no file or path has":  {with(secureHeaders(), "X-Trunk-TLS", "../psap"), secureOffer("active")},
		"a secure offer with a plain trunk header empty": {with(secureHeaders(), "X-Trunk-TLS", ""), secureOffer("active")},
	} {
		r := post(t, c.srv.URL+"/v1/calls", tc.hdr, tc.offer, "application/sdp")
		if r.code == 200 {
			t.Errorf("%s: taken: %q", name, r.body)
		}
	}
	if st := c.relay.Stats(); st.Sessions != 0 {
		t.Fatalf("a refused offer left a session: %+v", st)
	}
}

func TestASecureOfferWithNoSecureSideIsRefused(t *testing.T) {
	g, srv := callServer(t, testConfig()) // no secure port, no authorities
	r := post(t, srv.URL+"/v1/calls", with(offerHeaders(), "X-Trunk-TLS", "psap"), secureOffer("active"), "application/sdp")
	if r.code == 200 {
		t.Fatalf("taken: %q", r.body)
	}
	r = post(t, srv.URL+"/v1/calls", offerHeaders(), secureOffer("active"), "application/sdp")
	if r.code == 200 {
		t.Fatalf("taken: %q", r.body)
	}
	if st := g.relay.Stats(); st.Sessions != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestAPlainAnswerToASecureOfferEndsTheSession(t *testing.T) {
	c := newSecureCalls(t)
	r := post(t, c.srv.URL+"/v1/calls", secureHeaders(), secureOffer("active"), "application/sdp")
	if r.code != 200 {
		t.Fatalf("%d %q", r.code, r.body)
	}
	a := post(t, c.srv.URL+"/v1/calls/"+r.session+"/answer", nil, trunkAnswer("active"), "application/sdp")
	if a.code == 200 {
		t.Fatalf("a plain answer was taken for a secure call: %q", a.body)
	}
	if st := c.relay.Stats(); st.Sessions != 0 {
		t.Fatalf("the session is still open: %+v", st)
	}
}

func TestAPlainCallStillCrossesOnARelayWithASecureSide(t *testing.T) {
	c := newSecureCalls(t)
	h := with(offerHeaders(), "X-Trunk-Allow", "127.0.0.1")
	r := post(t, c.srv.URL+"/v1/calls", h, callerOffer("active"), "application/sdp")
	if r.code != 200 {
		t.Fatalf("%d %q", r.code, r.body)
	}
	toTrunk, _ := ParseSDP(r.body)
	if toTrunk.Secure || toTrunk.Port != c.rig.local().Port {
		t.Fatalf("%+v", toTrunk)
	}
}
