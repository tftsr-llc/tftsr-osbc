// SPDX-License-Identifier: AGPL-3.0-only

package ocsp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type pki struct {
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	leaf   *x509.Certificate
	leafK  *ecdsa.PrivateKey
	other  *x509.Certificate // a certificate of another authority
	otherK *ecdsa.PrivateKey
}

func mk(t *testing.T, tpl, parent *x509.Certificate, pk *ecdsa.PrivateKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &pk.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newPKI(t *testing.T) pki { return newPKIWithSerial(t, 42) }

func newPKIWithSerial(t *testing.T, serial int64) pki {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	var p pki
	p.caKey = key()
	catpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature}
	p.ca = mk(t, catpl, catpl, p.caKey, p.caKey)
	p.leafK = key()
	p.leaf = mk(t, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "peer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}, p.ca, p.leafK, p.caKey)
	p.otherK = key()
	otpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "other ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	p.other = mk(t, otpl, otpl, p.otherK, p.otherK)
	return p
}

// respond makes a signed answer about the leaf.
func (p pki) respond(t *testing.T, status int, this, next time.Time, signer *x509.Certificate, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	tpl := AnswerSpec{Status: status, SerialNumber: p.leaf.SerialNumber, ThisUpdate: this, NextUpdate: next}
	if status == AnswerRevoked {
		tpl.RevokedAt = this.Add(-time.Minute)
	}
	b, err := MakeAnswer(p.ca, signer, tpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBuildRequestNamesTheCertificate(t *testing.T) {
	p := newPKI(t)
	req, err := BuildRequest(p.leaf, p.ca)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := parseRequestSerial(req)
	if err != nil {
		t.Fatal(err)
	}
	if serial.Cmp(p.leaf.SerialNumber) != 0 {
		t.Fatalf("the request names serial %v", serial)
	}
}

func TestBuildRequestRefusesACertificateTheAuthorityDidNotSign(t *testing.T) {
	p := newPKI(t)
	if _, err := BuildRequest(p.leaf, p.other); err == nil {
		t.Fatal("a certificate was asked about under an authority that did not sign it")
	}
	if _, err := BuildRequest(nil, p.ca); err == nil {
		t.Fatal("no certificate was accepted")
	}
}

func TestVerifyGood(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	r, err := Verify(p.respond(t, AnswerGood, now.Add(-time.Minute), now.Add(4*time.Hour), p.ca, p.caKey), p.leaf, p.ca, now)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != Good || r.NextUpdate.IsZero() {
		t.Fatalf("got %+v", r)
	}
}

func TestVerifyRevoked(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	r, err := Verify(p.respond(t, AnswerRevoked, now.Add(-time.Minute), now.Add(4*time.Hour), p.ca, p.caKey), p.leaf, p.ca, now)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != Revoked {
		t.Fatalf("got %+v", r)
	}
}

func TestVerifyRefusesAnUnknownAnswer(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	if _, err := Verify(p.respond(t, AnswerUnknown, now.Add(-time.Minute), now.Add(4*time.Hour), p.ca, p.caKey), p.leaf, p.ca, now); err == nil {
		t.Fatal("an unknown answer was taken as one about the certificate")
	}
}

func TestVerifyRefusesAnAnswerSignedByAStranger(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	// signed by the other authority's key, naming the real one as issuer
	b, err := MakeAnswer(p.other, p.other, AnswerSpec{Status: AnswerRevoked, SerialNumber: p.leaf.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedAt: now}, p.otherK)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(b, p.leaf, p.ca, now); err == nil {
		t.Fatal("an answer signed by an authority that is not the issuer was taken")
	}
}

func TestVerifyRefusesAnAnswerAboutAnotherCertificate(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	b, err := MakeAnswer(p.ca, p.ca, AnswerSpec{Status: AnswerGood, SerialNumber: big.NewInt(99), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(b, p.leaf, p.ca, now); err == nil {
		t.Fatal("an answer about another certificate was taken")
	}
}

func TestVerifyRefusesTimesThatCannotBeKept(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	for name, c := range map[string]struct{ this, next time.Time }{
		"ended":          {now.Add(-2 * time.Hour), now.Add(-time.Hour)},
		"future":         {now.Add(time.Hour), now.Add(2 * time.Hour)},
		"no next update": {now.Add(-time.Minute), time.Time{}},
		"too long":       {now.Add(-time.Minute), now.Add(MaxLifetime + 48*time.Hour)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(p.respond(t, AnswerGood, c.this, c.next, p.ca, p.caKey), p.leaf, p.ca, now); err == nil {
				t.Fatal("answer taken")
			}
		})
	}
}

func TestVerifyRefusesGarbage(t *testing.T) {
	p := newPKI(t)
	for _, b := range [][]byte{nil, []byte("x"), []byte(strings.Repeat("a", 100))} {
		if _, err := Verify(b, p.leaf, p.ca, time.Now()); err == nil {
			t.Fatal("garbage taken")
		}
	}
}

func TestStateOfAKeptAnswer(t *testing.T) {
	now := time.Now()
	r := Result{Status: Good, ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(7 * time.Hour)}
	if got := r.State(now); got != Valid {
		t.Fatalf("got %s", got)
	}
	r = Result{Status: Good, ThisUpdate: now.Add(-7 * time.Hour), NextUpdate: now.Add(time.Hour)} // under a quarter left
	if got := r.State(now); got != Stale {
		t.Fatalf("got %s", got)
	}
	r = Result{Status: Good, ThisUpdate: now.Add(-8 * time.Hour), NextUpdate: now.Add(-time.Second)}
	if got := r.State(now); got != Expired {
		t.Fatalf("got %s", got)
	}
	if got := (Result{}).State(now); got != Missing {
		t.Fatalf("an empty result is %s", got)
	}
}

func serve(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s.URL
}

func TestFetchPostsTheRequestAndReturnsTheAnswer(t *testing.T) {
	var gotType, gotMethod string
	var gotBody []byte
	u := serve(t, func(w http.ResponseWriter, r *http.Request) {
		gotType, gotMethod = r.Header.Get("Content-Type"), r.Method
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write([]byte("answer"))
	})
	b, err := Fetch(context.Background(), u, []byte("req"))
	if err != nil || string(b) != "answer" {
		t.Fatalf("%q %v", b, err)
	}
	if gotMethod != http.MethodPost || gotType != "application/ocsp-request" || string(gotBody) != "req" {
		t.Fatalf("%s %s %q", gotMethod, gotType, gotBody)
	}
}

func TestFetchFollowsNoRedirect(t *testing.T) {
	hit := false
	other := serve(t, func(http.ResponseWriter, *http.Request) { hit = true })
	u := serve(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other, http.StatusFound) })
	if _, err := Fetch(context.Background(), u, []byte("r")); err == nil || hit {
		t.Fatalf("a redirect was followed or accepted: %v hit=%v", err, hit)
	}
}

func TestFetchRefusesAnAnswerOfTheWrongTypeOrSize(t *testing.T) {
	u := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>"))
	})
	if _, err := Fetch(context.Background(), u, []byte("r")); err == nil {
		t.Fatal("a page that is not an OCSP response was taken")
	}
	u = serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write([]byte(strings.Repeat("a", MaxResponse+1)))
	})
	if _, err := Fetch(context.Background(), u, []byte("r")); err == nil {
		t.Fatal("an answer over the limit was taken")
	}
	u = serve(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusInternalServerError) })
	if _, err := Fetch(context.Background(), u, []byte("r")); err == nil {
		t.Fatal("a 500 was taken")
	}
}

func TestFetchRefusesAnAddressThatIsNotHTTP(t *testing.T) {
	for _, u := range []string{"ftp://x/y", "file:///etc/passwd", "http://user:pw@x/", "", "http:///nohost"} {
		if _, err := Fetch(context.Background(), u, []byte("r")); err == nil {
			t.Fatalf("address %q was used", u)
		}
	}
}

func TestCheckRunsTheWholeExchange(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	answer := p.respond(t, AnswerGood, now.Add(-time.Minute), now.Add(6*time.Hour), p.ca, p.caKey)
	u := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(answer)
	})
	res, err := Check(context.Background(), u, p.leaf, p.ca, now)
	if err != nil || res.Status != Good {
		t.Fatalf("%+v %v", res, err)
	}
}

// A certificate the authority signed is not for that reason a responder: it needs the OCSP signing usage, and the certificate being asked about cannot answer for
// itself.
func TestVerifyRefusesAnAnswerSignedByTheCertificateItIsAbout(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	b, err := MakeAnswer(p.ca, p.leaf, AnswerSpec{Certificate: p.leaf, Status: AnswerGood, SerialNumber: p.leaf.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, p.leafK)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(b, p.leaf, p.ca, now); err == nil {
		t.Fatal("a certificate answered for itself")
	}
}

func (p pki) responder(t *testing.T, usage []x509.ExtKeyUsage, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := mk(t, &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "responder"}, NotBefore: notBefore, NotAfter: notAfter, ExtKeyUsage: usage, KeyUsage: x509.KeyUsageDigitalSignature}, p.ca, k, p.caKey)
	return c, k
}

func TestVerifyTakesADelegatedResponderOnlyWithTheOCSPSigningUsageAndValidity(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	for name, c := range map[string]struct {
		usage       []x509.ExtKeyUsage
		before, aft time.Time
		ok          bool
	}{
		"a responder":     {[]x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(-time.Hour), now.Add(time.Hour), true},
		"a server only":   {[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(time.Hour), false},
		"no usage at all": {nil, now.Add(-time.Hour), now.Add(time.Hour), false},
		"not valid yet":   {[]x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(time.Hour), now.Add(2 * time.Hour), false},
		"no longer valid": {[]x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(-2 * time.Hour), now.Add(-time.Hour), false},
	} {
		t.Run(name, func(t *testing.T) {
			rc, rk := p.responder(t, c.usage, c.before, c.aft)
			b, err := MakeAnswer(p.ca, rc, AnswerSpec{Certificate: rc, Status: AnswerGood, SerialNumber: p.leaf.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, rk)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Verify(b, p.leaf, p.ca, now)
			if (err == nil) != c.ok {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
		})
	}
}

// A revoked answer holds whatever life it says (it may have no end at all): what it says is not to be thrown away. A good answer needs an end.
func TestARevokedAnswerWithNoEndOrALongLifeIsStillTaken(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	for name, next := range map[string]time.Time{"no end": {}, "long": now.Add(100 * 24 * time.Hour)} {
		r, err := Identify(p.respond(t, AnswerRevoked, now.Add(-time.Hour), next, p.ca, p.caKey), p.leaf, p.ca)
		if err != nil || r.Status != Revoked || r.State(now) != Valid {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	if _, err := Identify(p.respond(t, AnswerGood, now.Add(-time.Hour), time.Time{}, p.ca, p.caKey), p.leaf, p.ca); err == nil {
		t.Error("a good answer with no end was taken")
	}
}

// An answer is read from the network: nothing a responder sends may panic the reader, whatever is cut or changed in a good answer.
func TestMangledAnswersAreRefusedWithoutPanic(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	good := p.respond(t, AnswerGood, now.Add(-time.Minute), now.Add(time.Hour), p.ca, p.caKey)
	if _, err := Identify(good, p.leaf, p.ca); err != nil {
		t.Fatal(err)
	}
	for cut := 0; cut < len(good); cut++ {
		if _, err := Identify(good[:cut], p.leaf, p.ca); err == nil {
			t.Fatalf("a cut at %d was taken", cut)
		}
	}
	for i := range good {
		m := append([]byte(nil), good...)
		m[i] ^= 0xff
		if r, err := Identify(m, p.leaf, p.ca); err == nil && r.Status != Good {
			t.Fatalf("a change at %d turned the answer into %+v", i, r)
		}
	}
	for _, junk := range [][]byte{nil, {0x30}, {0x30, 0x80}, {0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, bytes.Repeat([]byte{0x30, 0x82}, 100)} {
		if _, err := Identify(junk, p.leaf, p.ca); err == nil {
			t.Fatalf("%x was taken", junk)
		}
	}
}

// The clock decides what a delegated responder's certificate and an answer's dates are worth: they are the responder's own words.
func TestAnExpiredResponderCertificateNoLongerSpeaksEvenForDatesInsideItsOldLife(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	rc, rk := p.responder(t, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(-48*time.Hour), now.Add(-time.Hour))
	for _, st := range []int{AnswerRevoked, AnswerGood} {
		b, err := MakeAnswer(p.ca, rc, AnswerSpec{Status: st, SerialNumber: p.leaf.SerialNumber, ThisUpdate: now.Add(-2 * time.Hour), NextUpdate: now.Add(time.Hour), RevokedAt: now.Add(-3 * time.Hour), Certificate: rc}, rk)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := identifyAt(b, p.leaf, p.ca, now); err == nil {
			t.Fatalf("status %d: an expired responder's answer was taken", st)
		}
		if _, err := Verify(b, p.leaf, p.ca, now); err == nil {
			t.Fatalf("status %d: Verify took it", st)
		}
	}
}

func TestAFutureDatedAnswerIsRefusedWhereTheClockIsKnown(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	b := p.respond(t, AnswerGood, now.Add(30*24*time.Hour), now.Add(31*24*time.Hour), p.ca, p.caKey)
	if _, err := identifyAt(b, p.leaf, p.ca, now); err == nil {
		t.Fatal("taken")
	}
}

func TestARevokedAnswerWithATimeThatIsNotStrictStillRevokes(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	b := p.respond(t, AnswerRevoked, now.Add(-time.Minute), now.Add(time.Hour), p.ca, p.caKey)
	// the revocation time becomes a form the strict reader does not take (fractional seconds); the signature is not over this change, so the answer is re-signed with it
	b2, err := MakeAnswer(p.ca, p.ca, AnswerSpec{Status: AnswerRevoked, SerialNumber: p.leaf.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedAt: now, BadRevocationTime: true}, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = b
	r, err := Identify(b2, p.leaf, p.ca)
	if err != nil || r.Status != Revoked {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestTwoAnswersAboutTheSameCertificateTakeTheRevokedOne(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	b, err := MakeAnswer(p.ca, p.ca, AnswerSpec{Status: AnswerGood, SerialNumber: p.leaf.SerialNumber, ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour), AlsoRevoked: true, RevokedAt: now.Add(-time.Minute)}, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := Identify(b, p.leaf, p.ca); err == nil && r.Status == Good {
		t.Fatalf("read as good: %+v", r)
	}
}

func TestAnAnswerNeedsExactlyOneResponderName(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	for _, mode := range []int{ResponderNone, ResponderBoth} {
		b, err := MakeAnswer(p.ca, p.ca, AnswerSpec{Status: AnswerGood, SerialNumber: p.leaf.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), Responder: mode}, p.caKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Identify(b, p.leaf, p.ca); err == nil {
			t.Fatalf("mode %d taken", mode)
		}
	}
}

func TestAResponderCertificateAfterAnotherOneInTheAnswerIsFound(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	rc, rk := p.responder(t, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(-time.Hour), now.Add(time.Hour))
	b, err := MakeAnswer(p.ca, rc, AnswerSpec{Status: AnswerGood, SerialNumber: p.leaf.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), Certificate: rc, ExtraCertFirst: p.ca}, rk)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := Identify(b, p.leaf, p.ca); err != nil || r.Status != Good {
		t.Fatalf("%+v %v", r, err)
	}
}
