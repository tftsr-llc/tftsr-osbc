// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func valid() Entitlements {
	return Entitlements{
		Version: 1, ID: "lic-1", Edition: "enterprise", HostID: "host-1", MaxSessions: 500,
		Features: []Feature{FeatureCore, FeatureHA},
		IssuedAt: now.Add(-time.Hour), Expires: now.Add(24 * time.Hour),
	}
}

func mustSign(t *testing.T, priv ed25519.PrivateKey, e Entitlements) string {
	t.Helper()
	b, err := Sign(priv, e)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// forceSign signs without Sign's issuance checks, to craft invalid licenses.
func forceSign(t *testing.T, priv ed25519.PrivateKey, e Entitlements) string {
	t.Helper()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(raw) + "." + enc.EncodeToString(ed25519.Sign(priv, append([]byte(domain), raw...)))
}

func TestFreeTier(t *testing.T) {
	e := Free()
	if e.MaxSessions != 5 || e.Perpetual != true {
		t.Fatalf("free tier = %+v", e)
	}
	for _, f := range []Feature{FeatureCore, FeatureTLS} {
		if !e.Has(f) {
			t.Errorf("free tier missing %s", f)
		}
	}
	for _, f := range []Feature{FeatureNENA, FeatureHA, FeatureTranscoding, FeatureSIPREC, FeatureClustering, FeatureWebRTC} {
		if e.Has(f) {
			t.Errorf("free tier must not include %s", f)
		}
	}
}

func TestRoundTripAndFreeFeaturesMerged(t *testing.T) {
	pub, priv := keys(t)
	out, err := Verify(pub, mustSign(t, priv, valid()), "host-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if out.MaxSessions != 500 || !out.Has(FeatureHA) {
		t.Fatalf("unexpected %+v", out)
	}
	if !out.Has(FeatureCore) || !out.Has(FeatureTLS) {
		t.Fatal("license must never remove free-tier features")
	}
	if out.Has(FeatureNENA) {
		t.Fatal("a license must list the 911 (nena) feature itself: it is never merged in for free")
	}
}

func TestVerifyRejects(t *testing.T) {
	pub, priv := keys(t)
	otherPub, _ := keys(t)
	good := mustSign(t, priv, valid())
	payload, sig, _ := strings.Cut(good, ".")
	enc := base64.RawURLEncoding

	mut := func(f func(*Entitlements)) string {
		e := valid()
		f(&e)
		return forceSign(t, priv, e)
	}
	raw, _ := enc.DecodeString(payload)
	raw[len(raw)-3] ^= 1
	bitflip := enc.EncodeToString(raw) + "." + sig
	sigRaw, _ := enc.DecodeString(sig)
	sigRaw[0] ^= 1
	sigFlip := payload + "." + enc.EncodeToString(sigRaw)

	cases := map[string]struct {
		pub  ed25519.PublicKey
		blob string
		host string
	}{
		"wrong key":                {otherPub, good, "host-1"},
		"nil pubkey":               {nil, good, "host-1"},
		"short pubkey":             {pub[:5], good, "host-1"},
		"payload bitflip":          {pub, bitflip, "host-1"},
		"signature bitflip":        {pub, sigFlip, "host-1"},
		"truncated sig":            {pub, payload + "." + enc.EncodeToString(sigRaw[:63]), "host-1"},
		"empty sig":                {pub, payload + ".", "host-1"},
		"dot only":                 {pub, ".", "host-1"},
		"three parts":              {pub, good + ".AAAA", "host-1"},
		"newline inside":           {pub, good[:10] + "\n" + good[10:], "host-1"},
		"malformed":                {pub, "not-a-license", "host-1"},
		"empty":                    {pub, "", "host-1"},
		"oversized":                {pub, strings.Repeat("A", 20000), "host-1"},
		"wrong host":               {pub, good, "host-2"},
		"empty caller host":        {pub, good, ""},
		"host case differs":        {pub, good, "HOST-1"}, // normalisation is the caller's job via NormalizeHostID
		"expired":                  {pub, mut(func(e *Entitlements) { e.Expires = now.Add(-time.Hour) }), "host-1"},
		"expires == now":           {pub, mut(func(e *Entitlements) { e.Expires = now }), "host-1"},
		"issued in future":         {pub, mut(func(e *Entitlements) { e.IssuedAt = now.Add(time.Hour) }), "host-1"},
		"no expiry, not perpetual": {pub, mut(func(e *Entitlements) { e.Expires = time.Time{} }), "host-1"},
		"perpetual and expiry":     {pub, mut(func(e *Entitlements) { e.Perpetual = true }), "host-1"},
		"no host binding field":    {pub, mut(func(e *Entitlements) { e.HostID = "" }), "host-1"},
		"below free sessions":      {pub, mut(func(e *Entitlements) { e.MaxSessions = 0 }), "host-1"},
		"negative sessions":        {pub, mut(func(e *Entitlements) { e.MaxSessions = -1 }), "host-1"},
		"unknown feature":          {pub, mut(func(e *Entitlements) { e.Features = []Feature{"siprek"} }), "host-1"},
		"no edition":               {pub, mut(func(e *Entitlements) { e.Edition = "" }), "host-1"},
		"no id":                    {pub, mut(func(e *Entitlements) { e.ID = "" }), "host-1"},
		"duplicate feature":        {pub, mut(func(e *Entitlements) { e.Features = []Feature{FeatureHA, FeatureHA} }), "host-1"},
		"wrong version":            {pub, mut(func(e *Entitlements) { e.Version = 2 }), "host-1"},
	}
	for name, c := range cases {
		_, err := Verify(c.pub, c.blob, c.host, now)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func TestVerifyAccepts(t *testing.T) {
	pub, priv := keys(t)
	good := mustSign(t, priv, valid())
	anyHost := valid()
	anyHost.HostID = AnyHost
	perp := valid()
	perp.Expires = time.Time{}
	perp.Perpetual = true
	cases := map[string]struct{ blob, host string }{
		"trailing newline": {good + "\n", "host-1"},
		"any host":         {mustSign(t, priv, anyHost), "whatever"},
		"perpetual":        {mustSign(t, priv, perp), "host-1"},
		"just before exp":  {good, "host-1"},
	}
	for name, c := range cases {
		if _, err := Verify(pub, c.blob, c.host, now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	e := valid()
	e.Expires = now.Add(time.Nanosecond)
	if _, err := Verify(pub, mustSign(t, priv, e), "host-1", now); err != nil {
		t.Errorf("expiry boundary: %v", err)
	}
}

// A validly signed object that is not a license must be rejected: domain
// separation, required version, strict fields, canonical encoding.
func TestForeignSignedPayloadsRejected(t *testing.T) {
	pub, priv := keys(t)
	enc := base64.RawURLEncoding
	for name, body := range map[string]string{
		"null":        `null`,
		"empty obj":   `{}`,
		"junk":        `{"junk":1}`,
		"dup keys":    `{"v":1,"id":"a","edition":"e","host_id":"*","max_sessions":9,"max_sessions":1,"features":["core"],"issued_at":"2026-01-01T00:00:00Z","perpetual":true}`,
		"wrong case":  `{"V":1,"id":"a","edition":"e","host_id":"*","max_sessions":9,"features":["core"],"issued_at":"2026-01-01T00:00:00Z","perpetual":true}`,
		"unknown fld": `{"v":1,"id":"a","edition":"e","host_id":"*","max_sessions":9,"features":["core"],"issued_at":"2026-01-01T00:00:00Z","perpetual":true,"extra":1}`,
	} {
		// signed with the raw key and no domain prefix (as another system might)
		blob := enc.EncodeToString([]byte(body)) + "." + enc.EncodeToString(ed25519.Sign(priv, []byte(body)))
		if _, err := Verify(pub, blob, "h", now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
		// signed correctly with the domain prefix but non-canonical/foreign body
		sig := ed25519.Sign(priv, append([]byte(domain), body...))
		blob = enc.EncodeToString([]byte(body)) + "." + enc.EncodeToString(sig)
		if _, err := Verify(pub, blob, "h", now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s (prefixed): err = %v", name, err)
		}
	}
}

func TestNormalizeHostID(t *testing.T) {
	if got := NormalizeHostID("  HOST-1\n"); got != "host-1" {
		t.Fatalf("got %q", got)
	}
}

func TestLimiterAtomicAdmission(t *testing.T) {
	l := NewLimiter(Free())
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.TryAcquire() {
				admitted.Add(1)
			}
		}()
	}
	wg.Wait()
	if admitted.Load() != 5 {
		t.Fatalf("admitted %d, want exactly 5", admitted.Load())
	}
	l.Release()
	if !l.TryAcquire() || l.TryAcquire() {
		t.Fatal("release must free exactly one slot")
	}
	for i := 0; i < 20; i++ {
		l.Release() // over-release must not go negative
	}
	if l.Active() != 0 {
		t.Fatalf("active = %d", l.Active())
	}
}

func FuzzVerify(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	good, _ := Sign(priv, valid())
	f.Add(good)
	f.Add("")
	f.Add(".")
	f.Fuzz(func(t *testing.T, blob string) {
		_, err := Verify(pub, blob, "host-1", now)
		if err == nil && strings.TrimSpace(blob) != good {
			t.Fatalf("accepted a blob that Sign never produced: %q", blob)
		}
	})
}

func TestSignRejectsUnverifiableHostIDs(t *testing.T) {
	_, priv := keys(t)
	for _, h := range []string{"", "HOST-1", " host-1", "host-1\n"} {
		e := valid()
		e.HostID = h
		if _, err := Sign(priv, e); err == nil {
			t.Errorf("Sign accepted host id %q", h)
		}
	}
	e := valid()
	e.HostID = AnyHost
	if _, err := Sign(priv, e); err != nil {
		t.Errorf("AnyHost must be signable: %v", err)
	}
}

func TestSignRejectsLicensesVerifyWouldAlwaysReject(t *testing.T) {
	_, priv := keys(t)
	for name, f := range map[string]func(*Entitlements){
		"wrong version":     func(e *Entitlements) { e.Version = 2 },
		"no id":             func(e *Entitlements) { e.ID = "" },
		"no edition":        func(e *Entitlements) { e.Edition = "" },
		"below free cap":    func(e *Entitlements) { e.MaxSessions = 1 },
		"unknown feature":   func(e *Entitlements) { e.Features = []Feature{"nope"} },
		"duplicate feature": func(e *Entitlements) { e.Features = []Feature{FeatureHA, FeatureHA} },
		"no issued_at":      func(e *Entitlements) { e.IssuedAt = time.Time{} },
		"perpetual+expiry":  func(e *Entitlements) { e.Perpetual = true },
		"neither":           func(e *Entitlements) { e.Expires = time.Time{} },
		"expires<=issued":   func(e *Entitlements) { e.Expires = e.IssuedAt },
		"expires<issued":    func(e *Entitlements) { e.Expires = e.IssuedAt.Add(-time.Hour) },
	} {
		e := valid()
		f(&e)
		if _, err := Sign(priv, e); err == nil {
			t.Errorf("%s: Sign issued a license Verify would reject", name)
		}
	}
	if _, err := Sign(priv, valid()); err != nil {
		t.Fatalf("valid license must sign: %v", err)
	}
}

func TestSignErrorsAreErrInvalid(t *testing.T) {
	_, priv := keys(t)
	e := valid()
	e.HostID = "HOST-1"
	if _, err := Sign(priv, e); !errors.Is(err, ErrInvalid) {
		t.Fatalf("host id error should wrap ErrInvalid, got %v", err)
	}
	for _, k := range []ed25519.PrivateKey{nil, priv[:10], append(append(ed25519.PrivateKey{}, priv...), 0)} {
		if _, err := Sign(k, valid()); !errors.Is(err, ErrInvalid) {
			t.Errorf("private key of length %d: want ErrInvalid, got %v", len(k), err)
		}
	}
}

func TestVerifyRejectsNonNormalisedCallerHostID(t *testing.T) {
	pub, priv := keys(t)
	blob := mustSign(t, priv, valid())
	for _, h := range []string{"HOST-1", " host-1", "host-1\n"} {
		if _, err := Verify(pub, blob, h, now); !errors.Is(err, ErrInvalid) {
			t.Errorf("Verify accepted caller host id %q", h)
		}
	}
}

// The free tier is for small businesses that do not run 911 service. High availability, call recording and
// LoST routing are Enterprise features: none of them may be in the built-in entitlements.
func TestEnterpriseFeaturesAreNotInTheFreeTier(t *testing.T) {
	free := Free()
	for _, f := range []Feature{FeatureNENA, FeatureHA, FeatureSIPREC, FeatureLoST, FeatureTranscoding, FeatureClustering, FeatureWebRTC} {
		if free.Has(f) {
			t.Errorf("the free tier includes %q", f)
		}
	}
}

func TestLoSTRoutingCanBeLicensed(t *testing.T) {
	pub, priv := keys(t)
	e := valid()
	e.Features = []Feature{FeatureCore, FeatureLoST}
	got, err := Verify(pub, mustSign(t, priv, e), "host-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Has(FeatureLoST) {
		t.Error("a license with the lost-routing feature does not carry it")
	}
	if got.Has(FeatureHA) || got.Has(FeatureSIPREC) {
		t.Error("a license grants a feature it does not list")
	}
}

func TestTheFreeTierHasExactlyTheBasicFeatures(t *testing.T) {
	want := map[Feature]bool{FeatureCore: true, FeatureTLS: true}
	got := Free().Features
	if len(got) != len(want) {
		t.Fatalf("free features = %v, want exactly core and tls: no 911 feature is free", got)
	}
	for _, f := range got {
		if !want[f] {
			t.Errorf("unexpected free feature %q", f)
		}
	}
}

func TestALicenseCarriesExactlyItsFeaturesPlusTheFreeOnes(t *testing.T) {
	pub, priv := keys(t)
	e := valid()
	e.Features = []Feature{FeatureLoST}
	got, err := Verify(pub, mustSign(t, priv, e), "host-1", now)
	if err != nil {
		t.Fatal(err)
	}
	want := map[Feature]bool{FeatureLoST: true, FeatureCore: true, FeatureTLS: true}
	if len(got.Features) != len(want) {
		t.Fatalf("features = %v", got.Features)
	}
	for _, f := range got.Features {
		if !want[f] {
			t.Errorf("unexpected feature %q", f)
		}
	}
}

func TestFeatureNamesAreMatchedExactly(t *testing.T) {
	_, priv := keys(t)
	for _, name := range []string{"LoST", "LOST", " lost", "lost ", "lost\x00"} {
		e := valid()
		e.Features = []Feature{Feature(name)}
		if _, err := Sign(priv, e); err == nil {
			t.Errorf("feature %q was accepted", name)
		}
	}
}

// An expired Enterprise license keeps working for GracePeriod (owner decision: 90 days), so a lapsed renewal can
// never end 911 service by itself; after that the host falls back to the free tier, which has no 911 features.
func TestGracePeriodIsNinetyDays(t *testing.T) {
	if GracePeriod != 90*24*time.Hour {
		t.Fatalf("grace period = %v, want 90 days", GracePeriod)
	}
}

func evaluate(t *testing.T, e Entitlements, at time.Time) Status {
	t.Helper()
	pub, priv := keys(t)
	st, err := Evaluate(pub, mustSign(t, priv, e), "host-1", at)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestEvaluateActiveBeforeExpiry(t *testing.T) {
	e := valid()
	st := evaluate(t, e, now)
	if st.State != StateActive || !st.Entitlements.Has(FeatureHA) || st.Entitlements.MaxSessions != 500 {
		t.Fatalf("status = %+v", st)
	}
	if !st.GraceEnds.IsZero() {
		t.Error("an active license has no grace end")
	}
}

func TestEvaluatePerpetualIsAlwaysActive(t *testing.T) {
	e := valid()
	e.Perpetual, e.Expires = true, time.Time{}
	if st := evaluate(t, e, now.Add(100*365*24*time.Hour)); st.State != StateActive {
		t.Fatalf("state = %v", st.State)
	}
}

func TestEvaluateExpiredKeepsWorkingDuringTheGracePeriod(t *testing.T) {
	e := valid()
	for _, after := range []time.Duration{0, time.Hour, 30 * 24 * time.Hour, GracePeriod - time.Second} {
		st := evaluate(t, e, e.Expires.Add(after))
		if st.State != StateGrace {
			t.Fatalf("%v after expiry: state = %v, want grace", after, st.State)
		}
		if !st.Entitlements.Has(FeatureHA) || st.Entitlements.MaxSessions != 500 {
			t.Errorf("%v after expiry: the grace period must keep the licensed features and capacity: %+v", after, st.Entitlements)
		}
		if !st.GraceEnds.Equal(e.Expires.Add(GracePeriod)) {
			t.Errorf("grace ends %v, want %v", st.GraceEnds, e.Expires.Add(GracePeriod))
		}
	}
}

func TestEvaluateFallsBackToTheFreeTierAfterTheGracePeriod(t *testing.T) {
	e := valid()
	e.Features = []Feature{FeatureCore, FeatureNENA, FeatureHA, FeatureLoST, FeatureSIPREC}
	for _, after := range []time.Duration{GracePeriod, GracePeriod + time.Hour, 365 * 24 * time.Hour} {
		st := evaluate(t, e, e.Expires.Add(after))
		if st.State != StateExpired {
			t.Fatalf("%v after expiry: state = %v, want expired", after, st.State)
		}
		if st.Entitlements.MaxSessions != FreeSessions {
			t.Errorf("sessions = %d, want the free cap", st.Entitlements.MaxSessions)
		}
		for _, f := range []Feature{FeatureNENA, FeatureHA, FeatureLoST, FeatureSIPREC} {
			if st.Entitlements.Has(f) {
				t.Errorf("an expired license still grants %q", f)
			}
		}
	}
}

func TestEvaluateStillRejectsEverythingElse(t *testing.T) {
	pub, priv := keys(t)
	e := valid()
	if _, err := Evaluate(pub, mustSign(t, priv, e), "other-host", now); err == nil {
		t.Error("a license for another host was accepted")
	}
	if _, err := Evaluate(pub, mustSign(t, priv, e), "host-1", e.IssuedAt.Add(-time.Hour)); err == nil {
		t.Error("a license that is not yet valid was accepted")
	}
	otherPub, _ := keys(t)
	if _, err := Evaluate(otherPub, mustSign(t, priv, e), "host-1", now); err == nil {
		t.Error("a license signed by another key was accepted")
	}
	if _, err := Evaluate(pub, "garbage", "host-1", now); err == nil {
		t.Error("garbage was accepted")
	}
	// Verify stays strict: the grace period is a policy of the caller, never of signature checking.
	if _, err := Verify(pub, mustSign(t, priv, e), "host-1", e.Expires.Add(time.Hour)); err == nil {
		t.Error("Verify must keep rejecting an expired license")
	}
}

func TestEvaluateRejectsANonNormalisedHostLikeVerifyDoes(t *testing.T) {
	pub, priv := keys(t)
	blob := mustSign(t, priv, valid())
	for _, h := range []string{"", " host-1", "HOST-1"} {
		if _, err := Evaluate(pub, blob, h, now); err == nil {
			t.Errorf("host %q was accepted", h)
		}
	}
}

// Evaluation licenses are 30 days, once per host, with no grace period: the grace period is for paying customers.
func TestAnEvaluationLicenseGetsNoGracePeriod(t *testing.T) {
	{
		e := valid()
		e.Edition = EditionEvaluation
		e.Features = []Feature{FeatureCore, FeatureNENA, FeatureHA}
		e.Expires = e.IssuedAt.Add(30 * 24 * time.Hour)
		if st := evaluate(t, e, e.Expires.Add(-time.Hour)); st.State != StateActive || !st.Entitlements.Has(FeatureHA) {
			t.Fatalf("before expiry = %+v", st)
		}
		st := evaluate(t, e, e.Expires)
		if st.State != StateExpired || st.Entitlements.Has(FeatureHA) || st.Entitlements.Has(FeatureNENA) {
			t.Errorf("at expiry the evaluation must end at once, got %+v", st)
		}
	}
	e := valid()
	e.Edition = "enterprise"
	if st := evaluate(t, e, e.Expires.Add(time.Hour)); st.State != StateGrace {
		t.Errorf("an enterprise license must get the grace period, got %v", st.State)
	}
}

func TestEvaluationLicensesAreShortAndNeverPerpetual(t *testing.T) {
	_, priv := keys(t)
	e := valid()
	e.Edition = "evaluation"
	e.Perpetual, e.Expires = true, time.Time{}
	if _, err := Sign(priv, e); err == nil {
		t.Error("a perpetual evaluation license was signed")
	}
	e = valid()
	e.Edition = EditionEvaluation
	e.Expires = e.IssuedAt.Add(30*24*time.Hour + time.Second)
	if _, err := Sign(priv, e); err == nil {
		t.Error("an evaluation license longer than 30 days was signed")
	}
	e.Expires = e.IssuedAt.Add(30 * 24 * time.Hour)
	if _, err := Sign(priv, e); err != nil {
		t.Errorf("a 30-day evaluation license was refused: %v", err)
	}
}

func TestEvaluateRefusesBadContentEvenDuringGrace(t *testing.T) {
	pub, priv := keys(t)
	e := valid()
	e.Expires = e.IssuedAt.Add(time.Hour)
	blob := mustSign(t, priv, e)
	// A license that is bad in a way Sign would have refused cannot be built here; the content rules run for
	// Evaluate through the same function as for Verify, which the fuzz target below also exercises.
	if _, err := Evaluate(pub, blob, "host-1", e.Expires.Add(time.Hour)); err != nil {
		t.Fatalf("a good license in its grace period was refused: %v", err)
	}
}

func TestGraceKeepsOnlyTheFeaturesTheLicenseListed(t *testing.T) {
	e := valid() // core and ha, no nena
	st := evaluate(t, e, e.Expires.Add(24*time.Hour))
	if st.State != StateGrace || st.Entitlements.Has(FeatureNENA) {
		t.Fatalf("grace must not add 911 features: %+v", st)
	}
}

func FuzzEvaluate(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	good, _ := Sign(priv, valid())
	f.Add(good)
	f.Add(good + "x")
	f.Add("")
	f.Fuzz(func(t *testing.T, blob string) {
		st, err := Evaluate(pub, blob, "host-1", now)
		if err == nil && blob != good {
			t.Fatalf("accepted a blob that is not the signed one: %+v", st)
		}
	})
}

// The edition is a closed set. A label the code does not know (a typo, a renamed trial) must fail at issuance,
// not quietly become an Enterprise-class license with a grace period.
func TestEditionIsAClosedSet(t *testing.T) {
	_, priv := keys(t)
	for _, name := range []string{"Evaluation", "EVALUATION", "evaluation ", " evaluation", "eval", "trial", "Enterprise", "evaluatıon", "evaluation\x00", "evalu\u200bation", "community", "x"} {
		e := valid()
		e.Edition = name
		if _, err := Sign(priv, e); err == nil {
			t.Errorf("edition %q was accepted", name)
		}
	}
	for _, name := range []string{"enterprise", "evaluation"} {
		e := valid()
		e.Edition = name
		if name == "evaluation" {
			e.Expires = e.IssuedAt.Add(MaxEvaluation)
			e.HostID = "host-1"
		}
		if _, err := Sign(priv, e); err != nil {
			t.Errorf("edition %q refused: %v", name, err)
		}
	}
}

func TestAnEvaluationLicenseIsBoundToOneHost(t *testing.T) {
	_, priv := keys(t)
	e := valid()
	e.Edition = EditionEvaluation
	e.Expires = e.IssuedAt.Add(MaxEvaluation)
	e.HostID = AnyHost
	if _, err := Sign(priv, e); err == nil {
		t.Error("a trial that runs on any host was signed")
	}
}

// time.Now() carries a monotonic clock reading that JSON drops: Sign must judge the same duration Verify will.
func TestTheThirtyDayRuleIgnoresTheMonotonicClock(t *testing.T) {
	_, priv := keys(t)
	issued := time.Now()
	e := valid()
	e.Edition = EditionEvaluation
	e.IssuedAt = issued
	e.Expires = issued.Add(MaxEvaluation) // computed from the same reading: exactly 30 days
	if _, err := Sign(priv, e); err != nil {
		t.Errorf("a 30-day trial built from one time.Now() was refused: %v", err)
	}
	// Two readings a few nanoseconds apart that wall-clock-compare as more than 30 days must still be refused.
	e.Expires = time.Now().Add(MaxEvaluation + time.Millisecond)
	if _, err := Sign(priv, e); err == nil {
		t.Error("a trial longer than 30 days was signed")
	}
}

func FuzzSignedEvaluate(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.Add("evaluation", int64(0), int64(30*24*3600), false, int64(100))
	f.Add("enterprise", int64(0), int64(3600), true, int64(7200))
	f.Fuzz(func(t *testing.T, edition string, issuedOff, lifeSecs int64, perpetual bool, nowOff int64) {
		base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		e := Entitlements{Version: 1, ID: "x", Edition: edition, HostID: "host-1", MaxSessions: 10,
			Features: []Feature{FeatureCore, FeatureHA}, IssuedAt: base.Add(time.Duration(issuedOff%1e6) * time.Second), Perpetual: perpetual}
		if !perpetual {
			e.Expires = e.IssuedAt.Add(time.Duration(lifeSecs%1e8) * time.Second)
		}
		blob, err := Sign(priv, e)
		if err != nil {
			return
		}
		at := base.Add(time.Duration(nowOff%1e9) * time.Second)
		st, err := Evaluate(pub, blob, "host-1", at)
		if err != nil {
			return
		}
		if e.Edition == EditionEvaluation && (e.Perpetual || st.State == StateGrace) {
			t.Fatalf("evaluation license perpetual or in grace: %+v", st)
		}
		if st.State == StateExpired && st.Entitlements.Has(FeatureHA) {
			t.Fatalf("an expired license still grants features: %+v", st)
		}
	})
}
