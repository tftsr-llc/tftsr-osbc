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
	for _, f := range []Feature{FeatureCore, FeatureNENA, FeatureTLS} {
		if !e.Has(f) {
			t.Errorf("free tier missing %s", f)
		}
	}
	for _, f := range []Feature{FeatureHA, FeatureTranscoding, FeatureSIPREC, FeatureClustering, FeatureWebRTC} {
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
	if !out.Has(FeatureNENA) || !out.Has(FeatureTLS) {
		t.Fatal("license must never remove free-tier features")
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
