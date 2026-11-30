// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
)

func tp(t time.Time) *time.Time { return &t }

func buildinfoVersion() string { return buildinfo.Version }
func buildinfoDate() string    { return buildinfo.ReleaseDate }
func setBuildinfo(v, d string) { buildinfo.Version, buildinfo.ReleaseDate = v, d }

// business is a valid subscription: 200 sessions, HA and SIPREC, a year from now.
func business() EntitlementsV2 {
	return EntitlementsV2{
		Version: 2, ID: "lic-2", Edition: EditionBusiness, HostID: "host-1",
		Features: []Feature{FeatureCore, FeatureHA, FeatureSIPREC},
		Limits:   Limits{Sessions: Count(200), SIPRECStreams: ptrLimit(Count(50))},
		IssuedAt: now.Add(-time.Hour), Expires: tp(now.Add(365 * 24 * time.Hour)),
	}
}

func ptrLimit(l Limit) *Limit { return &l }

// perpetual is a valid one-time purchase: unlimited PSAP, major 2, updates for a year.
func perpetual() EntitlementsV2 {
	return EntitlementsV2{
		Version: 2, ID: "lic-3", Edition: EditionPSAP, HostID: "host-1",
		Features: []Feature{FeatureCore, FeatureNENA, FeatureHA},
		Limits:   Limits{Sessions: Unlimited},
		IssuedAt: now.Add(-time.Hour), Perpetual: true, Major: 2, UpdatesUntil: tp(now.Add(365 * 24 * time.Hour)),
	}
}

func signV2(t *testing.T, priv ed25519.PrivateKey, e EntitlementsV2) string {
	t.Helper()
	b, err := SignV2(priv, e)
	if err != nil {
		t.Fatalf("SignV2: %v", err)
	}
	return b
}

// forceSignV2 signs without the issuance checks, to craft licenses a verifier must refuse.
func forceSignV2(t *testing.T, priv ed25519.PrivateKey, e EntitlementsV2) string {
	t.Helper()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return forceSignRaw(priv, domainV2, raw)
}

func forceSignRaw(priv ed25519.PrivateKey, dom string, raw []byte) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString(raw) + "." + enc.EncodeToString(ed25519.Sign(priv, append([]byte(dom), raw...)))
}

func TestAV2LicenseSignsVerifiesAndIsCanonical(t *testing.T) {
	pub, priv := keys(t)
	blob := signV2(t, priv, business())
	st, err := Evaluate(pub, blob, "host-1", now)
	if err != nil {
		t.Fatal(err)
	}
	e := st.Entitlements
	if st.State != StateActive || e.Version != 2 || e.MaxSessions != 200 || e.Unlimited || e.Edition != EditionBusiness || !e.Has(FeatureHA) || !e.Has(FeatureTLS) {
		t.Fatalf("%+v", st)
	}
	if e.SIPRECStreams.N != 50 || e.SIPRECStreams.Unlimited {
		t.Errorf("siprec %+v", e.SIPRECStreams)
	}
	// the canonical form: any other text of the same content is refused, with a valid signature
	raw, _ := json.Marshal(business())
	loose := strings.Replace(string(raw), `"v":2,`, `"v": 2, `, 1)
	if _, err := Evaluate(pub, forceSignRaw(priv, domainV2, []byte(loose)), "host-1", now); !errors.Is(err, ErrInvalid) {
		t.Errorf("a non-canonical payload: %v", err)
	}
	unknown := strings.Replace(string(raw), `"v":2,`, `"v":2,"extra":1,`, 1)
	if _, err := Evaluate(pub, forceSignRaw(priv, domainV2, []byte(unknown)), "host-1", now); !errors.Is(err, ErrInvalid) {
		t.Errorf("an unknown field: %v", err)
	}
}

func TestEachVersionHasItsOwnSignatureDomain(t *testing.T) {
	pub, priv := keys(t)
	raw2, _ := json.Marshal(business())
	if _, err := Evaluate(pub, forceSignRaw(priv, domain, raw2), "host-1", now); !errors.Is(err, ErrInvalid) {
		t.Errorf("a v2 payload signed with the v1 domain: %v", err)
	}
	raw1, _ := json.Marshal(valid())
	if _, err := Evaluate(pub, forceSignRaw(priv, domainV2, raw1), "host-1", now); !errors.Is(err, ErrInvalid) {
		t.Errorf("a v1 payload signed with the v2 domain: %v", err)
	}
	if _, err := Evaluate(pub, forceSignRaw(priv, "TFTSR-OSBC-REVOCATION-v1\x00", raw2), "host-1", now); !errors.Is(err, ErrInvalid) {
		t.Errorf("another object's domain: %v", err)
	}
	// a v1 verifier path still reads v1
	if _, err := Evaluate(pub, mustSign(t, priv, valid()), "host-1", now); err != nil {
		t.Errorf("v1 stopped working: %v", err)
	}
	// Verify is the v1 call: it does not read a v2 file
	if _, err := Verify(pub, signV2(t, priv, business()), "host-1", now); !errors.Is(err, ErrInvalid) {
		t.Errorf("Verify of a v2 file: %v", err)
	}
	wrong, _ := keys(t)
	if _, err := Evaluate(wrong, signV2(t, priv, business()), "host-1", now); !errors.Is(err, ErrInvalid) {
		t.Errorf("another key: %v", err)
	}
}

func TestTheLimitIsANumberOrTheWordUnlimitedAndNothingElse(t *testing.T) {
	var l Limit
	for _, ok := range []string{`0`, `5`, `1000`, `"unlimited"`} {
		if err := json.Unmarshal([]byte(ok), &l); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{`-1`, `1.5`, `1e3`, `"5"`, `"Unlimited"`, `"UNLIMITED"`, `"infinite"`, `null`, `true`, `[]`, `{}`, `99999999999999999999`, `1000001`, `""`} {
		if err := json.Unmarshal([]byte(bad), &l); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	for l, want := range map[Limit]string{Count(7): `7`, Unlimited: `"unlimited"`} {
		if b, _ := json.Marshal(l); string(b) != want {
			t.Errorf("%+v marshals as %s, want %s", l, b, want)
		}
	}
}

func TestV2ContentRules(t *testing.T) {
	_, priv := keys(t)
	mut := func(f func(*EntitlementsV2)) EntitlementsV2 { e := business(); f(&e); return e }
	pm := func(f func(*EntitlementsV2)) EntitlementsV2 { e := perpetual(); f(&e); return e }
	cases := map[string]EntitlementsV2{
		"version 1":                    mut(func(e *EntitlementsV2) { e.Version = 1 }),
		"no id":                        mut(func(e *EntitlementsV2) { e.ID = "" }),
		"unknown edition":              mut(func(e *EntitlementsV2) { e.Edition = "premium" }),
		"enterprise is a v1 name":      mut(func(e *EntitlementsV2) { e.Edition = EditionEnterprise }),
		"no host":                      mut(func(e *EntitlementsV2) { e.HostID = "" }),
		"host and pair":                mut(func(e *EntitlementsV2) { e.HostIDs = []string{"a", "b"} }),
		"pair of one":                  mut(func(e *EntitlementsV2) { e.HostID, e.HostIDs = "", []string{"a"} }),
		"pair of three":                mut(func(e *EntitlementsV2) { e.HostID, e.HostIDs = "", []string{"a", "b", "c"} }),
		"pair of the same":             mut(func(e *EntitlementsV2) { e.HostID, e.HostIDs = "", []string{"a", "a"} }),
		"pair with any":                mut(func(e *EntitlementsV2) { e.HostID, e.HostIDs = "", []string{"a", AnyHost} }),
		"pair not normalised":          mut(func(e *EntitlementsV2) { e.HostID, e.HostIDs = "", []string{"A", "b"} }),
		"host not normalised":          mut(func(e *EntitlementsV2) { e.HostID = "Host-1" }),
		"unknown feature":              mut(func(e *EntitlementsV2) { e.Features = append(e.Features, "teleport") }),
		"duplicate feature":            mut(func(e *EntitlementsV2) { e.Features = append(e.Features, FeatureHA) }),
		"sessions below the free tier": mut(func(e *EntitlementsV2) { e.Limits.Sessions = Count(4) }),
		"unlimited on business":        mut(func(e *EntitlementsV2) { e.Limits.Sessions = Unlimited }),
		"unlimited with any host":      pm(func(e *EntitlementsV2) { e.HostID = AnyHost }),
		"siprec streams unlimited":     mut(func(e *EntitlementsV2) { e.Limits.SIPRECStreams = ptrLimit(Unlimited) }),
		"siprec streams without siprec": mut(func(e *EntitlementsV2) {
			e.Features = []Feature{FeatureCore, FeatureHA}
		}),
		"no issue time":                 mut(func(e *EntitlementsV2) { e.IssuedAt = time.Time{} }),
		"neither perpetual nor expiry":  mut(func(e *EntitlementsV2) { e.Expires = nil }),
		"both perpetual and expiry":     mut(func(e *EntitlementsV2) { e.Perpetual = true }),
		"expires before issue":          mut(func(e *EntitlementsV2) { e.Expires = tp(e.IssuedAt.Add(-time.Second)) }),
		"subscription with a major":     mut(func(e *EntitlementsV2) { e.Major = 1 }),
		"subscription with updates":     mut(func(e *EntitlementsV2) { e.UpdatesUntil = tp(now) }),
		"perpetual without a major":     pm(func(e *EntitlementsV2) { e.Major = 0 }),
		"perpetual with negative major": pm(func(e *EntitlementsV2) { e.Major = -1 }),
		"perpetual without updates":     pm(func(e *EntitlementsV2) { e.UpdatesUntil = nil }),
		"updates before issue":          pm(func(e *EntitlementsV2) { e.UpdatesUntil = tp(e.IssuedAt.Add(-time.Second)) }),
		"perpetual with any host":       pm(func(e *EntitlementsV2) { e.HostID = AnyHost; e.Limits.Sessions = Count(50) }),
		"perpetual with an expiry":      pm(func(e *EntitlementsV2) { e.Expires = tp(now.Add(time.Hour)) }),
		"perpetual evaluation":          pm(func(e *EntitlementsV2) { e.Edition = EditionEvaluation; e.Limits.Sessions = Count(50) }),
		"perpetual lab": lab(func(e *EntitlementsV2) {
			e.Expires, e.Perpetual, e.Major, e.UpdatesUntil = nil, true, 1, tp(now.Add(365*24*time.Hour))
		}),
		"evaluation over 30 days": mut(func(e *EntitlementsV2) {
			e.Edition = EditionEvaluation
			e.Expires = tp(e.IssuedAt.Add(31 * 24 * time.Hour))
		}),
		"evaluation with any host": mut(func(e *EntitlementsV2) {
			e.Edition = EditionEvaluation
			e.HostID = AnyHost
			e.Expires = tp(e.IssuedAt.Add(24 * time.Hour))
		}),
		"evaluation on a pair": mut(func(e *EntitlementsV2) {
			e.Edition = EditionEvaluation
			e.HostID, e.HostIDs = "", []string{"a", "b"}
			e.Expires = tp(e.IssuedAt.Add(24 * time.Hour))
		}),
		"lab with any host":        lab(func(e *EntitlementsV2) { e.HostID = AnyHost }),
		"lab with other sessions":  lab(func(e *EntitlementsV2) { e.Limits.Sessions = Count(5) }),
		"lab without all features": lab(func(e *EntitlementsV2) { e.Features = []Feature{FeatureCore, FeatureNENA} }),
		"lab over a year":          lab(func(e *EntitlementsV2) { e.Expires = tp(e.IssuedAt.AddDate(1, 0, 1)) }),
		"lab on a pair":            lab(func(e *EntitlementsV2) { e.HostID, e.HostIDs = "", []string{"a", "b"} }),
		"lab unlimited siprec":     lab(func(e *EntitlementsV2) { e.Limits.SIPRECStreams = ptrLimit(Unlimited) }),
		"huge sessions":            mut(func(e *EntitlementsV2) { e.Limits.Sessions = Count(maxLimit + 1) }),
		// built from a valid psap subscription, so that only the rule under test can refuse them
		"unlimited sessions on any host (psap subscription)": psapSub(func(e *EntitlementsV2) { e.HostID = AnyHost }),
		"unlimited siprec streams on any host": psapSub(func(e *EntitlementsV2) {
			e.HostID = AnyHost
			e.Limits = Limits{Sessions: Count(50), SIPRECStreams: ptrLimit(Unlimited)}
		}),
	}
	// every refusal says why: a case must not pass because another rule happened to refuse it
	reasons := map[string]string{
		"version 1": "version", "no id": "identity", "unknown edition": "edition", "enterprise is a v1 name": "edition", "no host": "no host",
		"host and pair": "not both", "pair of one": "exactly two", "pair of three": "exactly two", "pair of the same": "exactly two",
		"pair with any": "exactly two", "pair not normalised": "exactly two", "host not normalised": "normalised", "unknown feature": "unknown feature",
		"duplicate feature": "duplicate feature", "sessions below the free tier": "below free tier", "unlimited on business": "unlimited sessions",
		"unlimited with any host": "bound to its host", "siprec streams unlimited": "unlimited siprec", "siprec streams without siprec": "without the siprec feature",
		"no issue time": "issue time", "neither perpetual nor expiry": "exactly one of perpetual or expires", "both perpetual and expiry": "exactly one of perpetual or expires",
		"expires before issue": "expires must be after", "subscription with a major": "not tied to a major", "subscription with updates": "not tied to a major",
		"perpetual without a major": "names the major", "perpetual with negative major": "names the major", "perpetual without updates": "names the major",
		"updates before issue": "names the major", "perpetual with any host": "bound to its host", "perpetual with an expiry": "exactly one of perpetual or expires",
		"perpetual evaluation": "never perpetual", "perpetual lab": "never perpetual", "evaluation over 30 days": "at most 30 days",
		"evaluation with any host": "bound to its host", "evaluation on a pair": "bound to one host", "lab with any host": "bound to its host",
		"lab with other sessions": "exactly two sessions", "lab without all features": "every feature", "lab over a year": "at most one year",
		"lab on a pair": "bound to one host", "lab unlimited siprec": "unlimited siprec", "huge sessions": "out of range",
		"unlimited sessions on any host (psap subscription)": "unlimited sessions are for the psap edition and need a host",
		"unlimited siprec streams on any host":               "unlimited siprec streams are for the psap edition and need a host",
	}
	// a limit over a million is not even read as a limit
	decodeReasons := map[string]string{"huge sessions": "payload"}
	for name, e := range cases {
		t.Run(name, func(t *testing.T) {
			want, ok := reasons[name]
			if !ok {
				t.Fatal("the case has no expected reason")
			}
			if _, err := SignV2(priv, e); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), want) {
				t.Errorf("SignV2: %v, want a refusal that says %q", err, want)
			}
			pub, priv := keys(t)
			if w, ok := decodeReasons[name]; ok {
				want = w // refused already when the payload is read
			}
			if _, err := Evaluate(pub, forceSignV2(t, priv, e), "host-1", now); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), want) {
				t.Errorf("Evaluate of a force-signed license: %v, want a refusal that says %q", err, want)
			}
		})
	}
}

// psapSub is a valid psap subscription, unlimited sessions, that f then spoils.
func psapSub(f func(*EntitlementsV2)) EntitlementsV2 {
	e := business()
	e.Edition, e.Limits = EditionPSAP, Limits{Sessions: Unlimited, SIPRECStreams: ptrLimit(Count(10))}
	f(&e)
	return e
}

// lab is a valid lab license (all features, 2 sessions, one host, under a year) that f then spoils.
func lab(f func(*EntitlementsV2)) EntitlementsV2 {
	e := EntitlementsV2{
		Version: 2, ID: "lab-1", Edition: EditionLab, HostID: "host-1",
		Features: []Feature{FeatureCore, FeatureTLS, FeatureNENA, FeatureHA, FeatureTranscoding, FeatureSIPREC, FeatureLoST, FeatureClustering, FeatureWebRTC},
		Limits:   Limits{Sessions: Count(LabSessions)},
		IssuedAt: now.Add(-time.Hour), Expires: tp(now.Add(300 * 24 * time.Hour)),
	}
	f(&e)
	return e
}

func TestEveryEditionHasAValidShape(t *testing.T) {
	_, priv := keys(t)
	for name, e := range map[string]EntitlementsV2{
		"business subscription":    business(),
		"psap unlimited perpetual": perpetual(),
		"psap subscription unlimited": func() EntitlementsV2 {
			e := business()
			e.Edition, e.Limits = EditionPSAP, Limits{Sessions: Unlimited, SIPRECStreams: ptrLimit(Count(10))}
			return e
		}(),
		"business perpetual": func() EntitlementsV2 {
			e := perpetual()
			e.Edition, e.Limits = EditionBusiness, Limits{Sessions: Count(100)}
			return e
		}(),
		"evaluation": func() EntitlementsV2 {
			e := business()
			e.Edition = EditionEvaluation
			e.Expires = tp(e.IssuedAt.Add(30 * 24 * time.Hour))
			return e
		}(),
		"lab":                    lab(func(*EntitlementsV2) {}),
		"lab for exactly a year": lab(func(e *EntitlementsV2) { e.Expires = tp(e.IssuedAt.AddDate(1, 0, 0)) }),
		"an HA pair": func() EntitlementsV2 {
			e := business()
			e.HostID, e.HostIDs = "", []string{"host-1", "host-2"}
			return e
		}(),
		"any host": func() EntitlementsV2 { e := business(); e.HostID = AnyHost; return e }(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := SignV2(priv, e); err != nil {
				t.Errorf("a valid license was refused: %v", err)
			}
		})
	}
}

func TestAnHAPairLicenseServesEitherHostAndNoOther(t *testing.T) {
	pub, priv := keys(t)
	e := business()
	e.HostID, e.HostIDs = "", []string{"node-a", "node-b"}
	blob := signV2(t, priv, e)
	for _, host := range []string{"node-a", "node-b"} {
		st, err := Evaluate(pub, blob, host, now)
		if err != nil || st.State != StateActive || st.Entitlements.HostID != host {
			t.Errorf("%s: %+v %v", host, st, err)
		}
	}
	if _, err := Evaluate(pub, blob, "node-c", now); !errors.Is(err, ErrInvalid) {
		t.Errorf("a third host: %v", err)
	}
	if _, err := Evaluate(pub, signV2(t, priv, business()), "host-2", now); !errors.Is(err, ErrInvalid) {
		t.Errorf("another host: %v", err)
	}
	anyHost := business()
	anyHost.HostID = AnyHost
	if _, err := Evaluate(pub, signV2(t, priv, anyHost), "whatever", now); err != nil {
		t.Errorf("any host: %v", err)
	}
	if _, err := Evaluate(pub, signV2(t, priv, business()), "host-1", now.Add(-2*time.Hour)); !errors.Is(err, ErrInvalid) {
		t.Errorf("before the issue time: %v", err)
	}
}

func TestUnlimitedSessionsNeverRefuseACallButAreShownAsUnlimited(t *testing.T) {
	pub, priv := keys(t)
	st, err := Evaluate(pub, signV2(t, priv, perpetual()), "host-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Entitlements.Unlimited || st.Entitlements.MaxSessions < 1_000_000 {
		t.Fatalf("%+v", st.Entitlements)
	}
	l := NewLimiter(st.Entitlements)
	for i := 0; i < 100000; i++ {
		if !l.TryAcquire() {
			t.Fatalf("an unlimited license refused session %d", i)
		}
	}
}

func TestSubscriptionsKeepTheirStatesAndGracePeriod(t *testing.T) {
	pub, priv := keys(t)
	e := business()
	exp := *e.Expires
	blob := signV2(t, priv, e)
	for name, c := range map[string]struct {
		at    time.Time
		state State
		free  bool
	}{
		"active":               {exp.Add(-time.Second), StateActive, false},
		"at the expiry":        {exp, StateGrace, false},
		"in the grace period":  {exp.Add(GracePeriod - time.Second), StateGrace, false},
		"after the grace":      {exp.Add(GracePeriod), StateExpired, true},
		"long after the grace": {exp.Add(5 * GracePeriod), StateExpired, true},
	} {
		st, err := Evaluate(pub, blob, "host-1", c.at)
		if err != nil || st.State != c.state || (st.Entitlements.MaxSessions == FreeSessions) != c.free {
			t.Errorf("%s: %+v %v", name, st, err)
		}
	}
	// a subscription is not tied to a major or to a build date: any build runs it
	if st, err := EvaluateBuild(pub, blob, "host-1", now, Build{Major: 9, Released: now.AddDate(5, 0, 0)}); err != nil || st.State != StateActive {
		t.Errorf("a subscription on a later major: %+v %v", st, err)
	}
	// evaluation and lab have no grace period
	for name, ev := range map[string]EntitlementsV2{
		"evaluation": func() EntitlementsV2 {
			e := business()
			e.Edition = EditionEvaluation
			e.Expires = tp(e.IssuedAt.Add(24 * time.Hour))
			return e
		}(),
		"lab": lab(func(*EntitlementsV2) {}),
	} {
		b := signV2(t, priv, ev)
		st, err := Evaluate(pub, b, "host-1", ev.Expires.Add(time.Second))
		if err != nil || st.State != StateExpired || st.Entitlements.MaxSessions != FreeSessions {
			t.Errorf("%s after its end: %+v %v", name, st, err)
		}
	}
}

func TestAPerpetualLicenseInItsPeriod(t *testing.T) {
	pub, priv := keys(t)
	e := perpetual()
	blob := signV2(t, priv, e)
	until := *e.UpdatesUntil
	build := Build{Major: 2, Released: now}
	st, err := EvaluateBuild(pub, blob, "host-1", now, build)
	if err != nil || st.State != StateActive || !st.Entitlements.Unlimited || !st.Entitlements.Has(FeatureNENA) || !st.Expires.IsZero() {
		t.Fatalf("%+v %v", st, err)
	}
	if !st.UpdatesUntil.Equal(until) {
		t.Errorf("UpdatesUntil %v", st.UpdatesUntil)
	}
	// minors and patches of the major bought, and older builds, are covered
	for _, b := range []Build{{Major: 2, Released: until}, {Major: 1, Released: now}, {Major: 2}} {
		if st, err := EvaluateBuild(pub, blob, "host-1", now, b); err != nil || st.State != StateActive {
			t.Errorf("%+v: %+v %v", b, st, err)
		}
	}
	// after updates_until the support has ended, and a running install loses nothing
	later := until.Add(400 * 24 * time.Hour)
	st, err = EvaluateBuild(pub, blob, "host-1", later, Build{Major: 2, Released: now})
	if err != nil || st.State != StateSupportEnded || !st.Entitlements.Unlimited || !st.Entitlements.Has(FeatureNENA) {
		t.Errorf("support ended: %+v %v", st, err)
	}
	// a development build (no major, no date) is not judged
	if st, err := EvaluateBuild(pub, blob, "host-1", later, Build{}); err != nil || st.State != StateSupportEnded {
		t.Errorf("a development build: %+v %v", st, err)
	}
}

func TestABuildOutsideThePerpetualLicensesPeriodGetsNinetyDaysFromItsReleaseDate(t *testing.T) {
	pub, priv := keys(t)
	e := perpetual()
	blob := signV2(t, priv, e)
	until := *e.UpdatesUntil
	for name, b := range map[string]Build{
		"released after updates_until": {Major: 2, Released: until.Add(24 * time.Hour)},
		"a higher major":               {Major: 3, Released: now},
	} {
		end := b.Released.Add(GracePeriod)
		for at, want := range map[time.Time]State{
			b.Released:                    StateBuildGrace,
			end.Add(-time.Second):         StateBuildGrace,
			end:                           StateBuildNotCovered,
			end.Add(100 * 24 * time.Hour): StateBuildNotCovered,
		} {
			st, err := EvaluateBuild(pub, blob, "host-1", at, b)
			if err != nil || st.State != want {
				t.Errorf("%s at %v: %+v %v, want %s", name, at, st, err, want)
				continue
			}
			if want == StateBuildGrace && (!st.Entitlements.Unlimited || !st.Entitlements.Has(FeatureNENA) || !st.GraceEnds.Equal(end)) {
				t.Errorf("%s: a build in its grace keeps every feature and says when it ends: %+v", name, st)
			}
			if want == StateBuildNotCovered && (st.Entitlements.MaxSessions != FreeSessions || st.Entitlements.Has(FeatureNENA) || !st.UpdatesUntil.Equal(until)) {
				t.Errorf("%s: after the grace the free tier applies: %+v", name, st.Entitlements)
			}
		}
	}
	// a reinstall never restarts the clock: the grace is counted from the build's release, not from the install
	b := Build{Major: 2, Released: until.Add(24 * time.Hour)}
	if st, _ := EvaluateBuild(pub, blob, "host-1", b.Released.Add(GracePeriod+24*time.Hour), b); st.State != StateBuildNotCovered {
		t.Errorf("a late install of an old out-of-period build: %v", st.State)
	}
	// a build that says it is a release but has no date cannot be judged in its favour
	if st, err := EvaluateBuild(pub, blob, "host-1", now, Build{Major: 3}); err != nil || st.State != StateBuildNotCovered {
		t.Errorf("a higher major without a release date: %+v %v", st, err)
	}
}

func TestBuildFromIsStrictAndADevelopmentBuildIsNotJudged(t *testing.T) {
	if b, err := BuildFrom("dev", ""); err != nil || b != (Build{}) {
		t.Errorf("dev: %+v %v", b, err)
	}
	b, err := BuildFrom("2.4.1", "2026-11-30")
	if err != nil || b.Major != 2 || !b.Released.Equal(time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("%+v %v", b, err)
	}
	for _, bad := range [][2]string{
		{"dev", "2026-11-30"}, {"2.4.1", ""}, {"2.4", "2026-11-30"}, {"v2.4.1", "2026-11-30"}, {"2.4.1-rc1", "2026-11-30"}, {"0.4.1", "2026-11-30"},
		{"2.4.1", "30-11-2026"}, {"2.4.1", "2026-13-01"}, {"2.4.1", "2026-02-30"}, {"2.4.1", "2026-11-30T00:00:00Z"}, {"2.4.1 ", "2026-11-30"},
		{"99999999999.0.0", "2026-11-30"}, {"01.2.3", "2026-11-30"}, {"", ""}, {"", "2026-11-30"},
	} {
		if _, err := BuildFrom(bad[0], bad[1]); err == nil {
			t.Errorf("%q %q was accepted", bad[0], bad[1])
		}
	}
}

func TestADevelopmentBinaryIsNotJudgedAndTheTreeSaysDev(t *testing.T) {
	b, err := CurrentBuild()
	if err != nil || b != (Build{}) {
		t.Errorf("the source tree builds a development build: %+v %v", b, err)
	}
}

func TestAV1LicenseKeepsItsBehaviourWhateverTheBuild(t *testing.T) {
	pub, priv := keys(t)
	blob := mustSign(t, priv, valid())
	for _, b := range []Build{{}, {Major: 1, Released: now}, {Major: 7, Released: now.AddDate(9, 0, 0)}} {
		if st, err := EvaluateBuild(pub, blob, "host-1", now, b); err != nil || st.State != StateActive || st.Entitlements.MaxSessions != 500 {
			t.Errorf("%+v: %+v %v", b, st, err)
		}
	}
}

func TestTheNoticesNameTheProblemAndTheDates(t *testing.T) {
	until := time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC)
	grace := time.Date(2027, 8, 1, 0, 0, 0, 0, time.UTC)
	n := V2Notice(StateBuildNotCovered, until, time.Time{})
	if !strings.Contains(n, "not covered") || !strings.Contains(n, "2027-05-01") || strings.Contains(n, "expired") {
		t.Errorf("a build that is not covered is not an expired license: %q", n)
	}
	if n := V2Notice(StateBuildGrace, until, grace); !strings.Contains(n, "2027-08-01") || !strings.Contains(n, "2027-05-01") || !strings.Contains(n, "outside") {
		t.Errorf("%q", n)
	}
	if n := V2Notice(StateSupportEnded, until, time.Time{}); !strings.Contains(n, "2027-05-01") || !strings.Contains(n, "keeps working") {
		t.Errorf("%q", n)
	}
	for _, st := range []State{StateActive, StateGrace, StateExpired, StateFree} {
		if V2Notice(st, until, grace) != "" {
			t.Errorf("%s has a v2 notice", st)
		}
	}
}

// A malformed build (a typo in the release pipeline) must not take every license down: only a perpetual v2 license is judged against the build.
func TestAMalformedBuildOnlyAffectsAPerpetualV2License(t *testing.T) {
	oldV, oldD := buildinfoVersion(), buildinfoDate()
	t.Cleanup(func() { setBuildinfo(oldV, oldD) })
	setBuildinfo("1.2.3-rc1", "2026-12-01")
	pub, priv := keys(t)
	if _, err := CurrentBuild(); err == nil {
		t.Fatal("the test needs a malformed build")
	}
	for name, blob := range map[string]string{"v1": mustSign(t, priv, valid()), "v2 subscription": signV2(t, priv, business())} {
		if st, err := Evaluate(pub, blob, "host-1", now); err != nil || st.State != StateActive {
			t.Errorf("%s with a malformed build: %+v %v", name, st, err)
		}
	}
	if _, err := Evaluate(pub, signV2(t, priv, perpetual()), "host-1", now); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "version") {
		t.Errorf("a perpetual license with a malformed build must fail closed, and say why: %v", err)
	}
}
