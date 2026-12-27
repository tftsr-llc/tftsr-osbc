// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

func runCmd(host func() (string, error), pub ed25519.PublicKey, now time.Time, args ...string) (int, string, string) {
	return runAs(0, host, pub, now, args...)
}

func runAs(euid int, host func() (string, error), pub ed25519.PublicKey, now time.Time, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, host, func() (ed25519.PublicKey, error) { return pub, nil }, func() time.Time { return now }, euid)
	return code, out.String(), errb.String()
}

func TestHostIDPrintsTheIDAndShowSaysWhatTheFileSays(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	host := func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if code, out, _ := runCmd(host, pub, now, "host-id"); code != 0 || strings.TrimSpace(out) != "0123456789abcdef0123456789abcdef" {
		t.Errorf("%d %q", code, out)
	}
	file := filepath.Join(t.TempDir(), "license.lic")
	if code, out, _ := runCmd(host, pub, now, "show", "-file", file); code != 0 || !strings.Contains(out, "state: free") || !strings.Contains(out, "sessions: 5") {
		t.Errorf("no license: %d %q", code, out)
	}
	blob, err := license.Sign(priv, license.Entitlements{Version: 1, ID: "l", Edition: license.EditionEnterprise, HostID: "0123456789abcdef0123456789abcdef", MaxSessions: 300,
		Features: []license.Feature{license.FeatureCore, license.FeatureHA}, IssuedAt: now.Add(-24 * time.Hour), Expires: now.Add(48 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(blob), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	code, out, _ := runCmd(host, pub, now, "show", "-file", file)
	if code != 0 || !strings.Contains(out, "state: active") || !strings.Contains(out, "sessions: 300") || !strings.Contains(out, "ha") || !strings.Contains(out, "expires: 2026-06-03") {
		t.Errorf("%d %q", code, out)
	}
	code, out, _ = runCmd(host, pub, now.Add(10*24*time.Hour), "show", "-file", file)
	if code != 0 || !strings.Contains(out, "state: grace") || !strings.Contains(out, "NOTICE") || !strings.Contains(out, "grace ends:") {
		t.Errorf("an expired license is loud: %d %q", code, out)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if code, out, errs := runCmd(host, other, now, "show", "-file", file); code != 1 || !strings.Contains(out, "free") || errs == "" {
		t.Errorf("a license of another issuer: %d %q %q", code, out, errs)
	}
}

func TestUsageAndAMachineWithoutAnID(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	bad := func() (string, error) { return "", errors.New("no machine id") }
	if code, _, errs := runCmd(bad, pub, time.Now(), "host-id"); code != 1 || !strings.Contains(errs, "machine id") {
		t.Errorf("%d %q", code, errs)
	}
	for _, args := range [][]string{{}, {"sign"}, {"show", "extra"}} {
		if code, _, _ := runCmd(bad, pub, time.Now(), args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestTheHostIDAndPublishingNeedRootBecauseTheHardwareIDIsReadableByRootOnly(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	host := func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }
	for _, args := range [][]string{{"host-id"}, {"publish"}} {
		if code, out, errs := runAs(1000, host, pub, time.Now(), args...); code != 1 || out != "" || !strings.Contains(errs, "root") {
			t.Errorf("%v as an ordinary user: %d %q %q (the id would differ from the one the helper uses)", args, code, out, errs)
		}
	}
	// show needs no hardware id from an ordinary user: it reads the state the root publisher wrote
	dir := t.TempDir()
	out := filepath.Join(dir, "status.json")
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if code, _, errs := runAs(1000, host, pub, now, "show", "-out", out); code != 1 || !strings.Contains(errs, "published") {
		t.Errorf("nothing published: %d %q", code, errs)
	}
	if err := license.Publish(out, license.Status{State: license.StateGrace, Entitlements: license.Entitlements{Edition: "enterprise", MaxSessions: 80},
		Expires: now.Add(-time.Hour), GraceEnds: now.Add(24 * time.Hour)}, now); err != nil {
		t.Fatal(err)
	}
	if code, o, _ := runAs(1000, host, pub, now, "show", "-out", out); code != 0 || !strings.Contains(o, "state: grace") || !strings.Contains(o, "sessions: 80") || !strings.Contains(o, "NOTICE") {
		t.Errorf("an ordinary user sees the published state, and the notice: %d %q", code, o)
	}
}

func TestPublishWritesTheStateTheServiceReadsAndSaysWhatItDid(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	host := func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	file, out := filepath.Join(dir, "license.lic"), filepath.Join(dir, "status.json")
	if code, _, errs := runCmd(host, pub, now, "publish", "-file", file, "-out", out, "-clock-dir", t.TempDir(), "-ack-dir", t.TempDir()); code != 0 {
		t.Fatalf("no license: %s", errs)
	}
	if p, err := license.ReadPublished(out, now); err != nil || p.State != license.StateFree || p.MaxSessions != license.FreeSessions {
		t.Errorf("%+v %v", p, err)
	}
	blob, _ := license.Sign(priv, license.Entitlements{Version: 1, ID: "l", Edition: license.EditionEnterprise, HostID: "0123456789abcdef0123456789abcdef", MaxSessions: 300,
		Features: []license.Feature{license.FeatureCore}, IssuedAt: now.Add(-time.Hour), Expires: now.Add(time.Hour)})
	if err := os.WriteFile(file, []byte(blob), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	if code, _, errs := runCmd(host, pub, now, "publish", "-file", file, "-out", out, "-clock-dir", t.TempDir(), "-ack-dir", t.TempDir()); code != 0 {
		t.Fatalf("%s", errs)
	}
	if p, err := license.ReadPublished(out, now); err != nil || p.State != license.StateActive || p.MaxSessions != 300 {
		t.Errorf("%+v %v", p, err)
	}
	// a refused license is published as free (the services must not show a license that does not count), and publishing says so
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	code, _, errs := runCmd(host, other, now, "publish", "-file", file, "-out", out, "-clock-dir", t.TempDir(), "-ack-dir", t.TempDir())
	if code != 1 || errs == "" {
		t.Errorf("%d %q", code, errs)
	}
	if p, err := license.ReadPublished(out, now); err != nil || p.State != license.StateFree {
		t.Errorf("a refused license must be published as free: %+v %v", p, err)
	}
}

func TestShowSaysUnlimitedAndTheEndOfUpdatesAndTheNoticesOfTheV2States(t *testing.T) {
	until := time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC)
	var b strings.Builder
	printState(&b, license.Published{State: license.StateBuildGrace, Edition: "psap", Unlimited: true, GraceEnds: until.Add(-24 * time.Hour), UpdatesUntil: until}, nil)
	got := b.String()
	for _, want := range []string{"state: build_grace", "sessions: unlimited", "updates until: 2027-05-01T00:00:00Z", "NOTICE:", "outside"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in %q", want, got)
		}
	}
	b.Reset()
	printState(&b, license.Published{State: license.StateBuildNotCovered, Edition: "psap", UpdatesUntil: until}, nil)
	if got := b.String(); !strings.Contains(got, "NOTICE:") || !strings.Contains(got, "not covered") || strings.Contains(got, "has expired") {
		t.Errorf("a build that is not covered is not an expired license: %q", got)
	}
	b.Reset()
	printState(&b, license.Published{State: license.StateSupportEnded, Edition: "psap", Unlimited: true, UpdatesUntil: until}, nil)
	if !strings.Contains(b.String(), "NOTICE:") || !strings.Contains(b.String(), "keeps working") {
		t.Errorf("%q", b.String())
	}
	b.Reset()
	printState(&b, license.Published{State: license.StateActive, Edition: "business", MaxSessions: 200}, []string{"core", "ha"})
	if strings.Contains(b.String(), "NOTICE") || !strings.Contains(b.String(), "sessions: 200") || !strings.Contains(b.String(), "features: core,ha") {
		t.Errorf("%q", b.String())
	}
}

func TestShowSaysWhichBuildItIs(t *testing.T) {
	var b strings.Builder
	printBuild(&b, "1.2.3", "2026-12-01")
	if b.String() != "build: 1.2.3, released 2026-12-01\n" {
		t.Errorf("%q", b.String())
	}
	b.Reset()
	printBuild(&b, "dev", "")
	if !strings.Contains(b.String(), "development build") || !strings.Contains(b.String(), "not checked") {
		t.Errorf("a development build says that a perpetual license's period is not checked: %q", b.String())
	}
}

func TestShowDoesNotCallAnInvalidBuildADevelopmentBuild(t *testing.T) {
	var one strings.Builder
	printBuild(&one, "1.2.3", "")
	if !strings.Contains(one.String(), "needs a release date") {
		t.Errorf("the reason is said: %q", one.String())
	}
	for _, c := range [][2]string{{"1.2.3", ""}, {"dev", "2026-12-01"}, {"1.2.3-rc1", "2026-12-01"}, {"1.2.3", "2026-13-01"}} {
		var b strings.Builder
		printBuild(&b, c[0], c[1])
		if !strings.Contains(b.String(), "invalid") || !strings.Contains(b.String(), "perpetual license is refused") || strings.Contains(b.String(), "development build") {
			t.Errorf("%q %q: %q", c[0], c[1], b.String())
		}
	}
}

// clockRig makes the guard of the command use a boot, an uptime and an NTP state the test moves.
type clockRig struct {
	perpetual bool   // the license is perpetual
	chrony    string // the chrony configuration the publisher reads
	lastFile  string
	lastPub   ed25519.PublicKey
	up        time.Duration
	synced    bool
	clock     string
	ack       string
}

func newClockRig(t *testing.T) *clockRig {
	t.Helper()
	r := &clockRig{clock: t.TempDir(), ack: t.TempDir()}
	old := newGuard
	newGuard = func(dir string) *license.ClockGuard {
		g := old(dir)
		g.Synced = func() bool { return r.synced }
		g.Uptime = func() (string, time.Duration, error) { return "boot", r.up, nil }
		return g
	}
	oldOwners := ackOwnerIDs
	ackOwnerIDs = func(string) []int { return []int{os.Geteuid()} }
	t.Cleanup(func() { newGuard, ackOwnerIDs = old, oldOwners })
	return r
}

func (r *clockRig) publish(t *testing.T, at time.Time, elapsed time.Duration) (int, string, license.Published) {
	t.Helper()
	host := func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }
	r.up += elapsed
	dir := t.TempDir()
	out := filepath.Join(dir, "status.json")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	file := filepath.Join(dir, "license.lic")
	expires := at.Add(1000 * 24 * time.Hour)
	if r.perpetual {
		expires = time.Time{} // a perpetual license has no expiry
	}
	blob, _ := license.Sign(priv, license.Entitlements{Version: 1, ID: "l", Edition: license.EditionEnterprise, HostID: "0123456789abcdef0123456789abcdef", MaxSessions: 300,
		Features: []license.Feature{license.FeatureCore, license.FeatureNENA}, IssuedAt: at.Add(-1000 * 24 * time.Hour), Expires: expires, Perpetual: r.perpetual})
	if err := os.WriteFile(file, []byte(blob), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	r.lastFile, r.lastPub = file, pub
	code, _, errs := runCmd(host, pub, at, "publish", "-file", file, "-out", out, "-clock-dir", r.clock, "-ack-dir", r.ack, "-chrony-conf", r.chronyConf(t))
	p, err := license.ReadPublished(out, at)
	if err != nil {
		t.Fatalf("%v (%s)", err, errs)
	}
	return code, errs, p
}

func TestPublishingWatchesTheClockAndAPublishedRollbackKeepsTheFeaturesInItsGrace(t *testing.T) {
	r := newClockRig(t)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if code, _, p := r.publish(t, t0.Add(60*24*time.Hour), 0); code != 0 || p.Clock != nil || p.State != license.StateActive {
		t.Fatalf("%d %+v", code, p)
	}
	code, errs, p := r.publish(t, t0, time.Hour)
	if code != 0 || p.State != license.StateActive || p.MaxSessions != 300 || p.Clock == nil || p.Clock.Mode != license.ClockRollback || p.Clock.BehindSeconds/3600 < 60*24 {
		t.Fatalf("%d %+v", code, p)
	}
	if !strings.Contains(errs, "clock") {
		t.Errorf("the rollback is said on the error output, for the journal: %q", errs)
	}
	// after the grace the free tier applies
	_, _, p = r.publish(t, t0, 31*24*time.Hour)
	if p.State != license.StateClockLocked || p.MaxSessions != license.FreeSessions || p.Clock == nil || p.Clock.Mode != license.ClockLocked {
		t.Errorf("%+v", p)
	}
}

func TestASynchronisedClockIsCorrectedNotLocked(t *testing.T) {
	r := newClockRig(t)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r.publish(t, t0.Add(60*24*time.Hour), 0)
	r.synced = true
	_, errs, p := r.publish(t, t0, time.Hour)
	if p.Clock != nil || p.State != license.StateActive {
		t.Errorf("%+v", p)
	}
	// a correction is never silent: the journal says how far the mark was moved back
	if !strings.Contains(errs, "moved back") || !strings.Contains(errs, "60 days") {
		t.Errorf("%q", errs)
	}
}

func TestAnAcknowledgementRequestEndsTheRollbackAndIsRecorded(t *testing.T) {
	r := newClockRig(t)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r.publish(t, t0.Add(60*24*time.Hour), 0)
	r.publish(t, t0, time.Hour)
	if err := license.WriteAckRequest(r.ack, "alice", t0); err != nil {
		t.Fatal(err)
	}
	code, errs, p := r.publish(t, t0, time.Minute)
	if code != 0 || p.Clock == nil || p.Clock.Mode != license.ClockOK || p.Clock.AckedBy != "alice" || !strings.Contains(errs, "alice") {
		t.Fatalf("%d %+v %q", code, p, errs)
	}
	if _, err := os.Stat(filepath.Join(r.ack, license.AckRequestFile)); err == nil {
		t.Error("the request was not taken")
	}
	// a request when there is nothing to acknowledge is refused, said, and not kept
	if err := license.WriteAckRequest(r.ack, "mallory", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	code, errs, p = r.publish(t, t0.Add(time.Hour), time.Hour)
	if code != 0 || p.Clock == nil || p.Clock.AckedBy != "alice" || !strings.Contains(errs, "nothing to acknowledge") {
		t.Errorf("%d %+v %q", code, p, errs)
	}
	if _, err := os.Stat(filepath.Join(r.ack, license.AckRequestFile)); err == nil {
		t.Error("a refused request was kept")
	}
}

func TestAnAcknowledgementEndsALockToo(t *testing.T) {
	r := newClockRig(t)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r.publish(t, t0.Add(60*24*time.Hour), 0)
	r.publish(t, t0, time.Minute)
	if _, _, p := r.publish(t, t0, 31*24*time.Hour); p.State != license.StateClockLocked {
		t.Fatalf("%+v", p)
	}
	if err := license.WriteAckRequest(r.ack, "bob", t0); err != nil {
		t.Fatal(err)
	}
	if _, _, p := r.publish(t, t0, time.Minute); p.State != license.StateActive || p.MaxSessions != 300 {
		t.Errorf("%+v", p)
	}
}

func TestAGuardThatCannotWorkFailsOpenAndSaysSo(t *testing.T) {
	r := newClockRig(t)
	r.clock = filepath.Join(t.TempDir(), "missing")
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	code, errs, p := r.publish(t, t0, 0)
	if code != 1 || !strings.Contains(errs, "clock") || p.State != license.StateActive || p.MaxSessions != 300 {
		t.Errorf("%d %q %+v", code, errs, p)
	}
}

func TestShowSaysWhatTheClockIsDoingAndHowToFixIt(t *testing.T) {
	r := newClockRig(t)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r.publish(t, t0.Add(60*24*time.Hour), 0)
	_, _, p := r.publish(t, t0, time.Hour)
	var b strings.Builder
	printState(&b, p, nil)
	for _, want := range []string{"clock: rollback", "NOTICE:", "60 days", "ack-clock"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("lacks %q: %s", want, b.String())
		}
	}
}

func TestTheEndOfARollbackBecauseTheClockCaughtUpIsSaid(t *testing.T) {
	r := newClockRig(t)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r.publish(t, t0.Add(10*24*time.Hour), 0)
	r.publish(t, t0, time.Hour)
	_, errs, p := r.publish(t, t0.Add(11*24*time.Hour), time.Hour)
	if p.Clock != nil && p.Clock.Mode != license.ClockOK || !strings.Contains(errs, "caught up") {
		t.Errorf("%+v %q", p, errs)
	}
}

func TestARequestIsDroppedAndSaidWhenTheGuardCannotWork(t *testing.T) {
	r := newClockRig(t)
	r.clock = filepath.Join(t.TempDir(), "missing")
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := license.WriteAckRequest(r.ack, "alice", t0); err != nil {
		t.Fatal(err)
	}
	code, errs, _ := r.publish(t, t0, 0)
	if code != 1 || !strings.Contains(errs, "dropped") {
		t.Errorf("%d %q", code, errs)
	}
	if _, err := os.Stat(filepath.Join(r.ack, license.AckRequestFile)); err == nil {
		t.Error("the request was kept: the path unit would start the publisher again and again")
	}
}

func TestACorrectionOfLessThanADayIsSaidAsSuch(t *testing.T) {
	r := newClockRig(t)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	// an unsynchronised clock 30 hours behind the mark is a rollback, 5 hours later (the mark has advanced) a synchronised look corrects it
	r.publish(t, t0.Add(25*time.Hour), 0)
	r.publish(t, t0, time.Minute)                 // 25 hours behind: a rollback
	r.publish(t, t0.Add(20*time.Hour), time.Hour) // still about 6 hours behind the mark, unsynchronised: it lasts
	r.synced = true
	_, errs, _ := r.publish(t, t0.Add(20*time.Hour), time.Minute)
	if strings.Contains(errs, "0 days") || !strings.Contains(errs, "moved back") {
		t.Errorf("%q", errs)
	}
}

func TestAPerpetualLicenseKeepsItsFeaturesWhateverTheClockDoesAndSaysSo(t *testing.T) {
	r := newClockRig(t)
	r.perpetual = true
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r.publish(t, t0.Add(60*24*time.Hour), 0)
	r.publish(t, t0, time.Minute)
	code, errs, p := r.publish(t, t0, 31*24*time.Hour) // the grace of a term license would be over
	if code != 0 || p.State != license.StateActive || p.MaxSessions != 300 || p.Clock == nil || p.Clock.Mode != license.ClockLocked || !p.Clock.NoLock {
		t.Fatalf("%d %+v", code, p)
	}
	if !strings.Contains(errs, "decides no licensed feature") || strings.Contains(errs, "free tier") {
		t.Errorf("%q", errs)
	}
	var b strings.Builder
	printState(&b, p, nil)
	if !strings.Contains(b.String(), "NOTICE:") || strings.Contains(b.String(), "free tier") {
		t.Errorf("%s", b.String())
	}
}

func TestShowAsRootSaysALockedClockLocksNothingForAPerpetualLicense(t *testing.T) {
	r := newClockRig(t)
	r.perpetual = true
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r.publish(t, t0.Add(60*24*time.Hour), 0)
	r.publish(t, t0, time.Minute)
	r.publish(t, t0, 31*24*time.Hour) // the state on disk is a lock now
	host := func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }
	code, out, errs := runCmd(host, r.lastPub, t0, "show", "-file", r.lastFile, "-clock-dir", r.clock)
	if code != 0 || !strings.Contains(out, "state: active") || strings.Contains(out, "clock_locked") || strings.Contains(out, "free tier") || !strings.Contains(out, "decides no licensed feature") || strings.Contains(out, "grace ends") {
		t.Errorf("%d %q %q", code, out, errs)
	}
	// the same host with a term license is locked
	r2 := newClockRig(t)
	r2.publish(t, t0.Add(60*24*time.Hour), 0)
	r2.publish(t, t0, time.Minute)
	r2.publish(t, t0, 31*24*time.Hour)
	code, out, _ = runCmd(host, r2.lastPub, t0, "show", "-file", r2.lastFile, "-clock-dir", r2.clock)
	if code != 0 || !strings.Contains(out, "state: clock_locked") {
		t.Errorf("%d %q", code, out)
	}
}

func (r *clockRig) chronyConf(t *testing.T) string {
	t.Helper()
	if r.chrony == "-" { // no configuration at all
		return filepath.Join(t.TempDir(), "none.conf")
	}
	body := r.chrony
	if body == "" { // the file that ships
		b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "sbc", "chrony.conf"))
		if err != nil {
			t.Fatal(err)
		}
		body = string(b)
	}
	p := filepath.Join(t.TempDir(), "chrony.conf")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
	return p
}

func TestPublishingChecksTheTimeSourcesOfASubscriptionHostAndOnlyTellsIt(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r := newClockRig(t)
	if code, errs, p := r.publish(t, t0, 0); code != 0 || p.TimeSources != nil || strings.Contains(errs, "time configuration") {
		t.Fatalf("the shipped configuration: %d %+v %q", code, p, errs)
	}
	r.chrony = "server ntp.example.net iburst\nserver time.google.com\npeer 192.0.2.7\n"
	code, errs, p := r.publish(t, t0, time.Minute)
	if code != 0 || p.State != license.StateActive || p.MaxSessions != 300 || p.TimeSources == nil || p.TimeSources.State != "unexpected" || strings.Join(p.TimeSources.Offending, ",") != "server,peer" {
		t.Fatalf("a source that is not allowed is told, and nothing is switched off: %d %+v", code, p)
	}
	if !strings.Contains(errs, "time configuration") || strings.Contains(errs, "ntp.example.net") {
		t.Errorf("the journal says it, without what the file author wrote: %q", errs)
	}
	r.chrony = "-"
	if _, _, p := r.publish(t, t0, time.Minute); p.TimeSources == nil || p.TimeSources.State != "not_checked" {
		t.Errorf("%+v", p)
	}
	// a perpetual license does not depend on the clock: nothing to say
	r2 := newClockRig(t)
	r2.perpetual = true
	r2.chrony = "server ntp.example.net\n"
	if _, errs, p := r2.publish(t, t0, 0); p.TimeSources != nil || strings.Contains(errs, "time configuration") {
		t.Errorf("%+v %q", p, errs)
	}
}

func TestShowSaysTheTimeSourcesAreWrong(t *testing.T) {
	var b strings.Builder
	printState(&b, license.Published{State: license.StateActive, Edition: "business", MaxSessions: 5, TimeSources: &license.PublishedTimeSources{State: "unexpected", Offending: []string{"server", "pool"}}}, nil)
	if !strings.Contains(b.String(), "time sources: unexpected (server, pool)") || !strings.Contains(b.String(), "NOTICE:") || !strings.Contains(b.String(), "time.google.com") {
		t.Errorf("%s", b.String())
	}
}

// A term license whose clock lock has taken its features away is still told about its time sources: it is the license as it was made that decides.
func TestALockedTermLicenseIsStillToldItsTimeSourcesAreWrong(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r := newClockRig(t)
	r.chrony = "server ntp.example.net\n"
	r.publish(t, t0.Add(60*24*time.Hour), 0)
	r.publish(t, t0, time.Minute)
	_, errs, p := r.publish(t, t0, 31*24*time.Hour)
	if p.State != license.StateClockLocked || p.TimeSources == nil || !strings.Contains(errs, "time configuration") {
		t.Errorf("%+v %q", p, errs)
	}
}

func TestShowDoesNotPrintEmptyBrackets(t *testing.T) {
	var b strings.Builder
	printState(&b, license.Published{State: license.StateActive, Edition: "business", MaxSessions: 5, TimeSources: &license.PublishedTimeSources{State: "missing"}}, nil)
	if !strings.Contains(b.String(), "time sources: missing\n") || strings.Contains(b.String(), "()") {
		t.Errorf("%q", b.String())
	}
}

// A build whose vendor key is damaged says so and stops; it does not panic.
func TestADamagedVendorKeyStopsTheCommand(t *testing.T) {
	var out, errb bytes.Buffer
	host := func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }
	bad := func() (ed25519.PublicKey, error) {
		return nil, errors.New("license: vendor.pub is not an Ed25519 public key in hexadecimal")
	}
	code := run([]string{"show"}, &out, &errb, host, bad, time.Now, 0)
	if code != 1 || !strings.Contains(errb.String(), "vendor.pub") {
		t.Errorf("exit %d, stderr %q", code, errb.String())
	}
}

// The running signalling service is told the number of calls at every publishing: a license installed, or one that ran out, holds without a
// change of the configuration.
func TestPublishingTellsTheSignallingServiceTheNumberOfCalls(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	host := func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	file := filepath.Join(t.TempDir(), "license.lic")
	var told []int
	var tellErr error
	old := tellSignalling
	t.Cleanup(func() { tellSignalling = old })
	var overs []bool
	tellSignalling = func(n int, over bool, _ time.Duration) error {
		told, overs = append(told, n), append(overs, over)
		return tellErr
	}
	publish := func(key ed25519.PublicKey) (int, string) {
		code, _, errs := runCmd(host, key, now, "publish", "-file", file, "-out", filepath.Join(t.TempDir(), "status.json"), "-clock-dir", t.TempDir(), "-ack-dir", t.TempDir())
		return code, errs
	}
	publish(pub) // no license
	blob, _ := license.Sign(priv, license.Entitlements{Version: 1, ID: "l", Edition: license.EditionEnterprise, HostID: "0123456789abcdef0123456789abcdef", MaxSessions: 6000,
		Features: []license.Feature{license.FeatureCore}, IssuedAt: now.Add(-time.Hour), Expires: now.Add(time.Hour)})
	if err := os.WriteFile(file, []byte(blob), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	publish(pub)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	publish(other) // a refused license is the free tier
	if !slices.Equal(overs, []bool{false, true, false}) {
		t.Errorf("911 over the number: %v", overs)
	}
	if want := []int{license.FreeSessions, 6000, license.FreeSessions}; !slices.Equal(told, want) {
		t.Errorf("told %v, want %v", told, want)
	}
	// a signalling service that is down is no failure of the publishing: it starts with the configuration's number and is told next time
	tellErr = errors.New("no socket")
	if code, errs := publish(pub); code != 0 || !strings.Contains(errs, "no socket") {
		t.Errorf("%d %q", code, errs)
	}
}

// The publisher reaches the signalling service's control socket (group kamailio: root with no capability is bound by its mode), and pushes
// the published number again when that service starts, which starts with the number of its configuration.
func TestThePublisherCanTellTheSignallingServiceAndDoesWhenItStarts(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile("../../packaging/sbc/" + name) //nolint:gosec // a file of this repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if unit := read("osbc-license-publish.service"); !strings.Contains(unit, "\nSupplementaryGroups=osbc kamailio\n") {
		t.Error("the publisher is not in the group of the control socket")
	}
	// as the signalling service's own user (the socket is its own), and for the service whose socket it is: not for further instances
	if strings.Contains(read("osbc-hardening-instance.conf"), "osbc-license") {
		t.Error("a further instance pushes to the first one's socket")
	}
	for _, name := range []string{"osbc-hardening.conf"} {
		if !strings.Contains(read(name), "\nExecStartPost=-/usr/sbin/osbc-license push\n") {
			t.Errorf("%s does not publish at the start of the signalling service", name)
		}
	}
}

// The control socket is reached by its path: the address is written as kamcmd takes it, with "unix:" before it.
func TestTheNumberOfCallsReachesTheControlSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", filepath.Join(dir, "ctl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	asked := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		b := make([]byte, 512)
		n, _ := c.Read(b)
		asked <- string(b[:n])
		_ = c.Close()
	}()
	old := controlSocket
	t.Cleanup(func() { controlSocket = old })
	controlSocket = "unix:" + filepath.Join(dir, "ctl")
	_ = tellSignalling(6000, true, time.Second) // the listener gives no answer: that the request arrives is the point
	select {
	case got := <-asked:
		for _, want := range []string{"htable.seti", "lic", "over"} {
			if !strings.Contains(got, want) {
				t.Errorf("%q not asked: %q", want, got)
			}
		}
	case <-time.After(3 * time.Second):
		t.Error("nothing reached the socket")
	}
}

// push is what the start of the signalling service runs: it says the published number, trying again until the control socket is there.
func TestPushSaysThePublishedNumberOnceTheSignallingServiceAnswers(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	host := func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	out := filepath.Join(t.TempDir(), "status.json")
	var told []int
	fails := 2
	oldTell, oldPause, oldWait := tellSignalling, pushPause, pushWait
	t.Cleanup(func() { tellSignalling, pushPause, pushWait = oldTell, oldPause, oldWait })
	pushPause, pushWait = time.Millisecond, 5*time.Second
	var overs []bool
	tellSignalling = func(n int, over bool, _ time.Duration) error {
		if fails > 0 {
			fails--
			return errors.New("no socket yet")
		}
		told, overs = append(told, n), append(overs, over)
		return nil
	}
	// with nothing published there is nothing to say: it does not hold up the start of the service
	pushPause = time.Hour
	if code, _, errs := runCmd(host, pub, now, "push", "-out", out); code != 1 || errs == "" || len(told) != 0 || fails != 2 {
		t.Errorf("nothing published: %d %q %v", code, errs, told)
	}
	pushPause = time.Millisecond
	for _, e := range []license.Entitlements{{Edition: "enterprise", MaxSessions: 80}, {Edition: "enterprise", Unlimited: true, MaxSessions: license.UnlimitedSessions}, {Edition: license.EditionEvaluation, MaxSessions: 80}} {
		if err := license.Publish(out, license.Status{State: license.StateActive, Entitlements: e, Expires: now.Add(time.Hour)}, now); err != nil {
			t.Fatal(err)
		}
		fails = 2
		if code, _, errs := runCmd(host, pub, now, "push", "-out", out); code != 0 {
			t.Errorf("%d %q", code, errs)
		}
	}
	if want, over := []int{80, 0, license.FreeSessions}, []bool{true, true, false}; !slices.Equal(told, want) || !slices.Equal(overs, over) {
		t.Errorf("told %v %v, want %v %v", told, overs, want, over)
	}
}

// The state is written before the signalling service is told: a push made at its start meanwhile then reads the new state, or is followed by
// this one.
func TestTheStateIsPublishedBeforeTheSignallingServiceIsTold(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	host := func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }
	dir := t.TempDir()
	out := filepath.Join(dir, "status.json")
	old := tellSignalling
	t.Cleanup(func() { tellSignalling = old })
	seen := false
	tellSignalling = func(int, bool, time.Duration) error { _, err := os.Stat(out); seen = err == nil; return nil }
	runCmd(host, pub, time.Now(), "publish", "-file", filepath.Join(dir, "none.lic"), "-out", out, "-clock-dir", t.TempDir(), "-ack-dir", t.TempDir())
	if !seen {
		t.Error("told before the state was written")
	}
}

// The start of the signalling service waits for push: a service that takes the connection and does not answer yet (its socket is there before
// it serves it) may not hold it long, or the service manager stops a service that is carrying calls.
func TestPushGivesUpInTimeOnASocketThatDoesNotAnswer(t *testing.T) {
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", filepath.Join(dir, "ctl")) // never accepts
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	if pushWait > 15*time.Second {
		t.Errorf("push may take %s: it must stay well inside the 90 s of a start", pushWait)
	}
	oldSocket, oldPause, oldWait := controlSocket, pushPause, pushWait
	t.Cleanup(func() { controlSocket, pushPause, pushWait = oldSocket, oldPause, oldWait })
	controlSocket, pushPause, pushWait = "unix:"+filepath.Join(dir, "ctl"), 10*time.Millisecond, 1500*time.Millisecond
	now := time.Now()
	out := filepath.Join(dir, "status.json")
	if err := license.Publish(out, license.Status{State: license.StateActive, Entitlements: license.Entitlements{Edition: license.EditionEnterprise, MaxSessions: 80}, Expires: now.Add(time.Hour)}, now); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	code, _, errs := runCmd(func() (string, error) { return "", nil }, pub, now, "push", "-out", out)
	if took := time.Since(now); code != 1 || errs == "" || took > 4*time.Second {
		t.Errorf("%d after %s: %q", code, took, errs)
	}
}
