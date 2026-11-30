// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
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
	code := run(args, &out, &errb, host, func() ed25519.PublicKey { return pub }, func() time.Time { return now }, euid)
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
	if code, _, errs := runCmd(host, pub, now, "publish", "-file", file, "-out", out); code != 0 {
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
	if code, _, errs := runCmd(host, pub, now, "publish", "-file", file, "-out", out); code != 0 {
		t.Fatalf("%s", errs)
	}
	if p, err := license.ReadPublished(out, now); err != nil || p.State != license.StateActive || p.MaxSessions != 300 {
		t.Errorf("%+v %v", p, err)
	}
	// a refused license is published as free (the services must not show a license that does not count), and publishing says so
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	code, _, errs := runCmd(host, other, now, "publish", "-file", file, "-out", out)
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
