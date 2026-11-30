// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

func seedFile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "seed")
	if err := os.WriteFile(p, []byte(strings.Repeat("ab", 32)+"\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func runCmd(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) })
	return code, out.String(), errb.String()
}

func TestASignedLicenseVerifiesWithThePublicKeyOfTheSeed(t *testing.T) {
	seed := seedFile(t, 0o600)
	code, pubHex, errs := runCmd("pubkey", "-seed", seed)
	if code != 0 {
		t.Fatalf("%s", errs)
	}
	pub, _ := hex.DecodeString(strings.TrimSpace(pubHex))
	code, blob, errs := runCmd("sign", "-seed", seed, "-id", "lic-9", "-host", "ABCDEF0123456789ABCDEF0123456789", "-sessions", "200", "-features", "core,ha,nena", "-days", "365")
	if code != 0 {
		t.Fatalf("%s", errs)
	}
	e, err := license.Verify(ed25519.PublicKey(pub), strings.TrimSpace(blob), "abcdef0123456789abcdef0123456789", time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC))
	if err != nil || e.MaxSessions != 200 || !e.Has(license.FeatureHA) || e.ID != "lic-9" {
		t.Errorf("%+v %v", e, err)
	}
}

func TestTheSeedMustBePrivateAndWellFormedAndTheArgumentsComplete(t *testing.T) {
	if code, _, _ := runCmd("pubkey", "-seed", seedFile(t, 0o644)); code != 1 {
		t.Errorf("a seed others can read: %d", code)
	}
	bad := filepath.Join(t.TempDir(), "bad")
	if err := os.WriteFile(bad, []byte("not hex"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCmd("pubkey", "-seed", bad); code != 1 {
		t.Errorf("a seed that is not a seed: %d", code)
	}
	seed := seedFile(t, 0o600)
	for name, args := range map[string][]string{
		"no command": {},
		"no seed":    {"pubkey"},
		"no host":    {"sign", "-seed", seed, "-id", "x", "-days", "1"},
		"no term":    {"sign", "-seed", seed, "-id", "x", "-host", "h"},
		"both terms": {"sign", "-seed", seed, "-id", "x", "-host", "h", "-days", "1", "-perpetual"},
	} {
		if code, _, _ := runCmd(args...); code != 2 {
			t.Errorf("%s: %d", name, code)
		}
	}
	// the library refuses what it will not issue (a trial longer than 30 days)
	if code, _, _ := runCmd("sign", "-seed", seed, "-id", "x", "-edition", "evaluation", "-host", "h", "-sessions", "5", "-days", "90"); code != 1 {
		t.Errorf("a 90 day trial: %d", code)
	}
}

func TestSign2IssuesAV2LicenseOfEveryShape(t *testing.T) {
	seed := seedFile(t, 0o600)
	_, pubHex, _ := runCmd("pubkey", "-seed", seed)
	pub, _ := hex.DecodeString(strings.TrimSpace(pubHex))
	at := time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)
	host := "ABCDEF0123456789ABCDEF0123456789"
	norm := "abcdef0123456789abcdef0123456789"
	other := "00112233445566778899aabbccddeeff"

	// a PSAP: unlimited, perpetual, major 1, updates for 365 days
	code, blob, errs := runCmd("sign2", "-seed", seed, "-id", "psap-1", "-edition", "psap", "-host", host, "-unlimited", "-features", "core,nena,ha", "-perpetual", "-major", "1", "-updates-days", "365")
	if code != 0 {
		t.Fatalf("%s", errs)
	}
	st, err := license.EvaluateBuild(ed25519.PublicKey(pub), strings.TrimSpace(blob), norm, at, license.Build{})
	if err != nil || st.State != license.StateActive || !st.Entitlements.Unlimited || !st.UpdatesUntil.Equal(time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("%+v %v", st, err)
	}
	// a business subscription of an HA pair with SIPREC streams
	code, blob, errs = runCmd("sign2", "-seed", seed, "-id", "biz-1", "-edition", "business", "-hosts", host+","+other, "-sessions", "300", "-siprec-streams", "40",
		"-features", "core,ha,siprec", "-days", "365")
	if code != 0 {
		t.Fatalf("%s", errs)
	}
	for _, h := range []string{norm, other} {
		st, err = license.EvaluateBuild(ed25519.PublicKey(pub), strings.TrimSpace(blob), h, at, license.Build{})
		if err != nil || st.Entitlements.MaxSessions != 300 || st.Entitlements.SIPRECStreams.N != 40 {
			t.Errorf("%s: %+v %v", h, st, err)
		}
	}
	// a lab license (all features, two sessions, one host)
	code, blob, errs = runCmd("sign2", "-seed", seed, "-id", "lab-1", "-edition", "lab", "-host", host, "-sessions", "2", "-days", "200",
		"-features", "core,tls,nena,ha,transcoding,siprec,lost,clustering,webrtc")
	if code != 0 {
		t.Fatalf("%s", errs)
	}
	if st, err = license.EvaluateBuild(ed25519.PublicKey(pub), strings.TrimSpace(blob), norm, at, license.Build{}); err != nil || st.Entitlements.MaxSessions != 2 {
		t.Errorf("%+v %v", st, err)
	}
}

func TestSign2RefusesWhatTheIssuanceRulesRefuseAndBadUsage(t *testing.T) {
	seed := seedFile(t, 0o600)
	host := "abcdef0123456789abcdef0123456789"
	base := []string{"sign2", "-seed", seed, "-id", "x", "-host", host}
	for name, args := range map[string][]string{
		"unlimited business":        append(append([]string{}, base...), "-edition", "business", "-unlimited", "-days", "30"),
		"perpetual without a major": append(append([]string{}, base...), "-edition", "psap", "-sessions", "50", "-perpetual", "-updates-days", "365"),
		"perpetual without updates": append(append([]string{}, base...), "-edition", "psap", "-sessions", "50", "-perpetual", "-major", "1"),
		"unknown edition":           append(append([]string{}, base...), "-edition", "premium", "-sessions", "50", "-days", "30"),
		"a lab with five sessions":  append(append([]string{}, base...), "-edition", "lab", "-sessions", "5", "-days", "30"),
		"a pair with one host":      {"sign2", "-seed", seed, "-id", "x", "-hosts", host, "-edition", "business", "-sessions", "50", "-days", "30"},
	} {
		if code, out, _ := runCmd(args...); code != 1 || out != "" {
			t.Errorf("%s: %d %q", name, code, out)
		}
	}
	for name, args := range map[string][]string{
		"no period":                   append(append([]string{}, base...), "-edition", "business", "-sessions", "50"),
		"both a period and perpetual": append(append([]string{}, base...), "-edition", "business", "-sessions", "50", "-days", "30", "-perpetual", "-major", "1", "-updates-days", "30"),
		"no host":                     {"sign2", "-seed", seed, "-id", "x", "-edition", "business", "-sessions", "50", "-days", "30"},
		"host and hosts":              append(append([]string{}, base...), "-hosts", "a,b", "-edition", "business", "-sessions", "50", "-days", "30"),
		"sessions and unlimited":      append(append([]string{}, base...), "-edition", "psap", "-sessions", "50", "-unlimited", "-days", "30"),
		"no sessions":                 append(append([]string{}, base...), "-edition", "business", "-days", "30"),
		"stray argument":              append(append([]string{}, base...), "-edition", "business", "-sessions", "50", "-days", "30", "extra"),
	} {
		if code, out, _ := runCmd(args...); code != 2 || out != "" {
			t.Errorf("%s: %d %q", name, code, out)
		}
	}
}

func TestSign2RefusesAPeriodThatWouldOverflowOrBeAbsurd(t *testing.T) {
	seed := seedFile(t, 0o600)
	host := "abcdef0123456789abcdef0123456789"
	for name, args := range map[string][]string{
		"days over ten years":    {"sign2", "-seed", seed, "-id", "x", "-host", host, "-edition", "business", "-sessions", "50", "-days", "3661"},
		"days that wrap":         {"sign2", "-seed", seed, "-id", "x", "-host", host, "-edition", "business", "-sessions", "50", "-days", "213504"},
		"updates over ten years": {"sign2", "-seed", seed, "-id", "x", "-host", host, "-edition", "business", "-sessions", "50", "-perpetual", "-major", "1", "-updates-days", "3661"},
		"updates that wrap":      {"sign2", "-seed", seed, "-id", "x", "-host", host, "-edition", "business", "-sessions", "50", "-perpetual", "-major", "1", "-updates-days", "213504"},
		"a negative number":      {"sign2", "-seed", seed, "-id", "x", "-host", host, "-edition", "business", "-sessions", "50", "-days", "-5"},
	} {
		if code, out, _ := runCmd(args...); code != 2 || out != "" {
			t.Errorf("%s: %d %q", name, code, out)
		}
	}
	if code, _, errs := runCmd("sign2", "-seed", seed, "-id", "x", "-host", host, "-edition", "business", "-sessions", "50", "-days", "3660"); code != 0 {
		t.Errorf("ten years is allowed: %d %s", code, errs)
	}
}
