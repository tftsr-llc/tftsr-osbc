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
