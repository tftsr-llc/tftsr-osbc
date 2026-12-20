// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// medium makes a signed medium and a key folder that trusts it.
func medium(t *testing.T, version, minFrom string) (iso, keys string) {
	t.Helper()
	old := upgrade.KeyOwner
	t.Cleanup(func() { upgrade.KeyOwner = old })
	upgrade.KeyOwner = uid()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	iso, keys = t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(iso, "repo"), 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	body := []byte("package")
	if err := os.WriteFile(filepath.Join(iso, "repo/osbc.rpm"), body, 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	h := sha256.Sum256(body)
	m := upgrade.Manifest{Format: 1, Product: "osbc", Version: version, MinFrom: minFrom, Arch: "x86_64", Released: "2026-12-20",
		Files: []upgrade.File{{Path: "repo/osbc.rpm", SHA256: hex.EncodeToString(h[:]), Size: int64(len(body))}}}
	b, _ := json.Marshal(m)
	_ = os.WriteFile(filepath.Join(iso, "manifest.json"), b, 0o644)                         //nolint:gosec // a test tree
	_ = os.WriteFile(filepath.Join(iso, "manifest.json.sig"), upgrade.Sign(priv, b), 0o644) //nolint:gosec // a test tree
	p := filepath.Join(keys, "release.pub")
	_ = os.WriteFile(p, []byte(hex.EncodeToString(pub)+"\n"), 0o644) //nolint:gosec // a test key
	_ = os.Chmod(p, 0o644)                                           //nolint:gosec // a test key
	return iso, keys
}

func runVerify(args []string, current string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, host{version: current, arch: "x86_64"})
	return code, out.String(), errb.String()
}

func TestVerifySaysWhatTheMediumWouldUpgradeTo(t *testing.T) {
	iso, keys := medium(t, "2.1.0", "2.0.0")
	code, out, errs := runVerify([]string{"verify", "-iso", iso, "-keys", keys}, "2.0.1")
	if code != 0 || !strings.Contains(out, "2.0.1 to 2.1.0") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
}

func TestVerifyRefusesWhatMayNotBeUsed(t *testing.T) {
	old := upgrade.KeyOwner
	t.Cleanup(func() { upgrade.KeyOwner = old })
	upgrade.KeyOwner = uid()
	iso, keys := medium(t, "2.1.0", "2.0.0")
	for name, c := range map[string]struct {
		args    []string
		current string
	}{
		"a downgrade":     {[]string{"verify", "-iso", iso, "-keys", keys}, "2.2.0"},
		"too old a host":  {[]string{"verify", "-iso", iso, "-keys", keys}, "1.0.0"},
		"a dev build":     {[]string{"verify", "-iso", iso, "-keys", keys}, "dev"},
		"no keys":         {[]string{"verify", "-iso", iso, "-keys", t.TempDir()}, "2.0.0"},
		"no medium":       {[]string{"verify", "-iso", t.TempDir(), "-keys", keys}, "2.0.0"},
		"no iso flag":     {[]string{"verify", "-keys", keys}, "2.0.0"},
		"an unknown verb": {[]string{"install"}, "2.0.0"},
	} {
		if code, out, _ := runVerify(c.args, c.current); code == 0 {
			t.Errorf("%s: taken (%q)", name, out)
		}
	}
}

// uid is the user running the tests, as the trusted owner of the key files they make.
func uid() uint32 { return uint32(os.Getuid()) } //nolint:gosec // a user id fits
