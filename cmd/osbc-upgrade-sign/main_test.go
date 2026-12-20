// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

func do(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String() + errb.String()
}

// The release pipeline's whole path: a key, a manifest of a repository folder, a signature, and a host that trusts the key opens the medium.
func TestTheReleaseToolMakesAMediumTheHostAccepts(t *testing.T) {
	old := upgrade.KeyOwner
	t.Cleanup(func() { upgrade.KeyOwner = old })
	upgrade.KeyOwner = uid()
	d := t.TempDir()
	if err := os.MkdirAll(filepath.Join(d, "iso/repo"), 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "iso/repo/a.rpm"), []byte("aaa"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	priv, pubDir := filepath.Join(d, "release.key"), filepath.Join(d, "keys")
	if err := os.MkdirAll(pubDir, 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if code, out := do(t, "genkey", "-key", priv, "-pub", filepath.Join(pubDir, "release.pub")); code != 0 {
		t.Fatal(out)
	}
	if fi, err := os.Stat(priv); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the private key is not private: %v %v", fi, err)
	}
	if code, out := do(t, "genkey", "-key", priv, "-pub", filepath.Join(pubDir, "x.pub")); code == 0 {
		t.Errorf("a key was overwritten: %s", out)
	}
	if code, out := do(t, "manifest", "-iso", filepath.Join(d, "iso"), "-version", "2.1.0", "-min-from", "2.0.0", "-arch", "x86_64", "-released", "2026-12-20"); code != 0 {
		t.Fatal(out)
	}
	if code, out := do(t, "sign", "-iso", filepath.Join(d, "iso"), "-key", priv); code != 0 {
		t.Fatal(out)
	}
	keys, problems := upgrade.LoadKeys(pubDir)
	if len(keys) != 1 || len(problems) != 0 {
		t.Fatalf("%v %v", keys, problems)
	}
	m, err := upgrade.Open(filepath.Join(d, "iso"), []ed25519.PublicKey{keys[0]})
	if err != nil || m.Version != "2.1.0" || len(m.Files) != 1 {
		t.Fatalf("%+v %v", m, err)
	}
	// a manifest of a bad version is not made
	if code, _ := do(t, "manifest", "-iso", filepath.Join(d, "iso"), "-version", "2.1", "-min-from", "2.0.0", "-arch", "x86_64", "-released", "2026-12-20"); code == 0 {
		t.Error("a bad version was written")
	}
}

// The tool does not publish what a host would refuse, and does not use a key that others can read.
func TestSignRefusesAKeyOthersCanReadAndATreeThatChanged(t *testing.T) {
	d := t.TempDir()
	iso := filepath.Join(d, "iso")
	if err := os.MkdirAll(filepath.Join(iso, "repo"), 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(iso, "repo/a.rpm"), []byte("aaa"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	priv := filepath.Join(d, "r.key")
	if code, out := do(t, "genkey", "-key", priv, "-pub", filepath.Join(d, "r.pub")); code != 0 {
		t.Fatal(out)
	}
	if code, out := do(t, "manifest", "-iso", iso, "-version", "2.1.0", "-min-from", "2.0.0", "-arch", "x86_64", "-released", "2026-12-20"); code != 0 {
		t.Fatal(out)
	}
	if err := os.Chmod(priv, 0o644); err != nil { //nolint:gosec // the test makes it readable
		t.Fatal(err)
	}
	if code, _ := do(t, "sign", "-iso", iso, "-key", priv); code == 0 {
		t.Error("a key that others can read was used")
	}
	if _, err := os.Stat(filepath.Join(iso, "manifest.json.sig")); err == nil {
		t.Error("a signature was left")
	}
	if err := os.Chmod(priv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(iso, "repo/a.rpm"), []byte("changed after the manifest"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if code, _ := do(t, "sign", "-iso", iso, "-key", priv); code == 0 {
		t.Error("a tree that does not match its manifest was signed")
	}
	if _, err := os.Stat(filepath.Join(iso, "manifest.json.sig")); err == nil {
		t.Error("a signature of a bad tree was left")
	}
}

// uid is the user running the tests, as the trusted owner of the key files they make.
func uid() uint32 { return uint32(os.Getuid()) } //nolint:gosec // a user id fits
