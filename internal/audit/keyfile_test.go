// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAGeneratedKeyLoadsBack(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.key")
	if err := GenerateKey(p); err != nil {
		t.Fatal(err)
	}
	k, err := LoadKey(p)
	if err != nil || len(k) != 32 {
		t.Fatalf("%d bytes, %v", len(k), err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	k2 := mustGenerateAndLoad(t)
	if string(k) == string(k2) {
		t.Error("two generated keys are equal")
	}
}

func mustGenerateAndLoad(t *testing.T) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "audit.key")
	if err := GenerateKey(p); err != nil {
		t.Fatal(err)
	}
	k, err := LoadKey(p)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestGeneratingNeverOverwritesAKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.key")
	if err := GenerateKey(p); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(p) //nolint:gosec // test path
	if err := GenerateKey(p); err == nil {
		t.Error("an existing key was replaced")
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) { //nolint:gosec // test path
		t.Error("the key changed")
	}
}

func TestAKeyFileOthersCanReadOrThatIsALinkOrIsShortIsRefused(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.key")
	if err := GenerateKey(good); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(dir, "open.key")
	b, _ := os.ReadFile(good)                            //nolint:gosec // test path
	if err := os.WriteFile(open, b, 0o644); err != nil { //nolint:gosec // the test makes a key others can read
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	short := filepath.Join(dir, "short.key")
	if err := os.WriteFile(short, []byte("abcd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	notHex := filepath.Join(dir, "nothex.key")
	if err := os.WriteFile(notHex, []byte(strings.Repeat("zz", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{"readable by others": open, "a symlink": link, "too short": short, "not hex": notHex, "missing": filepath.Join(dir, "none")} {
		if _, err := LoadKey(p); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
