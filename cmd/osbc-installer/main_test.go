// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

func put(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // the key folder must be readable
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil { //nolint:gosec // a test medium
		t.Fatal(err)
	}
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func testMedium(t *testing.T) (dir, keys string) {
	t.Helper()
	old := upgrade.KeyOwner
	upgrade.KeyOwner = uint32(os.Getuid()) //nolint:gosec // a user id
	t.Cleanup(func() { upgrade.KeyOwner = old })
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir, keys = t.TempDir(), filepath.Join(t.TempDir(), "keys")
	put(t, filepath.Join(keys, "release.pub"), hex.EncodeToString(pub)+"\n")
	put(t, filepath.Join(dir, "repo/osbc.rpm"), "a package")
	put(t, filepath.Join(dir, "images/root.sqfs"), "the system")
	put(t, filepath.Join(dir, "images/installer.sqfs"), "the installer")
	put(t, filepath.Join(dir, "images/SHA256SUMS"), sum("the system")+"  root.sqfs\n"+sum("the installer")+"  installer.sqfs\n")
	b, err := json.Marshal(upgrade.Manifest{Format: 1, Product: "osbc", Version: "1.1.0", MinFrom: "1.0.0", Arch: "x86_64", Released: "2026-12-23",
		Files: []upgrade.File{{Path: "repo/osbc.rpm", SHA256: sum("a package"), Size: 9}}})
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "manifest.json"), string(b))
	put(t, filepath.Join(dir, "manifest.json.sig"), string(ed25519.Sign(priv, upgrade.SignedBytes(b))))
	return dir, keys
}

func TestTheMarkOfATestMediumIsRead(t *testing.T) {
	d, _ := testMedium(t)
	if testMark(d) {
		t.Error("a release is called a test")
	}
	b, err := os.ReadFile(filepath.Join(d, "manifest.json")) //nolint:gosec // a test file
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(d, "manifest.json"), strings.Replace(string(b), "{", `{"test":true,`, 1))
	if !testMark(d) {
		t.Error("a test medium is not named")
	}
}

func TestADamagedOrUnsignedMediumIsRefused(t *testing.T) {
	d, k := testMedium(t)
	if err := checkMedium(d, k); err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(d, k string){
		"an image":  func(d, _ string) { put(t, filepath.Join(d, "images/root.sqfs"), "the systen") },
		"a package": func(d, _ string) { put(t, filepath.Join(d, "repo/osbc.rpm"), "b package") },
		"one sum":   func(d, _ string) { put(t, filepath.Join(d, "images/SHA256SUMS"), sum("the system")+"  root.sqfs\n") },
		"no sums":   func(d, _ string) { put(t, filepath.Join(d, "images/SHA256SUMS"), "") },
		"a sum's path": func(d, _ string) {
			put(t, filepath.Join(d, "images/SHA256SUMS"), sum("a package")+"  ../repo/osbc.rpm\n")
		},
		"the manifest": func(d, _ string) { put(t, filepath.Join(d, "manifest.json"), "{}") },
		"no key":       func(_, k string) { _ = os.Remove(filepath.Join(k, "release.pub")) },
	} {
		d, k := testMedium(t)
		spoil(d, k)
		if err := checkMedium(d, k); err == nil {
			t.Errorf("%s: the medium was taken", name)
		}
	}
}

func TestTheKeptReleaseIsOneTheUpgradeTakes(t *testing.T) {
	d, k := testMedium(t)
	root := t.TempDir()
	for _, p := range []string{"var/lib/osbc-upgrade", "etc/osbc/upgrade-keys"} {
		if err := os.MkdirAll(filepath.Join(root, p), 0o755); err != nil { //nolint:gosec // the key folder must be readable
			t.Fatal(err)
		}
	}
	if err := keepRelease(d, k, root); err != nil {
		t.Fatal(err)
	}
	keys, problems := upgrade.LoadKeys(filepath.Join(root, "etc/osbc/upgrade-keys"))
	if len(keys) != 1 || len(problems) != 0 {
		t.Fatal(keys, problems)
	}
	prev := filepath.Join(root, "var/lib/osbc-upgrade/previous")
	m, err := upgrade.Open(prev, keys)
	if err != nil || m.Version != "1.1.0" {
		t.Fatal(m, err)
	}
	if err := upgrade.CheckTree(prev, m); err != nil {
		t.Error(err)
	}
}

func TestACommandSaysWhyItFailed(t *testing.T) {
	err := command(context.Background(), "", nil, "sh", "-c", "echo the disk is gone >&2; exit 3")
	if err == nil || !strings.Contains(err.Error(), "the disk is gone") {
		t.Error(err)
	}
	var out strings.Builder
	if err := command(context.Background(), "a line", &out, "cat"); err != nil || out.String() != "a line" {
		t.Error(err, out.String())
	}
}

func TestTheIDOfTheFileSystem(t *testing.T) {
	a, err := newUUID()
	b, _ := newUUID()
	if err != nil || a == b || !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(a) {
		t.Error(a, b, err)
	}
}

func TestItDoesNotRunOutsideTheISO(t *testing.T) {
	old := os.Args
	t.Cleanup(func() { os.Args = old })
	os.Args = []string{"osbc-installer"}
	if err := start(); err == nil {
		t.Error("it started")
	}
}

// The disk of the qcow2 has no installer: its build keeps the release with the same code (packaging/appliance/build.sh).
func emptySystem(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, p := range []string{"var/lib/osbc-upgrade", "etc/osbc/upgrade-keys"} {
		if err := os.MkdirAll(filepath.Join(root, p), 0o755); err != nil { //nolint:gosec // the key folder must be readable
			t.Fatal(err)
		}
	}
	return root
}

func TestTheBuildOfTheDiskKeepsTheReleaseOfItsMedium(t *testing.T) {
	d, k := testMedium(t)
	for _, kind := range []string{"release", "test"} {
		root := emptySystem(t)
		if err := keepForDisk(kind, d, k, root); err != nil {
			t.Fatal(kind, err)
		}
		keys, _ := upgrade.LoadKeys(filepath.Join(root, "etc/osbc/upgrade-keys"))
		if _, err := upgrade.Open(filepath.Join(root, "var/lib/osbc-upgrade/previous"), keys); err != nil {
			t.Error(kind, err)
		}
	}
}

func TestADiskOfAReleaseDoesNotKeepATestMedium(t *testing.T) {
	d, k := testMedium(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(k, "release.pub"), hex.EncodeToString(pub)+"\n")
	b, err := os.ReadFile(filepath.Join(d, "manifest.json")) //nolint:gosec // a test file
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), "{", `{"test":true,`, 1))
	put(t, filepath.Join(d, "manifest.json"), string(b))
	put(t, filepath.Join(d, "manifest.json.sig"), string(ed25519.Sign(priv, upgrade.SignedBytes(b))))
	root := emptySystem(t)
	if err := keepForDisk("release", d, k, root); err == nil {
		t.Fatal("a test medium was kept in a disk of a release")
	}
	if _, err := os.Lstat(filepath.Join(root, "var/lib/osbc-upgrade/previous")); err == nil {
		t.Error("it is left behind")
	}
	if err := keepForDisk("test", d, k, emptySystem(t)); err != nil {
		t.Error(err)
	}
}

func TestADiskKeepsNothingThatIsNotSigned(t *testing.T) {
	for name, spoil := range map[string]func(d, k string){
		"a package":  func(d, _ string) { put(t, filepath.Join(d, "repo/osbc.rpm"), "b package") },
		"no key":     func(_, k string) { _ = os.Remove(filepath.Join(k, "release.pub")) },
		"no medium":  func(d, _ string) { _ = os.Remove(filepath.Join(d, "manifest.json")) },
		"other kind": func(_, _ string) {},
	} {
		d, k := testMedium(t)
		spoil(d, k)
		kind := "release"
		if name == "other kind" {
			kind = "both"
		}
		if err := keepForDisk(kind, d, k, emptySystem(t)); err == nil {
			t.Errorf("%s: it was kept", name)
		}
	}
}
