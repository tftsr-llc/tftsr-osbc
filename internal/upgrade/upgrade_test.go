// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rig is an unpacked ISO: a repository of two packages, a manifest and its signature, and the key that signed it.
type rig struct {
	root string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	m    Manifest
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func newRig(t *testing.T) *rig {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{root: t.TempDir(), pub: pub, priv: priv}
	files := map[string]string{"repo/osbc-2.1.0.x86_64.rpm": "package one", "repo/kamailio-6.1.5.x86_64.rpm": "package two"}
	var list []File
	for p, body := range files {
		full := filepath.Join(r.root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil { //nolint:gosec // a test tree
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil { //nolint:gosec // a test tree
			t.Fatal(err)
		}
		list = append(list, File{Path: p, SHA256: sum([]byte(body)), Size: int64(len(body))})
	}
	r.m = Manifest{Format: 1, Product: "osbc", Version: "2.1.0", MinFrom: "2.0.0", Arch: "x86_64", Released: "2026-12-20", Files: list}
	r.write(t)
	return r
}

// write puts the manifest and a signature of it on the tree.
func (r *rig) write(t *testing.T) {
	t.Helper()
	b, err := json.Marshal(r.m)
	if err != nil {
		t.Fatal(err)
	}
	r.put(t, b)
}

func (r *rig) put(t *testing.T, manifest []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.root, "manifest.json"), manifest, 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.root, "manifest.json.sig"), Sign(r.priv, manifest), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
}

func TestAGoodISOIsOpened(t *testing.T) {
	r := newRig(t)
	m, err := Open(r.root, []ed25519.PublicKey{r.pub})
	if err != nil || m.Version != "2.1.0" || len(m.Files) != 2 {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestAnISOSignedByAnotherKeyIsRefused(t *testing.T) {
	r := newRig(t)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Open(r.root, []ed25519.PublicKey{other}); err == nil {
		t.Error("taken")
	}
	if _, err := Open(r.root, nil); err == nil {
		t.Error("taken with no key at all")
	}
	// a second key (a rotation) that is the right one
	if _, err := Open(r.root, []ed25519.PublicKey{other, r.pub}); err != nil {
		t.Errorf("a rotated key: %v", err)
	}
}

func TestATamperedManifestOrSignatureIsRefused(t *testing.T) {
	r := newRig(t)
	b, _ := os.ReadFile(filepath.Join(r.root, "manifest.json"))
	if err := os.WriteFile(filepath.Join(r.root, "manifest.json"), []byte(strings.Replace(string(b), "2.1.0", "9.9.9", 1)), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if _, err := Open(r.root, []ed25519.PublicKey{r.pub}); err == nil {
		t.Error("a changed manifest was taken")
	}
	r2 := newRig(t)
	if err := os.Remove(filepath.Join(r2.root, "manifest.json.sig")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(r2.root, []ed25519.PublicKey{r2.pub}); err == nil {
		t.Error("an unsigned ISO was taken")
	}
	r3 := newRig(t)
	if err := os.WriteFile(filepath.Join(r3.root, "manifest.json.sig"), []byte("not a signature"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if _, err := Open(r3.root, []ed25519.PublicKey{r3.pub}); err == nil {
		t.Error("a bad signature was taken")
	}
}

func TestAChangedPackageIsRefused(t *testing.T) {
	r := newRig(t)
	if err := os.WriteFile(filepath.Join(r.root, "repo/osbc-2.1.0.x86_64.rpm"), []byte("package ONE"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if _, err := Open(r.root, []ed25519.PublicKey{r.pub}); err == nil {
		t.Error("a changed package was taken")
	}
	r = newRig(t)
	if err := os.Remove(filepath.Join(r.root, "repo/kamailio-6.1.5.x86_64.rpm")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(r.root, []ed25519.PublicKey{r.pub}); err == nil {
		t.Error("a missing package was taken")
	}
}

func TestAPackageTheManifestDoesNotListIsRefused(t *testing.T) {
	r := newRig(t)
	if err := os.WriteFile(filepath.Join(r.root, "repo/extra-1.0.x86_64.rpm"), []byte("planted"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if _, err := Open(r.root, []ed25519.PublicKey{r.pub}); err == nil {
		t.Error("a planted package in the repository was taken: dnf would install it")
	}
}

func TestALinkInTheRepositoryIsRefused(t *testing.T) {
	r := newRig(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("package one"), 0o644); err != nil { //nolint:gosec // a test file
		t.Fatal(err)
	}
	p := filepath.Join(r.root, "repo/osbc-2.1.0.x86_64.rpm")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(r.root, []ed25519.PublicKey{r.pub}); err == nil {
		t.Error("a link was followed")
	}
}

func TestTheManifestIsReadStrictly(t *testing.T) {
	good := func() Manifest { return newRig(t).m }
	cases := map[string]func(m *Manifest){
		"another format":      func(m *Manifest) { m.Format = 2 },
		"another product":     func(m *Manifest) { m.Product = "license-server" },
		"a bad version":       func(m *Manifest) { m.Version = "2.1" },
		"a version with text": func(m *Manifest) { m.Version = "2.1.0; rm -rf /" },
		"a bad minimum":       func(m *Manifest) { m.MinFrom = "x" },
		"a minimum above":     func(m *Manifest) { m.MinFrom = "3.0.0" },
		"an arch":             func(m *Manifest) { m.Arch = "mips" },
		"a path out":          func(m *Manifest) { m.Files[0].Path = "repo/../../etc/passwd" },
		"an absolute path":    func(m *Manifest) { m.Files[0].Path = "/etc/passwd" },
		"a path outside repo": func(m *Manifest) { m.Files[0].Path = "boot/vmlinuz" },
		"a bad hash":          func(m *Manifest) { m.Files[0].SHA256 = "xyz" },
		"an upper-case hash":  func(m *Manifest) { m.Files[0].SHA256 = strings.ToUpper(m.Files[0].SHA256) },
		"a negative size":     func(m *Manifest) { m.Files[0].Size = -1 },
		"a duplicate":         func(m *Manifest) { m.Files = append(m.Files, m.Files[0]) },
		"no files":            func(m *Manifest) { m.Files = nil },
		"too many files": func(m *Manifest) {
			for i := 0; i <= MaxFiles; i++ {
				m.Files = append(m.Files, File{Path: "repo/f" + strings.Repeat("a", 3) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676%26)) + ".rpm", SHA256: m.Files[0].SHA256})
			}
		},
	}
	for name, mut := range cases {
		m := good()
		mut(&m)
		b, _ := json.Marshal(m)
		if _, err := ParseManifest(b); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if _, err := ParseManifest([]byte(`{"format":1,"product":"osbc","surprise":true}`)); err == nil {
		t.Error("an unknown field was taken")
	}
	if _, err := ParseManifest(append([]byte(strings.Repeat(" ", MaxManifest)), '{')); err == nil {
		t.Error("a huge manifest was taken")
	}
	if _, err := ParseManifest([]byte(`{} {}`)); err == nil {
		t.Error("two documents were taken")
	}
	b, _ := json.Marshal(good())
	if _, err := ParseManifest(b); err != nil {
		t.Errorf("a good one: %v", err)
	}
}

func TestVersionsAreComparedAsNumbers(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"2.1.0", "2.0.9", 1}, {"2.10.0", "2.9.0", 1}, {"2.0.0", "2.0.0", 0}, {"1.99.99", "2.0.0", -1}, {"10.0.0", "9.9.9", 1}} {
		a, err1 := ParseVersion(c.a)
		b, err2 := ParseVersion(c.b)
		if err1 != nil || err2 != nil || a.Compare(b) != c.want {
			t.Errorf("%s %s: %v %v %d", c.a, c.b, err1, err2, a.Compare(b))
		}
	}
	for _, bad := range []string{"", "dev", "1.2", "1.2.3.4", "1.2.x", "01.2.3", "-1.2.3", "1.2.3-rc1", "99999999999.0.0"} {
		if _, err := ParseVersion(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

func TestWhetherAnISOMayUpgradeThisHost(t *testing.T) {
	m := newRig(t).m // 2.1.0, from 2.0.0, x86_64
	for _, c := range []struct {
		current, arch string
		ok            bool
	}{
		{"2.0.0", "x86_64", true},
		{"2.0.5", "x86_64", true},
		{"2.1.0", "x86_64", false},  // not newer
		{"2.2.0", "x86_64", false},  // a downgrade
		{"1.9.0", "x86_64", false},  // too old to upgrade from
		{"dev", "x86_64", false},    // a development build
		{"2.0.0", "aarch64", false}, // another architecture
	} {
		err := CheckApplicable(m, c.current, c.arch)
		if (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestKeysAreReadOnlyFromPlainFilesNobodyElseCanWrite(t *testing.T) {
	d := t.TempDir()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	good := hex.EncodeToString(pub) + "\n"
	write := func(name, body string, mode os.FileMode) {
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil { //nolint:gosec // a test file
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { //nolint:gosec // a test file
			t.Fatal(err)
		}
	}
	write("a.pub", good, 0o644)
	write("b.pub", "not hex\n", 0o644)
	write("c.pub", good, 0o666)
	write("notes.txt", good, 0o644) // not a key file by its name
	keys, problems := LoadKeys(d)
	if len(keys) != 1 || !keys[0].Equal(pub) || len(problems) != 2 {
		t.Fatalf("%d keys, problems %v", len(keys), problems)
	}
	if keys, _ := LoadKeys(filepath.Join(d, "none")); len(keys) != 0 {
		t.Error("keys from a folder that is not there")
	}
}
