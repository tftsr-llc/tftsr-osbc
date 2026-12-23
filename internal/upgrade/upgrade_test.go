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
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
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
	files := map[string]string{"repo/osbc-2.1.0-1.x86_64.rpm": "package one", "repo/kamailio-6.1.5-1.x86_64.rpm": "package two"}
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
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path }) // a map is not in order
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
	if err := os.WriteFile(filepath.Join(r.root, "repo/osbc-2.1.0-1.x86_64.rpm"), []byte("package ONE"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if _, err := Open(r.root, []ed25519.PublicKey{r.pub}); err == nil {
		t.Error("a changed package was taken")
	}
	r = newRig(t)
	if err := os.Remove(filepath.Join(r.root, "repo/kamailio-6.1.5-1.x86_64.rpm")); err != nil {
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
	p := filepath.Join(r.root, "repo/osbc-2.1.0-1.x86_64.rpm")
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
	old := KeyOwner
	t.Cleanup(func() { KeyOwner = old })
	KeyOwner = uid()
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

func TestAFifoInPlaceOfTheManifestDoesNotHangTheVerifier(t *testing.T) {
	r := newRig(t)
	for _, name := range []string{"manifest.json", "manifest.json.sig"} {
		p := filepath.Join(r.root, name)
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(p, 0o644); err != nil {
			t.Skip("no fifo here:", err)
		}
		done := make(chan error, 1)
		go func() { _, err := Open(r.root, []ed25519.PublicKey{r.pub}); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: a fifo was taken", name)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: Open hangs on a fifo", name)
		}
		r = newRig(t)
	}
}

func TestAFifoInPlaceOfAPackageDoesNotHangTheVerifier(t *testing.T) {
	r := newRig(t)
	p := filepath.Join(r.root, "repo/osbc-2.1.0-1.x86_64.rpm")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Skip("no fifo here:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := Open(r.root, []ed25519.PublicKey{r.pub}); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a fifo was taken")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Open hangs on a fifo")
	}
}

func TestAFileSwappedBetweenTheCheckAndTheOpenIsRefused(t *testing.T) {
	r := newRig(t)
	p := filepath.Join(r.root, "repo/osbc-2.1.0-1.x86_64.rpm")
	other := filepath.Join(r.root, "repo/kamailio-6.1.5-1.x86_64.rpm")
	between = func(name string) { // the medium changes under the reader: the package becomes a link to a listed file
		if strings.HasSuffix(name, "osbc-2.1.0-1.x86_64.rpm") {
			_ = os.Remove(p)
			_ = os.Symlink(other, p)
		}
	}
	t.Cleanup(func() { between = nil })
	if _, err := Open(r.root, []ed25519.PublicKey{r.pub}); err == nil {
		t.Error("a swapped file was taken")
	}
}

func TestTheRepositoryIsBoundedAndCheckedBeforeAnythingIsHashed(t *testing.T) {
	r := newRig(t)
	for i := 0; i < MaxFiles+200; i++ {
		if err := os.Mkdir(filepath.Join(r.root, "repo", "d"+strconv.Itoa(i)), 0o755); err != nil { //nolint:gosec // a test tree
			t.Fatal(err)
		}
	}
	reads := 0
	between = func(string) { reads++ }
	t.Cleanup(func() { between = nil })
	if _, err := Open(r.root, []ed25519.PublicKey{r.pub}); err == nil {
		t.Error("a repository of thousands of folders was taken")
	}
	if reads != 0 {
		t.Errorf("%d packages were read before the repository was refused", reads)
	}
	r = newRig(t)
	deep := filepath.Join(r.root, "repo")
	for i := 0; i < 20; i++ {
		deep = filepath.Join(deep, "d")
	}
	if err := os.MkdirAll(deep, 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if _, err := Open(r.root, []ed25519.PublicKey{r.pub}); err == nil {
		t.Error("a deep repository was taken")
	}
}

func TestAManifestIsReadWithoutParserDifferences(t *testing.T) {
	good := func() string {
		b, _ := json.Marshal(newRig(t).m)
		return string(b)
	}
	g := good()
	for name, doc := range map[string]string{
		"a duplicate key":       strings.Replace(g, `"version":"2.1.0"`, `"version":"1.0.0","version":"2.1.0"`, 1),
		"a key in another case": strings.Replace(g, `"version":"2.1.0"`, `"VERSION":"2.1.0"`, 1),
		"a duplicate in a file": strings.Replace(g, `"size":`, `"size":1,"size":`, 1),
		"bad utf-8":             strings.Replace(g, `"2026-12-20"`, "\"2026-12-\xff0\"", 1),
	} {
		if _, err := ParseManifest([]byte(doc)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if _, err := ParseManifest([]byte(g)); err != nil {
		t.Errorf("a good one: %v", err)
	}
}

func TestANameIsMadeSafeBeforeItIsCutOrShown(t *testing.T) {
	got := shorten("\x1b[31m" + strings.Repeat("a", 70) + "\u009b\u202e")
	for _, r := range got {
		if r < 0x20 || r > 0x7e {
			t.Fatalf("%q has a control, format or non-ASCII rune", got)
		}
	}
	if len(got) > 70 {
		t.Errorf("%d long", len(got))
	}
	if shorten("café") != "caf?" {
		t.Errorf("%q", shorten("café"))
	}
}

func TestKeysMustBeOwnedByTheTrustedUserAndLiveInASafeFolder(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	body := hex.EncodeToString(pub) + "\n"
	put := func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "a.pub"), []byte(body), 0o644); err != nil { //nolint:gosec // a test file
			t.Fatal(err)
		}
	}
	old := KeyOwner
	t.Cleanup(func() { KeyOwner = old })
	KeyOwner = uid()
	d := t.TempDir()
	put(d)
	if keys, _ := LoadKeys(d); len(keys) != 1 {
		t.Fatal("a good folder was refused")
	}
	KeyOwner = uid() + 1
	if keys, problems := LoadKeys(d); len(keys) != 0 || len(problems) == 0 {
		t.Errorf("keys of a user that is not the trusted one were taken: %d %v", len(keys), problems)
	}
	KeyOwner = uid()
	w := t.TempDir()
	put(w)
	if err := os.Chmod(w, 0o777); err != nil { //nolint:gosec // the test makes it writable
		t.Fatal(err)
	}
	if keys, problems := LoadKeys(w); len(keys) != 0 || len(problems) == 0 {
		t.Errorf("a world-writable key folder was trusted: %d %v", len(keys), problems)
	}
	if _, problems := LoadKeys(filepath.Join(d, "none")); len(problems) == 0 {
		t.Error("a folder that cannot be read was not said")
	}
	z := t.TempDir()
	if err := os.WriteFile(filepath.Join(z, "zero.pub"), []byte(strings.Repeat("00", 32)+"\n"), 0o644); err != nil { //nolint:gosec // a test file
		t.Fatal(err)
	}
	if keys, _ := LoadKeys(z); len(keys) != 0 {
		t.Error("an all-zero key was taken")
	}
}

// What is installed is the copy that was hashed.
func TestStageCopiesExactlyWhatWasVerified(t *testing.T) {
	r := newRig(t)
	dest := filepath.Join(t.TempDir(), "stage")
	m, err := Stage(r.root, []ed25519.PublicKey{r.pub}, dest)
	if err != nil || len(m.Files) != 2 {
		t.Fatalf("%+v %v", m, err)
	}
	for _, f := range m.Files {
		b, err := os.ReadFile(filepath.Join(dest, f.Path)) //nolint:gosec // a test path
		if err != nil || sum(b) != f.SHA256 {
			t.Errorf("%s: %v", f.Path, err)
		}
	}
	if fi, _ := os.Stat(dest); fi.Mode().Perm() != 0o700 {
		t.Errorf("the staging folder is %v", fi.Mode().Perm())
	}
	if _, err := Stage(r.root, []ed25519.PublicKey{r.pub}, dest); err == nil {
		t.Error("an existing folder was reused")
	}
	// a medium that fails is not left behind
	r2 := newRig(t)
	if err := os.WriteFile(filepath.Join(r2.root, "repo/osbc-2.1.0-1.x86_64.rpm"), []byte("changed"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	d2 := filepath.Join(t.TempDir(), "stage")
	if _, err := Stage(r2.root, []ed25519.PublicKey{r2.pub}, d2); err == nil {
		t.Error("a changed medium was staged")
	}
	if _, err := os.Stat(d2); err == nil {
		t.Error("a failed stage was left on the disk")
	}
}

// uid is the user running the tests, as the trusted owner of the key files they make.
func uid() uint32 { return uint32(os.Getuid()) } //nolint:gosec // a user id fits

// The mark of a test medium is in the document only when it is one, so that the manifest of a release stays what it was.
func TestTheMarkOfATestMedium(t *testing.T) {
	r := newRig(t)
	b, err := json.Marshal(r.m)
	if err != nil || strings.Contains(string(b), "test") {
		t.Fatalf("%v %s", err, b)
	}
	r.m.Test = true
	b, _ = json.Marshal(r.m)
	if m, err := ParseManifest(b); err != nil || !m.Test {
		t.Errorf("%+v %v", m, err)
	}
	for _, bad := range []string{`"test":"yes"`, `"Test":true`, `"test":true,"test":false`} {
		if _, err := ParseManifest([]byte(strings.Replace(string(b), `"test":true`, bad, 1))); err == nil {
			t.Errorf("%s: taken", bad)
		}
	}
}
