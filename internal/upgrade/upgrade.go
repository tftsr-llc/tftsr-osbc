// SPDX-License-Identifier: AGPL-3.0-only

// Package upgrade is what the SBC believes of an upgrade medium (docs/UPGRADE.md): a mounted ISO carries a manifest and its signature, and nothing on it is used
// before the signature has been checked against a key that is already on the host and every package has been checked against the manifest. The SBC never fetches
// software: this package only reads a tree the operator mounted.
package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
)

const (
	// ManifestFile and SignatureFile are in the root of the medium.
	ManifestFile  = "manifest.json"
	SignatureFile = "manifest.json.sig"
	// RepoDir holds the packages.
	RepoDir = "repo"
	// MaxManifest, MaxFiles and MaxFileSize bound what is read.
	MaxManifest = 1 << 20
	MaxFiles    = 2000
	MaxFileSize = 4 << 30

	signContext = "osbc-upgrade-manifest-v1\n"
	maxKeyFile  = 256
	maxDepth    = 8
	maxFolders  = 100 // folders (and anything else) beyond the listed packages that the repository may hold
)

// File is a package of the medium.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is what the medium says it carries.
type Manifest struct {
	Format   int    `json:"format"`
	Product  string `json:"product"`
	Version  string `json:"version"`
	MinFrom  string `json:"min_from"` // the oldest version this one can be upgraded from
	Arch     string `json:"arch"`
	Released string `json:"released"`
	// Test marks a medium that is signed with a key in a file and may carry the keys of development. The release key never signs one.
	Test  bool   `json:"test,omitempty"`
	Files []File `json:"files"`

	// what Open and Stage say of the medium they verified (not part of the document): the hash of the manifest and which key signed it
	ManifestSHA256 string `json:"-"`
	KeyID          string `json:"-"`

	raw, sig []byte // the signed bytes and the signature, kept so a staged copy can be verified again
}

// TestMark is how every tool begins to name a test medium.
const TestMark = "TEST MEDIUM"

// ErrTestMedium is a test medium on a host that runs a release, and nobody said that it is wanted.
var ErrTestMedium = errors.New("upgrade: " + TestMark + ": it can carry the keys of development, and this host runs a release. On a host that is for tests, run osbc-upgrade as root with -test-medium")

// Version is a release: three numbers.
type Version [3]uint32

// ParseVersion reads "major.minor.patch": three numbers without signs, leading zeros or text (a development build, "dev", is not a version).
func ParseVersion(s string) (Version, error) {
	var v Version
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, fmt.Errorf("upgrade: %q is not a version of three numbers", s)
	}
	for i, p := range parts {
		if p == "" || len(p) > 9 || (len(p) > 1 && p[0] == '0') {
			return v, fmt.Errorf("upgrade: %q is not a version of three numbers", s)
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return v, fmt.Errorf("upgrade: %q is not a version of three numbers", s)
			}
		}
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return v, fmt.Errorf("upgrade: %q is not a version of three numbers", s)
		}
		v[i] = uint32(n)
	}
	return v, nil
}

// Compare says -1, 0 or 1.
func (v Version) Compare(o Version) int {
	for i := range v {
		switch {
		case v[i] < o[i]:
			return -1
		case v[i] > o[i]:
			return 1
		}
	}
	return 0
}

// SignedBytes is what a signature of a manifest covers: for a signer that holds the private key itself (a key service).
func SignedBytes(manifest []byte) []byte { return append([]byte(signContext), manifest...) }

// Sign signs the bytes of a manifest (used by the release pipeline's tool, never by the SBC).
func Sign(priv ed25519.PrivateKey, manifest []byte) []byte {
	return ed25519.Sign(priv, append([]byte(signContext), manifest...))
}

// VerifySignature says nil when one of keys signed manifest.
func VerifySignature(manifest, sig []byte, keys []ed25519.PublicKey) error {
	_, err := verifySignature(manifest, sig, keys)
	return err
}

// KeyID is a short name of a public key for records: the first 8 bytes of its SHA-256, in hex.
func KeyID(k ed25519.PublicKey) string {
	h := sha256.Sum256(k)
	return hex.EncodeToString(h[:8])
}

func verifySignature(manifest, sig []byte, keys []ed25519.PublicKey) (string, error) {
	if len(sig) != ed25519.SignatureSize {
		return "", errors.New("upgrade: the medium has no valid signature")
	}
	msg := append([]byte(signContext), manifest...)
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, sig) {
			return KeyID(k), nil
		}
	}
	return "", errors.New("upgrade: the signature is not one of a key this host trusts")
}

// ParseManifest reads a manifest strictly: known fields only, one document, every value checked.
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	if len(b) > MaxManifest {
		return m, errors.New("upgrade: the manifest is too big")
	}
	if !utf8.Valid(b) {
		return m, errors.New("upgrade: the manifest is not valid UTF-8")
	}
	if err := checkKeys(b); err != nil {
		return m, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, errors.New("upgrade: the manifest cannot be read")
	}
	if _, err := dec.Token(); err != io.EOF {
		return Manifest{}, errors.New("upgrade: the manifest has data after its document")
	}
	if m.Format != 1 || m.Product != "osbc" {
		return Manifest{}, errors.New("upgrade: this is not a manifest of this product and format")
	}
	v, err := ParseVersion(m.Version)
	if err != nil {
		return Manifest{}, err
	}
	min, err := ParseVersion(m.MinFrom)
	if err != nil {
		return Manifest{}, err
	}
	if min.Compare(v) > 0 {
		return Manifest{}, errors.New("upgrade: the manifest can be upgraded from a version above itself")
	}
	if m.Arch != "x86_64" && m.Arch != "aarch64" {
		return Manifest{}, errors.New("upgrade: the architecture is not one this product is built for")
	}
	if len(m.Released) > 32 || strings.ContainsAny(m.Released, "\r\n\x00") {
		return Manifest{}, errors.New("upgrade: the release date is not text of a date")
	}
	if len(m.Files) == 0 || len(m.Files) > MaxFiles {
		return Manifest{}, errors.New("upgrade: the manifest lists no packages, or too many")
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if !validPath(f.Path) || seen[f.Path] || !validHash(f.SHA256) || f.Size < 0 || f.Size > MaxFileSize {
			return Manifest{}, fmt.Errorf("upgrade: the entry %q of the manifest is not valid", shorten(f.Path))
		}
		seen[f.Path] = true
	}
	return m, nil
}

// shorten makes a name from the medium safe to print: ASCII that can be shown only (everything else becomes ?), then cut.
func shorten(s string) string {
	var sb strings.Builder
	n := 0
	for _, r := range s {
		if n == 60 {
			sb.WriteString("...")
			break
		}
		if r < 0x20 || r > 0x7e {
			r = '?'
		}
		sb.WriteRune(r)
		n++
	}
	return sb.String()
}

// manifestKeys are the keys a manifest may have, spelled exactly so: encoding/json would take another case and the last of two equal keys.
var manifestKeys = map[string]bool{"format": true, "product": true, "version": true, "min_from": true, "arch": true, "released": true, "test": true, "files": true}
var fileKeys = map[string]bool{"path": true, "sha256": true, "size": true}

// checkKeys refuses a key of another case, and a key twice in one object, before the document is decoded: what a host acts on is what a person reading it sees.
func checkKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	type frame struct {
		obj     bool
		allowed map[string]bool
		seen    map[string]bool
		key     bool // the next string is a key
	}
	var st []frame
	bad := errors.New("upgrade: the manifest has a key that is repeated or not spelled as it is defined")
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("upgrade: the manifest cannot be read")
		}
		if d, isEnd := tok.(json.Delim); len(st) > 0 && st[len(st)-1].obj && st[len(st)-1].key && (!isEnd || d != '}') {
			k, ok := tok.(string)
			if !ok {
				return bad
			}
			f := &st[len(st)-1]
			if !f.allowed[k] || f.seen[k] {
				return bad
			}
			f.seen[k] = true
			f.key = false
			continue
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				allowed := manifestKeys
				if len(st) > 0 {
					allowed = fileKeys
				}
				st = append(st, frame{obj: true, allowed: allowed, seen: map[string]bool{}, key: true})
				if len(st) > 3 {
					return errors.New("upgrade: the manifest is nested too deep")
				}
			case '[':
				st = append(st, frame{})
			default:
				st = st[:len(st)-1]
			}
		}
		if len(st) > 0 && st[len(st)-1].obj {
			if d, ok := tok.(json.Delim); !ok || (d != '{' && d != '[') {
				st[len(st)-1].key = true // a value is done: the next token is a key (or the end of the object)
			}
		}
	}
}

func validPath(p string) bool {
	if p == "" || len(p) > 200 || path.Clean(p) != p || path.IsAbs(p) || !strings.HasPrefix(p, RepoDir+"/") {
		return false
	}
	for _, c := range p {
		if c < 0x21 || c > 0x7e || c == '\\' {
			return false
		}
	}
	return true
}

func validHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// CheckApplicable says whether a medium of version m may upgrade a host of this version and architecture: the same architecture, a newer version (never a
// downgrade, never the same), and a host that is not older than the oldest version the medium upgrades from. A development build is not upgraded.
func CheckApplicable(m Manifest, current, arch string) error {
	if m.Arch != arch {
		return fmt.Errorf("upgrade: the medium is for %s and this host is %s", m.Arch, arch)
	}
	cur, err := ParseVersion(current)
	if err != nil {
		return errors.New("upgrade: this host does not run a release version (a development build is not upgraded)")
	}
	to, _ := ParseVersion(m.Version)
	min, _ := ParseVersion(m.MinFrom)
	switch {
	case to.Compare(cur) <= 0:
		return fmt.Errorf("upgrade: the medium is version %s and this host runs %s: an upgrade goes to a newer version", m.Version, current)
	case cur.Compare(min) < 0:
		return fmt.Errorf("upgrade: this host runs %s and the medium upgrades from %s or newer: upgrade to an intermediate release first", current, m.MinFrom)
	}
	return nil
}

// between is a hook of the tests: it runs with the name of a package after it was looked at and before it is opened.
var between func(name string)

// readable is how a file of the medium is opened: not blocking (a pipe must not hang the host), and then checked to be what it was looked at as.
func openPlain(r *os.Root, name string, li fs.FileInfo) (*os.File, fs.FileInfo, error) {
	h, err := r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := h.Stat()
	if err != nil || !fi.Mode().IsRegular() || (li != nil && !os.SameFile(li, fi)) {
		_ = h.Close()
		return nil, nil, errors.New("not the plain file it was seen to be")
	}
	return h, fi, nil
}

func readSmall(r *os.Root, name string, max int64) ([]byte, error) {
	li, err := r.Lstat(name)
	if err != nil || !li.Mode().IsRegular() {
		return nil, errors.New("not a plain file")
	}
	f, fi, err := openPlain(r, name, li)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if fi.Size() > max {
		return nil, errors.New("too big")
	}
	return io.ReadAll(io.LimitReader(f, max+1))
}

// copyVerified reads a package once, through one descriptor, into w and the hash, and says whether it is what the manifest says.
func copyVerified(r *os.Root, f File, w io.Writer) error {
	bad := fmt.Errorf("upgrade: the package %q is not what the manifest says", shorten(f.Path))
	li, err := r.Lstat(f.Path)
	if err != nil || !li.Mode().IsRegular() {
		return bad // missing, a link, or not a plain file
	}
	if between != nil {
		between(f.Path)
	}
	h, fi, err := openPlain(r, f.Path, li)
	if err != nil || fi.Size() != f.Size {
		if h != nil {
			_ = h.Close()
		}
		return bad
	}
	defer func() { _ = h.Close() }()
	d := sha256.New()
	n, err := io.Copy(io.MultiWriter(d, w), io.LimitReader(h, f.Size+1))
	if err != nil || n != f.Size || hex.EncodeToString(d.Sum(nil)) != f.SHA256 {
		return bad
	}
	return nil
}

// noExtras refuses anything in the repository folder the manifest does not list (a package dnf would install), anything that is not a plain file or a folder, a
// repository with too many entries or too deep: it runs before any package is read.
func noExtras(r *os.Root, m Manifest) error {
	listed := map[string]bool{}
	for _, f := range m.Files {
		listed[f.Path] = true
	}
	count := 0
	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		if depth > maxDepth {
			return errors.New("upgrade: the repository is nested too deep")
		}
		d, err := r.Open(dir)
		if err != nil {
			return errors.New("upgrade: the repository cannot be read")
		}
		defer func() { _ = d.Close() }()
		for {
			ents, err := d.ReadDir(256)
			for _, e := range ents {
				if count++; count > MaxFiles+maxFolders {
					return errors.New("upgrade: the repository has too many entries")
				}
				rel := path.Join(dir, e.Name())
				switch {
				case e.IsDir():
					if err := walk(rel, depth+1); err != nil {
						return err
					}
				case e.Type().IsRegular() && listed[rel]:
				default:
					return fmt.Errorf("upgrade: %q is in the repository and the manifest does not list it", shorten(rel))
				}
			}
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return errors.New("upgrade: the repository cannot be read")
			}
		}
	}
	return walk(RepoDir, 0)
}

// check reads the signature, the manifest and the layout of the medium; no package is read.
func check(r *os.Root, keys []ed25519.PublicKey) (Manifest, error) {
	mb, err := readSmall(r, ManifestFile, MaxManifest)
	if err != nil {
		return Manifest{}, errors.New("upgrade: the medium has no readable manifest")
	}
	sb, err := readSmall(r, SignatureFile, 1024)
	if err != nil {
		return Manifest{}, errors.New("upgrade: the medium is not signed")
	}
	kid, err := verifySignature(mb, sb, keys)
	if err != nil {
		return Manifest{}, err
	}
	m, err := ParseManifest(mb)
	if err != nil {
		return Manifest{}, err
	}
	if err := noExtras(r, m); err != nil {
		return Manifest{}, err
	}
	h := sha256.Sum256(mb)
	m.ManifestSHA256, m.KeyID, m.raw, m.sig = hex.EncodeToString(h[:]), kid, mb, sb
	return m, nil
}

// CheckTree says nil when the medium at root holds exactly the files of m, whole. It says nothing about who made it: the release tool asks before it has a
// signature made. A host uses Open or Stage.
func CheckTree(root string, m Manifest) error {
	r, err := os.OpenRoot(root)
	if err != nil {
		return errors.New("upgrade: the medium cannot be opened")
	}
	defer func() { _ = r.Close() }()
	if err := noExtras(r, m); err != nil {
		return err
	}
	for _, f := range m.Files {
		if err := copyVerified(r, f, io.Discard); err != nil {
			return err
		}
	}
	return nil
}

// Open reads the medium mounted at root: the signature against keys, the manifest, the layout, and every package against the manifest. It is for saying "this
// medium is good"; what is installed must not be read from the medium again (the medium can change under the reader): use Stage.
func Open(root string, keys []ed25519.PublicKey) (Manifest, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return Manifest{}, errors.New("upgrade: the medium cannot be opened")
	}
	defer func() { _ = r.Close() }()
	m, err := check(r, keys)
	if err != nil {
		return Manifest{}, err
	}
	for _, f := range m.Files {
		if err := copyVerified(r, f, io.Discard); err != nil {
			return Manifest{}, err
		}
	}
	return m, nil
}

// Stage verifies the medium and copies it into dest, a folder it makes (mode 0700, it must not exist): every package is read once, and the copy is the bytes that
// were hashed. The install uses dest and never the medium. A medium that fails leaves nothing behind.
func Stage(root string, keys []ed25519.PublicKey, dest string) (Manifest, error) {
	return stageIf(root, keys, dest, nil)
}

// stageIf is Stage with a check of the verified manifest before anything is copied (is it for this host, does it fit).
func stageIf(root string, keys []ed25519.PublicKey, dest string, pre func(Manifest) error) (Manifest, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return Manifest{}, errors.New("upgrade: the medium cannot be opened")
	}
	defer func() { _ = r.Close() }()
	m, err := check(r, keys)
	if err != nil {
		return Manifest{}, err
	}
	if pre != nil {
		if err := pre(m); err != nil {
			return Manifest{}, err
		}
	}
	if err := os.Mkdir(dest, 0o700); err != nil {
		return Manifest{}, errors.New("upgrade: the staging folder cannot be made (it must not exist)")
	}
	fail := func(err error) (Manifest, error) {
		_ = os.RemoveAll(dest)
		return Manifest{}, err
	}
	// the copy carries the signed manifest, so that it is verified again as it is when it is used (the way back)
	dirs := map[string]bool{dest: true}
	for name, b := range map[string][]byte{ManifestFile: m.raw, SignatureFile: m.sig} {
		if err := writeSynced(filepath.Join(dest, name), b, 0o600); err != nil {
			return fail(errors.New("upgrade: the staging folder cannot be written"))
		}
	}
	for _, f := range m.Files {
		p := filepath.Join(dest, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return fail(errors.New("upgrade: the staging folder cannot be written"))
		}
		for d := filepath.Dir(p); len(d) >= len(dest); d = filepath.Dir(d) {
			dirs[d] = true
			if d == dest {
				break
			}
		}
		out, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // inside the folder this function made
		if err != nil {
			return fail(errors.New("upgrade: the staging folder cannot be written"))
		}
		err = copyVerified(r, f, out)
		if err == nil {
			err = out.Sync()
		}
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fail(err)
		}
	}
	dirs[filepath.Dir(dest)] = true
	for d := range dirs { // the folders and the names in them must survive a power loss too
		if err := syncDir(d); err != nil {
			return fail(errors.New("upgrade: the staging folder cannot be written"))
		}
	}
	return m, nil
}

// writeSynced writes a new file and makes it durable before it says so.
func writeSynced(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, mode) //nolint:gosec // inside a folder of ours
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// syncDir makes the names in a folder durable.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // a folder of ours
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// KeyOwner is the user id that must own the key folder and the key files (root). Tests of this package set it.
var KeyOwner uint32

func ownedByKeyOwner(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == KeyOwner
}

// LoadKeys reads the public keys of dir: files named *.pub holding 64 hex digits, plain files owned by KeyOwner that nobody else can write, in a folder owned by
// KeyOwner that nobody else can write. A key file that is not good is a problem to say, not a reason to stop: the others are used. A folder that is not good, or
// cannot be read, gives no key.
func LoadKeys(dir string) ([]ed25519.PublicKey, []error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, []error{errors.New("upgrade: the key folder cannot be opened")}
	}
	defer func() { _ = r.Close() }()
	d, err := r.Open(".")
	if err != nil {
		return nil, []error{errors.New("upgrade: the key folder cannot be read")}
	}
	defer func() { _ = d.Close() }()
	di, err := d.Stat()
	if err != nil || !di.IsDir() || !ownedByKeyOwner(di) || di.Mode().Perm()&0o022 != 0 {
		return nil, []error{errors.New("upgrade: the key folder is not owned by the trusted user, or others can write to it: no key is trusted")}
	}
	ents, err := d.ReadDir(-1)
	if err != nil {
		return nil, []error{errors.New("upgrade: the key folder cannot be read")}
	}
	var keys []ed25519.PublicKey
	var problems []error
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		k, err := readKey(r, e.Name())
		if err != nil {
			problems = append(problems, fmt.Errorf("upgrade: the key file %s: %w", shorten(e.Name()), err))
			continue
		}
		keys = append(keys, k)
	}
	return keys, problems
}

func readKey(r *os.Root, name string) (ed25519.PublicKey, error) {
	li, err := r.Lstat(name)
	if err != nil || !li.Mode().IsRegular() {
		return nil, errors.New("is not a plain file")
	}
	f, fi, err := openPlain(r, name, li)
	if err != nil {
		return nil, errors.New("cannot be opened")
	}
	defer func() { _ = f.Close() }()
	if fi.Mode().Perm()&0o022 != 0 || !ownedByKeyOwner(fi) || fi.Size() > maxKeyFile {
		return nil, errors.New("is not owned by the trusted user, or others can write it")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, errors.New("cannot be read")
	}
	return ParseKey(b)
}

// ParseKey reads the content of a public key file as a host does: 64 hex digits, not all zero.
func ParseKey(b []byte) (ed25519.PublicKey, error) {
	if len(b) > maxKeyFile {
		return nil, errors.New("is too big for a key file")
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != ed25519.PublicKeySize || allZero(raw) {
		return nil, errors.New("does not hold a key of 64 hex digits")
	}
	return ed25519.PublicKey(raw), nil
}

// ReadPlain reads a plain file of at most max bytes: a link, a pipe or a device is refused without being opened for good.
func ReadPlain(path string, max int64) ([]byte, error) {
	r, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	b, err := readSmall(r, filepath.Base(path), max)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
