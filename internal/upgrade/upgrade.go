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
	Files    []File `json:"files"`
}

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

// Sign signs the bytes of a manifest (used by the release pipeline's tool, never by the SBC).
func Sign(priv ed25519.PrivateKey, manifest []byte) []byte {
	return ed25519.Sign(priv, append([]byte(signContext), manifest...))
}

// VerifySignature says nil when one of keys signed manifest.
func VerifySignature(manifest, sig []byte, keys []ed25519.PublicKey) error {
	if len(sig) != ed25519.SignatureSize {
		return errors.New("upgrade: the medium has no valid signature")
	}
	msg := append([]byte(signContext), manifest...)
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, sig) {
			return nil
		}
	}
	return errors.New("upgrade: the signature is not one of a key this host trusts")
}

// ParseManifest reads a manifest strictly: known fields only, one document, every value checked.
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	if len(b) > MaxManifest {
		return m, errors.New("upgrade: the manifest is too big")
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

func shorten(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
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

// Open reads the medium mounted at root: the manifest, its signature against keys, and every package against the manifest. A package the manifest does not list,
// a link, a package that differs in size or content, or one that is missing, refuses the medium: dnf is given the repository only after this.
func Open(root string, keys []ed25519.PublicKey) (Manifest, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return Manifest{}, errors.New("upgrade: the medium cannot be opened")
	}
	defer func() { _ = r.Close() }()
	mb, err := readSmall(r, ManifestFile, MaxManifest)
	if err != nil {
		return Manifest{}, errors.New("upgrade: the medium has no readable manifest")
	}
	sb, err := readSmall(r, SignatureFile, 1024)
	if err != nil {
		return Manifest{}, errors.New("upgrade: the medium is not signed")
	}
	if err := VerifySignature(mb, sb, keys); err != nil {
		return Manifest{}, err
	}
	m, err := ParseManifest(mb)
	if err != nil {
		return Manifest{}, err
	}
	for _, f := range m.Files {
		if err := checkFile(r, f); err != nil {
			return Manifest{}, err
		}
	}
	if err := noExtras(root, m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func readSmall(r *os.Root, name string, max int64) ([]byte, error) {
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, errors.New("not a plain small file")
	}
	return io.ReadAll(io.LimitReader(f, max+1))
}

func checkFile(r *os.Root, f File) error {
	bad := fmt.Errorf("upgrade: the package %q is not what the manifest says", shorten(f.Path))
	li, err := r.Lstat(f.Path)
	if err != nil || !li.Mode().IsRegular() {
		return bad // missing, a link, or not a plain file
	}
	h, err := r.Open(f.Path)
	if err != nil {
		return bad
	}
	defer func() { _ = h.Close() }()
	fi, err := h.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != f.Size {
		return bad
	}
	d := sha256.New()
	if n, err := io.Copy(d, io.LimitReader(h, f.Size+1)); err != nil || n != f.Size {
		return bad
	}
	if hex.EncodeToString(d.Sum(nil)) != f.SHA256 {
		return bad
	}
	return nil
}

// noExtras refuses anything in the repository folder the manifest does not list (a package dnf would install), and anything that is not a plain file or folder.
func noExtras(root string, m Manifest) error {
	listed := map[string]bool{}
	for _, f := range m.Files {
		listed[f.Path] = true
	}
	return filepath.WalkDir(filepath.Join(root, RepoDir), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return errors.New("upgrade: the repository cannot be read")
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		switch {
		case d.IsDir():
			return nil
		case d.Type().IsRegular() && listed[rel]:
			return nil
		}
		return fmt.Errorf("upgrade: %q is in the repository and the manifest does not list it", shorten(rel))
	})
}

// LoadKeys reads the public keys of dir: files named *.pub holding 64 hex digits, plain files that nobody but the owner can write. A file that is not a key is a
// problem to say, not a reason to stop: the others are used.
func LoadKeys(dir string) ([]ed25519.PublicKey, []error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil
	}
	var keys []ed25519.PublicKey
	var problems []error
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		k, err := readKey(filepath.Join(dir, e.Name()))
		if err != nil {
			problems = append(problems, fmt.Errorf("upgrade: the key file %s: %w", shorten(e.Name()), err))
			continue
		}
		keys = append(keys, k)
	}
	return keys, problems
}

func readKey(p string) (ed25519.PublicKey, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a key file of the host, checked below
	if err != nil {
		return nil, errors.New("cannot be opened")
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || fi.Size() > maxKeyFile {
		return nil, errors.New("is not a plain file that only its owner can write")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, errors.New("cannot be read")
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("does not hold a key of 64 hex digits")
	}
	return ed25519.PublicKey(raw), nil
}
