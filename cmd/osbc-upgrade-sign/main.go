// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-upgrade-sign is the release pipeline's tool for an upgrade medium (docs/UPGRADE.md): it makes the signing key, the manifest of an unpacked ISO's
// repository and its signature. It never runs on an SBC: the private key does not leave the release environment.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		_, _ = fmt.Fprintln(stderr, "usage: osbc-upgrade-sign genkey -key FILE -pub FILE | manifest -iso DIR -version V -min-from V -arch A -released DATE | sign -iso DIR -key FILE")
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	var err error
	switch args[0] {
	case "genkey":
		err = genkey(args[1:], stdout)
	case "manifest":
		err = manifest(args[1:], stdout)
	case "sign":
		err = sign(args[1:], stdout)
	default:
		return usage()
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade-sign:", err)
		return 1
	}
	return 0
}

func flags(name string, args []string, set func(*flag.FlagSet)) error {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	set(f)
	if err := f.Parse(args); err != nil || f.NArg() != 0 {
		return errors.New("the flags are not valid")
	}
	return nil
}

// genkey makes a key pair: the private key (32-byte seed in hex, mode 0600, never overwritten) and the public key for the hosts.
func genkey(args []string, stdout io.Writer) error {
	var priv, pub string
	if err := flags("genkey", args, func(f *flag.FlagSet) {
		f.StringVar(&priv, "key", "", "the private key file to make")
		f.StringVar(&pub, "pub", "", "the public key file to make")
	}); err != nil || priv == "" || pub == "" {
		return errors.New("genkey needs -key and -pub")
	}
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := writeNew(priv, []byte(hex.EncodeToString(sk.Seed())+"\n"), 0o600); err != nil {
		return err
	}
	if err := writeNew(pub, []byte(hex.EncodeToString(pk)+"\n"), 0o644); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, "keys made; keep", priv, "in the release environment only")
	return nil
}

func writeNew(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // a path the release engineer names
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path) // no half a key is left
	}
	return err
}

// manifest lists the repository folder of an unpacked medium with sizes and hashes and writes manifest.json (unsigned).
func manifest(args []string, stdout io.Writer) error {
	var iso, ver, min, arch, rel string
	if err := flags("manifest", args, func(f *flag.FlagSet) {
		f.StringVar(&iso, "iso", "", "the unpacked medium")
		f.StringVar(&ver, "version", "", "the version of the release")
		f.StringVar(&min, "min-from", "", "the oldest version it upgrades from")
		f.StringVar(&arch, "arch", "", "x86_64 or aarch64")
		f.StringVar(&rel, "released", "", "the release date")
	}); err != nil || iso == "" {
		return errors.New("manifest needs -iso, -version, -min-from, -arch and -released")
	}
	m := upgrade.Manifest{Format: 1, Product: "osbc", Version: ver, MinFrom: min, Arch: arch, Released: rel}
	root := filepath.Join(iso, upgrade.RepoDir)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a plain file", p)
		}
		f, err := os.Open(p) //nolint:gosec // the release engineer's tree
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil {
			return err
		}
		rp, _ := filepath.Rel(iso, p)
		m.Files = append(m.Files, upgrade.File{Path: filepath.ToSlash(rp), SHA256: hex.EncodeToString(h.Sum(nil)), Size: n})
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if _, err := upgrade.ParseManifest(out); err != nil { // what a host would refuse is not written
		return err
	}
	if err := os.WriteFile(filepath.Join(iso, upgrade.ManifestFile), append(out, '\n'), 0o644); err != nil { //nolint:gosec // a medium is world-readable
		return err
	}
	_, _ = fmt.Fprintf(stdout, "manifest of %d packages written\n", len(m.Files))
	return nil
}

// sign signs the manifest of the medium with the private key.
func sign(args []string, stdout io.Writer) error {
	var iso, key string
	if err := flags("sign", args, func(f *flag.FlagSet) {
		f.StringVar(&iso, "iso", "", "the unpacked medium")
		f.StringVar(&key, "key", "", "the private key file")
	}); err != nil || iso == "" || key == "" {
		return errors.New("sign needs -iso and -key")
	}
	kf, err := os.Open(key) //nolint:gosec // the release engineer's key
	if err != nil {
		return err
	}
	defer func() { _ = kf.Close() }()
	ki, err := kf.Stat()
	if err != nil || !ki.Mode().IsRegular() || ki.Mode().Perm()&0o077 != 0 || ki.Size() > 256 {
		return errors.New("the key file must be a plain file that only its owner can read")
	}
	kb, err := io.ReadAll(kf)
	if err != nil {
		return err
	}
	seed, err := hex.DecodeString(string(trimSpace(kb)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("the key file does not hold a key of 64 hex digits")
	}
	mb, err := os.ReadFile(filepath.Join(iso, upgrade.ManifestFile)) //nolint:gosec // the release engineer's tree
	if err != nil {
		return err
	}
	if _, err := upgrade.ParseManifest(mb); err != nil {
		return err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	sig := upgrade.Sign(priv, mb)
	sigPath := filepath.Join(iso, upgrade.SignatureFile)
	if err := os.WriteFile(sigPath, sig, 0o644); err != nil { //nolint:gosec // a medium is world-readable
		return err
	}
	// what a host would refuse is not published: the tree is checked as a host with this key would
	if _, err := upgrade.Open(iso, []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)}); err != nil {
		_ = os.Remove(sigPath)
		return err
	}
	_, _ = fmt.Fprintln(stdout, "manifest signed")
	return nil
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == ' ' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}
