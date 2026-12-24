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
		_, _ = fmt.Fprintln(stderr, "usage: osbc-upgrade-sign genkey -key FILE -pub FILE | manifest -iso DIR -version V -min-from V -arch A -released DATE [-test] | sign -iso DIR (-key FILE | -vault-key MOUNT/KEY [-key-version N] -pub FILE) | pubkey -vault-key MOUNT/KEY [-key-version N] -pub FILE")
		_, _ = fmt.Fprintln(stderr, "       -vault-key: the key stays in Vault; VAULT_ADDR (https) and VAULT_TOKEN are read from the environment")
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
	case "pubkey":
		err = pubkey(args[1:], stdout)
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
	var test bool
	if err := flags("manifest", args, func(f *flag.FlagSet) {
		f.StringVar(&iso, "iso", "", "the unpacked medium")
		f.StringVar(&ver, "version", "", "the version of the release")
		f.StringVar(&min, "min-from", "", "the oldest version it upgrades from")
		f.StringVar(&arch, "arch", "", "x86_64 or aarch64")
		f.StringVar(&rel, "released", "", "the release date")
		f.BoolVar(&test, "test", false, "a test medium: the release key does not sign it, and a host that runs a release does not take it")
	}); err != nil || iso == "" {
		return errors.New("manifest needs -iso, -version, -min-from, -arch and -released")
	}
	m := upgrade.Manifest{Format: 1, Product: "osbc", Version: ver, MinFrom: min, Arch: arch, Released: rel, Test: test}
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
	if err := dropSignature(iso); err != nil { // it was of another manifest
		return err
	}
	if err := os.WriteFile(filepath.Join(iso, upgrade.ManifestFile), append(out, '\n'), 0o644); err != nil { //nolint:gosec // a medium is world-readable
		return err
	}
	_, _ = fmt.Fprintf(stdout, "manifest of %d packages written\n", len(m.Files))
	return nil
}

// sign signs the manifest of the medium: with a private key file, or with a key that stays in Vault. With Vault the public key the hosts trust is given too, and
// a signature that is not of that key is not kept.
func sign(args []string, stdout io.Writer) error {
	var iso, key, vkey, pub string
	var ver int
	if err := flags("sign", args, func(f *flag.FlagSet) {
		f.StringVar(&iso, "iso", "", "the unpacked medium")
		f.StringVar(&key, "key", "", "the private key file")
		f.StringVar(&vkey, "vault-key", "", "the key in Vault, MOUNT/KEY")
		f.StringVar(&pub, "pub", "", "the public key file the hosts have (with -vault-key)")
		f.IntVar(&ver, "key-version", 0, "the version of the key in Vault (the latest by default)")
	}); err != nil || iso == "" || (key == "") == (vkey == "") || (vkey == "") != (pub == "") || ver < 0 || (ver != 0 && vkey == "") {
		return errors.New("sign needs -iso and -key, or -iso, -vault-key and -pub")
	}
	// a run that fails leaves a medium without a signature, not one with the signature of an earlier run
	if err := dropSignature(iso); err != nil {
		return err
	}
	mb, err := upgrade.ReadPlain(filepath.Join(iso, upgrade.ManifestFile), upgrade.MaxManifest)
	if err != nil {
		return err
	}
	m, err := upgrade.ParseManifest(mb)
	if err != nil {
		return err
	}
	if m.Test && vkey != "" {
		return errors.New("this is a test medium: the release key does not sign it (it can carry the keys of development)")
	}
	// a tree that is not the manifest's is never signed: a signature that was made exists, kept or not
	if err := upgrade.CheckTree(iso, m); err != nil {
		return err
	}
	var sig []byte
	var pk ed25519.PublicKey
	if key != "" {
		priv, err := readPrivate(key)
		if err != nil {
			return err
		}
		sig, pk = upgrade.Sign(priv, mb), priv.Public().(ed25519.PublicKey)
	} else {
		if pk, err = readPublic(pub); err != nil {
			return err
		}
		if sig, err = vaultSign(vkey, ver, upgrade.SignedBytes(mb)); err != nil {
			return err
		}
	}
	if err := upgrade.VerifySignature(mb, sig, []ed25519.PublicKey{pk}); err != nil {
		return errors.New("the signature is not of the public key given: nothing was written")
	}
	sigPath := filepath.Join(iso, upgrade.SignatureFile)
	tmp := sigPath + ".new"
	_ = os.Remove(tmp)
	if err := writeNew(tmp, sig, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, sigPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// what a host would refuse is not published: the tree is checked as a host with this key would
	if _, err := upgrade.Open(iso, []ed25519.PublicKey{pk}); err != nil {
		_ = os.Remove(sigPath)
		return err
	}
	if m.Test {
		_, _ = fmt.Fprintln(stdout, "this is a test medium: a host that runs a release does not take it")
	}
	h := sha256.Sum256(mb)
	_, _ = fmt.Fprintf(stdout, "signed: version %s, %s, %d packages, manifest sha256 %s, key %s\n", m.Version, m.Arch, len(m.Files), hex.EncodeToString(h[:]), upgrade.KeyID(pk))
	return nil
}

func dropSignature(iso string) error {
	for _, n := range []string{upgrade.SignatureFile, upgrade.SignatureFile + ".new"} { // .new: of a run that was killed
		if err := os.Remove(filepath.Join(iso, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("the old signature cannot be removed: %w", err)
		}
	}
	return nil
}

func readPrivate(path string) (ed25519.PrivateKey, error) {
	kf, err := os.Open(path) //nolint:gosec // the release engineer's key
	if err != nil {
		return nil, err
	}
	defer func() { _ = kf.Close() }()
	ki, err := kf.Stat()
	if err != nil || !ki.Mode().IsRegular() || ki.Mode().Perm()&0o077 != 0 || ki.Size() > 256 {
		return nil, errors.New("the key file must be a plain file that only its owner can read")
	}
	kb, err := io.ReadAll(kf)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(string(trimSpace(kb)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("the key file does not hold a key of 64 hex digits")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func readPublic(path string) (ed25519.PublicKey, error) {
	b, err := upgrade.ReadPlain(path, 256)
	if err != nil {
		return nil, err
	}
	k, err := upgrade.ParseKey(b)
	if err != nil {
		return nil, fmt.Errorf("the public key file %w", err)
	}
	return k, nil
}

// pubkey writes the public key of a key in Vault, in the form the hosts read.
func pubkey(args []string, stdout io.Writer) error {
	var vkey, pub string
	var ver int
	if err := flags("pubkey", args, func(f *flag.FlagSet) {
		f.StringVar(&vkey, "vault-key", "", "the key in Vault, MOUNT/KEY")
		f.StringVar(&pub, "pub", "", "the public key file to make")
		f.IntVar(&ver, "key-version", 0, "the version of the key (the latest by default)")
	}); err != nil || vkey == "" || pub == "" || ver < 0 {
		return errors.New("pubkey needs -vault-key and -pub")
	}
	k, err := vaultPublic(vkey, ver)
	if err != nil {
		return err
	}
	if err := writeNew(pub, []byte(hex.EncodeToString(k)+"\n"), 0o644); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, "public key written; its short name is", upgrade.KeyID(k))
	return nil
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == ' ' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}
