// SPDX-License-Identifier: AGPL-3.0-only

// Package tlspair says whether the certificate and the private key the signalling service uses together are a pair. Kamailio does not say so in time: its check
// (kamailio -c) does not read them and accepts any, a reload of the profile (tls.reload) refuses them and keeps the ones it has, and a start with a certificate and a
// key that do not match ends at once, with the TLS listener and every other one (docs/CONFIG.md, "TLS").
package tlspair

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// maxFile is the most that is read of a file.
const maxFile = 1 << 20

var (
	// ErrMismatch says that a key is not the certificate's.
	ErrMismatch = errors.New("the private key does not belong to the certificate")
	// ErrNoBlock says that a file was read and that nothing in it begins as a certificate or a key does (it is empty, or cut): nothing can load it.
	ErrNoBlock = errors.New("holds no certificate or key")
	// ErrNotJudged says that a certificate or a key could not be read here, so nothing is known of the pair.
	ErrNotJudged = errors.New("whether they are a pair cannot be said")
)

// Pair is the paths of a certificate and its key.
type Pair struct{ Cert, Key string }

// InUse is the pairs a TLS profile (the generated tls.cfg) names, each once.
func InUse(profile string) []Pair {
	var out []Pair
	var p Pair
	end := func() {
		if p.Cert != "" && p.Key != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
		p = Pair{}
	}
	for _, line := range strings.Split(profile, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			end()
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		switch strings.TrimSpace(k) {
		case "certificate":
			p.Cert = filepath.Clean(strings.TrimSpace(v))
		case "private_key":
			p.Key = filepath.Clean(strings.TrimSpace(v))
		}
	}
	end()
	return out
}

// Check compares the key with the first certificate of a file, which is the SBC's own (the others are its chain). ErrMismatch is said only when both were read and
// differ, and ErrNoBlock when a file is empty or cut. Whatever else cannot be read here is ErrNotJudged, because the signalling service reads forms that this library does not, and a pair that works must not be
// refused.
func Check(cert, key []byte) error {
	cb, err := block(cert, func(t string) bool {
		return t == "CERTIFICATE" || t == "TRUSTED CERTIFICATE" || t == "X509 CERTIFICATE"
	})
	kb, kerr := block(key, func(t string) bool { return strings.HasSuffix(t, "PRIVATE KEY") })
	if kerr != nil && (err == nil || errors.Is(kerr, ErrNoBlock)) { // what is certain is said before what is not
		return fmt.Errorf("the key file %w", kerr)
	}
	if err != nil {
		return fmt.Errorf("the certificate file %w", err)
	}
	c, err := x509.ParseCertificate(cb.Bytes)
	if err != nil { // its reason is not passed on
		return fmt.Errorf("the certificate is of an unknown form: %w", ErrNotJudged)
	}
	k := parseKey(kb.Bytes)
	pub, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if k == nil || !ok {
		return fmt.Errorf("the key is of an unknown form: %w", ErrNotJudged)
	}
	if !pub.Equal(k.Public()) {
		return ErrMismatch
	}
	return nil
}

// block is the first block of a kind. The decoder passes over a block that it cannot read, so the beginnings are counted: with one missing, the first block found may
// not be the first of the file. A UTF-8 byte order mark at the start is no part of the text.
func block(b []byte, want func(string) bool) (*pem.Block, error) {
	b = bytes.TrimPrefix(b, []byte("\ufeff"))
	begins, n := bytes.Count(b, []byte("-----BEGIN")), 0
	if begins == 0 {
		return nil, ErrNoBlock
	}
	var found *pem.Block
	for {
		var x *pem.Block
		if x, b = pem.Decode(b); x == nil {
			break
		}
		if n++; found == nil && want(x.Type) {
			found = x
		}
	}
	switch {
	case n != begins:
		return nil, fmt.Errorf("holds a block that cannot be read: %w", ErrNotJudged)
	case found == nil:
		return nil, fmt.Errorf("does not hold what its name says: %w", ErrNotJudged)
	}
	return found, nil
}

func parseKey(der []byte) crypto.Signer {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		s, _ := k.(crypto.Signer)
		return s
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k
	}
	return nil
}

// CheckProfile checks the files of every pair of a profile, found under root. The error is for a pair that does not match and a file that is missing or empty; note gets each pair
// that is not judged. Both name the paths and nothing of what is in the files.
func CheckProfile(root, profile string, note func(error)) error {
	for _, p := range InUse(profile) {
		cert, err := read(root, p.Cert)
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("the TLS file %s is missing", p.Cert)
		}
		key, kerr := read(root, p.Key)
		if errors.Is(kerr, fs.ErrNotExist) {
			return fmt.Errorf("the TLS file %s is missing", p.Key)
		}
		if err == nil {
			err = kerr
		}
		if err == nil {
			err = Check(cert, key)
		}
		if err == nil {
			continue
		}
		err = fmt.Errorf("the TLS certificate %s and the private key %s: %w", p.Cert, p.Key, err)
		if errors.Is(err, ErrMismatch) || errors.Is(err, ErrNoBlock) {
			return err
		}
		note(err)
	}
	return nil
}

// read is the content of a file; an error is fs.ErrNotExist or ErrNotJudged.
func read(root, path string) ([]byte, error) {
	f, err := os.OpenFile(filepath.Join(root, path), os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // a validated file name of the configuration
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, fmt.Errorf("a file cannot be opened: %w", ErrNotJudged)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFile {
		return nil, fmt.Errorf("a file is not a plain file of a size that is read: %w", ErrNotJudged)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		return nil, fmt.Errorf("a file cannot be read: %w", ErrNotJudged)
	}
	return b, nil
}
