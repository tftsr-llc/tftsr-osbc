// SPDX-License-Identifier: AGPL-3.0-only

// Package tlspair says whether the certificate and the private key the signalling service uses together are a pair. Kamailio does not say so in time: its check
// (kamailio -c) does not read them and accepts any, a reload of the profile (tls.reload) refuses them and keeps the ones it has, and a start with a certificate and a
// key that do not match ends at once, with the TLS listener and every other one (docs/CONFIG.md, "TLS").
package tlspair

import (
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

// ErrMismatch says that a key is not the certificate's.
var ErrMismatch = errors.New("the private key does not belong to the certificate")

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

// Check compares the key with the first certificate of a file, which is the SBC's own (the others are its chain). A file without a certificate or a key is an error;
// one whose block this library cannot read is not, because the signalling service reads forms that this one does not.
func Check(cert, key []byte) error {
	cb := block(cert, func(t string) bool {
		return t == "CERTIFICATE" || t == "TRUSTED CERTIFICATE" || t == "X509 CERTIFICATE"
	})
	if cb == nil {
		return errors.New("the certificate file holds no certificate")
	}
	kb := block(key, func(t string) bool { return strings.HasSuffix(t, "PRIVATE KEY") })
	if kb == nil {
		return errors.New("the key file holds no private key")
	}
	c, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil //nolint:nilerr // not ours to judge, see above
	}
	k := parseKey(kb.Bytes)
	pub, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if k == nil || !ok {
		return nil
	}
	if !pub.Equal(k.Public()) {
		return ErrMismatch
	}
	return nil
}

func block(b []byte, want func(string) bool) *pem.Block {
	for {
		var x *pem.Block
		if x, b = pem.Decode(b); x == nil || want(x.Type) {
			return x
		}
	}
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

// CheckProfile checks the files of every pair of a profile, found under root. The error names the paths and nothing of what is in them. A file that is there and that
// this process may not read is not judged.
func CheckProfile(root, profile string) error {
	for _, p := range InUse(profile) {
		cert, err := read(root, p.Cert)
		if err != nil {
			return err
		}
		key, err := read(root, p.Key)
		if err != nil {
			return err
		}
		if cert == nil || key == nil {
			continue
		}
		if err := Check(cert, key); err != nil {
			return fmt.Errorf("the TLS certificate %s and the private key %s: %w", p.Cert, p.Key, err)
		}
	}
	return nil
}

// read is the content of a file; nil with no error when this process may not read it.
func read(root, path string) ([]byte, error) {
	f, err := os.OpenFile(filepath.Join(root, path), os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // a validated file name of the configuration
	if errors.Is(err, fs.ErrPermission) {
		return nil, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("the TLS file %s is missing", path)
	}
	if err != nil {
		return nil, fmt.Errorf("the TLS file %s cannot be read", path)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFile {
		return nil, fmt.Errorf("the TLS file %s is not a plain file of a size that is read", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		return nil, fmt.Errorf("the TLS file %s cannot be read", path)
	}
	if b == nil {
		b = []byte{}
	}
	return b, nil
}
