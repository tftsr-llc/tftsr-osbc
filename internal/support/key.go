// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed" // the public key of support
	"encoding/pem"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// supportPub is the key every bundle is sealed with: a line "Key-Id: NAME-vN" (N is the version of the key in Vault) and the public key in PEM, compiled into the
// program, so that a host cannot be told to seal for somebody else.
//
// THE FILE IN THE REPOSITORY IS A TEST KEY: its private half is in testdata, so that development builds can be tried. `make release-check` refuses it. The real key
// takes its place with no change of code (docs/SUPPORT-BUNDLE.md).
//
//go:embed support.pub
var supportPub string

// PublicKey is a key to seal with, and its id.
type PublicKey struct {
	ID  string
	Key *rsa.PublicKey
}

// Test says that the key is one of the development builds: what is sealed with it is not protected.
func (k PublicKey) Test() bool { return strings.HasPrefix(k.ID, "test-") }

// VaultVersion is the version of the key in Vault, from its id.
func VaultVersion(id string) int {
	if !keyIDRE.MatchString(id) {
		return 0
	}
	n, err := strconv.Atoi(id[strings.LastIndex(id, "-v")+2:])
	if err != nil {
		return 0
	}
	return n
}

// Key is the key built into this program.
func Key() (PublicKey, error) { return ParseKey(supportPub) }

var keyIDLine = regexp.MustCompile(`(?m)^Key-Id: (\S+)\s*$`)

// ParseKey reads a key file: its id and an RSA public key of 4096 bits.
func ParseKey(s string) (PublicKey, error) {
	ids := keyIDLine.FindAllStringSubmatch(s, -1)
	if len(ids) != 1 || !keyIDRE.MatchString(ids[0][1]) {
		return PublicKey{}, errors.New("support: the key file does not name its key with one line \"Key-Id: NAME-vN\"")
	}
	b, rest := pem.Decode([]byte(s))
	if b == nil || b.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
		return PublicKey{}, errors.New("support: the key file does not hold one public key in PEM")
	}
	p, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return PublicKey{}, errors.New("support: the public key cannot be read")
	}
	k, ok := p.(*rsa.PublicKey)
	if !ok || k.N.BitLen() != 4096 {
		return PublicKey{}, errors.New("support: the public key is not an RSA key of 4096 bits")
	}
	return PublicKey{ID: ids[0][1], Key: k}, nil
}

// PrivateKey unwraps with a private key in a file: for the test key. The real key never leaves Vault.
func PrivateKey(pemText []byte) (Unwrap, error) {
	b, _ := pem.Decode(pemText)
	if b == nil {
		return nil, errors.New("support: the file holds no private key in PEM")
	}
	p, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		if p, err = x509.ParsePKCS1PrivateKey(b.Bytes); err != nil {
			return nil, errors.New("support: the private key cannot be read")
		}
	}
	k, ok := p.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("support: the private key is not an RSA key")
	}
	return func(h Header) ([]byte, error) {
		key, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, k, h.WrappedKey, nil)
		if err != nil {
			return nil, errors.New("support: this key does not open the bundle (it was sealed for " + h.KeyID + ", or its header was changed)")
		}
		return key, nil
	}, nil
}
