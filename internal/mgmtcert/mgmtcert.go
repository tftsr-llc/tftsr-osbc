// SPDX-License-Identifier: AGPL-3.0-only

// Package mgmtcert makes what the certificate of the web interface and the API needs: the private key of the node, a signing request for it, or a certificate
// signed by the key itself. The names go into the subject alternative names, the only ones clients look at. The private key is written to its file and nowhere
// else: no function gives its bytes back.
package mgmtcert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	maxKeyFile = 64 << 10
	maxCN      = 64 // the limit of a common name (X.520)
	// selfSignedYears is how long a self-signed certificate lasts: some clients refuse one of more than 825 days.
	selfSignedYears = 2
)

// dnsRE is a DNS name whose last label is not a number (such a one is a mistyped address).
var dnsRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*([a-z]([a-z0-9-]{0,61}[a-z0-9])?|[0-9][a-z0-9-]{0,61}[a-z])$`)

// Names are the names and addresses a certificate is for.
type Names struct {
	DNS []string
	IPs []netip.Addr
}

// Add adds a DNS name or an IP address, once.
func (n *Names) Add(s string) error {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		if a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return fmt.Errorf("%s is not an address a certificate can be for", s)
		}
		if !slices.Contains(n.IPs, a) {
			n.IPs = append(n.IPs, a)
		}
		return nil
	}
	d := strings.ToLower(s)
	if len(d) > 253 || !dnsRE.MatchString(d) {
		return fmt.Errorf("%.80q is not a DNS name or an IP address", s)
	}
	if !slices.Contains(n.DNS, d) {
		n.DNS = append(n.DNS, d)
	}
	return nil
}

func (n Names) list() []string {
	out := slices.Clone(n.DNS)
	for _, a := range n.IPs {
		out = append(out, a.String())
	}
	return out
}

func (n Names) String() string { return strings.Join(n.list(), ", ") }

func (n Names) ips() []net.IP {
	var out []net.IP
	for _, a := range n.IPs {
		out = append(out, a.AsSlice())
	}
	return out
}

func (n Names) subject() (pkix.Name, error) {
	l := n.list()
	if len(l) == 0 {
		return pkix.Name{}, errors.New("a certificate needs at least one name or address")
	}
	if len(l[0]) > maxCN {
		return pkix.Name{}, nil // the alternative names are what counts
	}
	return pkix.Name{CommonName: l[0]}, nil
}

// Missing are the names the certificate is not valid for.
func Missing(c *x509.Certificate, n Names) []string {
	var out []string
	for _, s := range n.list() {
		if c.VerifyHostname(s) != nil {
			out = append(out, s)
		}
	}
	return out
}

// Request makes a signing request (PEM) for the names, signed by the key.
func Request(n Names, key crypto.Signer) ([]byte, error) {
	sub, err := n.subject()
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: sub, DNSNames: n.DNS, IPAddresses: n.ips()}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// SelfSigned makes a server certificate (PEM) for the names, signed by the key itself. It cannot sign other certificates.
func SelfSigned(n Names, key crypto.Signer, now time.Time) ([]byte, error) {
	sub, err := n.subject()
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	// from a day ago: the clock of a client may be a little behind
	c := &x509.Certificate{SerialNumber: serial, Subject: sub, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(selfSignedYears, 0, 0), DNSNames: n.DNS,
		IPAddresses: n.ips(), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func newKey() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

// Key reads the private key in the file, or makes one there when there is no file (made is true then). The file must be a plain file (not a link) of the user
// uid, closed to everyone else, which is what the service asks of it; a new one is made that way. An existing file is never changed.
func Key(path string, uid int) (key crypto.Signer, made bool, err error) {
	key, err = ReadKey(path, uid)
	if !errors.Is(err, fs.ErrNotExist) {
		return key, false, err
	}
	key, err = makeKey(path, uid)
	return key, err == nil, err
}

// ReadKey reads the private key in the file, under the rules of Key.
func ReadKey(path string, uid int) (crypto.Signer, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the operator's path
	if err != nil {
		return nil, fmt.Errorf("private key: %w (a link is refused)", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular() || fi.Size() > maxKeyFile:
		return nil, fmt.Errorf("private key %s is not a regular file of a key's size", path)
	case fi.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("private key %s (mode %04o) can be used by its group or others: use 0600", path, fi.Mode().Perm())
	case !ok || int(st.Uid) != uid:
		return nil, fmt.Errorf("private key %s is not owned by the user of the service", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile))
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	return parseKey(b, path)
}

// parseKey reads the first private key of the PEM text, in the forms openssl writes. An error never holds any of the text.
func parseKey(b []byte, path string) (crypto.Signer, error) {
	for {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil {
			return nil, fmt.Errorf("private key %s holds no unencrypted PEM private key", path)
		}
		var k any
		var err error
		switch blk.Type {
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(blk.Bytes)
		default: // openssl puts the parameters of the curve first
			continue
		}
		s, ok := k.(crypto.Signer)
		if err != nil || !ok {
			return nil, fmt.Errorf("private key %s cannot be read as a key that signs", path)
		}
		return s, nil
	}
}

func makeKey(path string, uid int) (crypto.Signer, error) {
	k, err := newKey()
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	// O_EXCL follows no link and takes no file that somebody else made
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // the operator's path
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	err = func() error {
		if uid != os.Geteuid() {
			if err := f.Chown(uid, -1); err != nil {
				return err
			}
		}
		if _, err := io.Copy(f, bytes.NewReader(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))); err != nil {
			return err
		}
		return f.Sync()
	}()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("private key: %w", err)
	}
	return k, nil
}
