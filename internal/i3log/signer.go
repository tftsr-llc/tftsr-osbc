// SPDX-License-Identifier: AGPL-3.0-only

package i3log

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"os"
	"syscall"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
)

const (
	maxChain   = 10       // certificates in x5c (the Logging Service reads at most this many)
	maxKeyFile = 64 << 10 // key and chain files
	maxX5U     = 2048
)

var oidEd448 = asn1.ObjectIdentifier{1, 3, 101, 113}

// SignerConfig names the files of a signer. A certificate by value (x5c, the whole chain) is the default; with X5U the header carries the URL
// instead, with the certificate's SHA-256 thumbprint (x5t#256), and the URL must serve the chain.
type SignerConfig struct {
	KeyFile   string // PKCS#8 PEM, an Ed448 key
	ChainFile string // PEM certificates, the signer's first, then the intermediates up to the one signed by the trusted root
	X5U       string // https URL that is stable for years (5.10); empty: by value
}

// Signer signs LogEvents with Ed448 and describes the signer's certificate in the protected header.
type Signer struct {
	key       ed448.PrivateKey
	protected string // the protected header, base64url: the same for every event
	thumb     string
	notAfter  time.Time
}

// Thumbprint is the base64url SHA-256 of the signer's certificate (x5t#256).
func (s *Signer) Thumbprint() string { return s.thumb }

// NotAfter is the end of the signer certificate's validity: renew before.
func (s *Signer) NotAfter() time.Time { return s.notAfter }

// String and MarshalJSON never show the key.
func (*Signer) String() string                 { return "i3log.Signer(Ed448)" }
func (s *Signer) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

var (
	errKeyFile   = errors.New("i3log: the key file cannot be read or is not a PKCS#8 Ed448 key")
	errChainFile = errors.New("i3log: the certificate file cannot be read or holds no usable certificate chain")
)

// readBounded reads a file of at most maxKeyFile bytes. A private file (the key) must be a regular file that is not writable by group or others and
// not readable by others, owned by the service's user or root, and is opened with O_NOFOLLOW: a key that is a symbolic link is refused (a certificate
// chain is public and may be one).
func readBounded(path string, private bool) ([]byte, error) {
	flags := os.O_RDONLY | syscall.O_NONBLOCK // a pipe must not hold the start
	if private {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flags, 0) //nolint:gosec // an operator-configured file
	if err != nil {
		return nil, errors.New("cannot be opened")
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || private && (st.Mode().Perm()&0o027 != 0 || !ownedByUs(st)) {
		return nil, errors.New("is not a regular file with a private mode and an owner of this service")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil || len(b) > maxKeyFile {
		return nil, errors.New("cannot be read")
	}
	return b, nil
}

func parseKey(b []byte) (ed448.PrivateKey, error) {
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errKeyFile
	}
	var info struct {
		Version int
		Alg     pkix.AlgorithmIdentifier
		Key     []byte
	}
	if r, err := asn1.Unmarshal(blk.Bytes, &info); err != nil || len(r) != 0 || info.Version != 0 || !info.Alg.Algorithm.Equal(oidEd448) {
		return nil, errKeyFile
	}
	var seed []byte
	if r, err := asn1.Unmarshal(info.Key, &seed); err != nil || len(r) != 0 || len(seed) != ed448.SeedSize {
		return nil, errKeyFile
	}
	return ed448.NewKeyFromSeed(seed), nil
}

func parseChain(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		blk, rest := pem.Decode(b)
		if blk == nil {
			if len(bytes.TrimSpace(b)) != 0 {
				return nil, errChainFile
			}
			break
		}
		if blk.Type != "CERTIFICATE" || len(out) == maxChain {
			return nil, errChainFile
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, errChainFile
		}
		out = append(out, c)
		b = rest
	}
	if len(out) == 0 {
		return nil, errChainFile
	}
	return out, nil
}

// leafKey reads the Ed448 public key from the certificate: Go's x509 parses such a certificate but gives no key.
func leafKey(c *x509.Certificate) (ed448.PublicKey, bool) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil || len(rest) != 0 {
		return nil, false
	}
	if !spki.Algorithm.Algorithm.Equal(oidEd448) || len(spki.PublicKey.Bytes) != ed448.PublicKeySize {
		return nil, false
	}
	return ed448.PublicKey(spki.PublicKey.Bytes), true
}

func checkX5U(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !visibleASCII(raw, maxX5U) || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return errors.New("i3log: x5u must be an https URL without credentials or fragment")
	}
	return nil
}

// checkChain refuses a chain that is not one: every certificate must be valid now, each must be issued by the next (by name, and by key identifier
// where both give one), and the first must be allowed to sign. Go cannot check an Ed448 signature on a certificate, so the signatures are left to the
// Logging Service.
func checkChain(chain []*x509.Certificate, now time.Time) error {
	for i, c := range chain {
		if now.Before(c.NotBefore) {
			return errors.New("i3log: a certificate of the chain is not valid yet")
		}
		if !now.Before(c.NotAfter) {
			return errors.New("i3log: a certificate of the chain has expired")
		}
		if i+1 < len(chain) {
			next := chain[i+1]
			if !bytes.Equal(c.RawIssuer, next.RawSubject) ||
				len(c.AuthorityKeyId) > 0 && len(next.SubjectKeyId) > 0 && !bytes.Equal(c.AuthorityKeyId, next.SubjectKeyId) {
				return errors.New("i3log: the certificates are not a chain, each issued by the next")
			}
		}
	}
	if chain[0].KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("i3log: the signer certificate does not allow digital signatures")
	}
	return nil
}

// LoadSigner reads the key and the chain, and refuses a key that is not the leaf certificate's, an expired leaf, a chain over ten certificates and
// anything that is not Ed448 in the key.
func LoadSigner(c SignerConfig) (*Signer, error) {
	if c.X5U != "" {
		if err := checkX5U(c.X5U); err != nil {
			return nil, err
		}
	}
	kb, err := readBounded(c.KeyFile, true)
	if err != nil {
		return nil, errKeyFile
	}
	key, err := parseKey(kb)
	if err != nil {
		return nil, err
	}
	cb, err := readBounded(c.ChainFile, false)
	if err != nil {
		return nil, errChainFile
	}
	chain, err := parseChain(cb)
	if err != nil {
		return nil, err
	}
	pub, ok := leafKey(chain[0])
	if !ok || !bytes.Equal(pub, key.Public().(ed448.PublicKey)) {
		return nil, errors.New("i3log: the first certificate is not the certificate of the key")
	}
	if err := checkChain(chain, time.Now()); err != nil {
		return nil, err
	}
	h := sha256.Sum256(chain[0].Raw)
	thumb := base64.RawURLEncoding.EncodeToString(h[:])
	hdr := map[string]any{"alg": AlgEdDSA, "x5t#256": thumb}
	if c.X5U != "" {
		hdr["x5u"] = c.X5U
	} else {
		x5c := make([]string, len(chain))
		for i, cert := range chain {
			x5c[i] = base64.StdEncoding.EncodeToString(cert.Raw) // x5c is standard base64, not base64url (RFC 7515 4.1.6)
		}
		hdr["x5c"] = x5c
	}
	hb, err := json.Marshal(hdr)
	if err != nil {
		return nil, errChainFile
	}
	return &Signer{key: key, protected: base64.RawURLEncoding.EncodeToString(hb), thumb: thumb, notAfter: chain[0].NotAfter}, nil
}

// ownedByUs says whether the file belongs to the user this process runs as, or to root.
func ownedByUs(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && (int(sys.Uid) == os.Geteuid() || sys.Uid == 0)
}
