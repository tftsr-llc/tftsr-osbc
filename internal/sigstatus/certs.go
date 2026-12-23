// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/tlspair"
)

// TLSConfig is the generated TLS configuration of the signalling service (paths only: no key material), and CertDir the directory the certificates and CA files
// are kept in (internal/config/tls.go): variables so that the tests can point them elsewhere.
var (
	TLSConfig = "/etc/kamailio/tls.cfg"
	CertDir   = "/etc/osbc/tls/"
)

// CertInfo is one certificate of a file the TLS configuration names: when it ends, so that the management service can alarm before it does.
// Errors are a fixed set of words (missing, permission denied, not a regular file, too large, no certificate, malformed certificate, cannot be read,
// too many certificates, and the words of a pair, PairMismatch, PairNoKey and PairNoBlock): the status is readable by every local user, and a system error text names paths.
type CertInfo struct {
	File        string    `json:"file"`
	Role        string    `json:"role"` // "certificate" (the SBC's own, and its chain) or "ca" (what it trusts)
	Subject     string    `json:"subject,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"` // the first 16 hex digits of the SHA-256 of the certificate: its identity in an alarm key
	NotBefore   time.Time `json:"not_before,omitempty"`
	NotAfter    time.Time `json:"not_after,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// The words of a certificate whose key is not there or is another one's, or where one of the two files is empty: the signalling service would not start with it.
const (
	PairMismatch = "does not match its private key"
	PairNoKey    = "its private key is missing"
	PairNoBlock  = "the file or that of its private key holds no certificate or key"
)

const (
	maxCerts    = 64
	maxCertFile = 1 << 20
	maxSubject  = 64
)

// ReadCerts reads the end dates of the certificates the TLS configuration names (`certificate =` and `ca_list =`). Only files under dir are opened (a symbolic
// link is not followed, and only a regular file is read, without blocking), a file once, and only the certificate blocks of it are parsed. A file that cannot be read,
// or holds no certificate, is an entry with an error; more than maxCerts certificates end in an entry that says so (the files of the SBC's own certificates are read
// first, so it is the CA bundles that are cut). A configuration that is not there has no certificates to watch (nil, nil); one that cannot be read is an error, so that
// nothing is taken for gone.
func ReadCerts(cfgPath, dir string) ([]CertInfo, error) {
	b, err := os.ReadFile(cfgPath) //nolint:gosec // the generated configuration of the signalling service
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	dir = strings.TrimRight(dir, "/") + "/"
	type want struct{ file, role string }
	var own, trusted []want
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		role := ""
		switch strings.TrimSpace(k) {
		case "certificate":
			role = "certificate"
		case "ca_list":
			role = "ca"
		default:
			continue
		}
		p := filepath.Clean(strings.TrimSpace(v))
		if !strings.HasPrefix(p, dir) || seen[p] {
			continue // not a file of the certificate directory: not opened
		}
		seen[p] = true
		if role == "certificate" {
			own = append(own, want{p, role})
		} else {
			trusted = append(trusted, want{p, role})
		}
	}
	var out []CertInfo
	for _, p := range tlspair.InUse(string(b)) { // first, so that the limit does not hide it
		if word := pairWord(p, dir); word != "" {
			out = append(out, CertInfo{File: p.Cert, Role: "certificate", Error: word})
		}
	}
	for _, f := range append(own, trusted...) {
		certs, word := readCertFile(f.file, maxCerts-len(out))
		if word != "" {
			out = append(out, CertInfo{File: f.file, Role: f.role, Error: word})
			continue
		}
		for _, c := range certs {
			out = append(out, CertInfo{File: f.file, Role: f.role, Subject: clipName(c.Subject.CommonName), Fingerprint: fingerprint(c), NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC()})
		}
		if len(out) >= maxCerts {
			return append(out[:maxCerts], CertInfo{File: f.file, Role: f.role, Error: "too many certificates"}), nil
		}
	}
	return out, nil
}

func fingerprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:8])
}

// clipName keeps a name short and printable: a certificate's names are the peer's, and the status is published.
func clipName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if b.Len()+len(string(r)) > maxSubject {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// pairWord compares a certificate with its key; a pair that cannot be judged (a key this process may not read, a form it does not know) says nothing.
func pairWord(p tlspair.Pair, dir string) string {
	if !strings.HasPrefix(p.Cert, dir) || !strings.HasPrefix(p.Key, dir) {
		return ""
	}
	cert, word := readRaw(p.Cert)
	if word != "" {
		return "" // said by the entry of the file
	}
	key, word := readRaw(p.Key)
	switch {
	case word == "missing":
		return PairNoKey
	case word != "":
		return ""
	}
	switch err := tlspair.Check(cert, key); {
	case errors.Is(err, tlspair.ErrMismatch):
		return PairMismatch
	case errors.Is(err, tlspair.ErrNoBlock):
		return PairNoBlock
	}
	return ""
}

// readCertFile returns the distinct certificates of a file (at most room of them), or one of the fixed words.
func readCertFile(path string, room int) ([]*x509.Certificate, string) {
	raw, word := readRaw(path)
	if word != "" {
		return nil, word
	}
	var certs []*x509.Certificate
	have := map[string]bool{}
	bad := 0
	for rest := raw; len(certs) < room; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue // a private key in the same file is skipped
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			bad++ // Go is stricter than the library that loads the file: one block it cannot read does not hide the others
			continue
		}
		if fp := fingerprint(c); !have[fp] {
			have[fp] = true
			certs = append(certs, c)
		}
	}
	switch {
	case len(certs) > 0:
		return certs, ""
	case bad > 0:
		return nil, "malformed certificate"
	}
	return nil, "no certificate"
}

// readRaw reads a regular file, without following a link or waiting, or says one of the fixed words.
func readRaw(path string) ([]byte, string) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return nil, "missing"
		case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return nil, "permission denied"
		case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENXIO):
			return nil, "not a regular file"
		}
		return nil, "cannot be read"
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, "not a regular file"
	}
	if fi.Size() > maxCertFile {
		return nil, "too large"
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCertFile+1))
	if err != nil {
		return nil, "cannot be read"
	}
	if len(raw) > maxCertFile {
		return nil, "too large"
	}
	return raw, ""
}
