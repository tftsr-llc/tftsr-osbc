// SPDX-License-Identifier: AGPL-3.0-only

package crl

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ListFile answers, for a program that checks certificates itself (the MSRP relay), whether the lists kept in a file of the installer revoke one. The file is
// read again when it is replaced, so a new list needs no restart. What was last read is kept when the file cannot be read, until it ends by itself.
type ListFile struct {
	dir, name string
	// Logf, when set, is told why the file cannot be read, once for each new reason.
	Logf func(format string, args ...any)

	mu     sync.Mutex
	stamp  stamp
	failed time.Time // when the file of stamp could not be read; zero: it was read
	said   string
	reads  int
	lists  []*listed
}

// rereadFailed is how long a file that could not be read is left alone while it is not replaced.
const rereadFailed = time.Minute

type stamp struct {
	ino  uint64
	size int64
	mod  time.Time
}

// listed is one list with its serial numbers and the authorities whose signature on it has been checked (a list is large: it is verified once).
type listed struct {
	rl      *x509.RevocationList
	serials map[string]bool
	signer  map[[sha256.Size]byte]bool
}

// NewListFile is the lists of path (<directory>/<context>.pem).
func NewListFile(path string) *ListFile {
	return &ListFile{dir: filepath.Dir(path), name: strings.TrimSuffix(filepath.Base(path), ".pem")}
}

// errno is what the system said, without the path (which the log line has already).
func errno(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return "an error"
}

// fail reports why the lists are not read, once for each new reason.
func (f *ListFile) fail(why string) {
	if f.Logf != nil && why != f.said {
		held := "nothing was read before: certificates of this authority are not checked for revocation"
		if len(f.lists) > 0 {
			held = "the lists read before stay in force until they end"
		}
		f.Logf("revocation list %s: %s; %s", filepath.Join(f.dir, f.name+".pem"), why, held)
	}
	f.said = why
}

func (f *ListFile) load(now time.Time) {
	fi, err := os.Stat(filepath.Join(f.dir, f.name+".pem"))
	if errors.Is(err, os.ErrNotExist) {
		return // not fetched yet: the alarms of the lists say it
	}
	if err != nil {
		f.fail("it cannot be reached: " + errno(err))
		return
	}
	s := stamp{size: fi.Size(), mod: fi.ModTime()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		s.ino = uint64(st.Ino) //nolint:unconvert // the type differs by platform
	}
	if s == f.stamp && (f.failed.IsZero() || now.Sub(f.failed) < rereadFailed) {
		return
	}
	f.stamp, f.failed = s, now
	f.reads++
	if checkDir(f.dir, -1) != nil {
		f.fail("its directory is not safe")
		return
	}
	lists, ok := readKept(f.dir, f.name)
	if !ok {
		f.fail("it cannot be read as revocation lists")
		return
	}
	f.failed, f.said, f.lists = time.Time{}, "", nil
	for _, rl := range lists {
		l := &listed{rl: rl, serials: make(map[string]bool, len(rl.RevokedCertificateEntries)), signer: map[[sha256.Size]byte]bool{}}
		for _, e := range rl.RevokedCertificateEntries {
			l.serials[e.SerialNumber.String()] = true
		}
		// the serial numbers are what is asked: the parsed entries of a large list would be held several times over
		rl.RevokedCertificateEntries, rl.RevokedCertificates = nil, nil //nolint:staticcheck // the deprecated copy is dropped too
		f.lists = append(f.lists, l)
	}
}

// State says whether lists are held, why the file as it is now is not read, and when the first of the held lists ends.
func (f *ListFile) State(now time.Time) (loaded bool, why string, next time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.load(now)
	for _, l := range f.lists {
		if next.IsZero() || l.rl.NextUpdate.Before(next) {
			next = l.rl.NextUpdate
		}
	}
	return len(f.lists) > 0 && next.After(now), f.said, next
}

// Revoked says whether a certificate of a verified chain (the peer's first, the authority last) is on a current list of the one that issued it. An issuer
// without a current list is not checked.
func (f *ListFile) Revoked(chain []*x509.Certificate, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.load(now)
	for i := 0; i+1 < len(chain); i++ {
		c, issuer := chain[i], chain[i+1]
		id := sha256.Sum256(issuer.Raw)
		for _, l := range f.lists {
			if !l.serials[c.SerialNumber.String()] || l.rl.ThisUpdate.After(now.Add(skew)) || !l.rl.NextUpdate.After(now) || weak(l.rl.SignatureAlgorithm) || unread(l.rl) {
				continue
			}
			signed, known := l.signer[id]
			if !known {
				signed = authorityOf(l.rl, issuer)
				l.signer[id] = signed
			}
			if signed {
				return true
			}
		}
	}
	return false
}
