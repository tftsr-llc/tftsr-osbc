// SPDX-License-Identifier: AGPL-3.0-only

// Package crl keeps the certificate revocation lists of the authorities that sign the peers' certificates. A list is fetched only from an address the
// configuration names (never from one a certificate carries), is kept only when an authority of the context signed it and it is current, and replaces the kept
// one only when it is not older. The files are what the signalling service reads; the state of what is kept says what the alarms say.
package crl

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"syscall"
	"time"
)

const (
	// MaxList is the most bytes read from one address.
	MaxList = 4 << 20
	// MaxLifetime is the longest a list may say it is valid: a longer one is a list nobody will refresh.
	MaxLifetime = 366 * 24 * time.Hour
	// MaxLists bounds the addresses of a context.
	MaxLists = 16
	// MaxTotal bounds the bytes of all the lists of a context (parsed lists take about eight times their size in memory, and the kept and the new ones are held
	// together): the same limit on both sides, the fetcher and the installer.
	MaxTotal = 8 << 20
	skew     = 5 * time.Minute
	maxCA    = 1 << 20
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Source is one TLS context: where its lists are, and the authorities that must have signed them.
type Source struct {
	Context string   `json:"context"`
	URLs    []string `json:"urls"`
	CAFile  string   `json:"ca_file"`
	// Live marks a context whose lists are read as they are kept (the MSRP relay's): no profile names them, and nothing is to be loaded when they change.
	Live bool `json:"live,omitempty"`
}

// Result says what a refresh did.
type Result struct {
	Kept  bool  // the lists are on disk now (new ones, or the same ones again)
	Lists int   // how many
	Err   error // why the kept ones were not replaced; the words say nothing of the paths
}

// State of what is kept.
type State string

const (
	Missing State = "missing" // nothing kept: a context without a list
	Valid   State = "valid"
	Stale   State = "stale"   // less than a quarter of the life of the first list to end is left: the refresh is failing
	Expired State = "expired" // a list has ended: the signalling service refuses the peers it covers
	Damaged State = "damaged"
)

// Status is the state of a context's kept lists.
type Status struct {
	State      State
	Lists      int
	NextUpdate time.Time // when the first list to end ends
}

var client = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // an address is the one the configuration names, nothing else
}

func checkURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("the address is not an http or https address without credentials")
	}
	return u, nil
}

func fetch(ctx context.Context, s string) ([]byte, error) {
	u, err := checkURL(s)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return nil, errors.New("the request could not be made")
	}
	resp, err := client.Do(req) //nolint:gosec // the address is the one the configuration names, checked above, with no redirect followed
	if err != nil {
		return nil, errors.New("the address could not be reached")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxList+1))
	if err != nil {
		return nil, errors.New("the answer could not be read")
	}
	if len(b) > MaxList {
		return nil, errors.New("the list is too big")
	}
	return b, nil
}

func parseList(b []byte) (*x509.RevocationList, error) {
	if blk, _ := pem.Decode(b); blk != nil && blk.Type == "X509 CRL" {
		b = blk.Bytes
	}
	rl, err := x509.ParseRevocationList(b)
	if err != nil {
		return nil, errors.New("not a revocation list")
	}
	return rl, nil
}

func readCAs(path string) ([]*x509.Certificate, error) {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxCA {
		return nil, errors.New("the CA file cannot be read")
	}
	b, err := os.ReadFile(path) //nolint:gosec // the CA file of a context, a path validated by the configuration
	if err != nil {
		return nil, errors.New("the CA file cannot be read")
	}
	var cas []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, errors.New("the CA file holds a certificate that cannot be read")
		}
		cas = append(cas, c)
	}
	if len(cas) == 0 {
		return nil, errors.New("the CA file holds no certificate")
	}
	return cas, nil
}

// readRegular reads a file that is not a link, a device or a pipe (a pipe would block the reader, a device never ends) and not over max bytes: what the fetcher
// leaves is read by root.
func readRegular(path string, max int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path) //nolint:gosec // a descriptor the call above returned
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, errors.New("not a regular file of a size we read")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("not a regular file of a size we read")
	}
	return b, nil
}

// readKept reads the lists of a file we wrote. A file with anything else in it (a certificate, which the signalling service would take for an authority, or
// bytes that are no block) is not ours: ok is false.
func readKept(dir, name string) (lists []*x509.RevocationList, ok bool) {
	b, err := readRegular(filepath.Join(dir, name+".pem"), 2*MaxTotal) // PEM is a third larger than the lists it holds
	if err != nil {
		return nil, false
	}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return lists, len(bytes.TrimSpace(b)) == 0 && len(lists) > 0
		}
		rl, err := x509.ParseRevocationList(blk.Bytes)
		if blk.Type != "X509 CRL" || err != nil {
			return nil, false
		}
		lists = append(lists, rl)
	}
}

// authorityOf says whether the authority issued the list: the name it carries is the authority's, its key identifier is when both have one, and the signature
// verifies. The signalling service picks a list by the name, so a list that only verifies is not a list of that authority.
func authorityOf(rl *x509.RevocationList, c *x509.Certificate) bool {
	if !bytes.Equal(rl.RawIssuer, c.RawSubject) {
		return false
	}
	if len(rl.AuthorityKeyId) > 0 && len(c.SubjectKeyId) > 0 && !bytes.Equal(rl.AuthorityKeyId, c.SubjectKeyId) {
		return false
	}
	return rl.CheckSignatureFrom(c) == nil
}

// older says whether a list is older than the one kept from the same authority: by number, or by date when either has no number.
func older(n, kept *x509.RevocationList) bool {
	if n.Number != nil && kept.Number != nil {
		return n.Number.Cmp(kept.Number) < 0
	}
	return n.ThisUpdate.Before(kept.ThisUpdate)
}

// weak is a signature that a list is not accepted with.
func weak(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA, x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.PureEd25519:
		return false
	}
	return true
}

// unread says whether a list has a critical extension besides the two this package reads (the number and the authority key identifier): a list scoped in a way
// we do not check (a delta, one for some reasons only) would count as covering an authority it does not.
func unread(rl *x509.RevocationList) bool {
	for _, e := range rl.Extensions {
		if e.Critical && !e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 20}) && !e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 35}) {
			return true
		}
	}
	return false
}

// ownerOK says whether a directory of lists may be owned by uid: by the user that runs, by root, or by the one named (the installer reads what the fetcher
// staged; -1 names none).
func ownerOK(uid, euid, trusted int) bool {
	return uid == euid || uid == 0 || (trusted >= 0 && uid == trusted)
}

// checkDir refuses a directory that is not ours alone: a symbolic link, one owned by another user, or one that the group or others can write. A directory that
// is not there yet is made.
func checkDir(dir string, trusted int) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0o022 != 0 {
		return errors.New("the directory of the lists is not safe")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || !ownerOK(int(st.Uid), os.Geteuid(), trusted) {
		return errors.New("the directory of the lists is not safe")
	}
	return nil
}

// checkAll says whether the lists may be kept for the authorities: each was issued by one of them and is current, signed strongly and without critical
// extensions we do not read, none is older than the one kept from the same authority, and every authority has one.
func checkAll(lists []*x509.RevocationList, cas []*x509.Certificate, kept []*x509.RevocationList, now time.Time) error {
	covered := make([]bool, len(cas))
	for _, rl := range lists {
		signer := -1
		for i, c := range cas {
			if authorityOf(rl, c) {
				if signer < 0 {
					signer = i
				}
				covered[i] = true
			}
		}
		switch {
		case signer < 0:
			return errors.New("no authority of the context issued the list")
		case rl.NextUpdate.IsZero() || !rl.NextUpdate.After(now):
			return errors.New("the list has ended or says nothing of its end")
		case rl.ThisUpdate.After(now):
			return errors.New("the list is not valid yet")
		case rl.NextUpdate.Sub(rl.ThisUpdate) > MaxLifetime:
			return errors.New("the list is valid for too long")
		case weak(rl.SignatureAlgorithm):
			return errors.New("the list is signed with a weak algorithm")
		case unread(rl):
			return errors.New("the list has a critical extension that is not read")
		}
		for _, k := range kept {
			if bytes.Equal(k.RawIssuer, rl.RawIssuer) && authorityOf(k, cas[signer]) && older(rl, k) {
				return errors.New("the list is older than the one kept")
			}
		}
	}
	for _, ok := range covered {
		if !ok {
			return errors.New("an authority of the CA file has no list")
		}
	}
	return nil
}

func encode(lists []*x509.RevocationList) []byte {
	var out []byte
	for _, rl := range lists {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: rl.Raw})...)
	}
	return out
}

// Install takes what the fetcher staged, checks it again against the context's authorities as they are now (the fetcher is the process that talks to the
// network: what it left is not trusted), and installs it in final (the directory the signalling service reads), encoded again from the parsed lists and never
// copied. It says whether the installed file changed.
func Install(staging, final string, src Source, now time.Time, fetcherUID int) (bool, error) {
	if !nameRe.MatchString(src.Context) {
		return false, errors.New("the source is not valid")
	}
	if err := checkDir(staging, fetcherUID); err != nil {
		return false, err
	}
	if fi, err := os.Stat(final); err != nil || !fi.IsDir() {
		return false, errors.New("the directory the lists are installed in is not there") // made by tmpfiles with the group of the signalling service, not here
	}
	if err := checkDir(final, -1); err != nil {
		return false, err
	}
	cas, err := readCAs(src.CAFile)
	if err != nil {
		return false, err
	}
	lists, ok := readKept(staging, src.Context)
	if !ok {
		return false, errors.New("what was staged is not a set of lists")
	}
	kept, _ := readKept(final, src.Context)
	if err := checkAll(lists, cas, kept, now); err != nil {
		return false, err
	}
	out := encode(lists)
	if old, err := os.ReadFile(filepath.Join(final, src.Context+".pem")); err == nil && bytes.Equal(old, out) { //nolint:gosec // our own file, the name checked
		return false, nil
	}
	if err := writeAtomic(final, src.Context+".pem", out); err != nil {
		return false, errors.New("the lists could not be installed")
	}
	return true, nil
}

// Refresh fetches the lists of the source, checks them, and keeps them in dir/<context>.pem when every one is good and every authority of the CA file has one.
// Anything else leaves what is kept as it was.
func Refresh(ctx context.Context, src Source, dir string, now time.Time) Result {
	if !nameRe.MatchString(src.Context) || len(src.URLs) == 0 || len(src.URLs) > MaxLists {
		return Result{Err: errors.New("the source is not valid")}
	}
	cas, err := readCAs(src.CAFile)
	if err != nil {
		return Result{Err: err}
	}
	if err := checkDir(dir, -1); err != nil {
		return Result{Err: err}
	}
	kept, _ := readKept(dir, src.Context)
	var lists []*x509.RevocationList
	total := 0
	for _, u := range src.URLs {
		b, err := fetch(ctx, u)
		if err != nil {
			return Result{Err: err}
		}
		if total += len(b); total > MaxTotal {
			return Result{Err: errors.New("the lists are too big")}
		}
		rl, err := parseList(b)
		if err != nil {
			return Result{Err: err}
		}
		lists = append(lists, rl)
	}
	if err := checkAll(lists, cas, kept, now); err != nil {
		return Result{Err: err}
	}
	if err := writeAtomic(dir, src.Context+".pem", encode(lists)); err != nil {
		return Result{Err: errors.New("the lists could not be kept")}
	}
	return Result{Kept: true, Lists: len(lists)}
}

func writeAtomic(dir, name string, b []byte) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".crl-*")
	if err != nil {
		return err
	}
	fail := func(err error) error { _ = tmp.Close(); _ = os.Remove(tmp.Name()); return err }
	if err := tmp.Chmod(0o644); err != nil { //nolint:gosec // a public list
		return fail(err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}

// Cached says what is kept for a context at the given time.
func Cached(dir, name string, now time.Time) Status {
	if !nameRe.MatchString(name) {
		return Status{State: Damaged}
	}
	if _, err := os.Lstat(filepath.Join(dir, name+".pem")); err != nil {
		return Status{State: Missing}
	}
	if checkDir(dir, -1) != nil {
		return Status{State: Damaged}
	}
	lists, ok := readKept(dir, name)
	if !ok {
		return Status{State: Damaged}
	}
	sort.Slice(lists, func(i, j int) bool { return lists[i].NextUpdate.Before(lists[j].NextUpdate) })
	first := lists[0]
	st := Status{State: Valid, Lists: len(lists), NextUpdate: first.NextUpdate}
	switch left, life := first.NextUpdate.Sub(now), first.NextUpdate.Sub(first.ThisUpdate); {
	case left <= 0:
		st.State = Expired
	case left < life/4:
		st.State = Stale
	}
	return st
}

// Kept says, for each context, whether a list that is still good is kept for the authorities it has now: valid or stale (not ended, and valid already), every list
// issued by an authority of the CA file as it is today and every authority with a list. A list kept for other authorities, or damaged, is not named; neither is
// one that has ended, so that the peers are not all refused for a list nobody could refresh (the alarm says it). What the signalling service has loaded stays
// until it is told to load again: a list that ends meanwhile refuses the peers it covers until then.
func Kept(dir string, srcs []Source, now time.Time) map[string]bool {
	out := map[string]bool{}
	for _, s := range srcs {
		if st := Cached(dir, s.Context, now); (st.State != Valid && st.State != Stale) || len(s.URLs) == 0 {
			continue
		}
		cas, err := readCAs(s.CAFile)
		lists, ok := readKept(dir, s.Context)
		if err != nil || !ok {
			continue
		}
		covered := make([]bool, len(cas))
		good := true
		for _, rl := range lists {
			issued := false
			for i, c := range cas {
				if authorityOf(rl, c) {
					issued, covered[i] = true, true
				}
			}
			if !issued || rl.ThisUpdate.After(now) {
				good = false
			}
		}
		for _, c := range covered {
			good = good && c
		}
		if good {
			out[s.Context] = true
		}
	}
	return out
}

// CertificatesOnly returns the certificates of a file of PEM blocks, and nothing else of it: what is copied for the fetcher (a file that holds a key besides the
// authorities must not hand the key over).
func CertificatesOnly(b []byte) ([]byte, error) {
	var out []byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			out = append(out, pem.EncodeToMemory(blk)...)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate")
	}
	return out, nil
}
