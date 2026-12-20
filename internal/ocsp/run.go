// SPDX-License-Identifier: AGPL-3.0-only

package ocsp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// Where things are on the SBC. The sources belong to root (the fetcher reads them and cannot write them); the staging directory belongs to the fetcher; the
// published states are read by the signalling-status service and the alarms.
const (
	SourcesDir    = "/var/lib/osbc-ocsp-sources"
	SourcesFile   = "sources.json"
	StagingDir    = "/var/lib/osbc-ocsp-staging"
	InstallStatus = "/run/osbc-crl-installed/ocsp.json"
	// Table is the signalling service's table of the certificates the answers refuse.
	Table = "ocspbad"

	maxFile    = 4 << 20
	maxSources = 16
	maxCerts   = 16
	maxPEM     = 1 << 20
	maxStatus  = 1 << 20
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Cert is a peer certificate the configuration pins (a public certificate: its PEM travels in the sources).
type Cert struct {
	Name string `json:"name"`
	PEM  string `json:"pem"`
}

// Source is one TLS context: the responder to ask, the authorities that must have signed the pinned certificates and the answers, and the certificates.
type Source struct {
	Context string `json:"context"`
	URL     string `json:"url"`
	CAs     string `json:"cas"`
	Certs   []Cert `json:"certs"`
}

// StagedEntry is what the fetcher kept for one certificate: the last good answer (as the responder sent it) and how the last tries went. Nothing in it is
// believed until it is checked again.
type StagedEntry struct {
	Name     string    `json:"name"`
	Response []byte    `json:"response,omitempty"`
	LastTry  time.Time `json:"last_try,omitzero"`
	LastOK   time.Time `json:"last_ok,omitzero"`
	Error    string    `json:"error,omitempty"`
}

// Staged is the fetcher's file for one context.
type Staged struct {
	Context string        `json:"context"`
	Entries []StagedEntry `json:"entries"`
}

func parseCerts(pemText string, max int) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	b := []byte(pemText)
	for len(out) <= max {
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
			return nil, errors.New("a certificate cannot be read")
		}
		out = append(out, c)
	}
	if len(out) == 0 || len(out) > max {
		return nil, errors.New("no certificate, or too many")
	}
	return out, nil
}

// issuerOf finds the authority of the context that signed cert.
func issuerOf(cert *x509.Certificate, cas []*x509.Certificate) *x509.Certificate {
	for _, ca := range cas {
		if cert.CheckSignatureFrom(ca) == nil {
			return ca
		}
	}
	return nil
}

// resolved is a source whose certificates are read.
type resolved struct {
	src   Source
	cas   []*x509.Certificate
	certs []*x509.Certificate // the pinned certificate of src.Certs[i]; nil when it cannot be read
}

func resolve(s Source) resolved {
	r := resolved{src: s}
	r.cas, _ = parseCerts(s.CAs, 64)
	for _, c := range s.Certs {
		var cert *x509.Certificate
		if cs, err := parseCerts(c.PEM, 1); err == nil {
			cert = cs[0]
		}
		r.certs = append(r.certs, cert)
	}
	return r
}

func entryFor(st Staged, name string) StagedEntry {
	for _, e := range st.Entries {
		if e.Name == name {
			return e
		}
	}
	return StagedEntry{Name: name}
}

// Refresh asks the responder about each pinned certificate that is due (no answer kept, the last one older than RefreshEvery, or the last try failed). An answer
// replaces the kept one only when it verifies; when the responder cannot be reached or answers badly the kept answer stays (it ends by itself) and the error
// says why in a fixed set of words.
func Refresh(ctx context.Context, srcs []Source, prev map[string]Staged, now time.Time) map[string]Staged {
	out := map[string]Staged{}
	for _, s := range srcs {
		r := resolve(s)
		st := Staged{Context: s.Context}
		for i, c := range s.Certs {
			e := entryFor(prev[s.Context], c.Name)
			e.Name = c.Name
			due := len(e.Response) == 0 || e.Error != "" || now.Sub(e.LastOK) >= RefreshEvery
			switch {
			case !due:
			case ctx.Err() != nil:
				e.Error = "not tried: out of time"
			case r.certs[i] == nil || issuerOf(r.certs[i], r.cas) == nil:
				e.LastTry, e.Error = now, "the certificate is not one an authority of the context signed"
			default:
				e.LastTry = now
				req, err := BuildRequest(r.certs[i], issuerOf(r.certs[i], r.cas))
				var raw []byte
				if err == nil {
					raw, err = Fetch(ctx, s.URL, req)
				}
				if err == nil {
					_, err = Verify(raw, r.certs[i], issuerOf(r.certs[i], r.cas), now)
				}
				if err != nil {
					e.Error = strings.TrimPrefix(err.Error(), "ocsp: ")
				} else {
					e.Response, e.LastOK, e.Error = raw, now, ""
				}
			}
			st.Entries = append(st.Entries, e)
		}
		out[s.Context] = st
	}
	return out
}

// CertState is what is known of one pinned certificate.
type CertState struct {
	Context    string    `json:"context"`
	Name       string    `json:"name"`
	State      State     `json:"state"`
	Status     Status    `json:"status,omitempty"`
	NextUpdate time.Time `json:"next_update,omitzero"`
	LastOK     time.Time `json:"last_ok,omitzero"`
	Error      string    `json:"error,omitempty"`
}

// Decision is what the answers kept say: the certificates to refuse (by "<context>|<serial in lower case hex>": "revoked", or "expired" for an answer that
// has ended), and the state of each pinned certificate.
type Decision struct {
	Refuse map[string]string
	Certs  []CertState
}

// Plan checks again every staged answer, against the certificates and authorities of the sources (what the fetcher left is never taken as it is), and says what
// is refused. A revoked certificate is refused for good, even when its answer has ended. An answer that has ended refuses the peer (the owner's rule: fail
// closed while a cached answer exists); with no answer kept nothing is refused (fail open: the alarm says so).
func Plan(srcs []Source, staged map[string]Staged, now time.Time) Decision {
	d := Decision{Refuse: map[string]string{}}
	for _, s := range srcs {
		r := resolve(s)
		for i, c := range s.Certs {
			e := entryFor(staged[s.Context], c.Name)
			cs := CertState{Context: s.Context, Name: c.Name, State: Missing, LastOK: e.LastOK, Error: e.Error}
			if cert := r.certs[i]; cert != nil && len(e.Response) > 0 {
				if iss := issuerOf(cert, r.cas); iss != nil {
					if res, err := Identify(e.Response, cert, iss); err == nil {
						cs.State, cs.Status, cs.NextUpdate = res.State(now), res.Status, res.NextUpdate
						why := ""
						switch {
						case res.Status == Revoked:
							why = "revoked"
						case cs.State == Expired:
							why = "expired"
						}
						for _, k := range tableKeys(s.Context, cert.SerialNumber) {
							if why != "" {
								d.Refuse[k] = why
							}
						}
					}
				}
			}
			d.Certs = append(d.Certs, cs)
		}
	}
	sort.Slice(d.Certs, func(i, j int) bool {
		if d.Certs[i].Context != d.Certs[j].Context {
			return d.Certs[i].Context < d.Certs[j].Context
		}
		return d.Certs[i].Name < d.Certs[j].Name
	})
	return d
}

// tableKeys are the keys under which a certificate is looked up: the context and the serial in lower case hex. The signalling service may write a serial as
// whole bytes (a leading 0 for an odd number of digits), so both writings are keys.
func tableKeys(context string, serial *big.Int) []string {
	h := strings.ToLower(serial.Text(16))
	keys := []string{context + "|" + h}
	if len(h)%2 == 1 {
		keys = append(keys, context+"|0"+h)
	}
	return keys
}

// current lists the table's entries as the signalling service holds them.
func current(rpc binrpc.RPC) (map[string]string, error) {
	values, err := rpc("htable.dump", Table)
	if err != nil {
		return nil, errors.New("the table of refused certificates was not listed")
	}
	rows := map[string]string{}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 8 || len(rows) > 4096 {
			return
		}
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e, depth+1)
			}
		case binrpc.Struct:
			name, val, hasName, hasVal := "", "", false, false
			for _, m := range x {
				switch m.Name {
				case "name":
					name, hasName = m.Value.(string)
				case "value":
					val, hasVal = m.Value.(string)
				}
			}
			if hasName && hasVal {
				rows[name] = val
				return
			}
			for _, m := range x {
				walk(m.Value, depth+1)
			}
		}
	}
	for _, v := range values {
		walk(v, 0)
	}
	return rows, nil
}

// Reconcile makes the table hold exactly the wanted entries: the missing ones are set first and the ones no longer wanted are deleted after, so a certificate
// that stays refused is never let through while the table changes.
func Reconcile(rpc binrpc.RPC, want map[string]string) error {
	have, err := current(rpc)
	if err != nil {
		return err
	}
	var firstErr error
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if have[k] != want[k] {
			if _, err := rpc("htable.sets", Table, k, want[k]); err != nil && firstErr == nil {
				firstErr = errors.New("the table of refused certificates was not written")
			}
		}
	}
	for k := range have {
		if _, ok := want[k]; !ok {
			if _, err := rpc("htable.delete", Table, k); err != nil && firstErr == nil {
				firstErr = errors.New("the table of refused certificates was not cleaned")
			}
		}
	}
	return firstErr
}

// readRegular reads a file that is not a link, a device or a pipe and not over max bytes.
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

func writeAtomic(dir, name string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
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

type sourcesDoc struct {
	Sources []Source `json:"sources"`
}

// WriteSources writes the sources file into dir (world readable: public certificates and addresses only).
func WriteSources(dir string, srcs []Source) error {
	b, err := json.Marshal(sourcesDoc{Sources: srcs})
	if err != nil {
		return err
	}
	return writeAtomic(dir, SourcesFile, b, 0o644)
}

// ReadSources reads a sources file strictly. A file that is not there has no sources.
func ReadSources(path string) ([]Source, error) {
	b, err := readRegular(path, maxFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("the sources cannot be read")
	}
	var d sourcesDoc
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil || len(d.Sources) > maxSources {
		return nil, errors.New("the sources file is not valid")
	}
	seen := map[string]bool{}
	for _, s := range d.Sources {
		if !nameRe.MatchString(s.Context) || seen[s.Context] || len(s.Certs) == 0 || len(s.Certs) > maxCerts || len(s.CAs) > maxPEM {
			return nil, errors.New("the sources file is not valid")
		}
		seen[s.Context] = true
		if _, err := CheckURL(s.URL); err != nil {
			return nil, errors.New("the sources file is not valid")
		}
		names := map[string]bool{}
		for _, c := range s.Certs {
			if c.Name == "" || len(c.Name) > 128 || len(c.PEM) > maxPEM || names[c.Name] {
				return nil, errors.New("the sources file is not valid")
			}
			names[c.Name] = true
		}
	}
	return d.Sources, nil
}

// WriteStaged writes the fetcher's file for each context (0640: root reads it).
func WriteStaged(dir string, all map[string]Staged) error {
	for name, st := range all {
		if !nameRe.MatchString(name) {
			return errors.New("a context name cannot name a file")
		}
		b, err := json.Marshal(st)
		if err != nil {
			return err
		}
		if err := writeAtomic(dir, name+".json", b, 0o640); err != nil {
			return err
		}
	}
	return nil
}

// ReadStaged reads the fetcher's file of each context named. A file that cannot be read is no file: what it held counts as missing.
func ReadStaged(dir string, contexts []string) map[string]Staged {
	out := map[string]Staged{}
	for _, name := range contexts {
		if !nameRe.MatchString(name) {
			continue
		}
		b, err := readRegular(filepath.Join(dir, name+".json"), maxFile)
		if err != nil {
			continue
		}
		var st Staged
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&st); err != nil || st.Context != name || len(st.Entries) > maxCerts {
			continue
		}
		out[name] = st
	}
	return out
}

// InstallStatusDoc is what the installer publishes for the alarms: when it ran, and the state of each pinned certificate.
type InstallStatusDoc struct {
	Time  time.Time   `json:"time"`
	Certs []CertState `json:"certs"`
}

// Publish writes a state file (world readable: it holds no path and nothing secret).
func Publish(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Dir(path), filepath.Base(path), b, 0o644)
}

// ReadInstallStatus reads what the installer published, and says when it is too old to believe.
func ReadInstallStatus(path string, now time.Time) (InstallStatusDoc, error) {
	b, err := readRegular(path, maxStatus)
	if err != nil {
		return InstallStatusDoc{}, err
	}
	var st InstallStatusDoc
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil || len(st.Certs) > maxSources*maxCerts {
		return InstallStatusDoc{}, errors.New("the state cannot be read")
	}
	switch {
	case st.Time.After(now.Add(5 * time.Minute)):
		return InstallStatusDoc{}, errors.New("the state is from the future")
	case now.Sub(st.Time) >= InstallStatusMaxAge:
		return InstallStatusDoc{}, ErrStatusStale
	}
	return st, nil
}

// InstallStatusMaxAge is how old the published state may be and still be believed: the installer runs every five minutes.
const InstallStatusMaxAge = 30 * time.Minute

// ErrStatusStale says the published state is older than it may be: the installer is not running.
var ErrStatusStale = errors.New("the state is old")
