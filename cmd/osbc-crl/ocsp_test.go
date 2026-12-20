// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	xocsp "golang.org/x/crypto/ocsp"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/ocsp"
)

type ocspRig struct {
	sources, staging, status string
	src                      ocsp.Source
	leaf                     *x509.Certificate
	respond                  func(status int) []byte
	revoked                  bool
	up                       bool
}

func newOCSPRig(t *testing.T) *ocspRig {
	t.Helper()
	r := &ocspRig{up: true}
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	ct := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	cder, _ := x509.CreateCertificate(rand.Reader, ct, ct, &ck.PublicKey, ck)
	ca, _ := x509.ParseCertificate(cder)
	lder, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(0xAB12), Subject: pkix.Name{CommonName: "peer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}, ca, &lk.PublicKey, ck)
	r.leaf, _ = x509.ParseCertificate(lder)
	r.respond = func(status int) []byte {
		tpl := xocsp.Response{Status: status, SerialNumber: r.leaf.SerialNumber, ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(12 * time.Hour)}
		if status == xocsp.Revoked {
			tpl.RevokedAt = time.Now().Add(-time.Hour)
		}
		b, err := xocsp.CreateResponse(ca, ca, tpl, ck)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !r.up {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		st := xocsp.Good
		if r.revoked {
			st = xocsp.Revoked
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(r.respond(st))
	}))
	t.Cleanup(srv.Close)
	base := t.TempDir()
	r.sources, r.staging, r.status = filepath.Join(base, "sources"), filepath.Join(base, "staging"), filepath.Join(base, "ocsp.json")
	for _, d := range []string{r.sources, r.staging} {
		_ = os.Mkdir(d, 0o750)
	}
	pm := func(b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})) }
	r.src = ocsp.Source{Context: "carrier", URL: srv.URL, CAs: pm(cder), Certs: []ocsp.Cert{{Name: "pbx.pem", PEM: pm(lder)}}}
	if err := ocsp.WriteSources(r.sources, []ocsp.Source{r.src}); err != nil {
		t.Fatal(err)
	}
	return r
}

type table struct{ rows map[string]string }

func (f *table) rpc(method string, args ...any) ([]any, error) {
	switch method {
	case "htable.dump":
		var rows []any
		for k, v := range f.rows {
			rows = append(rows, binrpc.Struct{{Name: "name", Value: k}, {Name: "value", Value: v}})
		}
		return []any{binrpc.Struct{{Name: "slot", Value: rows}}}, nil
	case "htable.sets":
		f.rows[args[1].(string)] = args[2].(string)
	case "htable.delete":
		delete(f.rows, args[1].(string))
	}
	return nil, nil
}

func (r *ocspRig) fetch(t *testing.T) int {
	var out, errb bytes.Buffer
	code := run([]string{"fetch", "-staging", filepath.Join(t.TempDir(), "crl-staging"), "-sources", filepath.Join(t.TempDir(), "crl-sources"), "-status", filepath.Join(t.TempDir(), "fetch.json"),
		"-ocsp-sources", r.sources, "-ocsp-staging", r.staging}, &out, &errb, nil, 1000)
	if code != 0 {
		t.Logf("%s", errb.String())
	}
	return code
}

func (r *ocspRig) install(t *testing.T, tb *table) int {
	ocspRPC = func() binrpc.RPC { return tb.rpc }
	t.Cleanup(func() { ocspRPC = defaultOCSPRPC })
	var out, errb bytes.Buffer
	final := t.TempDir()
	_ = os.WriteFile(filepath.Join(final, "sources.json"), []byte(`{"sources":[],"rendered":[]}`), 0o600)
	code := run([]string{"install", "-staging", filepath.Join(t.TempDir(), "crl-staging"), "-final", final, "-status", filepath.Join(t.TempDir(), "installed.json"), "-fetcher", "",
		"-ocsp-sources", r.sources, "-ocsp-staging", r.staging, "-ocsp-status", r.status}, &out, &errb, func() error { return nil }, 0)
	if code != 0 {
		t.Logf("%s", errb.String())
	}
	return code
}

func TestARevokedPeerCertificateIsLoadedIntoTheTableAndSaidInTheStatus(t *testing.T) {
	r := newOCSPRig(t)
	r.revoked = true
	if code := r.fetch(t); code != 0 {
		t.Fatalf("fetch %d", code)
	}
	tb := &table{rows: map[string]string{"carrier|stale": "expired"}}
	if code := r.install(t, tb); code != 0 {
		t.Fatalf("install %d", code)
	}
	if len(tb.rows) != 1 || tb.rows["carrier|43794"] != "revoked" {
		t.Fatalf("table %v", tb.rows)
	}
	var st ocsp.InstallStatusDoc
	b, _ := os.ReadFile(r.status) //nolint:gosec // a file of the test
	if err := json.Unmarshal(b, &st); err != nil || len(st.Certs) != 1 || st.Certs[0].Status != ocsp.Revoked || st.Certs[0].Name != "pbx.pem" {
		t.Fatalf("%s %v", b, err)
	}
}

func TestAGoodAnswerRefusesNothingAndAFailedFetchKeepsTheAnswer(t *testing.T) {
	r := newOCSPRig(t)
	if code := r.fetch(t); code != 0 {
		t.Fatalf("fetch %d", code)
	}
	tb := &table{rows: map[string]string{}}
	if code := r.install(t, tb); code != 0 || len(tb.rows) != 0 {
		t.Fatalf("%d %v", code, tb.rows)
	}
	r.up = false
	if code := r.fetch(t); code != 0 { // a responder that is down is not a failure of the program: the state says it
		t.Fatalf("fetch %d", code)
	}
	if code := r.install(t, tb); code != 0 || len(tb.rows) != 0 {
		t.Fatalf("%d %v", code, tb.rows)
	}
	var st ocsp.InstallStatusDoc
	b, _ := os.ReadFile(r.status) //nolint:gosec // a file of the test
	_ = json.Unmarshal(b, &st)
	if len(st.Certs) != 1 || st.Certs[0].State != ocsp.Valid {
		t.Fatalf("%s", b)
	}
}

func TestWithNoOCSPSourcesNothingIsDoneAndTheTableIsLeftAlone(t *testing.T) {
	r := newOCSPRig(t)
	_ = os.Remove(filepath.Join(r.sources, ocsp.SourcesFile))
	tb := &table{rows: map[string]string{"carrier|aa": "revoked"}}
	if code := r.install(t, tb); code != 0 {
		t.Fatalf("install %d", code)
	}
	if len(tb.rows) != 0 {
		t.Fatalf("a context that no longer pins certificates keeps refused entries: %v", tb.rows)
	}
}

// OCSP does not wait for the lists: a list source that cannot be read, or a load of the profile that fails, must not freeze the table of refused certificates.
func TestOCSPIsDoneWhenTheRevocationListSideFails(t *testing.T) {
	r := newOCSPRig(t)
	r.revoked = true
	crlSources := t.TempDir()
	_ = os.WriteFile(filepath.Join(crlSources, "sources.json"), []byte("not json"), 0o600)
	var out, errb bytes.Buffer
	code := run([]string{"fetch", "-staging", t.TempDir(), "-sources", crlSources, "-status", filepath.Join(t.TempDir(), "f.json"), "-ocsp-sources", r.sources, "-ocsp-staging", r.staging}, &out, &errb, nil, 1000)
	if code == 0 {
		t.Fatal("a source that cannot be read was not reported")
	}
	if st := ocsp.ReadStaged(r.staging, []string{"carrier"}); len(st["carrier"].Entries) != 1 || len(st["carrier"].Entries[0].Response) == 0 {
		t.Fatalf("OCSP was not fetched: %v", st)
	}
	tb := &table{rows: map[string]string{}}
	ocspRPC = func() binrpc.RPC { return tb.rpc }
	t.Cleanup(func() { ocspRPC = defaultOCSPRPC })
	final := t.TempDir()
	_ = os.WriteFile(filepath.Join(final, "sources.json"), []byte("not json"), 0o600)
	code = run([]string{"install", "-staging", t.TempDir(), "-final", final, "-status", filepath.Join(t.TempDir(), "i.json"), "-fetcher", "", "-ocsp-sources", r.sources, "-ocsp-staging", r.staging, "-ocsp-status", r.status}, &out, &errb, func() error { return nil }, 0)
	if code == 0 {
		t.Fatal("a source that cannot be read was not reported")
	}
	if tb.rows["carrier|43794"] != "revoked" {
		t.Fatalf("the table was not loaded: %v", tb.rows)
	}
}
