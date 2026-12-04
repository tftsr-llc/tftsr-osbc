// SPDX-License-Identifier: AGPL-3.0-only

package crl

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCA(t *testing.T, cn string) ca {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: t0.Add(-48 * time.Hour), NotAfter: t0.Add(24 * time.Hour * 365),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return ca{c, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// list makes a CRL signed by the CA, valid from this to next, revoking the given serials.
func (a ca) list(t *testing.T, number int64, this, next time.Time, serials ...int64) []byte {
	t.Helper()
	var rev []x509.RevocationListEntry
	for _, s := range serials {
		rev = append(rev, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: this})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: this, NextUpdate: next, RevokedCertificateEntries: rev}, a.cert, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func serve(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	t.Cleanup(s.Close)
	return s
}

func setup(t *testing.T, a ca) (dir, caFile string) {
	t.Helper()
	dir = t.TempDir()
	caFile = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, a.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "crl"), caFile
}

func TestAValidListIsFetchedCheckedAndKept(t *testing.T) {
	a := newCA(t, "peer CA")
	srv := serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour), 42))
	dir, caFile := setup(t, a)
	res := Refresh(context.Background(), Source{Context: "psap", URLs: []string{srv.URL}, CAFile: caFile}, dir, t0)
	if res.Err != nil || !res.Kept {
		t.Fatalf("%+v", res)
	}
	st := Cached(dir, "psap", t0)
	if st.State != Valid || st.Lists != 1 || !st.NextUpdate.Equal(t0.Add(24*time.Hour)) {
		t.Errorf("%+v", st)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "psap.pem")) //nolint:gosec // a file of the test
	if !strings.Contains(string(b), "BEGIN X509 CRL") {
		t.Errorf("the file Kamailio reads: %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "psap.pem")); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode())
	}
}

func TestAListSignedByAnotherAuthorityIsRefusedAndTheKeptOneStays(t *testing.T) {
	a, evil := newCA(t, "peer CA"), newCA(t, "peer CA") // the same name: only the signature tells them apart
	good := serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour)))
	dir, caFile := setup(t, a)
	if r := Refresh(context.Background(), Source{Context: "psap", URLs: []string{good.URL}, CAFile: caFile}, dir, t0); r.Err != nil {
		t.Fatal(r.Err)
	}
	bad := serve(t, evil.list(t, 9, t0, t0.Add(24*time.Hour)))
	r := Refresh(context.Background(), Source{Context: "psap", URLs: []string{bad.URL}, CAFile: caFile}, dir, t0.Add(time.Hour))
	if r.Err == nil || r.Kept {
		t.Fatalf("%+v", r)
	}
	if st := Cached(dir, "psap", t0.Add(time.Hour)); st.State != Valid || st.Lists != 1 {
		t.Errorf("the good list was replaced: %+v", st)
	}
}

func TestAnExpiredOrNotYetValidOrOlderListIsRefused(t *testing.T) {
	a := newCA(t, "peer CA")
	dir, caFile := setup(t, a)
	cases := map[string][]byte{
		"expired":   a.list(t, 1, t0.Add(-48*time.Hour), t0.Add(-time.Hour)),
		"future":    a.list(t, 1, t0.Add(2*time.Hour), t0.Add(48*time.Hour)),
		"no next":   nil,
		"too long":  a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour*400)),
		"not a CRL": []byte("<html>hello</html>"),
	}
	cases["no next"] = func() []byte {
		der, _ := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: t0.Add(-time.Hour)}, a.cert, a.key)
		return der
	}()
	for name, body := range cases {
		srv := serve(t, body)
		if r := Refresh(context.Background(), Source{Context: "c", URLs: []string{srv.URL}, CAFile: caFile}, dir, t0); r.Err == nil {
			t.Errorf("%s: kept", name)
		}
	}
	// a list with a lower number than the one kept is a replay of an older one
	if r := Refresh(context.Background(), Source{Context: "r", URLs: []string{serve(t, a.list(t, 5, t0.Add(-time.Hour), t0.Add(24*time.Hour))).URL}, CAFile: caFile}, dir, t0); r.Err != nil {
		t.Fatal(r.Err)
	}
	if r := Refresh(context.Background(), Source{Context: "r", URLs: []string{serve(t, a.list(t, 4, t0.Add(-2*time.Hour), t0.Add(48*time.Hour))).URL}, CAFile: caFile}, dir, t0); r.Err == nil {
		t.Error("an older list replaced a newer one")
	}
}

func TestNothingBeyondTheConfiguredAddressIsFetchedAndNothingTooBig(t *testing.T) {
	a := newCA(t, "peer CA")
	dir, caFile := setup(t, a)
	other := serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour)))
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) }))
	t.Cleanup(redir.Close)
	if r := Refresh(context.Background(), Source{Context: "c", URLs: []string{redir.URL}, CAFile: caFile}, dir, t0); r.Err == nil {
		t.Error("a redirect was followed")
	}
	huge := serve(t, []byte(strings.Repeat("A", MaxList+10)))
	if r := Refresh(context.Background(), Source{Context: "c", URLs: []string{huge.URL}, CAFile: caFile}, dir, t0); r.Err == nil {
		t.Error("a list over the size limit was read")
	}
	for _, u := range []string{"ftp://x/crl", "file:///etc/passwd", "http://user:pw@x/crl", "x"} {
		if r := Refresh(context.Background(), Source{Context: "c", URLs: []string{u}, CAFile: caFile}, dir, t0); r.Err == nil {
			t.Errorf("%q was used", u)
		}
	}
}

func TestTheStateOfACachedListFollowsTheClock(t *testing.T) {
	a := newCA(t, "peer CA")
	dir, caFile := setup(t, a)
	srv := serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour)))
	if st := Cached(dir, "psap", t0); st.State != Missing {
		t.Errorf("%+v", st)
	}
	_ = Refresh(context.Background(), Source{Context: "psap", URLs: []string{srv.URL}, CAFile: caFile}, dir, t0)
	if st := Cached(dir, "psap", t0.Add(25*time.Hour)); st.State != Expired {
		t.Errorf("%+v", st)
	}
	if st := Cached(dir, "psap", t0.Add(20*time.Hour)); st.State != Stale { // under a quarter of its life left: the refresh is failing
		t.Errorf("%+v", st)
	}
}

func TestSeveralAuthoritiesInOneContextEachNeedTheirList(t *testing.T) {
	a, b := newCA(t, "CA one"), newCA(t, "CA two")
	dir := filepath.Join(t.TempDir(), "crl")
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(caFile, append(append([]byte{}, a.pem...), b.pem...), 0o600)
	sa := serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour), 7))
	sb := serve(t, b.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour)))
	r := Refresh(context.Background(), Source{Context: "c", URLs: []string{sa.URL, sb.URL}, CAFile: caFile}, dir, t0)
	if r.Err != nil || Cached(dir, "c", t0).Lists != 2 {
		t.Fatalf("%+v %+v", r, Cached(dir, "c", t0))
	}
	// one address down: the lists that could be had are kept only when every authority has one
	down := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(down.Close)
	r = Refresh(context.Background(), Source{Context: "d", URLs: []string{sa.URL, down.URL}, CAFile: caFile}, filepath.Join(t.TempDir(), "crl"), t0)
	if r.Err == nil || r.Kept {
		t.Errorf("%+v", r)
	}
}

func TestKeptNamesTheContextsWithAListThatIsStillGoodForTheirCurrentAuthorities(t *testing.T) {
	a := newCA(t, "peer CA")
	dir, caFile := setup(t, a)
	mk := func(name string, next time.Duration) Source {
		s := Source{Context: name, URLs: []string{serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(next))).URL}, CAFile: caFile}
		_ = Refresh(context.Background(), s, dir, t0)
		return s
	}
	good, ends := mk("good", 24*time.Hour), mk("ends", 2*time.Hour)
	none := Source{Context: "none", URLs: []string{"http://x/y"}, CAFile: caFile}
	bad := Source{Context: "../x", URLs: []string{"http://x/y"}, CAFile: caFile}
	got := Kept(dir, []Source{good, ends, none, bad}, t0.Add(3*time.Hour))
	if !got["good"] || got["ends"] || got["none"] || got["../x"] || len(got) != 1 {
		t.Errorf("%v", got)
	}
	// the authorities of the context changed after the list was kept: the list is not for them
	other := newCA(t, "another CA")
	otherFile := filepath.Join(t.TempDir(), "other.pem")
	_ = os.WriteFile(otherFile, other.pem, 0o600)
	moved := good
	moved.CAFile = otherFile
	if Kept(dir, []Source{moved}, t0)["good"] {
		t.Error("a list of another authority was taken for the context's")
	}
	both := filepath.Join(t.TempDir(), "both.pem")
	_ = os.WriteFile(both, append(append([]byte{}, a.pem...), other.pem...), 0o600)
	added := good
	added.CAFile = both
	if Kept(dir, []Source{added}, t0)["good"] {
		t.Error("a list that lacks an authority that was added was taken as covering it")
	}
}

func TestADirectoryThatIsNotOursAloneIsNotUsed(t *testing.T) {
	a := newCA(t, "peer CA")
	srv := serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour)))
	_, caFile := setup(t, a)
	base := t.TempDir()
	real := filepath.Join(base, "real")
	_ = os.Mkdir(real, 0o750)
	link := filepath.Join(base, "link")
	_ = os.Symlink(real, link)
	if r := Refresh(context.Background(), Source{Context: "c", URLs: []string{srv.URL}, CAFile: caFile}, link, t0); r.Err == nil {
		t.Error("a symbolic link was written through")
	}
	open := filepath.Join(base, "open")
	_ = os.Mkdir(open, 0o750)
	_ = os.Chmod(open, 0o770) //nolint:gosec // the test makes a directory that others can write
	if r := Refresh(context.Background(), Source{Context: "c", URLs: []string{srv.URL}, CAFile: caFile}, open, t0); r.Err == nil {
		t.Error("a directory that the group can write was used")
	}
}

func TestAFileWithAnythingButListsIsDamaged(t *testing.T) {
	a := newCA(t, "peer CA")
	dir, caFile := setup(t, a)
	_ = Refresh(context.Background(), Source{Context: "c", URLs: []string{serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour))).URL}, CAFile: caFile}, dir, t0)
	f := filepath.Join(dir, "c.pem")
	b, _ := os.ReadFile(f)                                         //nolint:gosec // a file of the test
	_ = os.WriteFile(f, append(b, newCA(t, "evil").pem...), 0o644) //nolint:gosec // a public list
	if st := Cached(dir, "c", t0); st.State != Damaged {
		t.Errorf("%+v", st)
	}
}

func TestAListIsForTheAuthorityWhoseNameAndKeyItCarries(t *testing.T) {
	a := newCA(t, "CA one")
	// a second authority with the same key under another name: a list of the first covers only the first
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "CA two"}, NotBefore: a.cert.NotBefore, NotAfter: a.cert.NotAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &a.key.PublicKey, a.key)
	c2, _ := x509.ParseCertificate(der)
	dir := filepath.Join(t.TempDir(), "crl")
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(caFile, append(append([]byte{}, a.pem...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c2.Raw})...), 0o600)
	srv := serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour)))
	if r := Refresh(context.Background(), Source{Context: "c", URLs: []string{srv.URL}, CAFile: caFile}, dir, t0); r.Err == nil {
		t.Errorf("one list covered two authorities: %+v", r)
	}
}

func TestAnAuthorityNumbersItsListsAlongAndTwoOfThemDoNotLockEachOther(t *testing.T) {
	a, b := newCA(t, "same name"), newCA(t, "same name")
	dir := filepath.Join(t.TempDir(), "crl")
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(caFile, append(append([]byte{}, a.pem...), b.pem...), 0o600)
	src := func(na, nb int64) Source {
		return Source{Context: "c", CAFile: caFile, URLs: []string{
			serve(t, a.list(t, na, t0.Add(-time.Hour), t0.Add(24*time.Hour))).URL, serve(t, b.list(t, nb, t0.Add(-time.Hour), t0.Add(24*time.Hour))).URL}}
	}
	if r := Refresh(context.Background(), src(100, 5), dir, t0); r.Err != nil {
		t.Fatal(r.Err)
	}
	if r := Refresh(context.Background(), src(101, 6), dir, t0); r.Err != nil {
		t.Errorf("the second authority's next list was taken for a replay of the first's: %v", r.Err)
	}
	if r := Refresh(context.Background(), src(101, 4), dir, t0); r.Err == nil {
		t.Error("an older list of the second authority replaced a newer one")
	}
}

func TestAListThatIsNotYetValidOrCriticalInWaysWeDoNotReadOrWeaklySignedIsRefused(t *testing.T) {
	a := newCA(t, "peer CA")
	dir, caFile := setup(t, a)
	mk := func(tpl *x509.RevocationList) []byte {
		der, err := x509.CreateRevocationList(rand.Reader, tpl, a.cert, a.key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	base := func() *x509.RevocationList {
		return &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: t0.Add(-time.Hour), NextUpdate: t0.Add(24 * time.Hour)}
	}
	soon := base()
	soon.ThisUpdate = t0.Add(time.Minute)
	crit := base()
	crit.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0x00}}} // an issuing distribution point we do not read
	sha1 := base()
	sha1.SignatureAlgorithm = x509.ECDSAWithSHA1
	for name, body := range map[string][]byte{"valid in a minute": mk(soon), "critical extension": mk(crit)} {
		if r := Refresh(context.Background(), Source{Context: "c", URLs: []string{serve(t, body).URL}, CAFile: caFile}, dir, t0); r.Err == nil {
			t.Errorf("%s: kept", name)
		}
	}
	if der, err := x509.CreateRevocationList(rand.Reader, sha1, a.cert, a.key); err == nil {
		if r := Refresh(context.Background(), Source{Context: "c", URLs: []string{serve(t, der).URL}, CAFile: caFile}, dir, t0); r.Err == nil {
			t.Error("a SHA-1 signature was accepted")
		}
	}
}

func TestWithoutANumberTheDateOrdersTheLists(t *testing.T) {
	kept := &x509.RevocationList{ThisUpdate: t0}
	if !older(&x509.RevocationList{ThisUpdate: t0.Add(-time.Hour)}, kept) || older(&x509.RevocationList{ThisUpdate: t0.Add(time.Hour)}, kept) {
		t.Error("by date")
	}
	if !older(&x509.RevocationList{Number: big.NewInt(3), ThisUpdate: t0.Add(time.Hour)}, &x509.RevocationList{Number: big.NewInt(4), ThisUpdate: t0}) {
		t.Error("by number")
	}
}

func TestAFetchRunRefreshesWhatIsDueAndKeepsWhatItHasWhenAnAddressFails(t *testing.T) {
	a := newCA(t, "peer CA")
	staging, caFile := setup(t, a)
	lists := [][]byte{a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour))}
	cur := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(lists[cur]) }))
	t.Cleanup(srv.Close)
	src := Source{Context: "psap", URLs: []string{srv.URL}, CAFile: caFile}
	st := Fetch(context.Background(), staging, []Source{src}, FetchStatus{}, t0)
	if len(st.Entries) != 1 || !st.Entries[0].LastOK.Equal(t0) || st.Entries[0].Error != "" {
		t.Fatalf("%+v", st)
	}
	// not due again for the refresh interval: no fetch
	lists, cur = append(lists, a.list(t, 2, t0, t0.Add(30*time.Hour))), 1
	st2 := Fetch(context.Background(), staging, []Source{src}, st, t0.Add(time.Hour))
	if !st2.Entries[0].LastOK.Equal(t0) {
		t.Errorf("fetched before it was due: %+v", st2)
	}
	st3 := Fetch(context.Background(), staging, []Source{src}, st2, t0.Add(RefreshEvery))
	if !st3.Entries[0].LastOK.Equal(t0.Add(RefreshEvery)) {
		t.Errorf("%+v", st3)
	}
	// the address fails: the error is a fixed word without the address, and the next run tries again at once
	down := Source{Context: "psap", URLs: []string{"http://127.0.0.1:1/x"}, CAFile: caFile}
	st4 := Fetch(context.Background(), staging, []Source{down}, st3, t0.Add(2*RefreshEvery))
	if e := st4.Entries[0]; e.Error == "" || strings.Contains(e.Error, "127.0.0.1") || !e.LastOK.Equal(t0.Add(RefreshEvery)) || !e.LastTry.Equal(t0.Add(2*RefreshEvery)) {
		t.Errorf("%+v", e)
	}
	st5 := Fetch(context.Background(), staging, []Source{down}, st4, t0.Add(2*RefreshEvery+time.Minute))
	if !st5.Entries[0].LastTry.Equal(t0.Add(2*RefreshEvery + time.Minute)) {
		t.Errorf("a failed fetch was not tried again at once: %+v", st5)
	}
}

func TestTheInstallerChecksAgainWhatWasStagedAndInstallsOnlyWhatIsGood(t *testing.T) {
	a := newCA(t, "peer CA")
	staging, caFile := setup(t, a)
	final := filepath.Join(t.TempDir(), "final")
	_ = os.Mkdir(final, 0o750) // made by tmpfiles
	srv := serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour), 7))
	src := Source{Context: "psap", URLs: []string{srv.URL}, CAFile: caFile}
	if r := Refresh(context.Background(), src, staging, t0); r.Err != nil {
		t.Fatal(r.Err)
	}
	changed, err := Install(staging, final, src, t0, -1)
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	if st := Cached(final, "psap", t0); st.State != Valid || st.Lists != 1 {
		t.Errorf("%+v", st)
	}
	if changed, err := Install(staging, final, src, t0, -1); err != nil || changed {
		t.Errorf("the same list again: %v %v", changed, err)
	}
	// a staging file that a taken-over fetcher changed: a certificate (trust in the signalling service), a list of another authority, a list that has ended
	f := filepath.Join(staging, "psap.pem")
	good, _ := os.ReadFile(f) //nolint:gosec // a file of the test
	evil := newCA(t, "peer CA")
	for name, body := range map[string][]byte{
		"a certificate":     append(append([]byte{}, good...), evil.pem...),
		"another authority": pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: evil.list(t, 9, t0.Add(-time.Hour), t0.Add(24*time.Hour))}),
		"ended":             pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: a.list(t, 2, t0.Add(-48*time.Hour), t0.Add(-time.Hour))}),
		"older":             pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: a.list(t, 0, t0.Add(-2*time.Hour), t0.Add(24*time.Hour))}),
	} {
		_ = os.WriteFile(f, body, 0o644) //nolint:gosec // a public list
		if _, err := Install(staging, final, src, t0, -1); err == nil {
			t.Errorf("%s: installed", name)
		}
	}
	if st := Cached(final, "psap", t0); st.State != Valid || st.Lists != 1 {
		t.Errorf("what was installed was replaced: %+v", st)
	}
}

func TestThePublishedStateSaysWhatIsInstalledAndWhatTheProfileNames(t *testing.T) {
	a := newCA(t, "peer CA")
	staging, caFile := setup(t, a)
	final := filepath.Join(t.TempDir(), "final")
	_ = os.Mkdir(final, 0o750) // made by tmpfiles
	src := Source{Context: "psap", URLs: []string{serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour))).URL}, CAFile: caFile}
	none := Source{Context: "none", URLs: []string{"http://x/y"}, CAFile: caFile}
	_ = Refresh(context.Background(), src, staging, t0)
	_, _ = Install(staging, final, src, t0, -1)
	st := Installed(final, []Source{src, none}, []string{"none"}, t0)
	if len(st.Entries) != 2 || st.Entries[0].Context != "none" || st.Entries[0].State != Missing || st.Entries[1].State != Valid || len(st.Kept) != 1 || st.Kept[0] != "psap" || len(st.Rendered) != 1 {
		t.Errorf("%+v", st)
	}
	late := Installed(final, []Source{src}, nil, t0.Add(48*time.Hour))
	if late.Entries[0].State != Expired || len(late.Kept) != 0 {
		t.Errorf("%+v", late)
	}
}

func TestTheSourcesFileIsReadStrictly(t *testing.T) {
	dir := t.TempDir()
	srcs := []Source{{Context: "psap", URLs: []string{"http://x/ca.crl"}, CAFile: "/etc/osbc/tls/ca.pem"}}
	if err := WriteSources(dir, srcs, []string{"psap"}); err != nil {
		t.Fatal(err)
	}
	got, rendered, err := ReadSources(filepath.Join(dir, SourcesFile))
	if err != nil || len(got) != 1 || got[0].Context != "psap" || len(rendered) != 1 {
		t.Fatalf("%+v %v %v", got, rendered, err)
	}
	if got, _, err := ReadSources(filepath.Join(dir, "none.json")); got != nil || err != nil {
		t.Errorf("a file that is not there: %v %v", got, err)
	}
	for name, body := range map[string]string{"unknown field": `{"sources":[],"rendered":[],"x":1}`, "bad name": `{"sources":[{"context":"../x","urls":["http://a/b"],"ca_file":"c"}],"rendered":[]}`, "no urls": `{"sources":[{"context":"a","urls":[],"ca_file":"c"}],"rendered":[]}`, "junk": `nope`} {
		f := filepath.Join(dir, "bad.json")
		_ = os.WriteFile(f, []byte(body), 0o644) //nolint:gosec // a file of the test
		if _, _, err := ReadSources(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOnlyTheRunningUserRootAndTheNamedFetcherOwnADirectoryOfLists(t *testing.T) {
	for _, c := range []struct {
		uid, euid, trusted int
		ok                 bool
	}{{1000, 1000, -1, true}, {0, 1000, -1, true}, {253, 0, 253, true}, {253, 0, -1, false}, {1000, 0, 253, false}, {253, 1000, 253, true}} {
		if got := ownerOK(c.uid, c.euid, c.trusted); got != c.ok {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestAStagedFileThatIsALinkADeviceAPipeOrHugeIsNotRead(t *testing.T) {
	a := newCA(t, "peer CA")
	staging, caFile := setup(t, a)
	final := filepath.Join(t.TempDir(), "final")
	_ = os.MkdirAll(final, 0o750)
	_ = os.MkdirAll(staging, 0o750)
	src := Source{Context: "psap", URLs: []string{"http://x/y"}, CAFile: caFile}
	f := filepath.Join(staging, "psap.pem")
	good := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour))})
	real := filepath.Join(t.TempDir(), "real.pem")
	_ = os.WriteFile(real, good, 0o644) //nolint:gosec // a file of the test
	_ = os.Symlink(real, f)
	if _, err := Install(staging, final, src, t0, -1); err == nil {
		t.Error("a link was followed")
	}
	_ = os.Remove(f)
	_ = os.Symlink("/dev/zero", f)
	if _, err := Install(staging, final, src, t0, -1); err == nil {
		t.Error("a device was read")
	}
	_ = os.Remove(f)
	if err := syscall.Mkfifo(f, 0o644); err != nil {
		t.Skip("no pipes here")
	}
	done := make(chan error, 1)
	go func() { _, err := Install(staging, final, src, t0, -1); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a pipe was read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a pipe blocked the installer")
	}
	_ = os.Remove(f)
	_ = os.WriteFile(f, bytes.Repeat([]byte("A"), MaxList*MaxLists+1), 0o644) //nolint:gosec // a file of the test
	if _, err := Install(staging, final, src, t0, -1); err == nil {
		t.Error("a file over the limit was read")
	}
}

func TestTheInstallerDoesNotMakeTheDirectoryTheSignallingServiceReads(t *testing.T) {
	a := newCA(t, "peer CA")
	staging, caFile := setup(t, a)
	srv := serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour)))
	src := Source{Context: "psap", URLs: []string{srv.URL}, CAFile: caFile}
	_ = Refresh(context.Background(), src, staging, t0)
	if _, err := Install(staging, filepath.Join(t.TempDir(), "missing"), src, t0, -1); err == nil {
		t.Error("a directory that tmpfiles did not make (and so has the wrong group) was made")
	}
}

func TestAFetchThatRunsOutOfTimeKeepsWhatItHadForTheRest(t *testing.T) {
	a := newCA(t, "peer CA")
	staging, caFile := setup(t, a)
	srv := serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour)))
	src := Source{Context: "psap", URLs: []string{srv.URL}, CAFile: caFile}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	prev := FetchStatus{Entries: []FetchEntry{{Context: "psap", LastOK: t0.Add(-7 * time.Hour)}}}
	st := Fetch(ctx, staging, []Source{src}, prev, t0)
	if len(st.Entries) != 1 || !st.Entries[0].LastOK.Equal(t0.Add(-7*time.Hour)) || !st.Entries[0].LastTry.IsZero() || !strings.Contains(st.Entries[0].Error, "out of time") {
		t.Errorf("%+v", st)
	}
}

func TestOnlyCertificatesAreCopiedForTheFetcher(t *testing.T) {
	a := newCA(t, "peer CA")
	mixed := append(append(append([]byte("note\n"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("secret")})...), a.pem...), []byte("trailing")...)
	got, err := CertificatesOnly(mixed)
	if err != nil || bytes.Contains(got, []byte("PRIVATE")) || !bytes.Equal(got, a.pem) {
		t.Errorf("%q %v", got, err)
	}
	if _, err := CertificatesOnly([]byte("nothing")); err == nil {
		t.Error("no certificate, no copy")
	}
}

func TestAContextWhoseListsAreTooBigInTotalIsRefused(t *testing.T) {
	a := newCA(t, "peer CA")
	dir, caFile := setup(t, a)
	var revoked []int64
	for i := int64(1); i <= 120000; i++ {
		revoked = append(revoked, i)
	}
	big := a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour), revoked...) // a few MiB
	var urls []string
	for i := 0; i < 8; i++ {
		urls = append(urls, serve(t, big).URL)
	}
	if r := Refresh(context.Background(), Source{Context: "c", URLs: urls, CAFile: caFile}, dir, t0); r.Err == nil {
		t.Errorf("lists over the total of %d bytes were kept", MaxTotal)
	}
}

func TestTheContextsThatWaitedLongestAreTriedFirstAndOnesLeftOutSayWhy(t *testing.T) {
	a := newCA(t, "peer CA")
	staging, caFile := setup(t, a)
	ok := serve(t, a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour)))
	var tried []string
	mk := func(name string) Source {
		return Source{Context: name, URLs: []string{ok.URL + "/" + name}, CAFile: caFile}
	}
	srcs := []Source{mk("first"), mk("second")}
	prev := FetchStatus{Entries: []FetchEntry{
		{Context: "first", LastTry: t0.Add(-time.Minute), Error: "the address could not be reached"},
		{Context: "second", LastTry: t0.Add(-time.Hour), Error: "the address could not be reached"},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	fetchHook = func(name string) {
		tried = append(tried, name)
		cancel() // the time ends after the first one tried
	}
	t.Cleanup(func() { fetchHook = nil })
	st := Fetch(ctx, staging, srcs, prev, t0)
	if len(tried) != 1 || tried[0] != "second" {
		t.Errorf("the one that waited longest was not tried first: %v", tried)
	}
	for _, e := range st.Entries {
		if e.Context == "first" && !strings.Contains(e.Error, "out of time") {
			t.Errorf("a context left out does not say so: %+v", e)
		}
	}
}

func TestThePublishedStatesAreReadBackAndOnesThatAreOldOrOddAreNot(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "fetch.json")
	if _, err := ReadFetchStatus(f, t0); err == nil {
		t.Error("no file, no status")
	}
	want := FetchStatus{Time: t0.Add(-time.Hour), Entries: []FetchEntry{{Context: "psap", LastOK: t0.Add(-2 * time.Hour)}}}
	if err := PublishJSON(f, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFetchStatus(f, t0)
	if err != nil || len(got.Entries) != 1 || got.Entries[0].Context != "psap" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ReadFetchStatus(f, t0.Add(FetchStatusMaxAge)); !errors.Is(err, ErrStatusStale) {
		t.Errorf("an old fetch status: %v", err)
	}
	i := filepath.Join(dir, "status.json")
	_ = PublishJSON(i, InstallStatus{Time: t0, Kept: []string{"psap"}, Rendered: []string{}})
	if _, err := ReadInstallStatus(i, t0.Add(InstallStatusMaxAge)); !errors.Is(err, ErrStatusStale) {
		t.Errorf("an old install status: %v", err)
	}
	if _, err := ReadInstallStatus(i, t0.Add(-time.Hour)); err == nil {
		t.Error("a status from the future")
	}
	_ = os.WriteFile(i, []byte(`{"time":"2026-12-03T12:00:00Z","junk":1}`), 0o644) //nolint:gosec // a file of the test
	if _, err := ReadInstallStatus(i, t0); err == nil {
		t.Error("an unknown field was accepted")
	}
	_ = os.WriteFile(i, bytes.Repeat([]byte(" "), 2<<20), 0o644) //nolint:gosec // a file of the test
	if _, err := ReadInstallStatus(i, t0); err == nil {
		t.Error("a file over the limit was read")
	}
}
