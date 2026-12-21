// SPDX-License-Identifier: AGPL-3.0-only

package filesweb

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func certPEM(t *testing.T, cn string, notAfter time.Time) (cert, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

type rig struct {
	spool, tls, ha string
	env            Env
	guid           string
	guidErr        error
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{spool: filepath.Join(t.TempDir(), "spool"), tls: filepath.Join(t.TempDir(), "tls"), ha: filepath.Join(t.TempDir(), "ha")}
	for _, d := range []string{r.spool, r.tls, r.ha} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.guid = "6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab"
	r.env = Env{Owner: os.Geteuid(), Areas: map[string]string{AreaTLS: r.tls, AreaHA: r.ha}, GUID: func() (string, error) { return r.guid, r.guidErr }, Now: time.Now}
	return r
}

// do plays the service and the helper: the request is left, the helper handles it, the answer is read.
func (r *rig) do(t *testing.T, req Request) Result {
	t.Helper()
	c := &Client{Dir: r.spool, Wait: 5 * time.Second, Poll: 5 * time.Millisecond}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 400; i++ {
			if _, err := os.Stat(filepath.Join(r.spool, RequestFile)); err == nil { //nolint:gosec // the test's own folder
				_ = Handle(r.spool, r.env)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	res, err := c.Do(req)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestPutCertificateAndListGivesTheEndDate(t *testing.T) {
	r := newRig(t)
	end := time.Now().Add(90 * 24 * time.Hour).UTC().Truncate(time.Second)
	cert, _ := certPEM(t, "sbc.example.com", end)
	if res := r.do(t, Request{Op: OpPut, Area: AreaTLS, Name: "sbc.pem", Content: cert}); !res.OK {
		t.Fatalf("%+v", res)
	}
	fi, err := os.Stat(filepath.Join(r.tls, "sbc.pem"))
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("%v %v", fi, err)
	}
	res := r.do(t, Request{Op: OpList})
	if !res.OK || len(res.Files) != 1 {
		t.Fatalf("%+v", res)
	}
	f := res.Files[0]
	if f.Area != AreaTLS || f.Name != "sbc.pem" || f.Kind != KindCertificate || f.Subject != "sbc.example.com" || f.NotAfter == nil || !f.NotAfter.Equal(end) || f.Fingerprint == "" {
		t.Errorf("%+v", f)
	}
}

func TestPutKeyIsStoredButNeverListedWithContent(t *testing.T) {
	r := newRig(t)
	_, key := certPEM(t, "x", time.Now().Add(time.Hour))
	if res := r.do(t, Request{Op: OpPut, Area: AreaTLS, Name: "sbc.key", Content: key}); !res.OK {
		t.Fatalf("%+v", res)
	}
	res := r.do(t, Request{Op: OpList})
	if len(res.Files) != 1 || res.Files[0].Kind != KindKey || res.Files[0].Subject != "" || res.Files[0].NotAfter != nil {
		t.Errorf("%+v", res.Files)
	}
}

func TestPutRefusesWhatIsNotWhatTheNameSays(t *testing.T) {
	r := newRig(t)
	cert, key := certPEM(t, "x", time.Now().Add(time.Hour))
	enc := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("x")})
	cases := map[string]Request{
		"key in a certificate file": {Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: append(append([]byte{}, cert...), key...)},
		"certificate in a key file": {Op: OpPut, Area: AreaTLS, Name: "a.key", Content: cert},
		"encrypted key":             {Op: OpPut, Area: AreaTLS, Name: "a.key", Content: enc},
		"garbage certificate":       {Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: []byte("hello")},
		"empty":                     {Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: nil},
		"bad extension":             {Op: OpPut, Area: AreaTLS, Name: "a.sh", Content: cert},
		"path in the name":          {Op: OpPut, Area: AreaTLS, Name: "../a.pem", Content: cert},
		"hidden name":               {Op: OpPut, Area: AreaTLS, Name: ".a.pem", Content: cert},
		"unknown area":              {Op: OpPut, Area: "etc", Name: "a.pem", Content: cert},
		"too big":                   {Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: []byte(strings.Repeat("A", MaxContent+1))},
		"credential with NUL":       {Op: OpPut, Area: AreaHA, Name: "fence.cred", Content: []byte("pa\x00ss")},
		"credential too big":        {Op: OpPut, Area: AreaHA, Name: "fence.cred", Content: []byte(strings.Repeat("a", 4097))},
	}
	for name, q := range cases {
		if res := r.do(t, q); res.OK || res.Error == "" {
			t.Errorf("%s: %+v", name, res)
		}
	}
	if ents, _ := os.ReadDir(r.tls); len(ents) != 0 {
		t.Errorf("nothing is left behind: %v", ents)
	}
}

func TestCredentialFileIsPrivate(t *testing.T) {
	r := newRig(t)
	if res := r.do(t, Request{Op: OpPut, Area: AreaHA, Name: "fence.cred", Content: []byte("s3cret\n")}); !res.OK {
		t.Fatalf("%+v", res)
	}
	fi, _ := os.Stat(filepath.Join(r.ha, "fence.cred"))
	if fi == nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v", fi)
	}
	res := r.do(t, Request{Op: OpList})
	for _, f := range res.Files {
		if f.Area == AreaHA && (f.Kind != KindSecret || f.Subject != "") {
			t.Errorf("%+v", f)
		}
	}
}

func TestDeleteRemovesOnlyARegularFileOfTheArea(t *testing.T) {
	r := newRig(t)
	cert, _ := certPEM(t, "x", time.Now().Add(time.Hour))
	_ = r.do(t, Request{Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: cert})
	if res := r.do(t, Request{Op: OpDelete, Area: AreaTLS, Name: "a.pem"}); !res.OK {
		t.Fatalf("%+v", res)
	}
	if _, err := os.Stat(filepath.Join(r.tls, "a.pem")); err == nil {
		t.Error("still there")
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(r.tls, "l.pem")); err != nil {
		t.Fatal(err)
	}
	if res := r.do(t, Request{Op: OpDelete, Area: AreaTLS, Name: "l.pem"}); res.OK {
		t.Error("a link is not removed through the helper")
	}
	if res := r.do(t, Request{Op: OpDelete, Area: AreaTLS, Name: "../x.pem"}); res.OK {
		t.Error("a path")
	}
}

func TestPutDoesNotFollowALinkOrReplaceADirectory(t *testing.T) {
	r := newRig(t)
	cert, _ := certPEM(t, "x", time.Now().Add(time.Hour))
	victim := filepath.Join(t.TempDir(), "victim")
	_ = os.WriteFile(victim, []byte("keep"), 0o600)
	_ = os.Symlink(victim, filepath.Join(r.tls, "l.pem"))
	_ = os.Mkdir(filepath.Join(r.tls, "d.pem"), 0o700)
	for _, n := range []string{"l.pem", "d.pem"} {
		if res := r.do(t, Request{Op: OpPut, Area: AreaTLS, Name: n, Content: cert}); res.OK {
			t.Errorf("%s was replaced", n)
		}
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" { //nolint:gosec // the test's own file
		t.Error("the target of a link was written")
	}
}

func TestOverwriteReplacesACertificate(t *testing.T) {
	r := newRig(t)
	c1, _ := certPEM(t, "one", time.Now().Add(time.Hour))
	c2, _ := certPEM(t, "two", time.Now().Add(2*time.Hour))
	_ = r.do(t, Request{Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: c1})
	if res := r.do(t, Request{Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: c2}); !res.OK {
		t.Fatalf("%+v", res)
	}
	if res := r.do(t, Request{Op: OpList}); res.Files[0].Subject != "two" {
		t.Errorf("%+v", res.Files[0])
	}
}

func TestGUIDOfThisNode(t *testing.T) {
	r := newRig(t)
	if res := r.do(t, Request{Op: OpGUID}); !res.OK || res.GUID != r.guid {
		t.Fatalf("%+v", res)
	}
	r.guidErr = errors.New("no BMC")
	if res := r.do(t, Request{Op: OpGUID}); res.OK || !strings.Contains(res.Error, "no BMC") {
		t.Fatalf("%+v", res)
	}
}

func TestParseGUID(t *testing.T) {
	g, err := ParseGUID("System GUID  : 6D1C2B9A-3F4E-4A5B-8C7D-0123456789AB\nTimestamp    : 01/01/1970 00:00:00\n")
	if err != nil || g != "6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab" {
		t.Errorf("%q %v", g, err)
	}
	for _, bad := range []string{"", "System GUID : not-a-guid", "System GUID : 00000000-0000-0000-0000-000000000000", "System GUID : ffffffff-ffff-ffff-ffff-ffffffffffff"} {
		if _, err := ParseGUID(bad); err == nil {
			t.Errorf("%q", bad)
		}
	}
}

func TestHelperRefusesARequestThatIsNotTheServicesOwn(t *testing.T) {
	r := newRig(t)
	r.env.Owner = os.Geteuid() + 12345
	_ = os.WriteFile(filepath.Join(r.spool, RequestFile), []byte(`{"id":"`+strings.Repeat("a", 32)+`","op":"list"}`), 0o600)
	if err := Handle(r.spool, r.env); err == nil {
		t.Error("a request that is not the service user's was acted on")
	}
}

func TestHelperRefusesUnknownFieldsAndBadOps(t *testing.T) {
	r := newRig(t)
	id := strings.Repeat("b", 32)
	for _, body := range []string{`{"id":"` + id + `","op":"list","x":1}`, `{"id":"` + id + `","op":"chmod"}`, `{"id":"bad","op":"list"}`, `{"id":"` + id + `","op":"list"} {}`} {
		_ = os.WriteFile(filepath.Join(r.spool, RequestFile), []byte(body), 0o600)
		if err := Handle(r.spool, r.env); err == nil {
			t.Errorf("%s", body)
		}
	}
}

func TestClientTimesOutWhenNoHelperAnswers(t *testing.T) {
	r := newRig(t)
	c := &Client{Dir: r.spool, Wait: 60 * time.Millisecond, Poll: 5 * time.Millisecond}
	if _, err := c.Do(Request{Op: OpList}); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(r.spool, RequestFile)); err == nil {
		t.Error("a request nobody took is withdrawn")
	}
}
