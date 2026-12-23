// SPDX-License-Identifier: AGPL-3.0-only

package filesweb

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	spool, tls, ha, ch, cap, sso string
	restarts                     int
	env                          Env
	guid                         string
	guidErr                      error
	sysUUID                      string
	sysUUIDErr                   error
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{spool: filepath.Join(t.TempDir(), "spool"), tls: filepath.Join(t.TempDir(), "tls"), ha: filepath.Join(t.TempDir(), "ha"), ch: filepath.Join(t.TempDir(), "api"), cap: filepath.Join(t.TempDir(), "capture"), sso: filepath.Join(t.TempDir(), "sso")}
	for _, d := range []string{r.spool, r.tls, r.ha, r.ch, r.cap, r.sso} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.sysUUID = "4c4c4544-0042-3510-8052-b9c04f4d3033"
	r.guid = "6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab"
	r.env = Env{Owner: os.Geteuid(), Areas: map[string]string{AreaTLS: r.tls, AreaHA: r.ha, AreaChannels: r.ch, AreaCapture: r.cap, AreaSSO: r.sso}, SystemUUID: func() (string, error) { return r.sysUUID, r.sysUUIDErr }, Restart: func() error { r.restarts++; return nil }, GUID: func() (string, error) { return r.guid, r.guidErr }, Now: time.Now}
	return r
}

// do plays the service and the helper: the request is left, the helper handles it, the answer is read.
func (r *rig) do(t *testing.T, req Request) Result {
	t.Helper()
	c := &Client{Dir: r.spool, Wait: time.Minute, Poll: 5 * time.Millisecond}
	over := make(chan struct{}) // the helper looks as long as the service waits, however slow the machine is
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			if _, err := os.Stat(filepath.Join(r.spool, RequestFile)); err == nil { //nolint:gosec // the test's own folder
				_ = Handle(r.spool, r.env)
				return
			}
			select {
			case <-over:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	res, err := c.Do(req)
	close(over)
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
		"key in a certificate file":      {Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: append(append([]byte{}, cert...), key...)},
		"certificate in a key file":      {Op: OpPut, Area: AreaTLS, Name: "a.key", Content: cert},
		"encrypted key":                  {Op: OpPut, Area: AreaTLS, Name: "a.key", Content: enc},
		"garbage certificate":            {Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: []byte("hello")},
		"empty":                          {Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: nil},
		"bad extension":                  {Op: OpPut, Area: AreaTLS, Name: "a.sh", Content: cert},
		"path in the name":               {Op: OpPut, Area: AreaTLS, Name: "../a.pem", Content: cert},
		"hidden name":                    {Op: OpPut, Area: AreaTLS, Name: ".a.pem", Content: cert},
		"unknown area":                   {Op: OpPut, Area: "etc", Name: "a.pem", Content: cert},
		"too big":                        {Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: []byte(strings.Repeat("A", MaxContent+1))},
		"credential with NUL":            {Op: OpPut, Area: AreaHA, Name: "fence.cred", Content: []byte("pa\x00ss")},
		"the pair key of the HA service": {Op: OpPut, Area: AreaHA, Name: "key", Content: []byte("x")},
		"a credential that is not .cred": {Op: OpPut, Area: AreaHA, Name: "other", Content: []byte("x")},
		"text before a certificate":      {Op: OpPut, Area: AreaTLS, Name: "p.pem", Content: append([]byte("-----BEGIN RSA PRIVATE KEY-----\nstuff\n"), cert...)},
		"text between certificates":      {Op: OpPut, Area: AreaTLS, Name: "p.pem", Content: append(append(append([]byte{}, cert...), []byte("junk\n")...), cert...)},
		"credential too big":             {Op: OpPut, Area: AreaHA, Name: "fence.cred", Content: []byte(strings.Repeat("a", 4097))},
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

func TestChannelFilesAreTheServicesOwnAndPrivate(t *testing.T) {
	r := newRig(t)
	if res := r.do(t, Request{Op: OpPut, Area: AreaChannels, Name: "otel.token", Content: []byte("t0ken\n")}); !res.OK {
		t.Fatalf("%+v", res)
	}
	fi, err := os.Stat(filepath.Join(r.ch, "otel.token"))
	if err != nil || fi.Mode().Perm() != 0o600 || !ownedBy(fi, r.env.Owner) {
		t.Fatalf("%v %v", fi, err)
	}
	cert, key := certPEM(t, "collector-ca", time.Now().Add(time.Hour))
	if res := r.do(t, Request{Op: OpPut, Area: AreaChannels, Name: "ca.pem", Content: cert}); !res.OK {
		t.Fatalf("%+v", res)
	}
	if res := r.do(t, Request{Op: OpPut, Area: AreaChannels, Name: "client.key", Content: key}); !res.OK {
		t.Fatalf("%+v", res)
	}
	if res := r.do(t, Request{Op: OpPut, Area: AreaChannels, Name: "alarms.json", Content: []byte("{}")}); res.OK {
		t.Error("the channels file is not a secret file: it is written by its own operation")
	}
	if res := r.do(t, Request{Op: OpPut, Area: AreaChannels, Name: "bad.pem", Content: []byte("x")}); res.OK {
		t.Error("a certificate that is not one")
	}
	res := r.do(t, Request{Op: OpList})
	got := map[string]string{}
	for _, f := range res.Files {
		if f.Area == AreaChannels {
			got[f.Name] = f.Kind
		}
	}
	if got["otel.token"] != KindSecret || got["ca.pem"] != KindCertificate || got["client.key"] != KindKey || len(got) != 3 {
		t.Errorf("%v", got)
	}
}

func TestPutChannelsWritesAValidatedDocumentAndRestartIsAnOperation(t *testing.T) {
	r := newRig(t)
	good := `{"channels":[{"name":"o","type":"otlp","url":"https://otel.example.org:4318","bearer_file":"` + filepath.Join(r.ch, "otel.token") + `"}]}`
	if res := r.do(t, Request{Op: OpPutChannels, Content: []byte(good)}); !res.OK {
		t.Fatalf("%+v", res)
	}
	fi, err := os.Stat(filepath.Join(r.ch, "alarms.json"))
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("%v %v", fi, err)
	}
	if b, _ := os.ReadFile(filepath.Join(r.ch, "alarms.json")); string(b) != good { //nolint:gosec // the test's own folder
		t.Errorf("%s", b)
	}
	bad := `{"channels":[{"name":"o","type":"otlp","url":"https://otel.example.org:4318","bearer_file":"/etc/shadow"}]}`
	if res := r.do(t, Request{Op: OpPutChannels, Content: []byte(bad)}); res.OK {
		t.Error("a path outside the folder")
	}
	if b, _ := os.ReadFile(filepath.Join(r.ch, "alarms.json")); string(b) != good { //nolint:gosec // the test's own folder
		t.Error("a refused document replaced the good one")
	}
	if res := r.do(t, Request{Op: OpRestartAPI}); !res.OK || r.restarts != 1 {
		t.Errorf("%+v %d", res, r.restarts)
	}
}

func TestTheHAAreaTakesOnlyCredentialNamesAndNeverTheKeyOfThePair(t *testing.T) {
	r := newRig(t)
	if err := os.WriteFile(filepath.Join(r.ha, "key"), []byte("pairkey"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := r.do(t, Request{Op: OpDelete, Area: AreaHA, Name: "key"}); res.OK {
		t.Error("the pair key was removed")
	}
	if res := r.do(t, Request{Op: OpPut, Area: AreaHA, Name: "fence.cred", Content: []byte("x")}); !res.OK {
		t.Fatalf("%+v", res)
	}
	for _, f := range r.do(t, Request{Op: OpList}).Files {
		if f.Area == AreaHA && f.Name == "key" {
			t.Error("the pair key is listed")
		}
	}
}

func TestANewNameIsRefusedWhenTheAreaHoldsTooManyFiles(t *testing.T) {
	r := newRig(t)
	cert, _ := certPEM(t, "x", time.Now().Add(time.Hour))
	for i := 0; i < MaxFilesPerArea; i++ {
		if err := os.WriteFile(filepath.Join(r.tls, "f"+strings.Repeat("a", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26))+".pem"), cert, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if res := r.do(t, Request{Op: OpPut, Area: AreaTLS, Name: "brandnew.pem", Content: cert}); res.OK {
		t.Error("a new name over the limit")
	}
}

func TestStaleTemporaryFilesAreRemoved(t *testing.T) {
	r := newRig(t)
	old := filepath.Join(r.tls, ".tmp-"+strings.Repeat("a", 32))
	_ = os.WriteFile(old, []byte("key material"), 0o600)
	past := time.Now().Add(-time.Hour)
	_ = os.Chtimes(old, past, past)
	cert, _ := certPEM(t, "x", time.Now().Add(time.Hour))
	_ = r.do(t, Request{Op: OpPut, Area: AreaTLS, Name: "a.pem", Content: cert})
	if _, err := os.Stat(old); err == nil {
		t.Error("a temporary file that a killed helper left is still there")
	}
}

func TestNameOKIsExportedForTheAPI(t *testing.T) {
	if !NameOK(AreaTLS, "a.pem") || NameOK(AreaTLS, "../a.pem") || NameOK(AreaHA, "key") || !NameOK(AreaHA, "fence.cred") || NameOK("x", "a.pem") {
		t.Error("NameOK")
	}
}

func TestSystemUUIDOfThisNode(t *testing.T) {
	r := newRig(t)
	if res := r.do(t, Request{Op: OpSystemUUID}); !res.OK || res.UUID != r.sysUUID || res.GUID != "" {
		t.Fatalf("%+v", res)
	}
	r.sysUUIDErr = errors.New("cannot read")
	if res := r.do(t, Request{Op: OpSystemUUID}); res.OK || res.UUID != "" || !strings.Contains(res.Error, "cannot read") {
		t.Fatalf("%+v", res)
	}
	r.env.SystemUUID = nil
	if res := r.do(t, Request{Op: OpSystemUUID}); res.OK {
		t.Fatalf("a helper without a reader: %+v", res)
	}
}

func TestParseSystemUUID(t *testing.T) {
	for in, want := range map[string]string{
		"4C4C4544-0042-3510-8052-B9C04F4D3033\n":  "4c4c4544-0042-3510-8052-b9c04f4d3033",
		"  4c4c4544-0042-3510-8052-b9c04f4d3033 ": "4c4c4544-0042-3510-8052-b9c04f4d3033",
	} {
		if g, err := ParseSystemUUID(in); err != nil || g != want {
			t.Errorf("%q: %q %v", in, g, err)
		}
	}
	for _, bad := range []string{"", "\n", "not-a-uuid", "00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
		"4c4c45440042351080520b9c04f4d3033", "{4c4c4544-0042-3510-8052-b9c04f4d3033}", "urn:uuid:4c4c4544-0042-3510-8052-b9c04f4d3033",
		"4c4c4544-0042-3510-8052-b9c04f4d3033 extra", "4c4c4544-0042-3510-8052-b9c04f4d303", "4c4c4544-0042-3510-8052-b9c04f4d3033\n4c4c4544-0042-3510-8052-b9c04f4d3033",
		"4c4c4544-0042-3510-8052-b9c04f4d303g", strings.Repeat("a", 5000)} {
		if g, err := ParseSystemUUID(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, g)
		}
	}
}

func TestCaptureSecretIsPrivateAndTheFoldersOwn(t *testing.T) {
	r := newRig(t)
	if res := r.do(t, Request{Op: OpPut, Area: AreaCapture, Name: "ops.secret", Content: []byte("hunter2\n")}); !res.OK {
		t.Fatalf("%+v", res)
	}
	fi, err := os.Stat(filepath.Join(r.cap, "ops.secret"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	dfi, _ := os.Stat(r.cap)
	dst := dfi.Sys().(*syscall.Stat_t)
	if st.Uid != dst.Uid || st.Gid != dst.Gid {
		t.Errorf("owner %d:%d, folder %d:%d", st.Uid, st.Gid, dst.Uid, dst.Gid)
	}
	var found bool
	for _, f := range r.do(t, Request{Op: OpList}).Files {
		if f.Area == AreaCapture {
			found = true
			if f.Name != "ops.secret" || f.Kind != KindSecret || f.Subject != "" || f.Fingerprint != "" {
				t.Errorf("%+v", f)
			}
		}
	}
	if !found {
		t.Error("the capture area is not listed")
	}
	if res := r.do(t, Request{Op: OpDelete, Area: AreaCapture, Name: "ops.secret"}); !res.OK {
		t.Errorf("%+v", res)
	}
}

func TestCaptureSecretIsChecked(t *testing.T) {
	r := newRig(t)
	cases := map[string]Request{
		"not .secret":     {Op: OpPut, Area: AreaCapture, Name: "ops.cred", Content: []byte("x")},
		"no extension":    {Op: OpPut, Area: AreaCapture, Name: "ops", Content: []byte("x")},
		"hidden":          {Op: OpPut, Area: AreaCapture, Name: ".secret", Content: []byte("x")},
		"hidden 2":        {Op: OpPut, Area: AreaCapture, Name: ".ops.secret", Content: []byte("x")},
		"path":            {Op: OpPut, Area: AreaCapture, Name: "../ops.secret", Content: []byte("x")},
		"sub folder":      {Op: OpPut, Area: AreaCapture, Name: "a/ops.secret", Content: []byte("x")},
		"too long a name": {Op: OpPut, Area: AreaCapture, Name: strings.Repeat("a", 70) + ".secret", Content: []byte("x")},
		"NUL":             {Op: OpPut, Area: AreaCapture, Name: "ops.secret", Content: []byte("pa\x00ss")},
		"not UTF-8":       {Op: OpPut, Area: AreaCapture, Name: "ops.secret", Content: []byte{0xff, 0xfe}},
		"too big":         {Op: OpPut, Area: AreaCapture, Name: "ops.secret", Content: []byte(strings.Repeat("a", 4097))},
		"empty":           {Op: OpPut, Area: AreaCapture, Name: "ops.secret", Content: nil},
	}
	for name, q := range cases {
		if res := r.do(t, q); res.OK || res.Error == "" {
			t.Errorf("%s: %+v", name, res)
		} else if strings.Contains(res.Error, "pa") && name == "NUL" {
			t.Errorf("the error repeats the content: %q", res.Error)
		}
	}
	if ents, _ := os.ReadDir(r.cap); len(ents) != 0 {
		t.Errorf("nothing is left behind: %v", ents)
	}
	if !NameOK(AreaCapture, "ops.secret") || !NameOK(AreaCapture, "a.b-c_d.secret") || NameOK(AreaCapture, "ops.cred") {
		t.Error("NameOK")
	}
}

func TestCaptureFileCountIsCapped(t *testing.T) {
	r := newRig(t)
	for i := 0; i < MaxFilesPerArea; i++ {
		if err := os.WriteFile(filepath.Join(r.cap, "f"+strconv.Itoa(i)+".secret"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if res := r.do(t, Request{Op: OpPut, Area: AreaCapture, Name: "new.secret", Content: []byte("x")}); res.OK {
		t.Errorf("over the cap: %+v", res)
	}
	if res := r.do(t, Request{Op: OpPut, Area: AreaCapture, Name: "f1.secret", Content: []byte("y")}); !res.OK {
		t.Errorf("a replacement is not a new file: %+v", res)
	}
}

func TestHAAreaTakesACAFileAsACertificate(t *testing.T) {
	r := newRig(t)
	cert, key := certPEM(t, "redfish-ca", time.Now().Add(48*time.Hour))
	if res := r.do(t, Request{Op: OpPut, Area: AreaHA, Name: "redfish-ca.pem", Content: cert}); !res.OK {
		t.Fatalf("%+v", res)
	}
	for name, body := range map[string][]byte{"not a certificate": []byte("hello"), "a private key": key} {
		if res := r.do(t, Request{Op: OpPut, Area: AreaHA, Name: "bad.pem", Content: body}); res.OK {
			t.Errorf("%s accepted", name)
		}
	}
	var got *FileInfo
	for _, f := range r.do(t, Request{Op: OpList}).Files {
		if f.Area == AreaHA && f.Name == "redfish-ca.pem" {
			f := f
			got = &f
		}
	}
	if got == nil || got.Kind != KindCertificate || got.NotAfter == nil {
		t.Fatalf("%+v", got)
	}
	if NameOK(AreaHA, "key.pem") != true || NameOK(AreaHA, "a.key") || NameOK(AreaHA, "key") {
		t.Error("NameOK")
	}
}

func TestSSOFilesAreTheFoldersOwnAndReadableByItsGroup(t *testing.T) {
	r := newRig(t)
	cert, key := certPEM(t, "idp-ca", time.Now().Add(48*time.Hour))
	if res := r.do(t, Request{Op: OpPut, Area: AreaSSO, Name: "oidc-client-secret", Content: []byte("s3cret\n")}); !res.OK {
		t.Fatalf("%+v", res)
	}
	if res := r.do(t, Request{Op: OpPut, Area: AreaSSO, Name: "idp-ca.pem", Content: cert}); !res.OK {
		t.Fatalf("%+v", res)
	}
	for _, f := range []string{"oidc-client-secret", "idp-ca.pem"} {
		fi, err := os.Stat(filepath.Join(r.sso, f))
		if err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
	for name, q := range map[string]Request{
		"a CA that is a key":  {Op: OpPut, Area: AreaSSO, Name: "x.pem", Content: key},
		"a secret with a NUL": {Op: OpPut, Area: AreaSSO, Name: "pw", Content: []byte("a\x00b")},
		"a hidden name":       {Op: OpPut, Area: AreaSSO, Name: ".pw", Content: []byte("a")},
		"a path":              {Op: OpPut, Area: AreaSSO, Name: "../pw", Content: []byte("a")},
	} {
		if res := r.do(t, q); res.OK {
			t.Errorf("%s accepted", name)
		}
	}
	kinds := map[string]string{}
	for _, f := range r.do(t, Request{Op: OpList}).Files {
		if f.Area == AreaSSO {
			kinds[f.Name] = f.Kind
		}
	}
	if kinds["oidc-client-secret"] != KindSecret || kinds["idp-ca.pem"] != KindCertificate {
		t.Errorf("%v", kinds)
	}
}

// ---- the GUID of the peer's BMC, read over the network

type netCall struct {
	argv []string
	pw   string
}

func netRig(t *testing.T, out string, runErr error) (*rig, *[]netCall) {
	t.Helper()
	r := newRig(t)
	var calls []netCall
	r.env.GUIDNet = func(argv []string, pw string) (string, error) {
		calls = append(calls, netCall{append([]string(nil), argv...), pw})
		return out, runErr
	}
	if err := os.WriteFile(filepath.Join(r.ha, "bmc.cred"), []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return r, &calls
}

func netReq() Request {
	return Request{Op: OpGUIDNet, Address: "192.0.2.50", User: "fence", Name: "bmc.cred", Cipher: 3}
}

func TestGUIDOverTheNetworkRunsIpmitoolLanplusWithTheFormsValues(t *testing.T) {
	r, calls := netRig(t, "System GUID  : 6D1C2B9A-3F4E-4A5B-8C7D-0123456789AB\n", nil)
	res := r.do(t, netReq())
	if !res.OK || res.GUID != "6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab" {
		t.Fatalf("%+v", res)
	}
	if len(*calls) != 1 {
		t.Fatalf("%d calls", len(*calls))
	}
	c := (*calls)[0]
	want := []string{"ipmitool", "-I", "lanplus", "-C", "3", "-L", "OPERATOR", "-H", "192.0.2.50", "-U", "fence", "-E", "-N", "2", "-R", "2", "mc", "guid"}
	if strings.Join(c.argv, " ") != strings.Join(want, " ") {
		t.Errorf("argv %v", c.argv)
	}
	if c.pw != "s3cret" {
		t.Errorf("the password is the first line of the file: %q", c.pw)
	}
	for _, a := range c.argv {
		if strings.Contains(a, "s3cret") {
			t.Error("the password is on the command line")
		}
	}
}

func TestGUIDOverTheNetworkCipherSuiteIs17WhenLeftOut(t *testing.T) {
	r, calls := netRig(t, "System GUID  : 6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab\n", nil)
	q := netReq()
	q.Cipher = 0
	if res := r.do(t, q); !res.OK {
		t.Fatalf("%+v", res)
	}
	if got := strings.Join((*calls)[0].argv, " "); !strings.Contains(got, "-C 17 ") {
		t.Errorf("%s", got)
	}
}

func TestGUIDOverTheNetworkRefusesWhatIsNotAnAddressOfABMC(t *testing.T) {
	for _, a := range []string{"", "bmc.example.com", "-oProxyCommand=x", "192.0.2.50 -x", "0.0.0.0", "127.0.0.1", "::1", "224.0.0.1", "169.254.1.1", "fe80::1", "fe80::1%eth0", "::ffff:192.0.2.5", "192.0.2.50/24", "192.0.2.50\n"} {
		r, calls := netRig(t, "", nil)
		q := netReq()
		q.Address = a
		if res := r.do(t, q); res.OK || len(*calls) != 0 {
			t.Errorf("address %q was taken: %+v", a, res)
		}
	}
}

func TestGUIDOverTheNetworkRefusesABadUserCipherOrName(t *testing.T) {
	for name, mut := range map[string]func(*Request){
		"user empty":       func(q *Request) { q.User = "" },
		"user dash":        func(q *Request) { q.User = "-Ex" },
		"user space":       func(q *Request) { q.User = "a b" },
		"user long":        func(q *Request) { q.User = strings.Repeat("a", 17) },
		"cipher":           func(q *Request) { q.Cipher = 8 },
		"name empty":       func(q *Request) { q.Name = "" },
		"name path":        func(q *Request) { q.Name = "../tls/x.cred" },
		"name pem":         func(q *Request) { q.Name = "ca.pem" },
		"name no suffix":   func(q *Request) { q.Name = "bmc" },
		"area not ha only": func(q *Request) { q.Area = AreaTLS },
	} {
		r, calls := netRig(t, "System GUID  : 6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab\n", nil)
		q := netReq()
		mut(&q)
		if res := r.do(t, q); res.OK || len(*calls) != 0 {
			t.Errorf("%s: taken: %+v", name, res)
		}
	}
}

func TestGUIDOverTheNetworkNeedsTheCredentialFileUploaded(t *testing.T) {
	r, calls := netRig(t, "", nil)
	q := netReq()
	q.Name = "other.cred"
	res := r.do(t, q)
	if res.OK || len(*calls) != 0 || !strings.Contains(res.Error, "not been uploaded") {
		t.Errorf("%+v", res)
	}
}

func TestGUIDOverTheNetworkChecksTheCredentialFile(t *testing.T) {
	for name, set := range map[string]func(dir string){
		"mode": func(d string) { _ = os.Chmod(filepath.Join(d, "bmc.cred"), 0o640) }, //nolint:gosec // a test file opened to its group on purpose
		"link": func(d string) {
			_ = os.Remove(filepath.Join(d, "bmc.cred"))
			_ = os.Symlink("/etc/passwd", filepath.Join(d, "bmc.cred"))
		},
		"directory": func(d string) {
			_ = os.Remove(filepath.Join(d, "bmc.cred"))
			_ = os.Mkdir(filepath.Join(d, "bmc.cred"), 0o700)
		},
		"empty": func(d string) { _ = os.WriteFile(filepath.Join(d, "bmc.cred"), nil, 0o600) },
		"white": func(d string) { _ = os.WriteFile(filepath.Join(d, "bmc.cred"), []byte("a b\n"), 0o600) },
		"long": func(d string) {
			_ = os.WriteFile(filepath.Join(d, "bmc.cred"), []byte(strings.Repeat("x", 21)+"\n"), 0o600)
		},
		"big": func(d string) {
			_ = os.WriteFile(filepath.Join(d, "bmc.cred"), []byte(strings.Repeat("x\n", 4000)), 0o600)
		},
	} {
		r, calls := netRig(t, "System GUID  : 6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab\n", nil)
		set(r.ha)
		if res := r.do(t, netReq()); res.OK || len(*calls) != 0 {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

func TestGUIDOverTheNetworkNeverEchoesThePassword(t *testing.T) {
	r, _ := netRig(t, "", errors.New("ipmitool: exit status 1: Error: password s3cret rejected"))
	res := r.do(t, netReq())
	b, _ := json.Marshal(res)
	if res.OK || strings.Contains(string(b), "s3cret") || res.Error == "" {
		t.Errorf("%s", b)
	}
}

func TestGUIDOverTheNetworkChecksWhatTheBMCSaid(t *testing.T) {
	for name, out := range map[string]string{
		"nothing": "", "zero": "System GUID  : 00000000-0000-0000-0000-000000000000\n", "ones": "System GUID  : ffffffff-ffff-ffff-ffff-ffffffffffff\n",
		"text": "Error: no session\n", "short": "System GUID  : 6d1c2b9a-3f4e-4a5b-8c7d\n",
	} {
		r, _ := netRig(t, out, nil)
		if res := r.do(t, netReq()); res.OK || res.GUID != "" {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

func TestGUIDOverTheNetworkWithoutARunner(t *testing.T) {
	r := newRig(t)
	if res := r.do(t, netReq()); res.OK {
		t.Errorf("%+v", res)
	}
}

func TestGUIDNetErrorsSayToUseTheNetworkRead(t *testing.T) {
	if !strings.Contains(ErrNoLocalBMC.Error(), "network") {
		t.Errorf("%v", ErrNoLocalBMC)
	}
}

func TestAHelperWithAnOperationListTakesOnlyThoseOperations(t *testing.T) {
	r, calls := netRig(t, "System GUID  : 6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab\n", nil)
	r.env.Ops = map[string]bool{OpGUIDNet: true}
	for _, q := range []Request{{Op: OpList}, {Op: OpPut, Area: AreaHA, Name: "x.cred", Content: []byte("pw")}, {Op: OpDelete, Area: AreaHA, Name: "bmc.cred"}, {Op: OpGUID}, {Op: OpRestartAPI}, {Op: OpPutChannels, Content: []byte("{}")}} {
		if res := r.do(t, q); res.OK || !strings.Contains(res.Error, "does not take") {
			t.Errorf("%s: %+v", q.Op, res)
		}
	}
	if _, err := os.Stat(filepath.Join(r.ha, "x.cred")); err == nil {
		t.Error("a file was written by a helper that takes no put")
	}
	if res := r.do(t, netReq()); !res.OK || len(*calls) != 1 {
		t.Errorf("%+v", res)
	}
}
