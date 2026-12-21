// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const testUUID = "4c4c4544-0042-5710-8052-b4c04f4d3332"

// fakeRedfish is a Redfish service on a TLS test server: the system it knows, how it answers a reset and what its power state says over the polls.
type fakeRedfish struct {
	mu        sync.Mutex
	uuid      string   // what the system reports; testUUID when empty
	states    []string // the PowerState of each GET in turn; the last repeats; "On" when empty
	resetCode int      // the status of the reset; 202 when zero
	redirect  bool     // answers every request with a redirect
	bigBody   bool     // answers a body over the cap
	getCode   int      // the status of the GET; 200 when zero
	gets      int
	resets    []string // the body of each reset
	paths     []string // method and path of each request
	users     []string
	passwords []string
}

func (f *fakeRedfish) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, r.Method+" "+r.URL.Path)
	u, p, _ := r.BasicAuth()
	f.users, f.passwords = append(f.users, u), append(f.passwords, p)
	if f.redirect {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
		return
	}
	if f.bigBody {
		_, _ = w.Write([]byte(`{"UUID":"` + strings.Repeat("a", 1<<20) + `"}`))
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems/vm1":
		if f.getCode != 0 {
			http.Error(w, "nope secret-body-text", f.getCode)
			return
		}
		st := "On"
		if len(f.states) > 0 {
			st = f.states[0]
			if len(f.states) > 1 {
				f.states = f.states[1:]
			}
		}
		f.gets++
		id := f.uuid
		if id == "" {
			id = testUUID
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"UUID": strings.ToUpper(id), "PowerState": st})
	case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/Systems/vm1/Actions/ComputerSystem.Reset":
		b, _ := io.ReadAll(r.Body)
		f.resets = append(f.resets, string(b)+"|"+r.Header.Get("Content-Type"))
		c := f.resetCode
		if c == 0 {
			c = http.StatusAccepted
		}
		w.WriteHeader(c)
	default:
		http.NotFound(w, r)
	}
}

func newRedfishFencer(t *testing.T, f *fakeRedfish) (*RedfishFencer, *httptest.Server) {
	t.Helper()
	srv := httptest.NewUnstartedServer(f)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return redfishFor(t, srv), srv
}

func redfishFor(t *testing.T, srv *httptest.Server) *RedfishFencer {
	t.Helper()
	ap := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "https://"))
	d := t.TempDir()
	ca := filepath.Join(d, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(d, "bmc")
	if err := os.WriteFile(pw, []byte("s3cret-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &RedfishFencer{
		Address: ap.Addr(), Port: int(ap.Port()), User: "fence", CredentialsFile: pw, CAFile: ca, SystemID: "vm1", SystemUUID: testUUID,
		Pause: func(context.Context) error { return nil }, allowLoopback: true,
	}
}

func otherCert(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "other"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "other"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestRedfishFenceSucceedsOnlyWhenOffIsSeen(t *testing.T) {
	f := &fakeRedfish{states: []string{"On", "On", "Off"}}
	fe, _ := newRedfishFencer(t, f)
	if err := fe.Fence(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.resets) != 1 || f.resets[0] != `{"ResetType":"ForceOff"}|application/json` {
		t.Errorf("reset: %q", f.resets)
	}
	// identity first, then the reset, then the polls
	want := []string{"GET /redfish/v1/Systems/vm1", "POST /redfish/v1/Systems/vm1/Actions/ComputerSystem.Reset"}
	if f.paths[0] != want[0] || f.paths[1] != want[1] {
		t.Errorf("order: %q", f.paths)
	}
	for i := range f.users {
		if f.users[i] != "fence" || f.passwords[i] != "s3cret-pass" {
			t.Errorf("request %d: basic auth %q %q", i, f.users[i], f.passwords[i])
		}
	}
	if f.gets != 3 { // the identity, then two polls
		t.Errorf("%d gets", f.gets)
	}
}

func TestRedfishFenceRefusesAnotherSystemUUID(t *testing.T) {
	f := &fakeRedfish{uuid: "99999999-0042-5710-8052-b4c04f4d3332", states: []string{"Off"}}
	fe, _ := newRedfishFencer(t, f)
	err := fe.Fence(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not the peer's") {
		t.Fatalf("%v", err)
	}
	if len(f.resets) != 0 {
		t.Error("a reset was sent to a system that is not the peer's")
	}
}

func TestRedfishFenceFailsWhenItNeverGoesOff(t *testing.T) {
	f := &fakeRedfish{states: []string{"On"}}
	fe, _ := newRedfishFencer(t, f)
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("success without Off")
	}
	if f.gets != 1+fenceChecks {
		t.Errorf("%d gets", f.gets)
	}
}

func TestRedfishFenceStillSucceedsWhenTheResetIsRefusedButTheSystemIsOff(t *testing.T) {
	f := &fakeRedfish{states: []string{"Off"}, resetCode: http.StatusConflict}
	fe, _ := newRedfishFencer(t, f)
	if err := fe.Fence(context.Background()); err != nil {
		t.Fatal(err) // the state is what decides, as for IPMI
	}
}

func TestRedfishFenceFailsOnBadAnswers(t *testing.T) {
	for name, f := range map[string]*fakeRedfish{
		"401":      {getCode: http.StatusUnauthorized},
		"404":      {getCode: http.StatusNotFound},
		"500":      {getCode: http.StatusInternalServerError},
		"redirect": {redirect: true},
		"oversize": {bigBody: true},
	} {
		fe, _ := newRedfishFencer(t, f)
		err := fe.Fence(context.Background())
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "secret-body-text") || strings.Contains(err.Error(), "s3cret-pass") {
			t.Errorf("%s: the error leaks: %v", name, err)
		}
		if len(f.resets) != 0 {
			t.Errorf("%s: a reset was sent", name)
		}
	}
}

func TestRedfishRedirectIsNotFollowed(t *testing.T) {
	target := &fakeRedfish{states: []string{"Off"}}
	tsrv := httptest.NewTLSServer(target)
	defer tsrv.Close()
	f := &fakeRedfish{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path)
		f.mu.Unlock()
		http.Redirect(w, r, tsrv.URL+r.URL.Path, http.StatusTemporaryRedirect) //nolint:gosec // the test of a redirect that must not be followed
	}))
	defer srv.Close()
	fe := redfishFor(t, srv)
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("a redirect was accepted")
	}
	if len(target.paths) != 0 {
		t.Errorf("the redirect was followed: %q", target.paths)
	}
}

func TestRedfishUntrustedCertificateIsRefused(t *testing.T) {
	f := &fakeRedfish{states: []string{"Off"}}
	fe, _ := newRedfishFencer(t, f)
	_ = os.WriteFile(fe.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherCert(t)}), 0o600) // another certificate (httptest's servers all share one)
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("a certificate that is not trusted was accepted")
	}
	if len(f.paths) != 0 {
		t.Errorf("a request reached the server: %q", f.paths)
	}
	// and with no CA file the system roots decide: the test certificate is not in them
	fe.CAFile = ""
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("a self-signed certificate was accepted with the system roots")
	}
}

func TestRedfishPlainHTTPIsNotUsed(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	ap := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://"))
	fe := redfishFor(t, httptest.NewTLSServer(http.NotFoundHandler()))
	fe.Address, fe.Port = ap.Addr(), int(ap.Port())
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("accepted")
	}
	if hit {
		t.Error("a request was made in clear")
	}
}

func TestRedfishDoesNotUseTheProxyOfTheEnvironment(t *testing.T) {
	var hit bool
	px := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer px.Close()
	t.Setenv("HTTPS_PROXY", px.URL)
	t.Setenv("https_proxy", px.URL)
	t.Setenv("NO_PROXY", "")
	f := &fakeRedfish{states: []string{"Off"}}
	fe, _ := newRedfishFencer(t, f)
	if err := fe.Fence(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hit {
		t.Error("the proxy was used")
	}
}

func TestRedfishFenceChecksTheSetupBeforeAnyRequest(t *testing.T) {
	for name, mut := range map[string]func(*RedfishFencer){
		"no address":      func(f *RedfishFencer) { f.Address = netip.Addr{} },
		"bad user":        func(f *RedfishFencer) { f.User = "a:b" },
		"empty user":      func(f *RedfishFencer) { f.User = "" },
		"bad system id":   func(f *RedfishFencer) { f.SystemID = "../x" },
		"empty system id": func(f *RedfishFencer) { f.SystemID = "" },
		"id with a slash": func(f *RedfishFencer) { f.SystemID = "a/b" },
		"no uuid":         func(f *RedfishFencer) { f.SystemUUID = "" },
		"zero uuid":       func(f *RedfishFencer) { f.SystemUUID = "00000000-0000-0000-0000-000000000000" },
		"bad port":        func(f *RedfishFencer) { f.Port = 70000 },
		"relative creds":  func(f *RedfishFencer) { f.CredentialsFile = "bmc" },
		"world readable":  func(f *RedfishFencer) { _ = os.Chmod(f.CredentialsFile, 0o644) }, //nolint:gosec // a test of a mode that is refused
		"a long password": func(f *RedfishFencer) {
			_ = os.WriteFile(f.CredentialsFile, []byte(strings.Repeat("a", 200)+"\n"), 0o600)
		},
		"password space": func(f *RedfishFencer) { _ = os.WriteFile(f.CredentialsFile, []byte("a b\n"), 0o600) },
		"missing ca":     func(f *RedfishFencer) { f.CAFile = filepath.Join(t.TempDir(), "none.pem") },
		"ca not pem": func(f *RedfishFencer) {
			_ = os.WriteFile(f.CAFile, []byte("not a certificate\n"), 0o600)
		},
		"ca writable by others": func(f *RedfishFencer) { _ = os.Chmod(f.CAFile, 0o666) }, //nolint:gosec // a test of a mode that is refused
	} {
		f := &fakeRedfish{states: []string{"Off"}}
		fe, _ := newRedfishFencer(t, f)
		mut(fe)
		if err := fe.Fence(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(f.paths) != 0 {
			t.Errorf("%s: a request was made", name)
		}
	}
	// a loopback address is refused as it is for IPMI
	fe, _ := newRedfishFencer(t, &fakeRedfish{})
	fe.allowLoopback = false
	if err := fe.Fence(context.Background()); err == nil {
		t.Error("loopback accepted")
	}
}

func TestRedfishFenceEndsWithinItsTimeAndWithTheContext(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	srv.StartTLS()
	defer srv.Close()
	defer close(block)
	fe := redfishFor(t, srv)
	fe.TotalTime = 300 * time.Millisecond
	start := time.Now()
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("success")
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := fe.Fence(ctx); err == nil {
		t.Error("a cancelled context")
	}
}

func TestRedfishFenceStopsWhenThePauseSaysSo(t *testing.T) {
	f := &fakeRedfish{states: []string{"On"}}
	fe, _ := newRedfishFencer(t, f)
	fe.Pause = func(context.Context) error { return context.Canceled }
	if err := fe.Fence(context.Background()); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("%v", err)
	}
}

func TestRedfishResultForTheArbiterIsTheSameAsIPMI(t *testing.T) {
	var _ interface{ Fence(context.Context) error } = (*RedfishFencer)(nil)
	if FenceResult(nil) != FenceDone || FenceResult(context.Canceled) != FenceFailed {
		t.Error("result")
	}
}

func TestRedfishDefaultPortIs443(t *testing.T) {
	fe := &RedfishFencer{}
	if fe.port() != 443 {
		t.Error(fe.port())
	}
	fe.Port = 8443
	if fe.port() != 8443 || strconv.Itoa(fe.port()) != "8443" {
		t.Error(fe.port())
	}
}
