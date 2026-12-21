// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	pveSecret = "0b6f1c2e-5a7d-4c1f-9d3e-123456789abc" //nolint:gosec // a test value
	pveToken  = "fence@pve!osbc"                       //nolint:gosec // a test value
)

// fakePVE is a Proxmox VE API on a TLS test server: the VM it knows (its SMBIOS line), what its status says over the polls and how it answers a stop.
type fakePVE struct {
	mu       sync.Mutex
	smbios   *string  // the smbios1 value of the config; the one of testUUID when nil
	noConfig bool     // the config has no smbios1 at all
	uuids    []string // the UUID of each config read in turn (the last repeats); overrides smbios when set
	states   []string // the status of each GET status/current in turn; the last repeats; "running" when empty
	stopCode int      // the status of the stop; 200 when zero
	redirect bool
	pending  string // a UUID in the pending configuration, which the API answers unless current=1 is asked
	bigBody  bool
	getCode  int // the status of every GET; 200 when zero
	stops    int
	reqs     []string // method and path of each request
	auths    []string
	types    []string // the Content-Length of each stop
}

func (f *fakePVE) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, r.Method+" "+r.URL.Path)
	f.auths = append(f.auths, r.Header.Get("Authorization"))
	if f.redirect {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
		return
	}
	if f.bigBody {
		_, _ = w.Write([]byte(`{"data":{"status":"` + strings.Repeat("a", 1<<20) + `"}}`))
		return
	}
	const base = "/api2/json/nodes/pve1/qemu/101/"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == base+"config":
		if f.getCode != 0 {
			http.Error(w, "nope secret-body-text", f.getCode)
			return
		}
		cfg := map[string]any{"name": "sbc-2", "memory": 4096}
		sm := "uuid=" + testUUID + ",manufacturer=abc"
		if f.smbios != nil {
			sm = *f.smbios
		}
		if len(f.uuids) > 0 {
			sm = "manufacturer=QQ==,uuid=" + strings.ToUpper(f.uuids[0]) + ",base64=1"
			if len(f.uuids) > 1 {
				f.uuids = f.uuids[1:]
			}
		}
		if f.pending != "" && r.URL.Query().Get("current") != "1" {
			sm = "uuid=" + f.pending
		}
		if !f.noConfig {
			cfg["smbios1"] = sm
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": cfg})
	case r.Method == http.MethodGet && r.URL.Path == base+"status/current":
		if f.getCode != 0 {
			http.Error(w, "nope secret-body-text", f.getCode)
			return
		}
		st := "running"
		if len(f.states) > 0 {
			st = f.states[0]
			if len(f.states) > 1 {
				f.states = f.states[1:]
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": st, "qmpstatus": st, "vmid": 101}})
	case r.Method == http.MethodPost && r.URL.Path == base+"status/stop":
		f.stops++
		f.types = append(f.types, r.Header.Get("Content-Length"))
		c := f.stopCode
		if c == 0 {
			c = http.StatusOK
		}
		if c != http.StatusOK {
			http.Error(w, "nope secret-body-text", c)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": "UPID:pve1:0001:0002:63000000:qmstop:101:fence@pve!osbc:"})
	default:
		http.NotFound(w, r)
	}
}

func newPVEFencer(t *testing.T, f *fakePVE) (*ProxmoxFencer, *httptest.Server) {
	t.Helper()
	srv := httptest.NewUnstartedServer(f)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return pveFor(t, srv), srv
}

func pveFor(t *testing.T, srv *httptest.Server) *ProxmoxFencer {
	t.Helper()
	ap := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "https://"))
	d := t.TempDir()
	ca := filepath.Join(d, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(d, "pve")
	if err := os.WriteFile(cred, []byte(pveSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &ProxmoxFencer{
		Address: ap.Addr(), Port: int(ap.Port()), Node: "pve1", VMID: 101, User: pveToken, CredentialsFile: cred, CAFile: ca, SystemUUID: testUUID,
		Pause: func(context.Context) error { return nil }, allowLoopback: true,
	}
}

func TestProxmoxFenceSucceedsOnlyWhenStoppedIsSeen(t *testing.T) {
	f := &fakePVE{states: []string{"running", "running", "stopped"}}
	fe, _ := newPVEFencer(t, f)
	if err := fe.Fence(context.Background()); err != nil {
		t.Fatal(err)
	}
	const base = "/api2/json/nodes/pve1/qemu/101/"
	if len(f.reqs) < 4 || f.reqs[0] != "GET "+base+"config" || f.reqs[1] != "POST "+base+"status/stop" {
		t.Fatalf("%q", f.reqs)
	}
	for _, r := range f.reqs[2:] {
		if r != "GET "+base+"config" && r != "GET "+base+"status/current" {
			t.Errorf("unexpected request %q", r)
		}
	}
	if f.stops != 1 {
		t.Errorf("%d stops", f.stops)
	}
	for _, a := range f.auths {
		if a != "PVEAPIToken="+pveToken+"="+pveSecret {
			t.Errorf("the Authorization header is %q", a)
		}
	}
	if f.types[0] != "0" {
		t.Errorf("the stop has a body (%q)", f.types[0])
	}
}

func TestProxmoxFenceRefusesAnotherUUIDAndSendsNoStop(t *testing.T) {
	other := "1111aaaa-bbbb-cccc-dddd-eeeeffff0000"
	f := &fakePVE{uuids: []string{other}, states: []string{"stopped"}}
	fe, _ := newPVEFencer(t, f)
	err := fe.Fence(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not the peer's") {
		t.Fatalf("%v", err)
	}
	if f.stops != 0 {
		t.Error("a stop was sent to a VM that is not the peer")
	}
	if strings.Contains(err.Error(), pveSecret) {
		t.Error("the secret is in the error")
	}
}

func TestProxmoxFenceRefusesAConfigWithNoUUID(t *testing.T) {
	for name, f := range map[string]*fakePVE{
		"no smbios1":      {noConfig: true, states: []string{"stopped"}},
		"no uuid in it":   {smbios: strPtr("manufacturer=abc,product=def"), states: []string{"stopped"}},
		"an empty uuid":   {smbios: strPtr("uuid="), states: []string{"stopped"}},
		"a uuid of zeros": {smbios: strPtr("uuid=00000000-0000-0000-0000-000000000000"), states: []string{"stopped"}},
		"two uuids":       {smbios: strPtr("uuid=" + testUUID + ",uuid=1111aaaa-bbbb-cccc-dddd-eeeeffff0000"), states: []string{"stopped"}},
		"a spaced key":    {smbios: strPtr("uuid=" + testUUID + ", uuid=1111aaaa-bbbb-cccc-dddd-eeeeffff0000"), states: []string{"stopped"}},
		"junk then good":  {smbios: strPtr("uuid=junk,uuid=" + testUUID), states: []string{"stopped"}},
		"a prefix match":  {smbios: strPtr("xuuid=" + testUUID), states: []string{"stopped"}},
	} {
		fe, _ := newPVEFencer(t, f)
		if err := fe.Fence(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if f.stops != 0 {
			t.Errorf("%s: a stop was sent", name)
		}
	}
}

func strPtr(s string) *string { return &s }

func TestProxmoxFenceFailsWhenItNeverStops(t *testing.T) {
	f := &fakePVE{states: []string{"running"}}
	fe, _ := newPVEFencer(t, f)
	err := fe.Fence(context.Background())
	if err == nil || strings.Contains(err.Error(), pveSecret) {
		t.Fatalf("%v", err)
	}
}

func TestProxmoxFenceStillSucceedsWhenTheStopIsRefusedButTheVMIsStopped(t *testing.T) {
	f := &fakePVE{stopCode: http.StatusInternalServerError, states: []string{"stopped"}}
	fe, _ := newPVEFencer(t, f)
	if err := fe.Fence(context.Background()); err != nil {
		t.Fatal(err)
	}
	// and a refused stop of a VM that keeps running fails
	f = &fakePVE{stopCode: http.StatusForbidden, states: []string{"running"}}
	fe, _ = newPVEFencer(t, f)
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("success")
	}
}

func TestProxmoxFenceFailsWhenTheUUIDChangesWhilePolling(t *testing.T) {
	f := &fakePVE{uuids: []string{testUUID, "1111aaaa-bbbb-cccc-dddd-eeeeffff0000"}, states: []string{"stopped"}}
	fe, _ := newPVEFencer(t, f)
	err := fe.Fence(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not the peer's") {
		t.Fatalf("%v", err)
	}
}

func TestProxmoxFenceFailsOnBadAnswersWithoutLeakingAnything(t *testing.T) {
	for _, code := range []int{401, 403, 500, 404} {
		f := &fakePVE{getCode: code, states: []string{"stopped"}}
		fe, _ := newPVEFencer(t, f)
		err := fe.Fence(context.Background())
		if err == nil {
			t.Fatalf("%d: accepted", code)
		}
		for _, bad := range []string{"secret-body-text", pveSecret, "osbc"} {
			if strings.Contains(err.Error(), bad) {
				t.Errorf("%d: %q is in the error: %v", code, bad, err)
			}
		}
		if !strings.Contains(err.Error(), http.StatusText(code)) {
			t.Errorf("%d: %v", code, err)
		}
		if f.stops != 0 {
			t.Errorf("%d: a stop was sent", code)
		}
	}
	// not JSON, and JSON of the wrong shape
	for _, body := range []string{"<html>", `{"data":"x"}`, `{"data":{"smbios1":5}}`, ``} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		srv.StartTLS()
		fe := pveFor(t, srv)
		if err := fe.Fence(context.Background()); err == nil || strings.Contains(err.Error(), "<html>") {
			t.Errorf("%q: %v", body, err)
		}
		srv.Close()
	}
}

func TestProxmoxRedirectIsNotFollowed(t *testing.T) {
	f := &fakePVE{redirect: true}
	fe, _ := newPVEFencer(t, f)
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("accepted")
	}
	if len(f.reqs) != 1 {
		t.Errorf("%q", f.reqs)
	}
}

func TestProxmoxOversizedAnswerIsRefused(t *testing.T) {
	f := &fakePVE{bigBody: true}
	fe, _ := newPVEFencer(t, f)
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("accepted")
	}
}

func TestProxmoxUntrustedCertificateIsRefused(t *testing.T) {
	f := &fakePVE{states: []string{"stopped"}}
	fe, _ := newPVEFencer(t, f)
	_ = os.WriteFile(fe.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherCert(t)}), 0o600)
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("a certificate that is not trusted was accepted")
	}
	fe.CAFile = "" // the system roots do not hold the test certificate (nor, as it is self-signed, the default one of Proxmox)
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("a self-signed certificate was accepted with the system roots")
	}
	if len(f.reqs) != 0 {
		t.Errorf("a request reached the server: %q", f.reqs)
	}
}

func TestProxmoxPlainHTTPIsNotUsed(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	ap := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://"))
	tls := httptest.NewTLSServer(http.NotFoundHandler())
	defer tls.Close()
	fe := pveFor(t, tls)
	fe.Address, fe.Port = ap.Addr(), int(ap.Port())
	if err := fe.Fence(context.Background()); err == nil {
		t.Fatal("accepted")
	}
	if hit {
		t.Error("a request was made in clear")
	}
}

func TestProxmoxDoesNotUseTheProxyOfTheEnvironment(t *testing.T) {
	var hit bool
	px := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer px.Close()
	t.Setenv("HTTPS_PROXY", px.URL)
	t.Setenv("https_proxy", px.URL)
	t.Setenv("NO_PROXY", "")
	f := &fakePVE{states: []string{"stopped"}}
	fe, _ := newPVEFencer(t, f)
	if err := fe.Fence(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hit {
		t.Error("the proxy was used")
	}
}

func TestProxmoxFenceChecksTheSetupBeforeAnyRequest(t *testing.T) {
	for name, mut := range map[string]func(*ProxmoxFencer){
		"no address":       func(f *ProxmoxFencer) { f.Address = netip.Addr{} },
		"no user":          func(f *ProxmoxFencer) { f.User = "" },
		"no realm":         func(f *ProxmoxFencer) { f.User = "fence!osbc" },
		"no token name":    func(f *ProxmoxFencer) { f.User = "fence@pve" },
		"a bare user":      func(f *ProxmoxFencer) { f.User = "fence" },
		"a space":          func(f *ProxmoxFencer) { f.User = "fence@pve!os bc" },
		"a colon":          func(f *ProxmoxFencer) { f.User = "fence@pve!os:bc" },
		"an equal sign":    func(f *ProxmoxFencer) { f.User = "fence@pve!os=bc" },
		"a newline":        func(f *ProxmoxFencer) { f.User = "fence@pve!osbc\nX: y" },
		"two bangs":        func(f *ProxmoxFencer) { f.User = "fence@pve!a!b" },
		"a long user":      func(f *ProxmoxFencer) { f.User = strings.Repeat("a", 90) + "@pve!osbc" },
		"no node":          func(f *ProxmoxFencer) { f.Node = "" },
		"a node with dots": func(f *ProxmoxFencer) { f.Node = "pve.1" },
		"a node path":      func(f *ProxmoxFencer) { f.Node = "../x" },
		"a long node":      func(f *ProxmoxFencer) { f.Node = strings.Repeat("a", 64) },
		"vmid zero":        func(f *ProxmoxFencer) { f.VMID = 0 },
		"vmid 99":          func(f *ProxmoxFencer) { f.VMID = 99 },
		"vmid too big":     func(f *ProxmoxFencer) { f.VMID = 1000000000 },
		"no uuid":          func(f *ProxmoxFencer) { f.SystemUUID = "" },
		"zero uuid":        func(f *ProxmoxFencer) { f.SystemUUID = "00000000-0000-0000-0000-000000000000" },
		"ones uuid":        func(f *ProxmoxFencer) { f.SystemUUID = "ffffffff-ffff-ffff-ffff-ffffffffffff" },
		"bad port":         func(f *ProxmoxFencer) { f.Port = 70000 },
		"relative creds":   func(f *ProxmoxFencer) { f.CredentialsFile = "pve" },
		"world readable":   func(f *ProxmoxFencer) { _ = os.Chmod(f.CredentialsFile, 0o644) }, //nolint:gosec // a test of a mode that is refused
		"a long secret": func(f *ProxmoxFencer) {
			_ = os.WriteFile(f.CredentialsFile, []byte(strings.Repeat("a", 200)+"\n"), 0o600)
		},
		"a secret with a space": func(f *ProxmoxFencer) { _ = os.WriteFile(f.CredentialsFile, []byte("a b\n"), 0o600) },
		"a secret with a quote": func(f *ProxmoxFencer) { _ = os.WriteFile(f.CredentialsFile, []byte("a\"b\n"), 0o600) },
		"an empty secret":       func(f *ProxmoxFencer) { _ = os.WriteFile(f.CredentialsFile, []byte("\n"), 0o600) },
		"missing ca":            func(f *ProxmoxFencer) { f.CAFile = filepath.Join(t.TempDir(), "none.pem") },
		"ca not pem":            func(f *ProxmoxFencer) { _ = os.WriteFile(f.CAFile, []byte("not a certificate\n"), 0o600) },
		"ca writable by others": func(f *ProxmoxFencer) { _ = os.Chmod(f.CAFile, 0o666) }, //nolint:gosec // a test of a mode that is refused
	} {
		f := &fakePVE{states: []string{"stopped"}}
		fe, _ := newPVEFencer(t, f)
		mut(fe)
		if err := fe.Fence(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(f.reqs) != 0 {
			t.Errorf("%s: a request was made", name)
		}
	}
	fe, _ := newPVEFencer(t, &fakePVE{})
	fe.allowLoopback = false
	if err := fe.Fence(context.Background()); err == nil {
		t.Error("loopback accepted")
	}
}

func TestProxmoxFenceEndsWithinItsTimeAndWithTheContext(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	srv.StartTLS()
	defer srv.Close()
	defer close(block)
	fe := pveFor(t, srv)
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

func TestProxmoxFenceStopsWhenThePauseSaysSo(t *testing.T) {
	f := &fakePVE{states: []string{"running"}}
	fe, _ := newPVEFencer(t, f)
	fe.Pause = func(context.Context) error { return context.Canceled }
	if err := fe.Fence(context.Background()); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("%v", err)
	}
}

func TestProxmoxResultForTheArbiterAndDefaults(t *testing.T) {
	var _ interface{ Fence(context.Context) error } = (*ProxmoxFencer)(nil)
	fe := &ProxmoxFencer{}
	if fe.port() != 8006 {
		t.Error(fe.port())
	}
	fe.Port = 8443
	if fe.port() != 8443 {
		t.Error(fe.port())
	}
}

func TestTheSecretIsNeverInAnyError(t *testing.T) {
	for name, f := range map[string]*fakePVE{
		"get 500":    {getCode: 500},
		"never":      {states: []string{"running"}, stopCode: 500},
		"other uuid": {uuids: []string{"1111aaaa-bbbb-cccc-dddd-eeeeffff0000"}},
		"redirect":   {redirect: true},
		"big":        {bigBody: true},
	} {
		fe, _ := newPVEFencer(t, f)
		err := fe.Fence(context.Background())
		if err == nil {
			t.Fatalf("%s: success", name)
		}
		if strings.Contains(err.Error(), pveSecret) || strings.Contains(err.Error(), "PVEAPIToken") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestProxmoxReadsTheRunningConfigurationNotThePendingOne(t *testing.T) {
	f := &fakePVE{pending: "1111aaaa-bbbb-cccc-dddd-eeeeffff0000", states: []string{"stopped"}}
	fe, _ := newPVEFencer(t, f)
	if err := fe.Fence(context.Background()); err != nil {
		t.Fatal(err)
	}
}
