// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func TestMain(m *testing.M) {
	geteuid = func() int { return 1000 } // CI runs the tests as root
	os.Exit(m.Run())
}

// writePKI puts a CA, a client certificate and its key into dir.
func writePKI(t *testing.T, dir string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for name, b := range map[string][]byte{"ca.pem": cert, "client.crt": cert, "client.key": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: k})} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func testConfig(servers ...string) config.Config {
	return config.Config{
		Listen:    config.Listen{Address: "192.0.2.10", UDPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:2223", MediaAddresses: []string{"192.0.2.11"}},
		Trunks: []config.Trunk{
			{Name: "carrier-a", Host: "198.51.100.5", Port: 5060, Transport: "udp", LoSTURIs: []string{"sip:psap-a@example.com"}},
		},
		Routes:    []config.Route{{Name: "all", Prefix: "1", Trunk: "carrier-a"}},
		Security:  config.Security{AllowedSources: []string{"203.0.113.0/24"}},
		Emergency: &config.Emergency{Numbers: []string{"911"}},
		LoST:      &config.LoST{Servers: servers, InsecureHTTP: true, DefaultTrunk: "carrier-a"},
	}
}

func tlsConfigured(servers ...string) config.Config {
	c := testConfig(servers...)
	c.LoST.InsecureHTTP = false
	c.LoST.TLSContext = "ecrf"
	c.TLSContexts = []config.TLSContext{{Name: "ecrf", CAFile: "/etc/osbc/tls/ca.pem", CertificateFile: "/etc/osbc/tls/client.crt", PrivateKeyFile: "/etc/osbc/tls/client.key"}}
	return c
}

func writeConfig(t *testing.T, c config.Config) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "osbc.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb syncBuf
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	rc := realMain(ctx, args, &out, &errb)
	return rc, out.String(), errb.String()
}

func TestCheckLoadsTheTLSContextFromTheServiceFolder(t *testing.T) {
	dir := t.TempDir()
	writePKI(t, dir)
	p := writeConfig(t, tlsConfigured("https://ecrf.example.com/lost"))
	if rc, out, errs := cli(t, "check", "-config", p, "-tls-dir", dir); rc != 0 || !strings.Contains(out, "valid") {
		t.Fatalf("%d %q %q", rc, out, errs)
	}
	lc, err := routerConfig(tlsConfigured("https://ecrf.example.com/lost"), dir)
	if err != nil || lc.RootCAs == nil || lc.ClientCertificate == nil {
		t.Fatalf("%v: no CA or no client certificate", err)
	}
	if got := lc.Trunks["carrier-a"]; len(got) != 1 || lc.ServerTimeout != 800*time.Millisecond || lc.MaxCache != time.Hour {
		t.Errorf("%v %v %v", got, lc.ServerTimeout, lc.MaxCache)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc, _, errs := cli(t, "check", "-config", p, "-tls-dir", dir); rc != 2 || !strings.Contains(errs, "ca_file") {
		t.Errorf("a CA file with no certificate: %d %q", rc, errs)
	}
	if rc, _, _ := cli(t, "check", "-config", p, "-tls-dir", t.TempDir()); rc != 2 {
		t.Errorf("missing files: %d", rc)
	}
}

func TestAConfigurationThatCannotBeUsedStopsWithStatus2(t *testing.T) {
	bad := testConfig("http://198.51.100.50/lost")
	bad.LoST.DefaultTrunk = "nowhere"
	unknown := filepath.Join(t.TempDir(), "u.json")
	if err := os.WriteFile(unknown, []byte(`{"lots":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"invalid":              {"run", "-config", writeConfig(t, bad)},
		"unknown field":        {"run", "-config", unknown},
		"no file":              {"run", "-config", "/nonexistent/osbc.json"},
		"status, not loopback": {"run", "-status-listen", "0.0.0.0:0", "-config", writeConfig(t, testConfig("http://198.51.100.50/lost"))},
		"not loopback":         {"run", "-listen", "0.0.0.0:0", "-config", writeConfig(t, testConfig("http://198.51.100.50/lost"))},
		"no requests":          {"run", "-max-requests", "0", "-config", writeConfig(t, testConfig("http://198.51.100.50/lost"))},
		"unknown verb":         {"serve"},
		"extra argument":       {"check", "x"},
	} {
		if rc, _, errs := cli(t, args...); rc != 2 {
			t.Errorf("%s: %d %q", name, rc, errs)
		}
	}
}

func TestWithoutALostSectionNothingIsServed(t *testing.T) {
	c := testConfig()
	c.LoST, c.Trunks[0].LoSTURIs = nil, nil
	rc, out, errs := cli(t, "run", "-listen", "127.0.0.1:0", "-config", writeConfig(t, c))
	if rc != 0 || !strings.Contains(out, "no lost section") || strings.Contains(out+errs, "listening") {
		t.Fatalf("%d %q %q", rc, out, errs)
	}
}

func TestItDoesNotRunAsRoot(t *testing.T) {
	geteuid = func() int { return 0 }
	defer func() { geteuid = func() int { return 1000 } }()
	if rc, _, errs := cli(t, "run", "-listen", "127.0.0.1:0", "-config", writeConfig(t, testConfig("http://198.51.100.50/lost"))); rc != 1 || !strings.Contains(errs, "root") {
		t.Fatalf("%d %q", rc, errs)
	}
}

// The service as it is run: the real router, on loopback. 192.0.2.50 (TEST-NET) answers nothing.
func TestRunServesTheRouterUntilStopped(t *testing.T) {
	p := writeConfig(t, testConfig("http://192.0.2.50:9/lost"))
	var out, errs syncBuf
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int, 1)
	go func() {
		done <- realMain(ctx, []string{"-listen", "127.0.0.1:0", "-status-listen", "127.0.0.1:0", "-config", p}, &out, &errs)
	}()
	var url, status string
	for end := time.Now().Add(5 * time.Second); url == "" && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		_, a, ok := strings.Cut(out.String(), "listening on ")
		_, b, ok2 := strings.Cut(out.String(), "status on ")
		if ok && ok2 {
			url, status = "http://"+strings.Fields(a)[0], "http://"+strings.Fields(b)[0]
		}
	}
	if url == "" {
		cancel()
		t.Fatalf("not listening: %q %q", out.String(), errs.String())
	}
	// every connection of the status port held open by someone else: routing is not touched
	for range 2 * statusConns {
		c, err := net.Dial("tcp", strings.TrimPrefix(status, "http://")) //nolint:noctx // a test
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	if code, body := post(t, url, nil, ""); code != http.StatusOK || body != "reason=no-location" {
		t.Errorf("%d %q", code, body)
	}
	h := http.Header{"Lost-Geolocation": {"<https://lis.example.com/x>"}}
	if _, body := post(t, url, h, ""); body != "reason=by-reference" {
		t.Errorf("%q", body)
	}
	h = http.Header{"Lost-Geolocation": {"<geo:37.4221,-122.0841>"}}
	if _, body := post(t, url, h, ""); body != "reason=timeout" && body != "reason=unreachable" {
		t.Errorf("a server that cannot be reached: %q", body)
	}
	cancel()
	select {
	case rc := <-done:
		if rc != 0 {
			t.Errorf("stopped with %d: %q", rc, errs.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
}

func TestTheDropInAllowsTheServersAndForNamesTheResolvers(t *testing.T) {
	resolv := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(resolv, []byte("# x\nsearch example.com\nnameserver 10.0.0.53\nnameserver 168.63.129.16\nnameserver bogus\nnameserver 0.0.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "ecrf.example.com":
			return []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("2001:db8::7")}, nil
		case "metadata.example.com":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return nil, errors.New("no such host")
	}
	got, err := dropIn(t.Context(), testConfig("http://198.51.100.50:3100/lost", "http://ecrf.example.com/lost", "http://198.51.100.50/other"), resolv, resolve)
	if err != nil {
		t.Fatal(err)
	}
	var allow []string
	for _, l := range strings.Split(got, "\n") {
		if a, ok := strings.CutPrefix(l, "IPAddressAllow="); ok {
			allow = append(allow, a)
		} else if l != "" && !strings.HasPrefix(l, "#") && l != "[Service]" {
			t.Errorf("unexpected line %q", l)
		}
	}
	if want := "10.0.0.53 168.63.129.16 198.51.100.50 198.51.100.7 2001:db8::7"; strings.Join(allow, " ") != want {
		t.Errorf("%v, want %s", allow, want)
	}
	// addresses alone: no name server is needed
	got, err = dropIn(t.Context(), testConfig("http://198.51.100.50/lost"), "/nonexistent", resolve)
	if err != nil || strings.Contains(got, "10.0.0.53") || !strings.Contains(got, "IPAddressAllow=198.51.100.50\n") {
		t.Errorf("%v %q", err, got)
	}
	for _, s := range []string{"http://metadata.example.com/", "http://gone.example.com/"} {
		if _, err := dropIn(t.Context(), testConfig(s), resolv, resolve); err == nil {
			t.Errorf("%s: no error", s)
		}
	}
	p := writeConfig(t, testConfig("http://198.51.100.50/lost"))
	if rc, out, errs := cli(t, "dropin", "-config", p); rc != 0 || !strings.Contains(out, "IPAddressAllow=198.51.100.50\n") {
		t.Errorf("%d %q %q", rc, out, errs)
	}
}

// The status port is open to every local user, and so any of them can bind it first: that must not take routing away.
func TestAStatusPortThatIsTakenDoesNotStopRouting(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	p := writeConfig(t, testConfig("http://192.0.2.50:9/lost"))
	var out, errs syncBuf
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int, 1)
	go func() {
		done <- realMain(ctx, []string{"-listen", "127.0.0.1:0", "-status-listen", taken.Addr().String(), "-config", p}, &out, &errs)
	}()
	var url string
	for end := time.Now().Add(5 * time.Second); url == "" && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if _, a, ok := strings.Cut(out.String(), "listening on "); ok && strings.Contains(a, "\n") {
			url = "http://" + strings.Fields(a)[0]
		}
	}
	if url == "" {
		cancel()
		t.Fatalf("not listening: %q %q", out.String(), errs.String())
	}
	if code, body := post(t, url, nil, ""); code != http.StatusOK || body != "reason=no-location" {
		t.Errorf("%d %q", code, body)
	}
	if !strings.Contains(errs.String(), "no health or counters") {
		t.Errorf("not said: %q", errs.String())
	}
	cancel()
	if rc := <-done; rc != 0 {
		t.Errorf("stopped with %d: %q", rc, errs.String())
	}
}

func TestTheLocationServersOfTheConfigurationReachTheRouter(t *testing.T) {
	dir := t.TempDir()
	writePKI(t, dir)
	c := tlsConfigured("https://ecrf.example.com/lost")
	c.LoST.DereferenceHosts = []string{"lis.example.com:443"}
	lc, err := routerConfig(c, dir)
	if err != nil || len(lc.DereferenceHosts) != 1 || lc.DereferenceHosts[0] != "lis.example.com:443" {
		t.Fatalf("%v %v", err, lc.DereferenceHosts)
	}
}

func TestTheDropInAllowsTheLocationServersToo(t *testing.T) {
	resolv := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver 10.0.0.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "lis.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("169.254.169.254")}, nil
		case "metadata.example.com":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return nil, errors.New("no such host")
	}
	c := testConfig("http://198.51.100.50:3100/lost")
	c.LoST.DereferenceHosts = []string{"lis.example.com:443", "192.0.2.77:8443"}
	got, err := dropIn(t.Context(), c, resolv, resolve)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"IPAddressAllow=198.51.100.50\n", "IPAddressAllow=203.0.113.9\n", "IPAddressAllow=192.0.2.77\n", "IPAddressAllow=10.0.0.53\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "169.254") {
		t.Errorf("a link-local address is allowed: %q", got)
	}
	c.LoST.DereferenceHosts = []string{"metadata.example.com:443"}
	if _, err := dropIn(t.Context(), c, resolv, resolve); err == nil {
		t.Error("a location server with no address that may be dialled was accepted")
	}
}
