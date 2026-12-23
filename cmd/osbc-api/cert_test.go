// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// certStore is a store whose running configuration is the full example: a pair whose management link has 10.0.0.11 and whose management address is 10.0.0.20.
func certStore(t *testing.T) string {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("..", "..", "internal", "configdoc", "testdata", "v1_full.json"))
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Config json.RawMessage `json:"config"`
	}
	if json.Unmarshal(doc, &env) == nil && len(env.Config) > 0 {
		doc = env.Config
	}
	c, err := config.Parse(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.ManagementAddresses(), " "); !strings.HasSuffix(got, " 10.0.0.20") {
		t.Fatalf("the example has changed: %s", got)
	}
	d := t.TempDir()
	sum := sha256.Sum256(doc)
	dig := hex.EncodeToString(sum[:])
	for name, b := range map[string][]byte{"state.json": []byte(`{"running":"` + dig + `"}`), "cfg-" + dig + ".json": doc} {
		if err := os.WriteFile(filepath.Join(d, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func managementOf(t *testing.T) []string {
	t.Helper()
	c, err := runningConfig(certStore(t))
	if err != nil {
		t.Fatal(err)
	}
	return c.ManagementAddresses()
}

func TestARequestNamesTheNodeAndTheManagementAddressAndKeepsTheKeyOnTheNode(t *testing.T) {
	e := newEnv(t)
	key := filepath.Join(t.TempDir(), "api.key")
	code, out, errs := e.run("", "cert", "request", "-key", key, "-config-dir", certStore(t), "-name", "sbc.example.com,192.0.2.99")
	if code != 0 {
		t.Fatal(code, errs)
	}
	blk, rest := pem.Decode([]byte(out))
	if blk == nil || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("standard output is not one request: %q", out)
	}
	r, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, ip := range r.IPAddresses {
		have[ip.String()] = true
	}
	for _, d := range r.DNSNames {
		have[d] = true
	}
	for _, want := range append(managementOf(t), "sbc.example.com", "192.0.2.99") {
		if !have[want] {
			t.Errorf("the request does not name %s: %v", want, have)
		}
	}
	kb, err := os.ReadFile(key) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(key)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("the key has mode %v", fi.Mode())
	}
	if strings.Contains(out+errs, "PRIVATE") || strings.Contains(out+errs, strings.Split(string(kb), "\n")[1]) {
		t.Error("the key is in the output")
	}
	if !strings.Contains(errs, "10.0.0.20") {
		t.Errorf("the operator is not told the names: %s", errs)
	}
}

func TestASelfSignedCertificatePassesTheCheckAndOneWithoutTheManagementAddressDoesNot(t *testing.T) {
	e := newEnv(t)
	d, store := t.TempDir(), certStore(t)
	key, crt := filepath.Join(d, "api.key"), filepath.Join(d, "api.crt")
	code, out, errs := e.run("", "cert", "self-signed", "-key", key, "-config-dir", store)
	if code != 0 {
		t.Fatal(errs)
	}
	if err := os.WriteFile(crt, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := e.run("", "cert", "check", "-cert", crt, "-key", key, "-config-dir", store); code != 0 || !strings.Contains(out, "10.0.0.20") {
		t.Errorf("a good certificate: %d %s %s", code, out, errs)
	}
	if code, _, errs := e.run("", "cert", "check", "-cert", crt, "-key", key, "-config-dir", store, "-name", "other.example.com"); code != 1 || !strings.Contains(errs, "other.example.com") {
		t.Errorf("a name that is missing: %d %s", code, errs)
	}
	// a certificate for another address, with its own key
	oc, ok, _ := selfSigned(t)
	if code, _, errs := e.run("", "cert", "check", "-cert", oc, "-key", ok, "-config-dir", store); code != 1 || !strings.Contains(errs, "10.0.0.20") {
		t.Errorf("a certificate that does not name the address: %d %s", code, errs)
	}
	// a certificate and the key of another
	if code, _, errs := e.run("", "cert", "check", "-cert", oc, "-key", key, "-config-dir", store); code != 1 || !strings.Contains(errs, "pair") {
		t.Errorf("a certificate of another key: %d %s", code, errs)
	}
}

func TestWithNoRunningConfigurationTheNamesMustBeGiven(t *testing.T) {
	e := newEnv(t)
	d := t.TempDir()
	key := filepath.Join(d, "api.key")
	if code, out, errs := e.run("", "cert", "request", "-key", key, "-config-dir", d); code != 1 || out != "" || !strings.Contains(errs, "-name") {
		t.Errorf("%d %s %s", code, out, errs)
	}
	if _, err := os.Stat(key); err == nil {
		t.Error("a key was made for a request that failed")
	}
	if code, out, errs := e.run("", "cert", "request", "-key", key, "-config-dir", d, "-name", "10.0.0.20"); code != 0 || !strings.Contains(out, "REQUEST") {
		t.Errorf("%d %s %s", code, out, errs)
	}
	for _, args := range [][]string{{"cert"}, {"cert", "x"}, {"cert", "request", "extra"}} {
		if code, _, _ := e.run("", args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
	if code, _, _ := e.run("", "cert", "request", "-key", key, "-config-dir", d, "-name", "10.0.0.20/24"); code != 1 {
		t.Errorf("a bad name: %d", code)
	}
}

func TestTheUnnamedManagementAddressIsTheOneTheCertificateInUseLacks(t *testing.T) {
	pair := config.Config{HA: &config.HA{ManagementVIP: "10.0.0.20/24"}}
	named := certFor(t, []net.IP{net.ParseIP("10.0.0.20")}, nil)
	other := certFor(t, []net.IP{net.ParseIP("10.0.0.5")}, nil)
	for _, c := range []struct {
		name string
		cfg  config.Config
		ok   bool
		cert tls.Certificate
		want string
	}{
		{"named", pair, true, named, ""},
		{"not named", pair, true, other, "10.0.0.20"},
		{"no pair", config.Config{}, true, other, ""},
		{"no running configuration", pair, false, other, ""},
	} {
		if got := unnamedManagementVIP(running(c.cfg, c.ok), c.cert)(); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// With -name only, the management address of the pair was never looked at: that is not a check that passed.
func TestTheCheckFailsWhenTheConfigurationCannotBeRead(t *testing.T) {
	e := newEnv(t)
	d := t.TempDir()
	key, crt := filepath.Join(d, "api.key"), filepath.Join(d, "api.crt")
	code, out, errs := e.run("", "cert", "self-signed", "-key", key, "-config-dir", d, "-name", "10.0.0.20")
	if code != 0 {
		t.Fatal(errs)
	}
	if err := os.WriteFile(crt, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := e.run("", "cert", "check", "-cert", crt, "-key", key, "-config-dir", d, "-name", "10.0.0.20"); code != 1 || out != "" || !strings.Contains(errs, "management address") {
		t.Errorf("%d %s %s", code, out, errs)
	}
}

func TestAnInstalledCertificateMustBeReadableByTheService(t *testing.T) {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	crt := filepath.Join(d, "api.crt")
	if err := os.WriteFile(crt, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	me := account{uid: os.Geteuid(), gids: []int{os.Getegid()}}
	if err := me.canReadIn(d, crt); err != nil {
		t.Errorf("its own file: %v", err)
	}
	if err := os.Chmod(crt, 0o200); err != nil {
		t.Fatal(err)
	}
	if err := me.canReadIn(d, crt); err == nil {
		t.Error("a file that is closed to the service passed")
	}
	if err := me.canReadIn(filepath.Join(d, "elsewhere"), crt); err != nil {
		t.Errorf("a file that is not installed yet is not judged: %v", err)
	}
	for _, c := range []struct {
		name     string
		mode     os.FileMode
		uid, gid int
		want     bool
	}{
		{"root's, closed", 0o600, 0, 0, false},
		{"root's, open to all", 0o644, 0, 0, true},
		{"root's, open to its own group", 0o640, 0, 0, false},
		{"root's, open to the service's group", 0o640, 0, 250, true},
		{"the service's", 0o400, 250, 0, true},
		{"the service's, closed to itself", 0o044, 250, 0, false},
	} {
		if got := (account{uid: 250, gids: []int{250}}).may(4, c.mode, c.uid, c.gid); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
