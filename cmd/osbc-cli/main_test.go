// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const pw = "correct horse battery"

type recorder struct {
	mu  sync.Mutex
	got []config.Config
}

func (r *recorder) Apply(c config.Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, c)
	return nil
}

type env struct {
	url, ca, dir string
	rec          *recorder
}

func newEnv(t *testing.T) *env {
	t.Helper()
	base := t.TempDir()
	store, err := auth.NewStoreCost(filepath.Join(base, "auth", "auth.json"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	key := bytes.Repeat([]byte{7}, 32)
	adir := filepath.Join(base, "audit")
	log, err := audit.Open(adir, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	rec := &recorder{}
	cs, err := cfgstore.Open(filepath.Join(base, "config"), rec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	srv, err := api.New(api.Deps{Auth: store, Audit: log, AuditDir: adir, AuditKey: key, Version: "test", Extra: api.ConfigRoutes(cs),
		Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(srv)
	t.Cleanup(ts.Close)
	ca := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateUser(auth.System, "alice", auth.RoleAdmin, pw); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ChangePassword("alice", pw, pw+" two", "192.0.2.250"); err != nil {
		t.Fatal(err)
	}
	return &env{url: ts.URL, ca: ca, dir: base, rec: rec}
}

func (e *env) run(stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	env := map[string]string{"HOME": e.dir}
	code := run(context.Background(), append([]string{"-session", filepath.Join(e.dir, "session"), "-ca", e.ca}, args...), strings.NewReader(stdin), &out, &errb,
		func(k string) string { return env[k] }, false, nil)
	return code, out.String(), errb.String()
}

func TestLoginWithAPasswordFromStandardInputThenOneShotCommandsUseTheSession(t *testing.T) {
	e := newEnv(t)
	code, out, errs := e.run(pw+" two\n", "-server", e.url, "-password-stdin", "login", "alice")
	if code != 0 || !strings.Contains(out, "logged in (role admin)") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	// no -server and no token: both come from the session
	code, out, errs = e.run("", "show", "whoami")
	if code != 0 || !strings.Contains(out, "name: alice") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	code, out, _ = e.run("", "-json", "show", "status")
	if code != 0 || !strings.Contains(out, `"version": "test"`) {
		t.Errorf("%d %q", code, out)
	}
	if code, out, _ := e.run("", "logout"); code != 0 || !strings.Contains(out, "logged out") {
		t.Errorf("%d %q", code, out)
	}
	if code, _, errs := e.run("", "show", "whoami"); code != 2 || !strings.Contains(errs, "no server") {
		t.Errorf("after logout there is no session: %d %q", code, errs)
	}
}

func TestAScriptRunsInOrderAndStopsAtTheFirstFailure(t *testing.T) {
	e := newEnv(t)
	tokFile := filepath.Join(e.dir, "token")
	// an API token made through the API, as an operator would
	code, out, errs := e.run(pw+" two\n", "-server", e.url, "-password-stdin", "login", "alice")
	if code != 0 {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	code, out, errs = e.run("", "token", "create", "ci", "admin", "2")
	if code != 0 {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	tok := ""
	for _, l := range strings.Split(out, "\n") {
		if len(l) > 20 && !strings.Contains(l, " ") {
			tok = l
		}
	}
	if tok == "" {
		t.Fatalf("no token in %q", out)
	}
	if err := os.WriteFile(tokFile, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(e.dir, "setup.osbc")
	body := strings.Join([]string{
		"# the first configuration",
		"configure",
		"set listen.address 192.0.2.10",
		"set listen.udp_port 5060",
		"set rtpengine.socket udp:127.0.0.1:22222",
		`set rtpengine.media_addresses ["127.0.0.1"]`,
		`append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`,
		`append routes {"name":"us","prefix":"1","trunk":"carrier-a"}`,
		"diff",
		"commit",
		"exit",
		"show config running trunks[0].host",
	}, "\n") + "\n"
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	// without the session: server and token only from the flags and the token file
	e2 := filepath.Join(e.dir, "nosession")
	var o, eb bytes.Buffer
	c := run(context.Background(), []string{"-session", e2, "-ca", e.ca, "-server", e.url, "-token-file", tokFile, "-f", script}, strings.NewReader(""), &o, &eb, func(string) string { return "" }, false, nil)
	if c != 0 || !strings.Contains(o.String(), "committed as version 1") || !strings.Contains(o.String(), "203.0.113.5") {
		t.Fatalf("%d %q %q", c, o.String(), eb.String())
	}
	e.rec.mu.Lock()
	n := len(e.rec.got)
	e.rec.mu.Unlock()
	if n != 1 {
		t.Errorf("%d applies", n)
	}
	// a failing line ends the script: the commands after it do not run
	bad := filepath.Join(e.dir, "bad.osbc")
	if err := os.WriteFile(bad, []byte("show status\nfrobnicate\nconfigure\nset listen.address 1.2.3.4\ncommit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o.Reset()
	eb.Reset()
	c = run(context.Background(), []string{"-session", e2, "-ca", e.ca, "-server", e.url, "-token-file", tokFile, "-f", bad}, strings.NewReader(""), &o, &eb, func(string) string { return "" }, false, nil)
	if c != 1 || !strings.Contains(eb.String(), "unknown command") || strings.Contains(o.String(), "committed") {
		t.Errorf("%d %q %q", c, o.String(), eb.String())
	}
}

func TestUsageAndWhatMakesNoSense(t *testing.T) {
	e := newEnv(t)
	for name, args := range map[string][]string{
		"no server":               {"show", "status"},
		"command and -f":          {"-server", e.url, "-f", "x", "show", "status"},
		"a server that is no URL": {"-server", "ftp://x", "show", "status"},
		"a missing token file":    {"-server", e.url, "-token-file", filepath.Join(e.dir, "none"), "show", "status"},
		"a flag that is not one":  {"-nonsense"},
	} {
		if code, _, _ := e.run("", args...); code != 2 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _, errs := e.run("", "-server", e.url, "-password-stdin"); code != 2 || !strings.Contains(errs, "standard input") {
		t.Errorf("stdin cannot be the commands and the passwords: %d %q", code, errs)
	}
	if code, _, _ := e.run("", "-server", e.url, "-password-stdin", "-f", "-"); code != 2 {
		t.Errorf("-f - with -password-stdin: %d", code)
	}
	if code, _, errs := e.run("", "-server", e.url, "-password-stdin", "login", "alice"); code != 1 || errs == "" {
		t.Errorf("no password on standard input: %d %q", code, errs)
	}
	if code, _, errs := e.run("", "-server", e.url, "login", "alice"); code != 1 || !strings.Contains(errs, "no terminal") {
		t.Errorf("no terminal and no -password-stdin: %d %q", code, errs)
	}
	if code, _, _ := e.run("", "-server", e.url, "show", "status"); code != 1 {
		t.Errorf("not logged in: %d", code)
	}
}

func TestACommandsOnStandardInputRunWithoutATerminal(t *testing.T) {
	e := newEnv(t)
	if code, _, errs := e.run(pw+" two\n", "-server", e.url, "-password-stdin", "login", "alice"); code != 0 {
		t.Fatal(errs)
	}
	code, out, errs := e.run("show status\nexit\n")
	if code != 0 || !strings.Contains(out, "version: test") {
		t.Errorf("%d %q %q", code, out, errs)
	}
}
