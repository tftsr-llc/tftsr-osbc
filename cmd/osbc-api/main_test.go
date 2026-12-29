// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const pw1 = "an initial password!"

// safeBuf is a buffer a goroutine may write while the test reads.
type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type env struct {
	t     *testing.T
	state string
	key   string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	base := t.TempDir()
	e := &env{t: t, state: filepath.Join(base, "state"), key: filepath.Join(base, "audit.key")}
	if err := audit.GenerateKey(e.key); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) run(stdin string, args ...string) (int, string, string) {
	e.t.Helper()
	var out, errb bytes.Buffer
	full := args
	if len(args) >= 2 && args[0] == "user" {
		full = append([]string{"user", args[1], "-state-dir", e.state, "-audit-key-file", e.key}, args[2:]...)
	}
	code := run(context.Background(), full, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestUserCommandsMakeAdministratorsAndRecordThemInTheAuditLog(t *testing.T) {
	e := newEnv(t)
	if code, out, errs := e.run(pw1+"\n", "user", "create", "-name", "alice", "-role", "admin"); code != 0 {
		t.Fatalf("create: %d %s %s", code, out, errs)
	}
	if code, out, _ := e.run("", "user", "list"); code != 0 || !strings.Contains(out, "alice") || !strings.Contains(out, "admin") || strings.Contains(out, pw1) {
		t.Errorf("list: %d %q", code, out)
	}
	if code, _, _ := e.run(pw1+"\n", "user", "create", "-name", "alice", "-role", "admin"); code != 1 {
		t.Error("a duplicate user was made")
	}
	if code, _, errs := e.run("short\n", "user", "create", "-name", "bob", "-role", "viewer"); code != 1 || !strings.Contains(errs, "password") {
		t.Errorf("a password the policy refuses: %d %s", code, errs)
	}
	if code, _, _ := e.run("", "user", "create", "-name", "bob", "-role", "viewer"); code != 1 {
		t.Error("no password on stdin was accepted")
	}
	if code, _, _ := e.run("another long password\n", "user", "reset", "-name", "alice"); code != 0 {
		t.Error("reset failed")
	}
	if code, _, errs := e.run("", "user", "delete", "-name", "alice"); code != 1 || !strings.Contains(errs, "last administrator") {
		t.Errorf("the last administrator was deleted: %d %s", code, errs)
	}
	key, _ := audit.LoadKey(e.key)
	rs, err := audit.Read(filepath.Join(e.state, "audit"), key, 50)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range rs {
		seen[r.Action+"/"+r.Result] = true
		if !strings.HasPrefix(r.Actor, "host:") || r.Source != "local" {
			t.Errorf("record %+v: a host command is recorded as the host's operator", r)
		}
	}
	for _, want := range []string{"cli.users.create/ok", "cli.users.create/error", "cli.users.reset/ok", "cli.users.delete/error"} {
		if !seen[want] {
			t.Errorf("no audit record %s (%v)", want, seen)
		}
	}
	b, _ := os.ReadFile(filepath.Join(e.state, "audit", audit.LogFile)) //nolint:gosec // test path
	if strings.Contains(string(b), pw1) || strings.Contains(string(b), "another long password") {
		t.Error("a password is in the audit log")
	}
}

func TestUsage(t *testing.T) {
	e := newEnv(t)
	for _, args := range [][]string{{}, {"nope"}, {"user"}, {"user", "nope"}, {"serve", "extra"}, {"version", "extra"}} {
		var out, errb bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(""), &out, &errb); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	// a build whose offer of the source is not valid says so and fails (this test must not run in parallel: it sets a global)
	old := buildinfo.SourceURL
	t.Cleanup(func() { buildinfo.SourceURL = old })
	buildinfo.SourceURL = "http://example.org/not-https"
	if code, out, errs := e.run("", "version"); code == 0 || strings.Contains(out, "example.org") || !strings.Contains(errs, "source") {
		t.Errorf("version with an invalid offer: %d %q %q", code, out, errs)
	}
	buildinfo.SourceURL = old
	// the version and the release date are printed (the image build proves them from this output), and a malformed pair fails
	oldV, oldD := buildinfo.Version, buildinfo.ReleaseDate
	t.Cleanup(func() { buildinfo.Version, buildinfo.ReleaseDate = oldV, oldD })
	buildinfo.Version, buildinfo.ReleaseDate = "1.2.3", "2026-12-01"
	if code, out, _ := e.run("", "version"); code != 0 || !strings.Contains(out, "released: 2026-12-01\n") {
		t.Errorf("version of a release build: %d %q", code, out)
	}
	buildinfo.TestRelease = "1"
	if code, out, _ := e.run("", "version"); code != 0 || !strings.Contains(out, "\ntest release: ") {
		t.Errorf("version of a test release: %d %q", code, out)
	}
	buildinfo.TestRelease = ""
	buildinfo.Version, buildinfo.ReleaseDate = "1.2.3-rc1", "2026-12-01"
	if code, out, errs := e.run("", "version"); code == 0 || strings.Contains(out, "1.2.3-rc1") || !strings.Contains(errs, "version") {
		t.Errorf("version of a malformed build: %d %q %q", code, out, errs)
	}
	// a release date in the future is a typo that would keep a build that is not covered inside its grace period for years
	buildinfo.Version, buildinfo.ReleaseDate = "1.2.3", time.Now().UTC().AddDate(40, 0, 0).Format("2006-01-02")
	if code, out, errs := e.run("", "version"); code == 0 || strings.Contains(out, "released:") || !strings.Contains(errs, "future") {
		t.Errorf("version with a release date in the future: %d %q %q", code, out, errs)
	}
	buildinfo.Version, buildinfo.ReleaseDate = "1.2.3", time.Now().UTC().Format("2006-01-02")
	if code, _, errs := e.run("", "version"); code != 0 {
		t.Errorf("a build released today: %d %q", code, errs)
	}
	// the limit is two days ahead of the clock: other time zones are allowed, the next year (the likely typo) is not
	for days, ok := range map[int]bool{1: true, 2: true, 3: false, 30: false, 400: false} {
		buildinfo.Version, buildinfo.ReleaseDate = "1.2.3", time.Now().UTC().AddDate(0, 0, days).Format("2006-01-02")
		code, out, errs := e.run("", "version")
		if ok && code != 0 || !ok && (code == 0 || !strings.Contains(errs, "future") || strings.Contains(out, "released:")) {
			t.Errorf("a release date %d days ahead: %d %q %q", days, code, out, errs)
		}
	}
	buildinfo.Version, buildinfo.ReleaseDate = "1.2.3", time.Now().UTC().AddDate(1, 0, 0).Format("2006-01-02")
	if code, _, _ := e.run("", "version"); code == 0 {
		t.Error("a release date a year ahead (2027 for 2026) was accepted")
	}
	buildinfo.Version, buildinfo.ReleaseDate = oldV, oldD
	if code, out, _ := e.run("", "version"); code != 0 || !strings.Contains(out, "released: (development build") {
		t.Errorf("a development build says so: %d %q", code, out)
	}
	if code, out, _ := e.run("", "version"); code != 0 || !strings.Contains(out, "osbc-api") || !strings.Contains(out, buildinfo.SourceURL) || !strings.Contains(out, buildinfo.SPDX) {
		t.Errorf("version: %d %q", code, out)
	}
}

func TestServeRefusesWhatCannotBeSafe(t *testing.T) {
	e := newEnv(t)
	cert, keyf, _ := selfSigned(t)
	base := []string{"serve", "-state-dir", e.state, "-audit-key-file", e.key, "-cert", cert, "-key", keyf, "-allow", "127.0.0.0/8"}
	with := func(extra ...string) int {
		var out, errb bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return run(ctx, append(append([]string{}, base...), extra...), strings.NewReader(""), &out, &errb)
	}
	for name, extra := range map[string][]string{
		"no listen address":  {},
		"wildcard v4":        {"-listen", "0.0.0.0:8443"},
		"wildcard v6":        {"-listen", "[::]:8443"},
		"mapped wildcard":    {"-listen", "[::ffff:0.0.0.0]:8443"},
		"long mapped wild":   {"-listen", "[0:0:0:0:0:ffff:0:0]:8443"},
		"not our address":    {"-listen", "192.0.2.77:8443"},
		"everyone v4":        {"-listen", "127.0.0.1:0", "-allow", "0.0.0.0/0"},
		"everyone v6":        {"-listen", "127.0.0.1:0", "-allow", "::/0"},
		"far too wide":       {"-listen", "127.0.0.1:0", "-allow", "10.0.0.0/7"},
		"wide v6":            {"-listen", "127.0.0.1:0", "-allow", "2001:db8::/16"},
		"no host":            {"-listen", ":8443"},
		"a name":             {"-listen", "localhost:8443"},
		"a bad port":         {"-listen", "127.0.0.1:99999"},
		"a bad allow":        {"-listen", "127.0.0.1:0", "-allow", "not-a-network"},
		"a missing key file": {"-listen", "127.0.0.1:0", "-key", filepath.Join(t.TempDir(), "none")},
	} {
		if code := with(extra...); code == 0 {
			t.Errorf("%s was accepted", name)
		}
	}
	// no access list at all
	var out, errb bytes.Buffer
	args := []string{"serve", "-state-dir", e.state, "-audit-key-file", e.key, "-cert", cert, "-key", keyf, "-listen", "127.0.0.1:0"}
	if code := run(context.Background(), args, strings.NewReader(""), &out, &errb); code != 2 {
		t.Errorf("no access list: exit %d, want 2", code)
	}
}

func selfSigned(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "osbc-test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "api.crt"), filepath.Join(dir, "api.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { //nolint:gosec // a certificate is public
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(c)
	return certFile, keyFile, pool
}

// The whole thing: a first administrator made on the host, the service started over HTTPS, a login that must change the password, the
// change, and the audit log verified through the API.
func TestAnAdministratorMadeOnTheHostCanLogInOverHTTPSAndChangeThePassword(t *testing.T) {
	e := newEnv(t)
	if code, _, errs := e.run(pw1+"\n", "user", "create", "-name", "alice", "-role", "admin"); code != 0 {
		t.Fatal(errs)
	}
	cert, keyf, pool := selfSigned(t)
	if err := os.Mkdir(filepath.Join(e.state, "root"), 0o750); err != nil { // the tree that a commit writes into
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	out, errb := &safeBuf{}, &safeBuf{}
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"serve", "-state-dir", e.state, "-audit-key-file", e.key, "-cert", cert, "-key", keyf, "-listen", "127.0.0.1:0", "-allow", "127.0.0.0/8",
			"-config-dir", filepath.Join(e.state, "config"), "-root", filepath.Join(e.state, "root")},
			strings.NewReader(""), out, errb)
	}()
	var addr string
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if _, a, ok := strings.Cut(out.String(), "listening on "); ok {
			addr = strings.TrimSpace(strings.SplitN(a, "\n", 2)[0])
			break
		}
	}
	if addr == "" {
		cancel()
		t.Fatalf("the service did not start: %s %s", out.String(), errb.String())
	}
	// the certificate it serves ends within the hour: the service says so
	waitFor(t, func() bool {
		b, _ := os.ReadFile(filepath.Join(e.state, "alarms.json"))
		return bytes.Contains(b, []byte("tls.cert.web.expiring"))
	})
	cl := &http.Client{Timeout: patience, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	call := func(method, path, token string, body any) (int, map[string]any) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(context.Background(), method, "https://"+addr+path, rd)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	st, m := call("POST", "/v1/login", "", map[string]string{"username": "alice", "password": pw1})
	if st != 200 || m["must_change_password"] != true {
		t.Fatalf("login: %d %v", st, m)
	}
	tok := m["token"].(string)
	if st, _ := call("GET", "/v1/status", tok, nil); st != 403 {
		t.Errorf("work before the password change: %d", st)
	}
	st, m = call("POST", "/v1/password", tok, map[string]string{"old_password": pw1, "new_password": "a much better password"})
	if st != 200 {
		t.Fatalf("change: %d %v", st, m)
	}
	tok = m["token"].(string)
	if st, m := call("GET", "/v1/status", tok, nil); st != 200 || m["version"] == nil {
		t.Errorf("status: %d %v", st, m)
	}
	if st, m := call("GET", "/v1/audit/verify", tok, nil); st != 200 || m["ok"] != true {
		t.Errorf("verify: %d %v", st, m)
	}
	// the configuration routes are there: an edit is kept, and a commit through the real applier fails here (no Kamailio on this machine)
	// with an answer, not a crash, and leaves the candidate in place
	cfgDoc := map[string]any{
		"listen":    map[string]any{"address": "192.0.2.10", "udp_port": 5060, "tcp_port": 5060},
		"rtpengine": map[string]any{"socket": "udp:127.0.0.1:22222", "media_addresses": []string{"127.0.0.1"}},
		"trunks":    []map[string]any{{"name": "carrier-a", "host": "203.0.113.5", "port": 5060, "transport": "udp", "media_from_sip_addresses": true}},
		"routes":    []map[string]any{{"name": "us", "prefix": "1", "trunk": "carrier-a"}},
	}
	if st, m := call("PUT", "/v1/config/candidate", tok, map[string]any{"revision": 0, "config": cfgDoc}); st != 200 || m["revision"] != float64(1) {
		t.Errorf("candidate: %d %v", st, m)
	}
	// The override is sent because on a host with systemd this unprivileged process cannot ask whether a 911 call rings, and the commit would be refused for
	// that before Kamailio is looked at. The commands are the host's own, so nothing is committed on a host that has Kamailio: with the override it could
	// restart the real service.
	if _, err := os.Stat("/usr/sbin/kamailio"); err != nil {
		st, m := call("POST", "/v1/config/commit", tok, map[string]any{"revision": 1, "confirm_ringing": keepcalls.CutRingingPhrase})
		if st != 422 || !strings.Contains(fmt.Sprint(m), "kamailio check") {
			t.Errorf("commit without Kamailio: %d %v", st, m)
		}
	}
	if st, m := call("GET", "/v1/config/candidate", tok, nil); st != 200 || m["present"] != true {
		t.Errorf("the candidate after a failed commit: %d %v", st, m)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d after a graceful stop: %s", code, errb.String())
		}
	case <-time.After(patience):
		t.Fatal("the service did not stop")
	}
	// the service held the stores, so the host commands could not run beside it; now they can
	if code, _, errs := e.run("", "user", "list"); code != 0 {
		t.Errorf("after the stop: %s", errs)
	}
}

func TestHostCommandsCannotRunBesideTheService(t *testing.T) {
	e := newEnv(t)
	if code, _, errs := e.run(pw1+"\n", "user", "create", "-name", "alice", "-role", "admin"); code != 0 {
		t.Fatal(errs)
	}
	cert, keyf, _ := selfSigned(t)
	ctx, cancel := context.WithCancel(context.Background())
	out := &safeBuf{}
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"serve", "-state-dir", e.state, "-audit-key-file", e.key, "-cert", cert, "-key", keyf, "-listen", "127.0.0.1:0", "-allow", "127.0.0.0/8",
			"-config-dir", filepath.Join(e.state, "config"), "-root", filepath.Join(e.state, "root")},
			strings.NewReader(""), out, &safeBuf{})
	}()
	for deadline := time.Now().Add(patience); time.Now().Before(deadline) && !strings.Contains(out.String(), "listening on"); time.Sleep(50 * time.Millisecond) {
	}
	code, _, errs := e.run(pw1+"\n", "user", "create", "-name", "bob", "-role", "viewer")
	cancel()
	<-done
	if code == 0 || !strings.Contains(errs, "stop") {
		t.Errorf("a host command ran beside the service: %d %s", code, errs)
	}
}

func TestTheAuditActorOfAHostCommandIsAlwaysClean(t *testing.T) {
	e := newEnv(t)
	t.Setenv("SUDO_USER", "bad\nuser\u202e")
	if code, _, errs := e.run(pw1+"\n", "user", "create", "-name", "alice", "-role", "admin"); code != 0 {
		t.Fatalf("a command run under a strange SUDO_USER must still work and be recorded: %s", errs)
	}
	key, _ := audit.LoadKey(e.key)
	rs, err := audit.Read(filepath.Join(e.state, "audit"), key, 5)
	if err != nil || len(rs) == 0 {
		t.Fatalf("%v %v", rs, err)
	}
	if !strings.HasPrefix(rs[0].Actor, "host:") || strings.ContainsAny(rs[0].Actor, "\n\u202e") {
		t.Errorf("actor %q", rs[0].Actor)
	}
	t.Setenv("SUDO_USER", "operator.name-1")
	if code, _, _ := e.run("", "user", "list"); code != 0 {
		t.Fatal("list")
	}
	if rs, _ := audit.Read(filepath.Join(e.state, "audit"), key, 1); rs[0].Actor != "host:operator.name-1" {
		t.Errorf("a plain SUDO_USER is used as it is: %q", rs[0].Actor)
	}
}

func TestACommandThatCannotBeRecordedChangesNothing(t *testing.T) {
	e := newEnv(t)
	// a user name the audit log refuses (a control character) is refused before anything is changed
	if code, _, _ := e.run(pw1+"\n", "user", "delete", "-name", "bad\x01name"); code != 1 {
		t.Errorf("exit %d", code)
	}
	if code, out, _ := e.run("", "user", "list"); code != 0 || strings.Contains(out, "bad") {
		t.Errorf("%d %q", code, out)
	}
}

// collect starts a TLS collector that reads octet-counted syslog frames and returns what it received.
func collect(t *testing.T, certFile, keyFile string) (addr string, messages func() []string) {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				for {
					lenText, err := br.ReadString(' ')
					if err != nil {
						return
					}
					n, err := strconv.Atoi(strings.TrimSuffix(lenText, " "))
					if err != nil || n < 1 || n > 1<<20 {
						return
					}
					buf := make([]byte, n)
					if _, err := io.ReadFull(br, buf); err != nil {
						return
					}
					mu.Lock()
					got = append(got, string(buf))
					mu.Unlock()
				}
			}()
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func TestServeForwardsTheAuditLogToACollectorAndReportsIt(t *testing.T) {
	e := newEnv(t)
	if code, _, errs := e.run(pw1+"\n", "user", "create", "-name", "alice", "-role", "admin"); code != 0 {
		t.Fatalf("%s", errs)
	}
	cert, keyf, pool := selfSigned(t)
	collector, messages := collect(t, cert, keyf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out, errb := &safeBuf{}, &safeBuf{}
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"serve", "-state-dir", e.state, "-audit-key-file", e.key, "-cert", cert, "-key", keyf, "-listen", "127.0.0.1:0", "-allow", "127.0.0.0/8",
			"-config-dir", filepath.Join(e.state, "config"), "-root", filepath.Join(e.state, "root"),
			"-syslog-addr", collector, "-syslog-ca", cert}, strings.NewReader(""), out, errb)
	}()
	var addr string
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if _, a, ok := strings.Cut(out.String(), "listening on "); ok {
			addr = strings.TrimSpace(strings.SplitN(a, "\n", 2)[0])
			break
		}
	}
	if addr == "" {
		cancel()
		t.Fatalf("the service did not start: %s %s", out.String(), errb.String())
	}
	cl := &http.Client{Timeout: patience, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	post := func(path, token string, body any) map[string]any {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(context.Background(), "POST", "https://"+addr+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return m
	}
	m := post("/v1/login", "", map[string]string{"username": "alice", "password": pw1})
	tok := post("/v1/password", m["token"].(string), map[string]string{"old_password": pw1, "new_password": "a much better password"})["token"].(string)
	want := func(sub string) {
		t.Helper()
		for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			for _, msg := range messages() {
				if strings.Contains(msg, sub) {
					return
				}
			}
		}
		t.Fatalf("no message with %q reached the collector: %v", sub, messages())
	}
	want("service.start")
	want("password.change")
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://"+addr+"/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	var fw map[string]any
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var st map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&st)
		_ = resp.Body.Close()
		if f, ok := st["audit_forward"].(map[string]any); ok && f["acked"] != nil && f["acked"].(float64) >= 2 && f["failing"] != true {
			fw = f
			break
		}
	}
	if fw == nil {
		t.Errorf("the status does not show forwarding at work")
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d: %s", code, errb.String())
		}
	case <-time.After(patience):
		t.Fatal("the service did not stop")
	}
	if _, err := os.Stat(filepath.Join(e.state, "forward.state")); err != nil {
		t.Errorf("the position that was sent is not kept: %v", err)
	}
	want("service.stop") // the last records of a run are sent in the final pass, after the stop record was written
}

func TestServeRefusesAnIncompleteForwardingSetup(t *testing.T) {
	e := newEnv(t)
	cert, keyf, _ := selfSigned(t)
	base := []string{"serve", "-state-dir", e.state, "-audit-key-file", e.key, "-cert", cert, "-key", keyf, "-listen", "127.0.0.1:0", "-allow", "127.0.0.0/8"}
	for name, extra := range map[string][]string{
		"a key without a certificate":   {"-syslog-addr", "127.0.0.1:6514", "-syslog-key", keyf},
		"an address that is no address": {"-syslog-addr", "collector"},
		"a CA without a collector":      {"-syslog-ca", cert},
	} {
		var out, errb bytes.Buffer
		if code := run(context.Background(), append(append([]string(nil), base...), extra...), strings.NewReader(""), &out, &errb); code == 0 {
			t.Errorf("%s was accepted", name)
		}
	}
}

type recordedApplier struct {
	mu   sync.Mutex
	seen []config.Config
}

func (r *recordedApplier) Apply(c config.Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, c)
	return nil
}

func TestServeAsAnUnprivilegedServiceAppliesThroughTheSpool(t *testing.T) {
	e := newEnv(t)
	if code, _, errs := e.run(pw1+"\n", "user", "create", "-name", "alice", "-role", "admin"); code != 0 {
		t.Fatalf("%s", errs)
	}
	spool := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, keyf, pool := selfSigned(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	helper := &recordedApplier{}
	go func() { // the root helper: here the same user, with a recording applier
		for ctx.Err() == nil {
			_, _ = applyspool.Handle(spool, helper, os.Geteuid())
			time.Sleep(10 * time.Millisecond)
		}
	}()
	out, errb := &safeBuf{}, &safeBuf{}
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"serve", "-state-dir", e.state, "-audit-key-file", e.key, "-cert", cert, "-key", keyf, "-listen", "127.0.0.1:0", "-allow", "127.0.0.0/8",
			"-config-dir", filepath.Join(e.state, "config"), "-apply-spool", spool}, strings.NewReader(""), out, errb)
	}()
	var addr string
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if _, a, ok := strings.Cut(out.String(), "listening on "); ok {
			addr = strings.TrimSpace(strings.SplitN(a, "\n", 2)[0])
			break
		}
	}
	if addr == "" {
		cancel()
		t.Fatalf("the service did not start: %s %s", out.String(), errb.String())
	}
	cl := &http.Client{Timeout: patience, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	call := func(method, path, token string, body any) (int, map[string]any) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(context.Background(), method, "https://"+addr+path, rd)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	_, m := call("POST", "/v1/login", "", map[string]string{"username": "alice", "password": pw1})
	_, m = call("POST", "/v1/password", m["token"].(string), map[string]string{"old_password": pw1, "new_password": "a much better password"})
	tok := m["token"].(string)
	cfgDoc := map[string]any{
		"listen":    map[string]any{"address": "192.0.2.10", "udp_port": 5060, "tcp_port": 5060},
		"rtpengine": map[string]any{"socket": "udp:127.0.0.1:22222", "media_addresses": []string{"127.0.0.1"}},
		"trunks":    []map[string]any{{"name": "carrier-a", "host": "203.0.113.5", "port": 5060, "transport": "udp", "media_from_sip_addresses": true}},
		"routes":    []map[string]any{{"name": "us", "prefix": "1", "trunk": "carrier-a"}},
	}
	if st, m := call("PUT", "/v1/config/candidate", tok, map[string]any{"revision": 0, "config": cfgDoc}); st != 200 {
		t.Fatalf("candidate: %d %v", st, m)
	}
	if st, m := call("POST", "/v1/config/commit", tok, map[string]any{"revision": 1}); st != 200 {
		t.Fatalf("commit through the spool: %d %v", st, m)
	}
	helper.mu.Lock()
	n := len(helper.seen)
	helper.mu.Unlock()
	if n != 1 || helper.seen[0].Trunks[0].Name != "carrier-a" {
		t.Errorf("the helper applied %d configurations: %+v", n, helper.seen)
	}
	if st, m := call("GET", "/v1/config", tok, nil); st != 200 || m["version"] != float64(1) {
		t.Errorf("running: %d %v", st, m)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(patience):
		t.Fatal("the service did not stop")
	}
}

func TestServeRefusesASpoolItCannotUse(t *testing.T) {
	e := newEnv(t)
	cert, keyf, _ := selfSigned(t)
	base := []string{"serve", "-state-dir", e.state, "-audit-key-file", e.key, "-cert", cert, "-key", keyf, "-listen", "127.0.0.1:0", "-allow", "127.0.0.0/8",
		"-config-dir", filepath.Join(e.state, "config")}
	var out, errb bytes.Buffer
	if code := run(context.Background(), append(append([]string(nil), base...), "-apply-spool", filepath.Join(t.TempDir(), "none")), strings.NewReader(""), &out, &errb); code == 0 {
		t.Error("a spool that does not exist was accepted")
	}
	if !strings.Contains(errb.String(), "spool") {
		t.Errorf("%q", errb.String())
	}
}

func TestMetricsAreWrittenToAnInfluxChannelAndAFailureIsReportedOnce(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	fail := true
	c := alarm.Channel{Name: "tsdb", MetricsFormat: "influx", MetricsEvery: 10 * time.Millisecond, Metrics: func(_ context.Context, b []byte) error {
		mu.Lock()
		defer mu.Unlock()
		bodies = append(bodies, string(b))
		if fail {
			return errors.New("down")
		}
		return nil
	}}
	eng, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var src atomic.Pointer[map[string]func(string) []byte]
	var logs []string
	var lmu sync.Mutex
	logf := func(f string, a ...any) { lmu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); lmu.Unlock() }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); pushMetrics(ctx, eng, c, "sbc1", &src, logf) }()
	time.Sleep(60 * time.Millisecond) // no source yet: nothing is written
	mu.Lock()
	if len(bodies) != 0 {
		t.Errorf("written before there was a source: %v", bodies)
	}
	mu.Unlock()
	f := func(host string) []byte { return []byte("osbc_up,host=" + host + " value=1i 1\n") }
	m := map[string]func(string) []byte{"influx": f}
	src.Store(&m)
	// wait for the conditions, not for fixed times: a loaded machine (CI, -race) is slow to run a 10 ms ticker
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for end := time.Now().Add(patience); !cond(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
	failing := func() bool {
		for _, a := range eng.Active() {
			if a.ID == "alarm.delivery.failing" {
				return true
			}
		}
		return false
	}
	waitFor("the alarm for the failing metrics", failing)
	mu.Lock()
	fail = false
	mu.Unlock()
	waitFor("the alarm to end", func() bool { return !failing() })
	waitFor("one more write after the failure ended", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(bodies) >= 3
	})
	cancel()
	<-done
	// while the writes failed, the alarm for the channel's metrics was raised, and it ended with them
	for _, a := range eng.Active() {
		if a.ID == "alarm.delivery.failing" {
			t.Errorf("the alarm for the failing metrics was not cleared: %+v", a)
		}
	}
	var raised bool
	for _, ev := range eng.Pending() {
		raised = raised || (ev.Kind == "raised" && ev.Alarm.ID == "alarm.delivery.failing" && ev.Alarm.Key == "tsdb:metrics")
	}
	if !raised {
		t.Error("the failing metrics raised no alarm")
	}
	lmu.Lock()
	defer lmu.Unlock()
	if len(logs) != 2 || !strings.Contains(logs[0], "down") || !strings.Contains(logs[1], "written again") {
		t.Errorf("a failure and its end are reported once each: %v", logs)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) < 3 || bodies[0] != "osbc_up,host=sbc1 value=1i 1\n" {
		t.Errorf("%v", bodies)
	}
}
