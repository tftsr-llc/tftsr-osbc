// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

const pw = "correct horse battery"

type recorder struct {
	mu      sync.Mutex
	applied []config.Config
	err     error
}

func (r *recorder) Apply(c config.Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.applied = append(r.applied, c)
	return nil
}

func (r *recorder) TakeRestartReport() *keepcalls.Report { return &keepcalls.Report{Kept: 7} }

func (r *recorder) n() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.applied)
}

// env is a real API (the real route table, auth store, audit log and configuration store) behind a TLS test server.
type env struct {
	t      *testing.T
	srv    *httptest.Server
	ca     string
	rec    *recorder
	store  *auth.Store
	dir    string
	client func(token string) *Client
}

func newEnv(t *testing.T) *env { return newEnvWith(t, nil) }

// newEnvWith is newEnv with a say in the server's dependencies (the license, for one).
func newEnvWith(t *testing.T, more func(*api.Deps)) *env {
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
	deps := api.Deps{Auth: store, Audit: log, AuditDir: adir, AuditKey: key, Version: "test", Extra: api.ConfigRoutes(cs),
		Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	if more != nil {
		more(&deps)
	}
	srv, err := api.New(deps)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(srv)
	t.Cleanup(ts.Close)
	ca := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, srv: ts, ca: ca, rec: rec, store: store, dir: base}
	e.client = func(token string) *Client {
		c, err := NewClient(ts.URL, ca, token)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	return e
}

func (e *env) user(name string, role auth.Role) {
	e.t.Helper()
	if err := e.store.CreateUser(auth.System, name, role, pw); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.store.ChangePassword(name, pw, pw+" two", "192.0.2.250"); err != nil {
		e.t.Fatal(err)
	}
}

// shell makes a shell with the passwords given in order.
func (e *env) shell(passwords ...string) (*Shell, *bytes.Buffer, *bytes.Buffer) {
	var out, errb bytes.Buffer
	i := 0
	s := &Shell{Client: e.client(""), Out: &out, Err: &errb, Server: e.srv.URL, In: bufio.NewReader(strings.NewReader("")),
		Password: func(string) (string, error) {
			if i >= len(passwords) {
				return "", errors.New("no more passwords in the test")
			}
			i++
			return passwords[i-1], nil
		}}
	return s, &out, &errb
}

func (e *env) loggedIn(name string) (*Shell, *bytes.Buffer, *bytes.Buffer) {
	e.t.Helper()
	s, out, errb := e.shell(pw + " two")
	if err := s.Exec(context.Background(), "login "+name); err != nil {
		e.t.Fatalf("login %s: %v", name, err)
	}
	out.Reset()
	return s, out, errb
}

func run(t *testing.T, s *Shell, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if err := s.Exec(context.Background(), l); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
	}
}

func fails(t *testing.T, s *Shell, line, want string) {
	t.Helper()
	err := s.Exec(context.Background(), line)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%q: %v, want an error with %q", line, err, want)
	}
}

func TestLoginKeepsASessionWithoutThePasswordAndWhoamiShowsTheRole(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.shell(pw + " two")
	s.SessionPath = filepath.Join(e.dir, "cfg", "session")
	run(t, s, "login alice")
	if !strings.Contains(out.String(), "logged in (role admin)") {
		t.Errorf("%q", out)
	}
	b, err := os.ReadFile(s.SessionPath) //nolint:gosec // test path
	if err != nil || strings.Contains(string(b), pw) || !strings.Contains(string(b), `"token"`) {
		t.Fatalf("the session: %q %v", b, err)
	}
	if fi, _ := os.Stat(s.SessionPath); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	sess, err := LoadSession(s.SessionPath, time.Now())
	if err != nil || sess == nil || sess.Server != e.srv.URL {
		t.Fatalf("%+v %v", sess, err)
	}
	// a new shell with the session's token works without a password
	s2, out2, _ := e.shell()
	s2.Client.Token = sess.Token
	run(t, s2, "show whoami")
	if !strings.Contains(out2.String(), "name: alice") || !strings.Contains(out2.String(), "role: admin") || !strings.Contains(out2.String(), "config.commit") {
		t.Errorf("%q", out2)
	}
	run(t, s2, "logout")
	s2.SessionPath = s.SessionPath
	fails(t, s2, "show whoami", "unauthorized")
}

func TestAWrongPasswordIsAnErrorAndAForcedChangeIsSaid(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.shell("not the password")
	fails(t, s, "login alice", "")
	if err := e.store.CreateUser(auth.System, "newbie", auth.RoleViewer, pw); err != nil {
		t.Fatal(err)
	}
	s, out, _ := e.shell(pw, pw, "a much better password", "a much better password")
	run(t, s, "login newbie")
	if !strings.Contains(out.String(), "must change your password") {
		t.Errorf("%q", out)
	}
	fails(t, s, "show status", "password_change_required")
	run(t, s, "password")
	run(t, s, "show status")
	if !strings.Contains(out.String(), "version: test") {
		t.Errorf("after the change: %q", out)
	}
}

func TestShowCommandsInTextAndInJSON(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "show status", "show users", "show tokens", "show audit 5", "show audit verify")
	for _, want := range []string{"version: test", "NAME", "alice", "ADMIN", "SEQ", "login", "the audit log verifies"} {
		if !strings.Contains(strings.ToLower(out.String()), strings.ToLower(want)) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	out.Reset()
	s.JSON = true
	run(t, s, "show status")
	if !strings.Contains(out.String(), `"version": "test"`) {
		t.Errorf("%q", out)
	}
}

func TestAbbreviationsAndHelpAndUnknownCommands(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "sh st")
	if !strings.Contains(out.String(), "version: test") {
		t.Errorf("an abbreviation: %q", out)
	}
	run(t, s, "configure")
	fails(t, s, "s", "ambiguous")
	run(t, s, "exit")
	fails(t, s, "show", "not a whole command")
	fails(t, s, "frobnicate", "unknown command")
	fails(t, s, "show nothing", "unknown command")
	out.Reset()
	run(t, s, "?")
	if !strings.Contains(out.String(), "show config running") || !strings.Contains(out.String(), "configure") {
		t.Errorf("%q", out)
	}
	out.Reset()
	run(t, s, "show config ?")
	if !strings.Contains(out.String(), "show config diff") || strings.Contains(out.String(), "user create") {
		t.Errorf("help under a word: %q", out)
	}
	run(t, s, "# a comment", "")
}

func TestEditingTheCandidateDiffingAndCommitting(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "configure")
	if s.Prompt() != "osbc(config)# " {
		t.Errorf("%q", s.Prompt())
	}
	// build a configuration from nothing, as a user would
	run(t, s,
		"set listen.address 192.0.2.10",
		"set listen.udp_port 5060",
		`set rtpengine.socket udp:127.0.0.1:22222`,
		`set rtpengine.media_addresses ["127.0.0.1"]`,
		`append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`,
		`append routes {"name":"us","prefix":"1","trunk":"carrier-a"}`)
	if s.Prompt() != "osbc(config)* # " {
		t.Errorf("edits not saved are marked in the prompt: %q", s.Prompt())
	}
	out.Reset()
	run(t, s, "show trunks[name=carrier-a].port")
	if strings.TrimSpace(out.String()) != "5060" {
		t.Errorf("%q", out)
	}
	out.Reset()
	run(t, s, "diff")
	if !strings.Contains(out.String(), "+") || !strings.Contains(out.String(), "carrier-a") {
		t.Errorf("a diff against nothing: %q", out)
	}
	out.Reset()
	run(t, s, "commit")
	if !strings.Contains(out.String(), "committed as version 1") || !strings.Contains(out.String(), "7 calls that were up go on") {
		t.Errorf("%q", out)
	}
	if e.rec.n() != 1 || e.rec.applied[0].Trunks[0].Host != "203.0.113.5" {
		t.Errorf("the applier got %+v", e.rec.applied)
	}
	// a second edit of the running configuration: change a port, see the one-line change, commit
	run(t, s, "exit", "configure", "set trunks[name=carrier-a].port 5099")
	out.Reset()
	run(t, s, "diff")
	if !strings.Contains(out.String(), "-") || !strings.Contains(out.String(), "5099") {
		t.Errorf("%q", out)
	}
	run(t, s, "commit")
	if e.rec.n() != 2 || e.rec.applied[1].Trunks[0].Port != 5099 {
		t.Errorf("%+v", e.rec.applied)
	}
	out.Reset()
	run(t, s, "versions")
	if !strings.Contains(out.String(), "VERSION") || !strings.Contains(out.String(), "alice") {
		t.Errorf("%q", out)
	}
	out.Reset()
	run(t, s, "rollback 1")
	if !strings.Contains(out.String(), "version 1 is running again") || e.rec.n() != 3 || e.rec.applied[2].Trunks[0].Port != 5060 {
		t.Errorf("%q %+v", out, e.rec.applied)
	}
	run(t, s, "exit")
	out.Reset()
	run(t, s, "show config running trunks[0].port")
	if !strings.Contains(out.String(), "5060") {
		t.Errorf("%q", out)
	}
}

func TestACommitWithConfirmationSaysWhenItRevertsAndConfirmKeepsIt(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "configure", "set listen.address 192.0.2.10", "set listen.udp_port 5060", "set rtpengine.socket udp:127.0.0.1:22222", `set rtpengine.media_addresses ["127.0.0.1"]`,
		`append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`, `append routes {"name":"us","prefix":"1","trunk":"carrier-a"}`, "commit")
	run(t, s, "set trunks[0].port 5088")
	fails(t, s, "commit confirm 3", "SECONDS")
	fails(t, s, "commit nonsense", "usage")
	out.Reset()
	run(t, s, "commit confirm 60")
	if !strings.Contains(out.String(), "reverts by itself at") {
		t.Errorf("%q", out)
	}
	out.Reset()
	run(t, s, "versions")
	if !strings.Contains(out.String(), "waits for its confirmation") {
		t.Errorf("the pending commit is visible: %q", out)
	}
	run(t, s, "confirm")
	fails(t, s, "confirm", "no_pending")
}

func TestTheServersRefusalOfAnEditIsShownAndTheEditsStay(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	run(t, s, "configure", "set listen.surprise 1")
	fails(t, s, "save", "invalid")
	if s.Prompt() != "osbc(config)* # " {
		t.Error("a refused save must leave the edits marked as not saved")
	}
	run(t, s, "unset listen.surprise", "set listen.address 192.0.2.10", "set listen.udp_port 5060", "set rtpengine.socket udp:127.0.0.1:22222",
		`set rtpengine.media_addresses ["127.0.0.1"]`, `append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`,
		`append routes {"name":"us","prefix":"1","trunk":"carrier-a"}`, "save")
	if s.Prompt() != "osbc(config)# " {
		t.Error("saved")
	}
	// somebody else changes the candidate: a save of ours is a conflict
	other := e.client("")
	var lr api.LoginResponse
	if err := other.Do(context.Background(), "POST", "/v1/login", api.LoginRequest{Username: "alice", Password: pw + " two"}, &lr, nil); err != nil {
		t.Fatal(err)
	}
	other.Token = lr.Token
	if err := other.Do(context.Background(), "DELETE", "/v1/config/candidate?revision=1", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	run(t, s, "set listen.udp_port 5070")
	fails(t, s, "save", "changed by someone else")
	// the applier refusing the commit is an error with the reason, and nothing is lost
	run(t, s, "exit")
}

func TestARefusedCommitShowsTheReasonAndTheCandidateStays(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	e.rec.err = errors.New("the kamailio check refused the configuration: syntax error")
	run(t, s, "configure", "set listen.address 192.0.2.10", "set listen.udp_port 5060", "set rtpengine.socket udp:127.0.0.1:22222", `set rtpengine.media_addresses ["127.0.0.1"]`,
		`append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`, `append routes {"name":"us","prefix":"1","trunk":"carrier-a"}`)
	fails(t, s, "commit", "syntax error")
	fails(t, s, "commit", "syntax error") // the candidate was kept, so the commit can be tried again
	e.rec.err = nil
	run(t, s, "commit")
	if e.rec.n() != 1 {
		t.Errorf("%d", e.rec.n())
	}
}

func TestDiscardDropsTheCandidateAndLoadRunningStartsAgain(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "configure", "set listen.address 192.0.2.10", "set listen.udp_port 5060", "set rtpengine.socket udp:127.0.0.1:22222", `set rtpengine.media_addresses ["127.0.0.1"]`,
		`append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`, `append routes {"name":"us","prefix":"1","trunk":"carrier-a"}`, "save", "discard")
	out.Reset()
	run(t, s, "show")
	if strings.TrimSpace(out.String()) != "{}" {
		t.Errorf("an empty document after a discard when nothing runs: %q", out)
	}
	run(t, s, "set listen.address 192.0.2.77", "load running")
	out.Reset()
	run(t, s, "show")
	if strings.TrimSpace(out.String()) != "{}" {
		t.Errorf("%q", out)
	}
	fails(t, s, "load", "not a whole command")
	fails(t, s, "set nothing", "usage")
	fails(t, s, "set  ", "usage")
}

func TestEachRoleIsLimitedByTheServerNotByTheClient(t *testing.T) {
	e := newEnv(t)
	e.user("vera", auth.RoleViewer)
	e.user("oscar", auth.RoleOperator)
	v, _, _ := e.loggedIn("vera")
	fails(t, v, "show users", "forbidden")
	fails(t, v, "show config running", "no_running_config")
	run(t, v, "configure")
	run(t, v, "set listen.address 192.0.2.10") // an edit in the buffer is only a buffer: the server decides what is stored
	fails(t, v, "save", "forbidden")
	o, _, _ := e.loggedIn("oscar")
	run(t, o, "configure", "set listen.address 192.0.2.10", "set listen.udp_port 5060", "set rtpengine.socket udp:127.0.0.1:22222", `set rtpengine.media_addresses ["127.0.0.1"]`,
		`append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`, `append routes {"name":"us","prefix":"1","trunk":"carrier-a"}`, "save")
	fails(t, o, "commit", "forbidden")
}

func TestUsersAndTokensAreManagedThroughTheCLI(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	pws := []string{"a first password nobody guesses", "a first password nobody guesses"}
	i := 0
	s.Password = func(string) (string, error) { i++; return pws[(i-1)%len(pws)], nil }
	run(t, s, "user create bob operator")
	run(t, s, "show users")
	if !strings.Contains(out.String(), "bob") || !strings.Contains(out.String(), "operator") {
		t.Errorf("%q", out)
	}
	run(t, s, "user role bob viewer", "user delete bob")
	fails(t, s, "user create carol superuser", "")
	fails(t, s, "user create onlyname", "usage")
	out.Reset()
	run(t, s, "token create ci admin 24")
	tok := ""
	for _, l := range strings.Split(out.String(), "\n") {
		if len(l) > 20 && !strings.Contains(l, " ") {
			tok = l
		}
	}
	if tok == "" {
		t.Fatalf("the token is shown once: %q", out)
	}
	fails(t, s, "token create ci admin 0", "HOURS")
	// the token works as a bearer without a login
	t2, out2, _ := e.shell()
	t2.Client.Token = tok
	run(t, t2, "show whoami")
	if !strings.Contains(out2.String(), "kind: token") && !strings.Contains(out2.String(), "kind: api") {
		t.Logf("whoami for a token: %q", out2)
	}
	out.Reset()
	run(t, s, "show tokens")
	id := ""
	for _, f := range strings.Fields(out.String()) {
		if strings.HasPrefix(f, "tok") || len(f) == 16 {
			id = f
		}
	}
	if id != "" {
		run(t, s, "token revoke "+id)
	}
}

func TestWhatTheServerSendsCannotMoveTheCursorOrForgeALine(t *testing.T) {
	got := safe("ok\x1b[2J\x1b]0;title\x07 line\nfake: line\u202e rtl\r")
	if strings.ContainsAny(got, "\x1b\x07\n\r\u202e") {
		t.Errorf("%q", got)
	}
	if lines := safeLines("a\x1b[31mred\nb\n"); strings.Contains(lines, "\x1b") || strings.Count(lines, "\n") != 1 {
		t.Errorf("%q", lines)
	}
}

func TestRunReadsLinesStopsOnErrorWhenAskedAndExitsOnExit(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, errb := e.loggedIn("alice")
	s.In = bufio.NewReader(strings.NewReader("show status\nfrobnicate\nshow users\nexit\nshow status\n"))
	if err := s.Run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "version: test") != 1 || !strings.Contains(out.String(), "alice") || !strings.Contains(errb.String(), "unknown command") {
		t.Errorf("%q / %q", out, errb)
	}
	s.In = bufio.NewReader(strings.NewReader("frobnicate\nshow status\n"))
	out.Reset()
	if err := s.Run(context.Background(), true); err == nil || strings.Contains(out.String(), "version") {
		t.Errorf("a script must stop at its first error: %v %q", err, out)
	}
	s.In = bufio.NewReader(strings.NewReader("show status")) // no final newline
	out.Reset()
	if err := s.Run(context.Background(), true); err != nil || !strings.Contains(out.String(), "version: test") {
		t.Errorf("%v %q", err, out)
	}
}

func TestTheClientRefusesAServerItCannotTrustAndAnythingButHTTPS(t *testing.T) {
	e := newEnv(t)
	for _, bad := range []string{"http://127.0.0.1:8443", "127.0.0.1:8443", "https://u:p@127.0.0.1", "https://127.0.0.1/x", "https://127.0.0.1?x=1", ""} {
		if _, err := NewClient(bad, "", ""); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	// without the CA of the test server the certificate is not trusted, and there is no switch for that
	c, err := NewClient(e.srv.URL, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Do(context.Background(), "GET", "/v1/openapi.json", nil, nil, nil); err == nil {
		t.Error("a certificate that is not trusted was accepted")
	}
	if _, err := NewClient(e.srv.URL, filepath.Join(e.dir, "none.pem"), ""); err == nil {
		t.Error("a missing CA file")
	}
	bad := filepath.Join(e.dir, "bad.pem")
	if err := os.WriteFile(bad, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(e.srv.URL, bad, ""); err == nil {
		t.Error("a CA file without a certificate")
	}
}

func TestTheSessionFileIsRefusedWhenOthersCanReadItOrItIsALinkOrExpired(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "session")
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if s, err := LoadSession(p, now); s != nil || err != nil {
		t.Errorf("no session: %v %v", s, err)
	}
	if err := SaveSession(p, Session{Server: "https://x:1", Token: "tok", Expires: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if s, err := LoadSession(p, now); err != nil || s == nil || s.Token != "tok" {
		t.Errorf("%v %v", s, err)
	}
	if s, err := LoadSession(p, now.Add(2*time.Hour)); s != nil || err != nil {
		t.Errorf("an expired session is none: %v %v", s, err)
	}
	if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := LoadSession(p, now); err == nil {
		t.Error("a session file others can read")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession(link, now); err == nil {
		t.Error("a link")
	}
	if err := ClearSession(p); err != nil {
		t.Error(err)
	}
	if err := ClearSession(p); err != nil {
		t.Errorf("clearing what is not there: %v", err)
	}
}

func TestATokenFileIsReadOnlyWhenPrivateAndHoldsOneToken(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "token")
	if err := os.WriteFile(p, []byte("  abcdef0123456789abcdef  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadTokenFile(p); err != nil || got != "abcdef0123456789abcdef" {
		t.Errorf("%q %v", got, err)
	}
	for name, content := range map[string]string{"empty": "", "two tokens": "a b", "two lines": "a\nb"} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadTokenFile(p); err == nil {
			t.Errorf("%s", name)
		}
	}
	if err := os.WriteFile(p, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o640); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := ReadTokenFile(p); err == nil {
		t.Error("a token file the group can read")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTokenFile(link); err == nil {
		t.Error("a link")
	}
	if _, err := ReadTokenFile(filepath.Join(dir, "none")); err == nil {
		t.Error("a missing file")
	}
}

func TestAPasswordIsNotAskedOnSomethingThatIsNotATerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if IsTerminal(f) {
		t.Error("/dev/null is not a terminal")
	}
	var w bytes.Buffer
	if _, err := ReadPassword(f, bufio.NewReader(f), &w, "Password: "); err == nil {
		t.Error("a password was read where there is no terminal to switch the echo off on")
	}
}

// ---- the review's findings -------------------------------------------------------------------------

func TestDestructiveCommandsNeedEveryWordInFull(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	fails(t, s, "u d alice", "typed in full")
	fails(t, s, "user d alice", "typed in full")
	fails(t, s, "t r abc", "typed in full")
	run(t, s, "configure")
	for _, line := range []string{"r 1", "com", "comm", "rollb 1", "disc", "lo run"} {
		if err := s.Exec(context.Background(), line); err == nil || !strings.Contains(err.Error(), "typed in full") {
			t.Errorf("%q must not run a command that restarts signalling or drops data: %v", line, err)
		}
	}
	// harmless commands may still be shortened
	run(t, s, "sh", "ve")
}

func TestAnInteractiveCommitAndRollbackAskFirstAndTheDiffIsShown(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "configure", "set listen.address 192.0.2.10", "set listen.udp_port 5060", "set rtpengine.socket udp:127.0.0.1:22222", `set rtpengine.media_addresses ["127.0.0.1"]`,
		`append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}`, `append routes {"name":"us","prefix":"1","trunk":"carrier-a"}`)
	s.Interactive = true
	s.In = bufio.NewReader(strings.NewReader("no\n"))
	out.Reset()
	fails(t, s, "commit", "cancelled")
	if e.rec.n() != 0 || !strings.Contains(out.String(), "No service that carries calls is restarted.") || !strings.Contains(out.String(), "carrier-a") {
		t.Errorf("the question names the consequence and shows the diff: %q (%d applies)", out, e.rec.n())
	}
	s.In = bufio.NewReader(strings.NewReader("yes\n"))
	run(t, s, "commit")
	if e.rec.n() != 1 {
		t.Errorf("%d", e.rec.n())
	}
	s.In = bufio.NewReader(strings.NewReader("\n"))
	fails(t, s, "rollback 1", "cancelled")
	s.In = bufio.NewReader(strings.NewReader(""))
	fails(t, s, "rollback 1", "cancelled") // the end of the input is not a yes
	if e.rec.n() != 1 {
		t.Errorf("%d", e.rec.n())
	}
}

func TestTextFromTheServerIsCleanedOnEveryPathThatPrintsIt(t *testing.T) {
	var out bytes.Buffer
	s := &Shell{Out: &out, Err: &out}
	s.printJSON(map[string]any{"description": "a\u009b31m b\x7f c\u202e d\u2066 e", "n": 1})
	got := out.String()
	for _, bad := range []string{"\u009b", "\x7f", "\u202e", "\u2066"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q is printed raw: %q", bad, got)
		}
	}
	if !strings.Contains(got, `\u009b`) || !strings.Contains(got, `\u202e`) || !strings.Contains(got, "\n") {
		t.Errorf("the controls are escaped and the layout stays: %q", got)
	}
	var back map[string]any
	if err := json.Unmarshal([]byte(got), &back); err != nil || back["description"] != "a\u009b31m b\x7f c\u202e d\u2066 e" {
		t.Errorf("the JSON must still mean the same: %v %v", err, back)
	}
	if got := Safe("e\x1b]52;c;x\x07rr"); strings.ContainsAny(got, "\x1b\x07") {
		t.Errorf("%q", got)
	}
	if err := checkToken("abc.DEF_123-~"); err != nil {
		t.Errorf("%v", err)
	}
	for _, bad := range []string{"", "a b", "a\x1b[2J", "a\nb", "tok\u202e"} {
		if checkToken(bad) == nil {
			t.Errorf("%q", bad)
		}
	}
}

func TestNamesInPathsAreEscapedOnceAndDotsAreRefused(t *testing.T) {
	var got string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.EscapedPath()
		w.WriteHeader(204)
	}))
	defer ts.Close()
	c := &Client{Base: &url.URL{Scheme: "https", Host: ts.Listener.Addr().String()}, HTTP: ts.Client()}
	s := &Shell{Client: c, Out: io.Discard, Err: io.Discard}
	if err := s.Exec(context.Background(), "user delete a%20b"); err == nil {
		// a name with a percent sign is refused or escaped once: it must never arrive double-escaped
		t.Log("accepted")
	}
	if got != "" && got != "/v1/users/a%2520b" {
		t.Errorf("a name is escaped exactly once: %q", got)
	}
	for _, name := range []string{".", ".."} {
		if err := s.Exec(context.Background(), "user delete "+name); err == nil || !strings.Contains(err.Error(), "not a name") {
			t.Errorf("%q: %v", name, err)
		}
	}
	if err := c.Do(context.Background(), "GET", "/v1/users/"+url.PathEscape("é x"), nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got != "/v1/users/%C3%A9%20x" {
		t.Errorf("%q", got)
	}
}

func TestALongLineIsRefusedNotBuffered(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, errb := e.loggedIn("alice")
	s.In = bufio.NewReader(strings.NewReader(strings.Repeat("x", maxLine+10) + "\nshow status\n"))
	if err := s.Run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errb.String(), "too long") {
		t.Errorf("%q", errb)
	}
	s.In = bufio.NewReader(strings.NewReader(strings.Repeat("x", maxLine+10) + "\nshow status\n"))
	if err := s.Run(context.Background(), true); err == nil {
		t.Error("a script with a line that is too long went on")
	}
}

func TestInterruptCancelsTheRunningCommandAndTheShellGoesOn(t *testing.T) {
	started := make(chan struct{}, 1)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/status" {
			started <- struct{}{}
			<-r.Context().Done() // held until the client goes away
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"x","role":"viewer","kind":"user","permissions":[]}`))
	}))
	defer ts.Close()
	c := &Client{Base: &url.URL{Scheme: "https", Host: ts.Listener.Addr().String()}, HTTP: ts.Client()}
	var out bytes.Buffer
	s := &Shell{Client: c, Out: &out, Err: &out}
	if s.Interrupt() {
		t.Error("nothing was running")
	}
	done := make(chan error, 1)
	go func() { done <- s.Exec(context.Background(), "show status") }()
	select {
	case <-started: // the request is in flight: only then is there something to interrupt
	case <-time.After(20 * time.Second):
		t.Fatal("the request never reached the server")
	}
	if !s.Interrupt() {
		t.Fatal("a command was running and Interrupt did not say so")
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "canceled") {
			t.Errorf("%v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the interrupted command did not end")
	}
	if err := s.Exec(context.Background(), "show whoami"); err != nil {
		t.Errorf("the shell must go on after an interrupt: %v", err)
	}
}

func TestAlarmsAreShownAndAcknowledged(t *testing.T) {
	eng, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnvWith(t, func(d *api.Deps) { d.Alarms = eng })
	e.user("alice", auth.RoleAdmin)
	e.user("vera", auth.RoleViewer)
	_ = eng.Raise("license.grace", "", "ends 2027-03-01")
	_ = eng.Raise("trunk.tls", "pbx", "no verified certificate")
	_ = eng.Raise("audit.forward.failing", "", "")
	_ = eng.Clear("audit.forward.failing", "")

	s, out, _ := e.loggedIn("alice")
	run(t, s, "show alarms", "show status")
	for _, want := range []string{"license.grace", "critical", "trunk.tls pbx", "ends 2027-03-01", "cleared:", "audit.forward.failing", "alarms: 1 critical, 1 major", "2 not acknowledged"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	out.Reset()
	run(t, s, "alarm ack 1", "show alarms")
	if !strings.Contains(out.String(), "alice") {
		t.Errorf("the acknowledgement is not shown:\n%s", out)
	}
	for _, bad := range []string{"alarm ack", "alarm ack x", "alarm ack 0", "alarm ack 99", "show alarms 1 2", "show alarms 501"} {
		fails(t, s, bad, "")
	}
	v, _, _ := e.loggedIn("vera")
	fails(t, v, "alarm ack 2", "forbidden")
	run(t, v, "show alarms")
}
