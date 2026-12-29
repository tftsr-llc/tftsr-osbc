// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

const adminUID = 1000

type machine struct {
	*Env
	mu     sync.Mutex
	procs  []Proc
	events []audit.Event
	users  []auth.ConsoleUser
	// say answers a program: what it prints, and how it ends
	say       func(p Proc) (string, error)
	recordErr error
	// state is what osbc-api says of the configuration, and api what the web interface answers at an address
	state confState
	kept  confState
	api   func(address string) error
	dir   string
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	m := &machine{dir: t.TempDir()}
	m.Env = &Env{
		Root: m.dir, Now: func() time.Time { return time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC) },
		UID: func(n string) (int, int, error) {
			if n == AdminUser {
				return adminUID, adminUID, nil
			}
			return os.Getuid(), os.Getgid(), nil
		},
		Chown:     func(*os.File, int, int) error { return nil },
		SetClock:  func(time.Time) error { return nil },
		Users:     func() ([]auth.ConsoleUser, error) { return m.users, nil },
		CallsUp:   func() int { return 0 },
		Leftovers: func() relay.Leftovers { return relay.Leftovers{} },
	}
	m.state = confState{Version: 7, Addresses: []string{"10.0.0.5"}, Port: 8443, Allow: []string{"10.0.0.0/24"}}
	m.Session, m.apiWait, m.pauseFor = "12", 20*time.Millisecond, new(time.Duration)
	m.rounds, m.powerAt = 10, func(string, string) error { return nil } // a passphrase and a disk that take no time
	m.Answers = func(_ context.Context, address string) error {
		if m.api != nil {
			return m.api(address)
		}
		return nil
	}
	m.Record = func(ev audit.Event) error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.recordErr != nil {
			return m.recordErr
		}
		if err := audit.Check(ev); err != nil {
			t.Errorf("the audit log would not take %+v: %v", ev, err)
		}
		m.events = append(m.events, ev)
		return nil
	}
	m.Run = func(ctx context.Context, p Proc) error {
		m.mu.Lock()
		m.procs = append(m.procs, p)
		m.mu.Unlock()
		if _, ok := programs[p.Prog]; !ok {
			t.Errorf("%q is not in the list of programs", p.Prog)
		}
		if p.Prog == "osbc-api" && slices.Equal(p.Args, []string{"config", "state"}) {
			m.mu.Lock()
			defer m.mu.Unlock()
			return json.NewEncoder(p.Out).Encode(m.state)
		}
		if m.say != nil {
			s, err := m.say(p)
			_, _ = io.WriteString(p.Out, s)
			if err != nil || s != "" {
				return err
			}
		}
		if p.Prog == "systemctl" && slices.Contains(p.Args, "--property=ActiveState,ConditionResult") { // a service that was restarted runs
			_, _ = io.WriteString(p.Out, "ActiveState=active\nConditionResult=yes\n")
		}
		return ctx.Err()
	}
	for _, d := range []string{"/etc/osbc-console", "/var/lib/osbc-console", "/etc/osbc-api", "/etc/osbc/tls", "/etc/osbc-license", "/etc/osbc-ha", "/run", "/root", noticesDir + "/osbc"} {
		if err := os.MkdirAll(m.path(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m.put(t, apiConf, "OSBC_API_ARGS=-listen 10.0.0.5:8443 -cert /etc/osbc-api/api.crt -key /etc/osbc-api/api.key -allow 10.0.0.0/24\n")
	return m
}

func (m *machine) put(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(m.path(path)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.path(path), []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (m *machine) get(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(m.path(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ask sends a request the way the login program does.
func (m *machine) ask(t *testing.T, q console.Request) (string, int) {
	t.Helper()
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	errs := make(chan error, 1)
	go func() { errs <- m.Serve(t.Context(), b, adminUID); _ = b.Close() }()
	if err := json.NewEncoder(a).Encode(q); err != nil { //nolint:gosec // a test
		t.Fatal(err)
	}
	var out strings.Builder
	d := json.NewDecoder(a)
	for {
		var r console.Reply
		if err := d.Decode(&r); err != nil {
			t.Fatalf("the answer has no end: %v; %v", err, <-errs)
		}
		out.WriteString(r.Text)
		if r.End {
			return out.String(), r.Code
		}
	}
}

func (m *machine) line(t *testing.T, line string) (string, int) {
	t.Helper()
	return m.ask(t, console.Request{Words: strings.Fields(line), Source: "192.0.2.7", Confirmed: true})
}

func sshKeyOf(t *testing.T) (line, fingerprint string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob := append([]byte{0, 0, 0, 11}, "ssh-ed25519"...)
	blob = append(append(blob, 0, 0, 0, 32), pub...)
	line = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
	k, err := sshkey.Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	return line, k.Fingerprint()
}

func person(name string, role auth.Role, line, fp string) auth.ConsoleUser {
	return auth.ConsoleUser{Name: name, Role: role, Keys: []auth.SSHKey{{User: name, Key: line, Fingerprint: fp}}}
}

func TestEveryCommandHasItsAction(t *testing.T) {
	names := map[string]bool{}
	for _, c := range console.Table {
		if c.Local {
			continue
		}
		names[c.Name] = true
		if _, ok := actions[c.Name]; !ok {
			t.Errorf("%s does nothing", c.Name)
		}
	}
	for n := range actions {
		if !names[n] {
			t.Errorf("%s is not in the table", n)
		}
	}
	for n, p := range programs {
		if !filepath.IsAbs(p) || strings.HasSuffix(p, "sh") {
			t.Errorf("%s is %s", n, p)
		}
	}
}

func TestOnlyTheConsoleMayAsk(t *testing.T) {
	m := newMachine(t)
	for _, uid := range []int{-1, 0, 250, 1001} {
		a, b := net.Pipe()
		err := m.Serve(t.Context(), b, uid)
		_, _ = a.Close(), b.Close()
		if err == nil {
			t.Errorf("the user %d was answered", uid)
		}
	}
	if len(m.procs) != 0 {
		t.Error("something ran")
	}
}

func TestALineThatIsNoCommandIsRefusedAndRecorded(t *testing.T) {
	m := newMachine(t)
	for _, w := range [][]string{
		nil, {"sh"}, {"sudo", "su"}, {"show"}, {"show", "logs", "api;reboot"}, {"show", "logs", "--file=/etc/shadow"}, {"net", "ping", "-I", "eth0"},
		{"net", "ping", "$(reboot)"}, {"net", "ping", "a\x00b"}, {"config", "import", "usb", "../../etc/shadow"}, {"service", "restart", "sshd"}, {"help"},
		{"show", "logs", "api", "lines", "10", "lines", "20"}, {"network", "set-address", "eth0", "10.0.0.5/24\nx"}, {strings.Repeat("a", 5000)},
	} {
		if _, code := m.ask(t, console.Request{Words: w, Confirmed: true}); code != exitUsage {
			t.Errorf("%q: %d", w, code)
		}
	}
	if len(m.procs) != 0 {
		t.Fatalf("something ran: %+v", m.procs)
	}
	if len(m.events) != 15 {
		t.Fatalf("%d records", len(m.events))
	}
	for _, e := range m.events {
		if e.Action != "console.refused" || e.Result != audit.ResultDenied || strings.Contains(e.Target, "reboot") {
			t.Errorf("%+v", e)
		}
	}
}

// The login program has said it already: the person reads it once.
func TestALineThatTheLoginRefusedIsNotRefusedAloudAgain(t *testing.T) {
	m := newMachine(t)
	for _, q := range []console.Request{{Refused: true}, {Refused: true, Words: []string{"show", "logs"}}} {
		if out, code := m.ask(t, q); out != "" || code != exitUsage {
			t.Errorf("%d %q", code, out)
		}
	}
	if len(m.events) != 2 || m.events[1].Target != "show logs" {
		t.Errorf("%+v", m.events)
	}
}

func TestAPasswordInTheWrongPlaceIsNotRecorded(t *testing.T) {
	m := newMachine(t)
	m.ask(t, console.Request{Words: []string{"console", "password", "Sommer2026geheim"}})
	b, _ := json.Marshal(m.events)
	if strings.Contains(string(b), "Sommer") || len(m.events) != 1 {
		t.Fatal(string(b))
	}
}

func TestThePersonOfTheKeyAndTheirRole(t *testing.T) {
	m := newMachine(t)
	line, fp := sshKeyOf(t)
	m.users = []auth.ConsoleUser{person("vera", auth.RoleViewer, line, fp)}
	q := console.Request{Words: []string{"show", "version"}, Key: fp, Source: "::ffff:192.0.2.7"}
	if _, code := m.ask(t, q); code != 0 {
		t.Fatal(code)
	}
	if e := m.events[0]; e.Actor != "vera" || e.Role != "viewer" || e.Source != "192.0.2.7" || e.Action != "console.show.version" || e.Detail["ssh"] != fp {
		t.Fatalf("%+v", e)
	}
	for _, w := range []string{"maintenance quiesce", "poweroff", "net capture eth0", "user reset vera", "ha key show", "console key list", "show logs api", "backup create"} {
		q.Words, q.Confirmed = strings.Fields(w), true
		if out, code := m.ask(t, q); code != exitDenied || !strings.Contains(out, "viewer") {
			t.Errorf("%s: %d %s", w, code, out)
		}
	}
	if len(m.procs) != 1 {
		t.Fatalf("a viewer ran %+v", m.procs)
	}
	if e := m.events[len(m.events)-1]; e.Result != audit.ResultDenied || e.Actor != "vera" {
		t.Fatalf("%+v", e)
	}

	// what was taken away is gone at the next command
	q.Words = []string{"show", "version"}
	for name, now := range map[string][]auth.ConsoleUser{
		"deleted": nil, "the key removed": {{Name: "vera", Role: auth.RoleViewer}},
		"must change the password": {{Name: "vera", Role: auth.RoleViewer, MustChange: true, Keys: m.users[0].Keys}},
		"no role":                  {{Name: "vera", Role: "root", Keys: m.users[0].Keys}},
	} {
		m.users = now
		if _, code := m.ask(t, q); code != ExitEnded {
			t.Errorf("%s: %d", name, code)
		}
	}
	m.Users = func() ([]auth.ConsoleUser, error) { return m.users, errors.New("damaged") }
	if _, code := m.ask(t, q); code != ExitEnded {
		t.Error("a store that cannot be read lets somebody in")
	}
	q.Key = "SHA256:x"
	if _, code := m.ask(t, q); code != ExitEnded {
		t.Error("a key that is none lets somebody in")
	}
	if _, code := m.line(t, "show version"); code != 0 {
		t.Error("osbcadmin cannot repair it")
	}
}

func TestAWarningNeedsAYes(t *testing.T) {
	m := newMachine(t)
	for _, c := range console.Table {
		if c.Warning == "" || len(c.Params) != 0 {
			continue
		}
		q := console.Request{Words: strings.Fields(c.Name)}
		if _, code := m.ask(t, q); code == 0 {
			t.Errorf("%s ran without a yes", c.Name)
		}
	}
	if len(m.procs) != 0 {
		t.Fatalf("%+v", m.procs)
	}
}

func TestWithoutItsRecordNothingIsChanged(t *testing.T) {
	m := newMachine(t)
	m.recordErr = errors.New("the disk is full")
	if out, code := m.line(t, "ha leave"); code != exitFailed || !strings.Contains(out, "audit log") || len(m.procs) != 0 {
		t.Fatal(code, out)
	}
	m.recordErr = spool.ErrFull
	if out, code := m.line(t, "ha leave"); code != exitFailed || !strings.Contains(out, "service restart api") || strings.Contains(out, "show disk") {
		t.Fatal(code, out)
	}
	if _, code := m.line(t, "maintenance resume"); code != 0 {
		t.Fatal("an SBC that refuses calls cannot be made to take them")
	}
	if _, code := m.line(t, "service restart signalling"); code != 0 {
		t.Fatal("the signalling cannot be restarted")
	}
}

// systemd says that all is well when it does not start a unit because its condition is not met, and when a service ends right after its start.
func TestAServiceThatDidNotStartIsNotRestarted(t *testing.T) {
	for _, c := range []struct {
		state string
		err   error
		code  int
		says  string
	}{
		{"ActiveState=active\nConditionResult=yes\n", nil, exitOK, "snmp is restarted"},
		{"ConditionResult=yes\nActiveState=reloading\n", nil, exitOK, "snmp is restarted"},
		{"ActiveState=inactive\nConditionResult=no\n", nil, exitFailed, "not in use"},
		{"ActiveState=failed\nConditionResult=yes\n", nil, exitFailed, "did not start: see show logs snmp"},
		{"ActiveState=activating\nConditionResult=yes\n", nil, exitFailed, "did not start: see show logs snmp"},
		{"ActiveState=inactive\nConditionResult=yes\n", nil, exitFailed, "did not start: see show logs snmp"},
		{"\n", nil, exitFailed, "not known"},
		{"", errExit, exitFailed, "not known"},
	} {
		m := newMachine(t)
		m.say = func(p Proc) (string, error) {
			if p.Prog == "systemctl" && p.Args[0] == "show" {
				if p.Args[len(p.Args)-1] != "osbc-snmp.service" || len(m.ran("systemctl")) != 2 {
					t.Errorf("%q is asked, after %d", p.Args, len(m.ran("systemctl")))
				}
				return c.state, c.err
			}
			return "", nil
		}
		out, code := m.line(t, "service restart snmp")
		if code != c.code || !strings.Contains(out, c.says) || code != exitOK && strings.Contains(out, "is restarted") {
			t.Errorf("%q: %d %s", c.state, code, out)
		}
	}
}

// The media relay is restarted with the signalling service, which ends the calls that have lost their audio, and the console says what became of the calls.
func TestTheRestartOfTheMediaTakesTheSignallingAlong(t *testing.T) {
	for _, c := range []struct {
		name, relay, sip string
		code             int
		says             []string
	}{
		{"both", "active", "active", exitOK, []string{"media is restarted", "signalling is restarted", "3 calls that were up could not be kept"}},
		{"the relay fails", "failed", "active", exitFailed, []string{"see show logs media", "signalling is restarted"}},
		{"the signalling fails", "active", "failed", exitFailed, []string{"see show logs signalling"}},
		{"it never comes", "activating", "active", exitFailed, []string{"see show logs media"}},
	} {
		m := newMachine(t)
		asked := map[string]int{}
		m.say = func(p Proc) (string, error) {
			if p.Prog != "systemctl" || p.Args[0] != "show" {
				return "", nil
			}
			u := p.Args[len(p.Args)-1]
			if asked[u]++; asked[u] < 3 { // each is still on its way when it is asked first
				return "ActiveState=activating\nConditionResult=yes\n", nil
			}
			m.put(t, keepcalls.ResultFile, `{"time":"`+m.Now().Add(time.Hour).Format(time.RFC3339)+`","calls":0,"left_out":3,"byes":3,"problem":"no audio"}`)
			return "ActiveState=" + map[string]string{"rtpengine.service": c.relay, "kamailio.service": c.sip}[u] + "\nConditionResult=yes\n", nil
		}
		out, code := m.line(t, "service restart media")
		if code != c.code {
			t.Errorf("%s: %d %s", c.name, code, out)
		}
		for _, w := range c.says {
			if !strings.Contains(out, w) {
				t.Errorf("%s: %q lacks %q", c.name, out, w)
			}
		}
		if first := m.ran("systemctl")[0]; !slices.Equal(first.Args, []string{"start", "osbc-relay-restart.service"}) {
			t.Errorf("%s: %q", c.name, first.Args)
		}
	}
}

func TestTheRestartOfTheSignallingSaysWhatBecameOfTheCalls(t *testing.T) {
	m := newMachine(t)
	m.put(t, keepcalls.ResultFile, `{"time":"`+m.Now().Add(-time.Hour).Format(time.RFC3339)+`","calls":9}`)
	if out, code := m.line(t, "service restart signalling"); code != exitOK || strings.Contains(out, "calls") {
		t.Errorf("a report of an earlier restart: %d %s", code, out)
	}
	at := m.Now().Add(time.Hour).Format(time.RFC3339)
	m.put(t, keepcalls.ResultFile, `{"time":"`+at+`","calls":7}`)
	m.put(t, keepcalls.DrainFile, `{"time":"`+at+`","waited_seconds":20,"cut":2,"cut_urgent":1}`)
	out, code := m.line(t, "service restart signalling")
	if code != exitOK || !strings.Contains(out, "7 calls that were up go on") || !strings.Contains(out, "2 calls that were being set up were cut, 1 of them emergency calls") {
		t.Errorf("%d %s", code, out)
	}
	// the restart by a person ends what an earlier change left on other files: the signalling service's part alone, or both
	for command, relayStays := range map[string]bool{"service restart signalling": true, "service restart media": false} {
		m := newMachine(t)
		if err := keepcalls.MarkStale(m.path("/"), true); err != nil {
			t.Fatal(err)
		}
		m.line(t, command)
		if is, _ := keepcalls.Stale(m.path("/")); is != relayStays {
			t.Errorf("%s: noted %v", command, is)
		}
	}
}

// Each limit of the console is longer than what it waits for: it must not call a change failed that is still under way.
func TestTheWaitsOfTheConsoleNest(t *testing.T) {
	seconds := func(file, key string) time.Duration {
		b, err := os.ReadFile("../../../packaging/sbc/" + file) //nolint:gosec // fixed paths of the repository
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(`(?m)^` + key + `=(\d+)$`).FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s has no %s=<seconds>", file, key)
		}
		n, _ := strconv.Atoi(string(m[1]))
		return time.Duration(n) * time.Second
	}
	stop := seconds("osbc-api.service", "TimeoutStopSec")
	if restartLimit <= stop {
		t.Errorf("the management service may take %s to stop, and is given %s", stop, restartLimit)
	}
	if both := seconds("osbc-relay-restart.service", "TimeoutStartSec"); restartLimit <= both {
		t.Errorf("a restart of both services may take %s, and is given %s", both, restartLimit)
	}
	if commitLimit < applyspool.DefaultTimeout+10*time.Minute {
		t.Errorf("a commit may take %s, and is given %s", applyspool.DefaultTimeout, commitLimit)
	}
	if one, limit := stop+commitLimit, seconds("osbc-console-wait.service", "TimeoutStartSec"); limit < one+10*time.Minute {
		t.Errorf("taking a change back may take %s, and is given %s", one, limit)
	}
}

func TestOutputIsSafeAndHasNoSecret(t *testing.T) {
	m := newMachine(t)
	m.say = func(Proc) (string, error) {
		return "ok \x1b]0;owned\x07 password=hunter22 Authorization: Digest abc\nAuthorization: Basic Zm9vOmJhcg==\na=crypto:1 X inline:AAAABBBB|2^20\n{\"api_key\": \"k123\"} calls=7\nlast\x9b", nil
	}
	out, _ := m.line(t, "show logs api")
	for _, no := range []string{"\x1b", "\x07", "hunter22", "Digest abc", "Zm9v", "AAAABBBB", "k123", "\x9b"} {
		if strings.Contains(out, no) {
			t.Errorf("%q is in %q", no, out)
		}
	}
	if !strings.Contains(out, "calls=7") || !strings.Contains(out, "last") {
		t.Error(out)
	}
	m.say = func(Proc) (string, error) { return strings.Repeat("x", 100000), nil }
	if out, _ := m.line(t, "show version"); strings.Count(out, "x") < 90000 {
		t.Error("a long line was lost")
	}
}

func TestTheLogsArguments(t *testing.T) {
	m := newMachine(t)
	if _, code := m.line(t, "show logs signalling since 2h lines 20 follow"); code != 0 {
		t.Fatal(code)
	}
	want := []string{"--no-pager", "--quiet", "--output=short-iso", "--utc", "--unit=kamailio.service", "--lines=20", "--since=@1798012800", "--follow"}
	if p := m.procs[0]; p.Prog != "journalctl" || !slices.Equal(p.Args, want) {
		t.Fatalf("%+v", p)
	}
}

func TestACommandEndsWithItsLogin(t *testing.T) {
	m := newMachine(t)
	for line, ends := range map[string]bool{"show logs api follow": true, "upgrade recover": false} {
		started, over := make(chan struct{}), make(chan bool, 1)
		m.Run = func(ctx context.Context, _ Proc) error {
			close(started)
			limit := patience
			if !ends {
				limit = 300 * time.Millisecond // it goes on for as long as we look
			}
			select {
			case <-ctx.Done():
				over <- true
			case <-time.After(limit):
				over <- false
			}
			return ctx.Err()
		}
		a, b := net.Pipe()
		served := make(chan struct{})
		go func() { _ = m.Serve(t.Context(), b, adminUID); close(served) }()
		if err := json.NewEncoder(a).Encode(console.Request{Words: strings.Fields(line), Confirmed: true}); err != nil { //nolint:gosec // a test
			t.Fatal(err)
		}
		<-started
		_ = a.Close()
		if got := <-over; got != ends {
			t.Errorf("%s: ended with the login: %v", line, got)
		}
		<-served
	}
}

func TestOneChangeAtATime(t *testing.T) {
	m := newMachine(t)
	free, err := m.lock(lockChange)
	if err != nil {
		t.Fatal(err)
	}
	if out, code := m.line(t, "license install usb a.lic"); code != exitFailed || !strings.Contains(out, "another command") {
		t.Fatal(code, out)
	}
	if _, code := m.line(t, "maintenance resume"); code != 0 {
		t.Fatal("a resume waits for an upgrade")
	}
	free()
}

func TestSecretsGoOnlyToTheInput(t *testing.T) {
	const secret = "correct horse battery"
	m := newMachine(t)
	for _, line := range []string{"console password", "user reset vera", "ha key enter", "backup create"} {
		m.ask(t, console.Request{Words: strings.Fields(line), Secret: secret, Confirmed: true})
	}
	for _, p := range m.procs {
		if strings.Contains(strings.Join(p.Args, " "), secret) {
			t.Errorf("%s has it in its arguments", p.Prog)
		}
	}
	b, _ := json.Marshal(m.events)
	if strings.Contains(string(b), secret) {
		t.Error("the audit log has it")
	}
	if !slices.ContainsFunc(m.procs, func(p Proc) bool { return p.Prog == "chpasswd" && p.Stdin == "osbcadmin:"+secret+"\n" }) {
		t.Error("the password was not changed")
	}
	if _, code := m.ask(t, console.Request{Words: []string{"console", "password"}, Secret: "abc\nroot:abcabcabcabc"}); code != exitFailed {
		t.Error("a second account in the password was taken")
	}
	if _, code := m.ask(t, console.Request{Words: []string{"show", "version"}, Secret: "x"}); code != exitUsage {
		t.Error("a secret that nobody asked for was taken")
	}
}

func TestTheManagementServiceComesBack(t *testing.T) {
	m := newMachine(t)
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-api" {
			return "no such user\n", errExit
		}
		return "", nil
	}
	if out, code := m.ask(t, console.Request{Words: []string{"user", "reset", "vera"}, Secret: "x1x1x1x1x1x1", Confirmed: true}); code != exitFailed || !strings.Contains(out, "no such user") {
		t.Fatal(code, out)
	}
	if n := len(m.procs); n != 3 || m.procs[0].Args[0] != "stop" || m.procs[2].Args[0] != "start" || m.procs[1].User != "osbc" {
		t.Fatalf("%+v", m.procs)
	}
}

func TestLeavingAPair(t *testing.T) {
	m := newMachine(t)
	m.line(t, "ha leave")
	if !m.exists(haLeft) {
		t.Fatal("nothing keeps the service from starting again")
	}
	m.put(t, "/etc/osbc-ha-runtime/runtime.json", "{}")
	if out, _ := m.line(t, "ha status"); !strings.Contains(out, "LEFT") {
		t.Fatal(out)
	}
	m.line(t, "ha join")
	if m.exists(haLeft) {
		t.Fatal("it is still out")
	}
}

// ---- USB ----------------------------------------------------------------------------------------

func lsblkOf(devs ...string) string { return `{"blockdevices":[` + strings.Join(devs, ",") + `]}` }

const (
	inner = `{"name":"sda","path":"/dev/sda","type":"disk","tran":"sata","children":[{"name":"sda3","path":"/dev/sda3","type":"part","fstype":"vfat","label":"X","mountpoints":["/"]}]}`
	spare = `{"name":"sdz","path":"/dev/sdz","type":"disk","tran":"sata","fstype":"vfat"}`
	stick = `{"name":"sdb","path":"/dev/sdb","type":"disk","tran":"usb","rm":true,"children":[{"name":"sdb1","path":"/dev/sdb1","type":"part","fstype":"vfat","size":1000000000,"mountpoints":[null]}]}`
	ext4  = `{"name":"sdc","path":"/dev/sdc","type":"disk","tran":"usb","fstype":"ext4"}`
	iso   = `{"name":"sdd","path":"/dev/sdd","type":"disk","tran":"usb","fstype":"iso9660","label":"OSBC_INSTALL","children":[{"name":"sdd1","path":"/dev/sdd1","type":"part","fstype":"iso9660","label":"OSBC_INSTALL"},{"name":"sdd2","path":"/dev/sdd2","type":"part","fstype":"vfat","label":"OSBC-EFI"}]}`
)

func (m *machine) plug(devs ...string) {
	m.say = func(p Proc) (string, error) {
		if p.Prog == "lsblk" {
			return lsblkOf(devs...), nil
		}
		return "", nil
	}
}

func (m *machine) ran(prog string) (out []Proc) {
	for _, p := range m.procs {
		if p.Prog == prog {
			out = append(out, p)
		}
	}
	return out
}

func TestAMediumIsMountedWithoutAnyRight(t *testing.T) {
	m := newMachine(t)
	m.plug(inner, spare, stick, ext4, iso)
	if _, code := m.line(t, "upgrade verify usb"); code != 0 {
		t.Fatal(code)
	}
	if p := m.ran("mount"); len(p) != 1 || !slices.Equal(p[0].Args, []string{"-t", "iso9660", "-o", "ro,nodev,nosuid,noexec", "--", "/dev/sdd", m.path(mediumDir)}) {
		t.Fatalf("%+v", p)
	}
	if u, up := m.ran("umount"), m.ran("osbc-upgrade"); len(u) != 1 || len(up) != 1 || !slices.Equal(up[0].Args, []string{"verify", "-iso", m.path(mediumDir)}) {
		t.Fatalf("%+v %+v", u, up)
	}
	m.procs = nil
	m.line(t, "license install usb a.lic")
	if p := m.ran("mount"); len(p) != 1 || !slices.Equal(p[0].Args, []string{"-t", "vfat", "-o", "ro,nodev,nosuid,noexec,nosymfollow", "--", "/dev/sdb1", m.path(mediumDir)}) {
		t.Fatalf("%+v", p)
	}
}

func TestOnlyAMediumIsMounted(t *testing.T) {
	for name, devs := range map[string][]string{
		"the disks of the machine": {inner, spare}, "nothing": nil, "a file system with programs": {ext4}, "two sticks": {stick, strings.ReplaceAll(stick, "sdb", "sde")},
		"in use": {strings.ReplaceAll(stick, "[null]", `["/var/log/journal"]`)}, "an odd path": {strings.ReplaceAll(stick, "/dev/sdb1", "/dev/../etc")},
	} {
		m := newMachine(t)
		m.plug(devs...)
		if _, code := m.line(t, "license install usb a.lic"); code != exitFailed || len(m.ran("mount")) != 0 {
			t.Errorf("%s: %d", name, code)
		}
	}
}

func TestAHostileFileOnAMedium(t *testing.T) {
	m := newMachine(t)
	m.plug(stick)
	dir := m.path(mediumDir)
	if err := os.MkdirAll(filepath.Join(dir, "folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	m.put(t, "/root/secret", "the password of somebody")
	if err := os.Symlink(m.path("/root/secret"), filepath.Join(dir, "link.lic")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "huge.lic"), make([]byte, 65<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"link.lic", "folder", "huge.lic", "none.lic"} {
		out, code := m.line(t, "license install usb "+f)
		if code != exitFailed || strings.Contains(out, "somebody") {
			t.Errorf("%s: %d %s", f, code, out)
		}
	}
	if m.exists(licenseFile) || len(m.ran("osbc-license")) != 0 {
		t.Error("one was taken")
	}
	if len(m.ran("umount")) != 4 {
		t.Error("the medium stays mounted")
	}
	// writing follows no link and replaces nothing
	m.say = nil
	j := &job{Env: m.Env, out: io.Discard}
	m.plug(stick)
	if err := j.toUSB(t.Context(), "link.lic", strings.NewReader("x"), 1, ""); err == nil {
		t.Error("a link was written through")
	}
	if m.get(t, "/root/secret") != "the password of somebody" {
		t.Error("a file of the system was changed")
	}
}

// ---- the backup ---------------------------------------------------------------------------------

const apiKeyForTest = "/etc/osbc-api/api.key" //nolint:gosec // a path

func TestABackupPutsFilesOnlyWhereTheyBelong(t *testing.T) {
	make := func(names ...string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		w := tar.NewWriter(z)
		for _, n := range names {
			typ := byte(tar.TypeReg)
			if strings.HasPrefix(n, "@") {
				n, typ = n[1:], tar.TypeSymlink
			}
			if err := w.WriteHeader(&tar.Header{Name: n, Typeflag: typ, Linkname: "/etc/shadow", Mode: 0o7777}); err != nil {
				t.Fatal(err)
			}
		}
		_, _ = w.Close(), z.Close()
		return b.Bytes()
	}
	if _, _, f, err := readBackup(make("config.json", "etc/osbc/tls/a.pem")); err != nil || len(f) != 1 {
		t.Fatal(err)
	}
	for _, n := range []string{"etc/shadow", "../etc/shadow", "etc/osbc/tls/../../shadow", "etc/osbc/tls/.hidden", "/etc/sudoers.d/x", "etc/osbc-api/osbc-api.conf", "etc/osbc-console/osbcadmin.keys", "@etc/osbc/tls/a.pem", "etc/osbc/tls/sub/a", "etc/osbc/tls/a b"} {
		if _, _, _, err := readBackup(make("config.json", n)); err == nil {
			t.Errorf("%s was taken", n)
		}
	}
	if _, _, _, err := readBackup(make("etc/osbc/tls/a.pem")); err == nil {
		t.Error("a backup without a configuration was taken")
	}
	b, err := sealBackup("a long passphrase", []byte("x"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	for i := range b {
		c := slices.Clone(b)
		c[i] ^= 1
		if i >= 8 && i < 12 {
			continue // another number of rounds: a wrong key, and slow
		}
		if _, err := openBackup("a long passphrase", c); err == nil {
			t.Fatalf("a change of byte %d is not seen", i)
		}
	}
}

// ---- keys ---------------------------------------------------------------------------------------

func TestTheFileOfSSHOpensOnlyTheConsole(t *testing.T) {
	m := newMachine(t)
	mine, _ := sshKeyOf(t)
	hers, fp := sshKeyOf(t)
	waits, wfp := sshKeyOf(t)
	bad, _ := sshKeyOf(t)
	if out, code := m.ask(t, console.Request{Words: []string{"console", "key", "add"}, Confirmed: true, Paste: mine + " me\"@home\n"}); code != 0 {
		t.Fatal(out)
	}
	must := person("new", auth.RoleAdmin, waits, wfp)
	must.MustChange = true
	m.users = []auth.ConsoleUser{person("vera", auth.RoleViewer, hers, fp), must, person("evil", auth.RoleAdmin, "command=\"/bin/sh\" "+bad, "SHA256:x"), person("twin", auth.RoleAdmin, hers, fp)}
	if err := m.SyncKeys(); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for l := range strings.SplitSeq(strings.TrimSpace(m.get(t, sshdKeys)), "\n") {
		if !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	want := []string{`restrict,pty,command="/usr/sbin/osbc-console -osbcadmin ` + printOf(t, mine) + `" ` + mine, `restrict,pty,command="/usr/sbin/osbc-console -key ` + fp + `" ` + hers}
	if !slices.Equal(lines, want) {
		t.Fatalf("%q", lines)
	}
	m.Users = func() ([]auth.ConsoleUser, error) { return nil, errors.New("damaged") }
	if err := m.SyncKeys(); err == nil || strings.Contains(m.get(t, sshdKeys), fp) || !strings.Contains(m.get(t, sshdKeys), mine) {
		t.Error("with a damaged store only the key of osbcadmin counts:", err)
	}
	m.Users = func() ([]auth.ConsoleUser, error) { return m.users, nil }
	if out, code := m.ask(t, console.Request{Words: []string{"console", "key", "add"}, Confirmed: true, Paste: hers}); code == 0 {
		t.Error("the key of a user became the one of osbcadmin:", out)
	}
	for _, p := range []string{"-----BEGIN OPENSSH PRIVATE KEY-----\nabc", `command="/bin/sh" ` + mine, "ssh-ed25519 AAAA", mine + "\n" + bad} {
		if _, code := m.ask(t, console.Request{Words: []string{"console", "key", "add"}, Confirmed: true, Paste: p}); code == 0 {
			t.Errorf("%.40q was taken", p)
		}
	}
	m.put(t, "/etc/shadow", "osbcadmin:$6$a$b:1::::::\n")
	if _, code := m.line(t, "console key remove 1"); code != 0 || strings.Contains(m.get(t, sshdKeys), mine) {
		t.Error("the key is still there")
	}
}

func TestTheKeyOfThePairIsTyped(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a folder
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := AsHA(dir, "create", nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := AsHA(dir, "show", nil, &out); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(filepath.Join(dir, "key")) //nolint:gosec // a test file
	if err != nil {
		t.Fatal(err)
	}
	words := strings.TrimSpace(out.String())
	if err := AsHA(dir, "create", nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	wrong := []byte(words)
	wrong[3] = map[bool]byte{true: 'B', false: 'A'}[wrong[3] == 'A']
	for _, bad := range []string{"", "AAAA", string(wrong), words + "-AAAA"} {
		if err := AsHA(dir, "enter", strings.NewReader(bad), io.Discard); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	if err := AsHA(dir, "enter", strings.NewReader(strings.ToLower(words)), io.Discard); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "key")); //nolint:gosec // a test file
	err != nil || !bytes.Equal(b, first) {
		t.Error("it is not the same key")
	}
	if err := AsHA(dir, "sh", nil, io.Discard); err == nil {
		t.Error("something else was done")
	}
}

// ---- the network --------------------------------------------------------------------------------

func TestTheForwardingOfTheAuditLogStartsAgain(t *testing.T) {
	m := newMachine(t)
	if out, code := m.line(t, "audit forward-again confirm"); code == 0 {
		t.Fatal(out)
	}
	m.put(t, "/var/lib/osbc/forward.state", "{}")
	if out, code := m.line(t, "audit forward-again confirm"); code != 0 || len(m.ran("systemctl")) != 2 {
		t.Fatal(out)
	}
	if _, err := os.Stat(filepath.Join(m.Root, "var/lib/osbc/forward.state")); err == nil {
		t.Fatal("the position is there still")
	}
}

func TestTheKeyboard(t *testing.T) {
	m := newMachine(t)
	m.put(t, keymapDir+"/xkb/de.map.gz", "")
	m.put(t, keymapDir+"/i386/qwerty/us.map.gz", "")
	m.put(t, keymapDir+"/mac/all/mac-de.map.gz", "")
	m.put(t, vconsole, "FONT=eurlatgr\nKEYMAP=\"us\"\n")
	if out, code := m.line(t, "console keyboard list"); code != 0 || !strings.Contains(out, "In use: us") || !strings.Contains(out, "de  us") || strings.Contains(out, "mac") {
		t.Fatal(out)
	}
	if out, code := m.line(t, "console keyboard set de confirm"); code != 0 || m.get(t, vconsole) != "FONT=eurlatgr\nKEYMAP=de\n" {
		t.Fatal(out, m.get(t, vconsole))
	}
	for _, bad := range []string{"xx", "../../../etc/passwd", "-h", "mac-de", "de;sh"} {
		if _, code := m.line(t, "console keyboard set "+bad+" confirm"); code == 0 {
			t.Errorf("taken: %s", bad)
		}
	}
	m.say = func(p Proc) (string, error) {
		if p.Prog == "systemctl" {
			return "", errExit
		}
		return "", nil
	}
	if _, code := m.line(t, "console keyboard set us confirm"); code == 0 || m.get(t, vconsole) != "FONT=eurlatgr\nKEYMAP=de\n" {
		t.Error("a layout that cannot be loaded stays")
	}
}

func testConfig(t *testing.T) config.Config {
	t.Helper()
	c, err := config.Parse(strings.NewReader(`{"listen":{"address":"192.0.2.10","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.10"]},
"trunks":[{"name":"esinet","host":"198.51.100.1","port":5070,"transport":"udp","alternates":[{"host":"198.51.100.2","port":5080}]}],"routes":[{"name":"r","match":{"type":"any"},"trunk":"esinet"}]}`))
	if err != nil {
		c, err = config.Parse(strings.NewReader(`{"listen":{"address":"192.0.2.10","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.10"]},
"trunks":[{"name":"esinet","host":"198.51.100.1","port":5070,"transport":"udp","alternates":[{"host":"198.51.100.2","port":5080}]}],"routes":[]}`))
	}
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTheNetworkToolsRunWithoutRights(t *testing.T) {
	m := newMachine(t)
	doc, err := configdoc.Export(testConfig(t), nil, m.Now())
	if err != nil {
		t.Fatal(err)
	}
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-api" {
			return string(doc), nil
		}
		return "", nil
	}
	for line, want := range map[string][]string{
		"net ping sip.example.com count 3":          {`"tool":"ping"`, `"host":"sip.example.com"`, `"count":3`},
		"net port-check 192.0.2.1 5060 udp":         {`"udp":true`, `"peers":["192.0.2.10","192.0.2.10","198.51.100.1","198.51.100.2"]`, `"sip_ports":[5060,5070,5080]`},
		"net scan 192.0.2.0/28 22,443":              {`"tool":"scan"`, `"host":"192.0.2.0/28"`, `"ports":"22,443"`},
		"net sip-check trunk esinet":                {`"from":"192.0.2.10"`, `"port":5070`, `"port":5080`, `"host":"198.51.100.2"`},
		"net capture eth0 port 5060 seconds 5":      {`"tool":"capture"`, `"link":"eth0"`, `"seconds":5`},
		"net lookup _sip._udp.example.com type srv": {`"record":"srv"`},
	} {
		m.procs = nil
		if out, code := m.line(t, line); code != 0 {
			t.Fatal(line, out)
		}
		in := ""
		for _, p := range m.ran("helper") {
			if p.User != ToolUser || !p.NetRaw || !slices.Equal(p.Args, []string{"net"}) {
				t.Errorf("%s: %+v", line, p)
			}
			in += p.Stdin
		}
		for _, w := range want {
			if !strings.Contains(in, w) {
				t.Errorf("%s: no %s in %s", line, w, in)
			}
		}
	}
	// on the standby every trunk seems dead
	for role, ok := range map[string]bool{"active": true, "standby": false, "promoting": false, "": false} {
		m.pair(t, role)
		m.procs = nil
		out, code := m.line(t, "net sip-check trunk esinet")
		if (code == 0) != ok || (len(m.ran("helper")) != 0) != ok || !ok && !strings.Contains(out, "other node") {
			t.Errorf("%q: %d %s", role, code, out)
		}
	}
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-api" {
			return "", errExit
		}
		return "", nil
	}
	m.procs = nil
	if _, code := m.line(t, "net port-check 192.0.2.1 5060 udp"); code != exitFailed || len(m.ran("helper")) != 0 {
		t.Error("udp went out without knowing who the peers are")
	}
	if _, code := m.line(t, "net sip-check host 192.0.2.1 port 20000"); code != 0 || len(m.ran("helper")) != 1 || !strings.Contains(m.ran("helper")[0].Stdin, `"no_peers":true`) {
		t.Error("the tool does not know that nobody knows the peers")
	}
}

// pair makes the machine a node of a pair with this role ("": its service says nothing).
func (m *machine) pair(t *testing.T, role string) {
	t.Helper()
	m.put(t, "/etc/osbc-ha-runtime/runtime.json", "{}")
	const status = "/run/osbc-ha/status.json"
	_ = os.Remove(m.path(status))
	if role != "" {
		m.put(t, status, `{"time":"`+m.Now().Format(time.RFC3339Nano)+`","conditions":[],"role":"`+role+`","term":1}`)
		if err := os.Chmod(filepath.Dir(m.path(status)), 0o755); err != nil { //nolint:gosec // as on the SBC
			t.Fatal(err)
		}
	}
}

func TestTheKeyOfAnAddressOfATLSTrunk(t *testing.T) {
	for want, got := range map[string]string{
		"pbx": tlsKey("pbx", "203.0.113.5", 5061, true), "pbx|203.0.113.5:5061": tlsKey("pbx", "203.0.113.5", 5061, false), "pbx|[2001:db8::5]:5061": tlsKey("pbx", "2001:db8::5", 5061, false),
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

func TestCapturesAreKeptForADay(t *testing.T) {
	m := newMachine(t)
	m.Run = func(_ context.Context, p Proc) error {
		if p.File != nil {
			_, _ = p.File.WriteString("pcap")
		}
		return nil
	}
	m.Free = func(string) (uint64, error) { return captureRoom - 1, nil }
	if out, code := m.line(t, "net capture eth0 save"); code != exitFailed || !strings.Contains(out, "too little room") {
		t.Fatal(out)
	}
	m.Free = func(string) (uint64, error) { return captureRoom, nil }
	if out, code := m.line(t, "net capture eth0 save"); code != 0 || !strings.Contains(out, "Saved as") {
		t.Fatal(out)
	}
	l, err := m.captures()
	if err != nil || len(l) != 1 || l[0].Mode().Perm() != 0o640 {
		t.Fatal(l, err)
	}
	old := time.Now().Add(-48 * time.Hour)
	m.Now = time.Now
	if err := os.Chtimes(filepath.Join(m.path(captureDir), l[0].Name()), old, old); err != nil {
		t.Fatal(err)
	}
	if err := m.Clean(); err != nil || m.exists(filepath.Join(captureDir, l[0].Name())) {
		t.Fatal("the timer leaves it:", err)
	}
	for i := range maxCaptures {
		m.put(t, filepath.Join(captureDir, strconv.Itoa(i)+".pcap"), "pcap")
	}
	if out, code := m.line(t, "net capture eth0 save"); code != exitFailed || !strings.Contains(out, "ten captures") {
		t.Fatal(out)
	}
	for i := range maxCaptures {
		_ = os.Remove(m.path(filepath.Join(captureDir, strconv.Itoa(i)+".pcap")))
	}
	if out, _ := m.line(t, "net capture-list"); !strings.Contains(out, "no saved capture") || m.exists(filepath.Join(captureDir, l[0].Name())) {
		t.Fatal(out)
	}
}

func TestSetupIsForANewMachine(t *testing.T) {
	m := newMachine(t)
	if _, code := m.ask(t, console.Request{Words: []string{"setup"}, Paste: "{}"}); code != exitFailed || len(m.procs) != 0 {
		t.Fatal("an SBC in service was set up again")
	}
	if err := os.Remove(m.path(apiConf)); err != nil {
		t.Fatal(err)
	}
	key, _ := sshKeyOf(t)
	answers := map[string]any{"Hostname": "sbc-1", "DNS": []string{"192.0.2.53"}, "Admin": "admin", "Password": "correct horse battery 1", "SSHKey": key,
		"Links": []map[string]any{{"name": "eth0", "kind": "ethernet", "role": "management", "addresses": []string{"10.0.0.5/24"}, "allowed_sources": []string{"10.0.0.0/24"}},
			{"name": "eth1", "kind": "ethernet", "role": "service", "addresses": []string{"192.0.2.10/24"}}}}
	paste := func() string { b, _ := json.Marshal(answers); return string(b) }
	for k, bad := range map[string]any{"Hostname": "a\nb", "Admin": "../x", "Password": "short", "SSHKey": `command="/bin/sh" ` + key, "DNS": []string{"x"}, "Shell": "/bin/sh"} {
		old, had := answers[k]
		answers[k] = bad
		if _, code := m.ask(t, console.Request{Words: []string{"setup"}, Paste: paste()}); code != exitFailed || len(m.procs) != 0 || m.exists(apiConf) {
			t.Errorf("%s %v was taken", k, bad)
		}
		if delete(answers, k); had {
			answers[k] = old
		}
	}
	if out, code := m.ask(t, console.Request{Words: []string{"setup"}, Paste: paste()}); code != 0 {
		t.Fatal(out)
	}
	if !strings.Contains(m.get(t, apiConf), "-listen 10.0.0.5:8443") || !strings.Contains(m.get(t, sshdKeys), key) || m.exists("/etc/sudoers.d/90-osbcadmin") {
		t.Error("the files are not the right ones")
	}
	if p := m.procs[len(m.procs)-1]; p.Prog != "systemctl" || p.Args[1] != "reboot" {
		t.Errorf("%+v", p)
	}
	b, _ := json.Marshal(m.events)
	if strings.Contains(string(b), "correct horse") {
		t.Error("the audit log has the password")
	}
}

func TestTheRealRunnerIsClosed(t *testing.T) {
	var out bytes.Buffer
	for _, p := range []Proc{{Prog: "sh"}, {Prog: "/bin/sh"}, {Prog: "systemctl", Args: []string{"a\x00b"}}, {Prog: ""}} {
		p.Out = &out
		if err := run(t.Context(), p); err == nil {
			t.Errorf("%+v ran", p)
		}
	}
}

// A user of the web interface adds a public key without a proof, also through the other node of the pair: that must not take the login of osbcadmin away.
func TestAKeyThatIsWithTwoStaysTheOneOfOsbcadmin(t *testing.T) {
	m := newMachine(t)
	key, fp := sshKeyOf(t)
	if _, code := m.ask(t, console.Request{Words: []string{"console", "key", "add"}, Confirmed: true, Paste: key + " bench"}); code != 0 {
		t.Fatal("not added")
	}
	vera := person("vera", auth.RoleViewer, key, fp)
	for _, must := range []bool{false, true} { // with a first password that was not changed, no line at all was written once
		vera.MustChange = must
		m.users = []auth.ConsoleUser{vera}
		if err := m.SyncKeys(); err != nil {
			t.Fatal(err)
		}
		l := m.get(t, sshdKeys)
		if strings.Count(l, "restrict,") != 1 || !strings.Contains(l, console.ArgInstaller+" "+fp) || strings.Contains(l, console.ArgKey+" "+fp) {
			t.Errorf("must change %v: %s", must, l)
		}
		if out, _ := m.line(t, "console key list"); !strings.Contains(out, "ALSO A KEY OF THE USER vera") || !strings.Contains(out, "opens as osbcadmin") {
			t.Error(out)
		}
		if out, _ := m.line(t, "show status"); !strings.Contains(out, "SSH KEY") || !strings.Contains(out, "opens as osbcadmin") {
			t.Error(out)
		}
	}
	// it is the one of the user when osbcadmin has it no more
	vera.MustChange = false
	m.users = []auth.ConsoleUser{vera}
	if err := m.setAdminKeys("x", nil); err != nil || strings.Contains(m.get(t, sshdKeys), console.ArgInstaller) || !strings.Contains(m.get(t, sshdKeys), console.ArgKey+" "+fp) {
		t.Error("the user does not get it back:", err)
	}
}

// A key of osbcadmin that was removed ends what is open with it, as for a user.
func TestAKeyOfOsbcadminThatWasRemovedEndsItsLogin(t *testing.T) {
	m := newMachine(t)
	m.watchEvery = 5 * time.Millisecond
	line, fp := sshKeyOf(t)
	k, err := sshkey.Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.setAdminKeys("x", []sshkey.Key{k}); err != nil {
		t.Fatal(err)
	}
	q := console.Request{Words: []string{"show", "version"}, Key: fp, Installer: true, Source: "192.0.2.7"}
	if out, code := m.ask(t, q); code != 0 {
		t.Fatal(out)
	}
	if e := m.events[len(m.events)-1]; e.Actor != "host:osbcadmin" || e.Detail["ssh"] != fp || e.Role != "admin" {
		t.Errorf("the record does not say which key: %+v", e)
	}
	// while a command runs
	m.say = func(p Proc) (string, error) { return "", nil }
	run := m.Run
	m.Run = func(ctx context.Context, p Proc) error {
		if p.Prog != "journalctl" {
			return run(ctx, p)
		}
		if err := m.setAdminKeys("x", nil); err != nil {
			t.Error(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(patience):
			return errors.New("the command goes on")
		}
	}
	if out, _ := m.ask(t, console.Request{Words: []string{"show", "logs", "api", "follow"}, Key: fp, Installer: true, Source: "192.0.2.7"}); strings.Contains(out, "goes on") {
		t.Error(out)
	}
	// and at the next one
	for name, q := range map[string]console.Request{"removed": q, "without a key": {Words: q.Words, Installer: true}, "as a user": {Words: q.Words, Key: fp}, "not a key": {Words: q.Words, Key: "x", Installer: true}} {
		if _, code := m.ask(t, q); code != ExitEnded {
			t.Errorf("%s: %d", name, code)
		}
	}
	if e := m.events[len(m.events)-1]; e.Result != audit.ResultDenied {
		t.Errorf("%+v", e)
	}
	if _, code := m.line(t, "show version"); code != 0 {
		t.Error("the screen of the SBC needs no key")
	}
}

// The lockdown asks whether the console answers at all: that gives no right and is no login.
func TestTheCheckOfTheConsoleRunsNothing(t *testing.T) {
	m := newMachine(t)
	if out, code := m.ask(t, console.Request{Check: true, Words: []string{"poweroff"}, Confirmed: true}); code != 0 || out != "" || len(m.procs) != 0 || len(m.events) != 0 {
		t.Errorf("%d %q %+v", code, out, m.procs)
	}
}

func TestTheLastKeyStaysWithoutAPassword(t *testing.T) {
	m := newMachine(t)
	line, _ := sshKeyOf(t)
	k, err := sshkey.Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.setAdminKeys("x", []sshkey.Key{k}); err != nil {
		t.Fatal(err)
	}
	m.put(t, "/etc/shadow", "osbcadmin:!:1::::::\n")
	if out, code := m.line(t, "console key remove 1"); code == 0 || !strings.Contains(out, "only key") || !strings.Contains(m.get(t, sshdKeys), line) {
		t.Errorf("nobody can log in as osbcadmin: %s", out)
	}
	m.put(t, "/etc/shadow", "osbcadmin:$6$a$b:1::::::\n")
	if out, code := m.line(t, "console key remove 1"); code != 0 {
		t.Error(out)
	}
}

func TestTheWebInterfaceTakesAKeyOfOsbcadminAway(t *testing.T) {
	m := newMachine(t)
	a, fpA := sshKeyOf(t)
	b, fpB := sshKeyOf(t)
	for _, k := range []string{a + " one", b + " two"} {
		if out, code := m.ask(t, console.Request{Words: []string{"console", "key", "add"}, Confirmed: true, Paste: k}); code != 0 {
			t.Fatal(out)
		}
	}
	list := func() spool.AdminKeys {
		t.Helper()
		l, err := spool.ReadAdminKeys(m.path(spool.AdminKeysFile), os.Getuid())
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	if l := list().Keys; len(l) != 2 || l[0].Fingerprint != fpA || l[0].Comment != "one" || l[0].Added != m.Now() || l[0].By == "" || l[0].By == byInstall {
		t.Fatalf("%+v", l)
	}
	ask := func(id, fp string, at time.Time) spool.AdminKeys {
		t.Helper()
		j, err := json.Marshal(spool.RemoveKey{ID: id, Fingerprint: fp, By: "alice", At: at})
		if err != nil {
			t.Fatal(err)
		}
		m.put(t, spool.RemoveKeyFile, string(j))
		if err := m.SyncKeys(); err != nil {
			t.Fatal(err)
		}
		return list()
	}
	id := strings.Repeat("a1", 16)
	for name, r := range map[string][2]string{"no id": {"../x", fpA}, "no fingerprint": {id, "SHA256:*"}} {
		if l := ask(r[0], r[1], m.Now()); len(l.Keys) != 2 || l.Answer != "" {
			t.Errorf("%s: %+v", name, l)
		}
	}
	if l := ask(id, fpA, m.Now().Add(-time.Hour)); len(l.Keys) != 2 || l.Answer != "" {
		t.Errorf("an old request: %+v", l)
	}
	if l := ask(id, fpA, m.Now()); len(l.Keys) != 1 || l.Answer != id || l.Error != "" || strings.Contains(m.get(t, sshdKeys), a) || strings.Contains(m.get(t, adminKeys), a) {
		t.Errorf("%+v", l)
	}
	// the same request counts once
	if _, code := m.ask(t, console.Request{Words: []string{"console", "key", "add"}, Confirmed: true, Paste: a}); code != 0 {
		t.Fatal("not added again")
	}
	if err := m.SyncKeys(); err != nil || len(list().Keys) != 2 {
		t.Error("a request was carried out twice")
	}
	id2 := strings.Repeat("b2", 16)
	if l := ask(id2, fpA, m.Now()); len(l.Keys) != 1 {
		t.Fatalf("%+v", l)
	}
	id3 := strings.Repeat("c3", 16)
	if l := ask(id3, fpB, m.Now()); len(l.Keys) != 1 || l.Answer != id3 || !strings.Contains(l.Error, "only key") {
		t.Errorf("nobody can log in as osbcadmin: %+v", l)
	}
	m.put(t, "/etc/shadow", "osbcadmin:$6$a$b:1::::::\n")
	if l := ask(strings.Repeat("d4", 16), fpB, m.Now()); len(l.Keys) != 0 || l.Error != "" {
		t.Errorf("%+v", l)
	}
	// a request of somebody else is none
	m.UID = func(n string) (int, int, error) {
		if n == "osbc" {
			return os.Getuid() + 1, os.Getgid(), nil
		}
		return os.Getuid(), os.Getgid(), nil
	}
	if l := ask(strings.Repeat("e5", 16), fpB, m.Now()); l.Answer == strings.Repeat("e5", 16) {
		t.Error("a file that is not the service's was believed")
	}
}

func TestWhatIsSavedCanBeDownloaded(t *testing.T) {
	m := newMachine(t)
	m.Free = func(string) (uint64, error) { return captureRoom, nil }
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-api" {
			return "{}", nil
		}
		return "", nil
	}
	if out, code := m.line(t, "net capture eth0 save"); code != 0 {
		t.Fatal(out)
	}
	if out, code := m.ask(t, console.Request{Words: []string{"backup", "create", "save"}, Secret: "a long passphrase"}); code != 0 || len(m.ran("mount")) != 0 { //nolint:gosec // a passphrase of the test
		t.Fatal(out)
	}
	d := spool.Files{Captures: m.path(spool.CaptureDir), Backups: m.path(spool.BackupDir), Owner: os.Getuid()}
	l, err := d.List(time.Now())
	if err != nil || len(l) != 2 {
		t.Fatalf("%+v %v", l, err)
	}
	for _, f := range l {
		fh, _, err := d.Open(f.Name, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		fi, err := fh.Stat()
		if err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", f.Name, fi.Mode(), err)
		}
		if f.Kind == "backup" {
			b, err := io.ReadAll(fh)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := openBackup("a long passphrase", b); err != nil {
				t.Error("it is not an encrypted backup:", err)
			}
		}
		_ = fh.Close()
	}
	old := m.Now
	m.Now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	m.put(t, spool.BackupDir+"/osbc-backup-x-20261223-100000.osbc"+halfFile, "x")
	if err := m.Clean(); err != nil {
		t.Fatal(err)
	}
	m.Now = old
	if es, _ := os.ReadDir(m.path(spool.BackupDir)); len(es) != 0 {
		t.Error("a backup stays longer than a day")
	}
}

func TestShowAlarms(t *testing.T) {
	m := newMachine(t)
	if out, code := m.line(t, "show alarms"); code != 0 || !strings.Contains(out, "No alarm is active") || !strings.Contains(out, "does not run") {
		t.Fatal(out)
	}
	m.put(t, alarmState, "")
	_ = os.Remove(m.path(alarmState))
	e, err := alarm.New(m.path(alarmState), m.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(e.Raise("disk.high", "log", "86%\x1b[2J"), e.Raise("signalling.down", "", "")); err != nil {
		t.Fatal(err)
	}
	out, code := m.line(t, "show alarms")
	if code != 0 || !strings.Contains(out, "SEVERITY") || !strings.Contains(out, "disk.high log") || !strings.Contains(out, "signalling.down") || strings.Contains(out, "\x1b") {
		t.Error(out)
	}
	m.put(t, alarmState, "{")
	if _, code := m.line(t, "show alarms"); code == 0 {
		t.Error("a damaged file is no alarm")
	}
}

func TestNothingIsUsedBeforeItWasChecked(t *testing.T) {
	const old, fresh = "the old one\n", "the new one\n"
	for _, x := range []struct{ line, file, target, prog, arg string }{
		{"license install usb a.lic", "a.lic", licenseFile, "osbc-license", "show"},
		{"certificate install usb a.crt key a.key confirm", "a.crt", apiCert, "osbc-api", "check"},
	} {
		for _, refused := range []bool{true, false} {
			m := newMachine(t)
			m.put(t, apiConf, "OSBC_API_ARGS=-listen 10.0.0.5:8443\n")
			m.put(t, x.target, old)
			m.put(t, mediumDir+"/"+x.file, fresh)
			m.put(t, mediumDir+"/a.key", fresh)
			checked := false
			m.say = func(p Proc) (string, error) {
				switch {
				case p.Prog == "lsblk":
					return lsblkOf(inner, stick), nil
				case p.Prog == x.prog && slices.Contains(p.Args, x.arg):
					checked = true
					if m.get(t, x.target) != old {
						t.Errorf("%s: it is in use before the check", x.line)
					}
					if !slices.ContainsFunc(p.Args, func(a string) bool { b, err := os.ReadFile(a); return err == nil && string(b) == fresh }) { //nolint:gosec // a file of the test
						t.Errorf("%s: something else was checked: %v", x.line, p.Args)
					}
					if refused {
						return "", errExit
					}
				}
				return "", nil
			}
			out, code := m.line(t, x.line)
			want := map[bool]string{true: old, false: fresh}[refused]
			if !checked || (code == 0) == refused || m.get(t, x.target) != want {
				t.Errorf("%s, refused %v: %d %s", x.line, refused, code, out)
			}
		}
	}
}

// The bundle is made by its own helper; the console only asks for it, in the name of the person. The one way out beside the web interface is a USB medium.
func TestTheSupportBundle(t *testing.T) {
	m := newMachine(t)
	line, fp := sshKeyOf(t)
	m.users = []auth.ConsoleUser{person("alice", auth.RoleAdmin, line, fp)}
	m.say = func(p Proc) (string, error) {
		if p.Prog == "lsblk" {
			return lsblkOf(stick), nil
		}
		return "", nil
	}
	asked := func(words, key string) (string, int, []string) {
		t.Helper()
		m.procs = nil
		out, code := m.ask(t, console.Request{Words: strings.Fields(words), Key: key, Source: "192.0.2.7"})
		for _, p := range m.procs {
			if p.Prog == "osbc-support" {
				return out, code, p.Args
			}
		}
		return out, code, nil
	}
	for words, want := range map[string]string{
		"support contents": "list", "support status": "status", "support delete": "delete -by alice", "support make": "make -by alice", "support make hours 6 call-id 3c26701a@203.0.113.7": "make -by alice -hours 6 -call-id 3c26701a@203.0.113.7",
	} {
		out, code, args := asked(words, fp)
		if code != 0 || strings.Join(args, " ") != want {
			t.Errorf("%s: %d %q, want %q\n%s", words, code, args, want, out)
		}
	}
	if out, _, args := asked("support make", ""); !slices.Contains(args, AdminUser) || !strings.Contains(out, "support export") || !strings.Contains(out, "Support bundle") {
		t.Errorf("%q\n%s", args, out)
	}
	for _, bad := range []string{"support make hours 169", "support make hours 0", "support make call-id -what", "support make /tmp/x", "support export /tmp", "support bundle"} {
		if _, code, args := asked(bad, fp); code != exitUsage || args != nil {
			t.Errorf("%s: %d %q", bad, code, args)
		}
	}
	for _, p := range support.Contents() { // the words password and key in the list are no secrets
		if s := p.Title + ": " + p.Holds; redact(s) != s {
			t.Errorf("the console changes the list: %s", redact(s))
		}
	}
	m.users[0].Role = auth.RoleOperator
	for _, c := range []string{"support make", "support status", "support export"} {
		if _, code, args := asked(c, fp); code != exitDenied || args != nil {
			t.Errorf("an operator may use %s: %d %q", c, code, args)
		}
	}
	m.users[0].Role = auth.RoleAdmin
	m.say = func(p Proc) (string, error) { return lsblkOf(), nil }
	m.bundle(t, support.Status{ID: "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d"}, "sealed")
	if out, code, args := asked("support export", fp); code != exitFailed || args != nil || !strings.Contains(out, "USB") {
		t.Errorf("%d %q %s", code, args, out)
	}
}

// The tools know the last known addresses of the names, and a trunk whose name moved shortly before DNS fell silent is asked at both.
func TestTheNetworkToolsKnowTheLastKnownAddresses(t *testing.T) {
	m := newMachine(t)
	c := testConfig(t)
	c.Trunks[0].Host, c.Trunks[0].Alternates = "Sip.Example.com", nil
	doc, err := configdoc.Export(c, nil, m.Now())
	if err != nil {
		t.Fatal(err)
	}
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-api" {
			return string(doc), nil
		}
		return "", nil
	}
	st, err := json.Marshal(sigstatus.Status{Version: 1, Time: m.Now(), DNSKnown: true, DNS: map[string]sigstatus.DNSName{
		"sip.example.com": {State: sigstatus.DNSLastKnown, Addrs: []string{"192.0.2.1", "192.0.2.2"}, Use: "192.0.2.2", Old: "192.0.2.1"},
		"ok.example.com":  {State: sigstatus.DNSResolved, Addrs: []string{"192.0.2.9"}, Use: "192.0.2.9"}, "none.example.com": {State: sigstatus.DNSNone, Addrs: []string{"192.0.2.9"}}}})
	if err != nil {
		t.Fatal(err)
	}
	m.put(t, sigstatus.DefaultFile, string(st))
	const known = `"known":{"sip.example.com":["192.0.2.2","192.0.2.1"]}`
	if out, code := m.line(t, "net ping sip.example.com"); code != 0 || !strings.Contains(m.ran("helper")[0].Stdin, known) {
		t.Errorf("%d %s %s", code, out, m.ran("helper")[0].Stdin)
	}
	m.procs = nil
	out, code := m.line(t, "net sip-check trunk esinet")
	if ran := m.ran("helper"); code != 0 || len(ran) != 2 || !strings.Contains(ran[0].Stdin, `"host":"Sip.Example.com"`) || !strings.Contains(ran[0].Stdin, known) || !strings.Contains(ran[1].Stdin, `"host":"192.0.2.1"`) ||
		!strings.Contains(out, "moved") {
		t.Errorf("%d %s %+v", code, out, ran)
	}
}

// What the signalling service knows of the certificate at the address before a move is shown for that address, and not taken from the new one.
func TestASIPCheckKnowsTheCertificateAtTheOldAddress(t *testing.T) {
	const bad, good = "The signalling service: esinet has no good answer", "The signalling service: esinet is good"
	for old, key := range map[string]string{"192.0.2.1": "esinet|192.0.2.1", "2001:db8::1": "esinet|[2001:db8::1]"} {
		for entry, want := range map[string][2]string{key: {bad, good}, "esinet": {good, bad}} {
			m := newMachine(t)
			c := testConfig(t)
			c.TLSContexts = []config.TLSContext{{Name: "carrier", CAFile: "/etc/osbc/tls/ca.pem", CertificateFile: "/etc/osbc/tls/c.crt", PrivateKeyFile: "/etc/osbc/tls/c.key"}}
			c.Listen.TLSPort, c.Listen.TLSContext = 5061, "carrier"
			c.Trunks[0].Host, c.Trunks[0].Alternates, c.Trunks[0].Transport, c.Trunks[0].TLSContext = "sip.example.com", nil, "tls", "carrier"
			doc, err := configdoc.Export(c, nil, m.Now())
			if err != nil {
				t.Fatal(err)
			}
			m.say = func(p Proc) (string, error) {
				if p.Prog == "osbc-api" {
					return string(doc), nil
				}
				return "", nil
			}
			m.put(t, "/etc/osbc/tls/ca.pem", "a bundle")
			st, err := json.Marshal(sigstatus.Status{Version: 1, Time: m.Now(), TLSKnown: true, TLSOK: []string{entry}, DNSKnown: true,
				DNS: map[string]sigstatus.DNSName{"sip.example.com": {State: sigstatus.DNSLastKnown, Use: "192.0.2.2", Old: old}}})
			if err != nil {
				t.Fatal(err)
			}
			m.put(t, sigstatus.DefaultFile, string(st))
			out, code := m.line(t, "net sip-check trunk esinet")
			i, k := strings.Index(out, want[0]), strings.Index(out, want[1])
			if code != 0 || i < 0 || k < i {
				t.Errorf("%s, %s: %d %s", old, entry, code, out)
			}
		}
	}
}

// The last run is in the journal, whoever started it: the console, the web interface or the recovery at a start. The lines name people, addresses and errors,
// so they are for whoever may see the logs.
func TestUpgradeStatusShowsTheLastEventsOfTheJournal(t *testing.T) {
	line, fp := sshKeyOf(t)
	for role, sees := range map[auth.Role]bool{auth.RoleViewer: false, auth.RoleOperator: false, auth.RoleAdmin: true} {
		m := newMachine(t)
		m.users = []auth.ConsoleUser{person("vera", role, line, fp)}
		m.say = func(p Proc) (string, error) {
			if p.Prog == "journalctl" {
				return "osbc-upgrade: rollback-done version=\"1.0.0\"\n", nil
			}
			return "", nil
		}
		out, code := m.ask(t, console.Request{Words: []string{"upgrade", "status"}, Key: fp, Source: "192.0.2.7"})
		if code != exitOK || strings.Contains(out, "rollback-done") != sees || strings.Contains(out, "journal") != sees {
			t.Errorf("%s: %d %s", role, code, out)
		}
		// only what root wrote: another user can log under any name
		want := []string{"--no-pager", "--quiet", "--output=short-iso", "--utc", "--identifier=osbc-upgrade", "--identifier=osbc-upgrade-rescue", "--lines=20", "_UID=0"}
		got := m.ran("journalctl")
		if !sees && len(got) != 0 || sees && (len(got) != 1 || !slices.Equal(got[0].Args, want)) {
			t.Errorf("%s: %+v", role, got)
		}
	}
}

// An element calls are sent to is asked as an alternate is, and its port is one SIP is spoken on.
func TestASIPCheckAsksTheDestinationsInProxySets(t *testing.T) {
	m := newMachine(t)
	c := testConfig(t)
	c.ProxySets = []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{{Address: "198.51.100.9", Ports: []string{"5090"}, Protocols: []string{"sip-udp"}}}}}
	c.Trunks[0].ProxySets, c.Trunks[0].SendToProxySets = []string{"nodes"}, true
	doc, err := configdoc.Export(c, nil, m.Now())
	if err != nil {
		t.Fatal(err)
	}
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-api" {
			return string(doc), nil
		}
		return "", nil
	}
	out, code := m.line(t, "net sip-check trunk esinet")
	ran := m.ran("helper")
	if code != 0 || len(ran) != 3 || !strings.Contains(ran[2].Stdin, `"host":"198.51.100.9"`) || !strings.Contains(ran[2].Stdin, `5090`) || !strings.Contains(ran[0].Stdin, `5090`) {
		t.Errorf("%d %s %+v", code, out, ran)
	}
}
