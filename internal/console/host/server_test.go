// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

func (m *machine) is(users ...auth.ConsoleUser) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users = users
}

// lockedUsers makes the list of users safe to change while a command runs.
func (m *machine) lockedUsers() {
	m.Users = func() ([]auth.ConsoleUser, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.users, nil }
}

// begin sends a request and leaves the answer to the caller.
func (m *machine) begin(t *testing.T, q console.Request) (net.Conn, <-chan struct{}) {
	t.Helper()
	a, b := net.Pipe()
	served := make(chan struct{})
	go func() { _ = m.Serve(t.Context(), b, adminUID); _ = b.Close(); close(served) }()
	t.Cleanup(func() { _ = a.Close(); <-served })
	if err := json.NewEncoder(a).Encode(q); err != nil { //nolint:gosec // a test
		t.Fatal(err)
	}
	return a, served
}

// patience is how long a test waits for what has to come. A loaded machine with the race detector takes long for little, and the wait ends as soon as it is there.
const patience = time.Minute

func within(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(patience):
		t.Fatal(what)
	}
}

func TestACommandEndsWithTheRightToIt(t *testing.T) {
	line, fp := sshKeyOf(t)
	must := person("vera", auth.RoleAdmin, line, fp)
	must.MustChange = true
	for name, after := range map[string][]auth.ConsoleUser{
		"a lower role": {person("vera", auth.RoleViewer, line, fp)}, "deleted": nil, "no key": {{Name: "vera", Role: auth.RoleAdmin}}, "a new password to choose": {must},
	} {
		m := newMachine(t)
		m.lockedUsers()
		m.is(person("vera", auth.RoleAdmin, line, fp))
		m.watchEvery = 5 * time.Millisecond
		started, over := make(chan struct{}), make(chan struct{})
		m.Run = func(ctx context.Context, _ Proc) error {
			close(started)
			<-ctx.Done()
			close(over)
			return ctx.Err()
		}
		c, _ := m.begin(t, console.Request{Words: strings.Fields("show logs api follow"), Key: fp})
		go func() { _, _ = io.Copy(io.Discard, c) }()
		within(t, started, "it did not start")
		m.is(after...)
		within(t, over, name+": the command goes on")
	}
}

func TestAReaderWhoStandsStillHoldsNothingUp(t *testing.T) {
	m := newMachine(t)
	line, fp := sshKeyOf(t)
	m.is(person("vera", auth.RoleViewer, line, fp))
	m.replyIn = 50 * time.Millisecond
	m.put(t, noticesDir+"/x/BIG", strings.Repeat(strings.Repeat("x", 4000)+"\n", maxQueue/4000+50))
	_, served := m.begin(t, console.Request{Words: strings.Fields("show notices of x file BIG"), Key: fp})
	within(t, served, "a viewer who does not read keeps a helper")

	// a command that changes the SBC ends at once, also one that says more than fits
	m = newMachine(t)
	m.replyIn = time.Hour
	done := make(chan struct{})
	m.Run = func(_ context.Context, p Proc) error {
		for range 2 * maxQueue / 1000 {
			if _, err := p.Out.Write(append(bytes.Repeat([]byte("x"), 999), '\n')); err != nil {
				return err
			}
		}
		close(done)
		return nil
	}
	_, _ = m.begin(t, console.Request{Words: strings.Fields("maintenance resume")})
	within(t, done, "a terminal that was stopped holds up the SBC")
	free, err := m.lockWait(lockChange)
	if err != nil {
		t.Fatal("the next change has to wait for the terminal")
	}
	free()
}

func TestWhoReadsSlowlyGetsEverything(t *testing.T) {
	m := newMachine(t)
	want := strings.Repeat(strings.Repeat("0123456789 ", 90)+"\n", 2*maxQueue/900)
	m.say = func(Proc) (string, error) { return want, nil }
	if got, code := m.line(t, "config export screen"); code != 0 || got != want {
		t.Errorf("%d: %d of %d bytes", code, len(got), len(want))
	}
}

func TestADocumentIsShownAsItIs(t *testing.T) {
	m := newMachine(t)
	doc := "{\n  \"description\": \"trunk of the community: Lyon\",\n  \"note\": \"token: see the vault\"\n}\n"
	m.say = func(Proc) (string, error) { return doc, nil }
	if got, _ := m.line(t, "config export screen"); got != doc {
		t.Error("it would be another configuration:", got)
	}
	if got, _ := m.line(t, "show logs api"); got == doc {
		t.Error("a log shows what looks like a secret")
	}
}

func TestNobodyTakesAllThePlaces(t *testing.T) {
	m := newMachine(t)
	m.lockedUsers()
	var users []auth.ConsoleUser
	var keys []string
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		line, fp := sshKeyOf(t)
		users, keys = append(users, person(n, auth.RoleAdmin, line, fp)), append(keys, fp)
	}
	m.is(users...)
	started, stop := make(chan struct{}, 100), make(chan struct{})
	defer close(stop)
	run := m.Run
	m.Run = func(ctx context.Context, p Proc) error {
		if p.Prog != "journalctl" {
			return run(ctx, p)
		}
		started <- struct{}{}
		<-stop
		return nil
	}
	logs := strings.Fields("show logs api")
	for k := range 4 {
		for range keySlots {
			c, _ := m.begin(t, console.Request{Words: logs, Key: keys[k]})
			go func() { _, _ = io.Copy(io.Discard, c) }()
			within(t, wait(started), "a place that should be free is not")
		}
	}
	for _, k := range []string{keys[0], keys[5]} { // more than one user may have, more than all may have
		if out, code := m.ask(t, console.Request{Words: logs, Key: k}); code != exitFailed || !strings.Contains(out, "too many") {
			t.Errorf("%d %s", code, out)
		}
	}
	for range adminSlots {
		c, _ := m.begin(t, console.Request{Words: logs, Source: "192.0.2.7"})
		go func() { _, _ = io.Copy(io.Discard, c) }()
		within(t, wait(started), "osbcadmin has no place")
	}
	if _, code := m.ask(t, console.Request{Words: logs, Source: "192.0.2.7"}); code != exitFailed {
		t.Error("osbcadmin over SSH takes the places of the screen")
	}
	if out, code := m.ask(t, console.Request{Words: strings.Fields("maintenance resume"), Source: "console tty1"}); code != 0 {
		t.Error("nothing is left for the screen of the SBC:", out)
	}
	if n := userSlots + adminSlots; n > 32-8 {
		t.Error("the socket takes 32 connections:", n)
	}
}

func wait(c <-chan struct{}) <-chan struct{} {
	out := make(chan struct{})
	go func() {
		<-c
		close(out)
	}()
	return out
}

// Without a record nothing is changed and nothing of a caller is handed out. What repairs an SBC, and what only looks, goes on.
func TestWhatNeedsItsRecord(t *testing.T) {
	free := []string{"service restart", "maintenance resume", "upgrade recover", "ha switchover", "ha switchover anyway", "ha takeover", "ha join", "config rollback", "config confirm", "network revert", "network set-address", "network web-address",
		"network web-allow", "time sync", "time set", "restart", "poweroff", "restart cancel", "poweroff cancel"}
	need := []string{"net capture", "net capture-export", "net capture-delete", "config export usb", "backup create", "ha key show", "logdisk key show", "maintenance quiesce", "console key add",
		"console key remove", "user list", "support make", "support export", "support delete", "upgrade apply usb"}
	for n, a := range actions {
		if a.first != slices.Contains(free, n) {
			t.Errorf("%s: free of its record is %v", n, a.first)
		}
	}
	for _, n := range need {
		if a := actions[n]; a.first || !a.changes() && !a.takes {
			t.Errorf("%s runs without a record", n)
		}
	}
	for _, c := range console.Table { // whatever asks before it runs has a record before it runs
		if a := actions[c.Name]; !c.Local && (c.Warning != "" || c.Asks != "" || c.Paste) && !a.changes() && !a.takes && c.Name != "net scan" {
			t.Errorf("%s has no record before it runs", c.Name)
		}
	}
	m := newMachine(t)
	m.recordErr = errors.New("the disk is full")
	if _, code := m.line(t, "net capture eth0 save"); code != exitFailed || len(m.procs) != 0 {
		t.Error("a capture without a record")
	}
	if _, code := m.line(t, "maintenance resume"); code != exitOK {
		t.Error("an SBC with a full disk cannot take calls again")
	}
	if _, code := m.line(t, "show logs api"); code != exitOK {
		t.Error("the logs would say why the disk is full")
	}
}

func TestTheEnvironmentOfAnSBCIsWhole(t *testing.T) {
	names, e := []string{"powerAt", "rounds", "pauseFor", "apiWait", "watchEvery", "replyIn"}, reflect.ValueOf(NewEnv()).Elem()
	for _, n := range names { // no other package can set one of them: their names are small
		if f := e.FieldByName(n); !f.IsValid() || !f.IsZero() {
			t.Errorf("%s, which makes the tests fast, is in the console", n)
		}
	}
	// and nothing in this package does
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	looked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		looked++
		set := token.NewFileSet()
		f, err := parser.ParseFile(set, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		wrong := func(x ast.Node, how string) { t.Errorf("%s: %s", set.Position(x.Pos()), how) }
		ast.Inspect(f, func(x ast.Node) bool {
			switch x := x.(type) {
			case *ast.AssignStmt:
				for _, l := range x.Lhs {
					if s, ok := l.(*ast.SelectorExpr); ok && slices.Contains(names, s.Sel.Name) {
						wrong(l, s.Sel.Name+" is set, which only the tests may do")
					}
				}
			case *ast.UnaryExpr:
				if s, ok := x.X.(*ast.SelectorExpr); ok && x.Op == token.AND && slices.Contains(names, s.Sel.Name) {
					wrong(x, "the address of "+s.Sel.Name+" is taken")
				}
			case *ast.KeyValueExpr:
				if k, ok := x.Key.(*ast.Ident); ok && slices.Contains(names, k.Name) {
					wrong(x, k.Name+" is set, which only the tests may do")
				}
			}
			return true
		})
	}
	if looked < 10 {
		t.Error("only", looked, "files")
	}
}

func TestTheUnitsAgree(t *testing.T) {
	unit := func(p string) string {
		b, err := os.ReadFile("../../../packaging/" + p) //nolint:gosec // files of this repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	list, enabled := unit("osbc/files.list"), unit("osbc/units-enabled")
	for name, lines := range map[string][]string{
		"osbc-console-wait.timer": {"ConditionPathExists=" + waitFile},
		// the files are back before a service reads them, and nothing waits for more than its end
		"osbc-console-boot.service": {"TimeoutStartSec=30", "ExecStart=/usr/libexec/osbc-console-helper waits boot", "WantedBy=multi-user.target",
			"Before=osbc-license-publish.service kamailio.service osbc-ha.service osbc-firstboot.service osbc-api.service osbc-logfwd.service osbc-upgrade-recover.service"},
		// while the alarm is up, at each start, and nothing waits for it
		"osbc-console-lockdown-again.service": {"ConditionPathExists=" + spool.TroubleFile, "ExecStart=/usr/libexec/osbc-console-helper lockdown now", "WantedBy=multi-user.target"},
	} {
		s := unit("sbc/" + name)
		for _, l := range lines {
			if !strings.Contains(s, "\n"+l+"\n") {
				t.Errorf("%s has no %s", name, l)
			}
		}
		if name == "osbc-console-boot.service" && strings.Contains(s, "\nCondition") {
			t.Error("it does not sweep what a change left whose journal has ended")
		}
		if strings.Contains(s, "RequiredBy=") || name == "osbc-console-lockdown-again.service" && strings.Contains(s, "\nBefore=") {
			t.Errorf("a failure of %s can stop the start", name)
		}
		if !strings.Contains(enabled, "\n"+name+"\n") || !strings.Contains(list, " /usr/lib/systemd/system/"+name+"\n") {
			t.Errorf("%s is not installed, or not enabled", name)
		}
	}
	b, err := os.ReadFile("../../../packaging/sbc/osbc-console.socket")
	if err != nil || !strings.Contains(string(b), "\nMaxConnections=32\n") {
		t.Error("the places in server.go are counted for 32 connections:", err)
	}
}
