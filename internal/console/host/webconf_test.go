// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
)

// store plays osbc-api config: a refused change is one of refuse.
func (m *machine) store(t *testing.T, refuse func(p Proc) bool) {
	t.Helper()
	old := map[int]confState{}
	more := m.say
	m.say = func(p Proc) (string, error) {
		if p.Prog != "osbc-api" || p.Args[0] != "config" || p.Args[1] == "export" || slices.Contains(p.Args, "-check") {
			if refuse != nil && refuse(p) {
				return "refused", errExit
			}
			if more != nil {
				return more(p)
			}
			return "", nil
		}
		if refuse != nil && refuse(p) {
			return "refused", errExit
		}
		arg := func(n string) string {
			if i := slices.Index(p.Args, n); i >= 0 {
				return p.Args[i+1]
			}
			return ""
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		old[m.state.Version] = m.state
		next := m.state
		if p.Args[1] == "load-tls" {
			return "", nil
		}
		next.Version++
		next.By = "host:osbcadmin"
		switch p.Args[1] {
		case "set-address":
			a, _, _ := strings.Cut(arg("-address"), "/")
			next.Addresses = []string{a}
		case "set-web":
			if !slices.Contains(m.state.Addresses, arg("-address")) {
				return "not an address of the management link", errExit
			}
			next.Port, _ = strconv.Atoi(arg("-port"))
		case "web-allow":
			next.Allow = strings.Split(arg("-sources"), ",")
		case "import":
			next.Files = []string{"/etc/osbc/tls/sip.key", "/etc/osbc/tls/new.key"}
		case "rollback":
			n, _ := strconv.Atoi(arg("-version"))
			next.Addresses, next.Port, next.Allow, next.Files = old[n].Addresses, old[n].Port, old[n].Allow, old[n].Files
		case "confirm":
			next = m.state
			next.Pending = false
		case "back":
			if m.state.Unfinished { // the services go back to what is recorded: no version of its own
				next = m.state
				next.Unfinished = false
				break
			}
			b := old[m.state.Version-1]
			next.Addresses, next.Port, next.Allow, next.Files, next.Pending = b.Addresses, b.Port, b.Allow, b.Files, false
			next.By, next.Reverted = "system", append(slices.Clone(m.state.Reverted), m.state.Version)
		}
		if slices.Contains(p.Args, "-wait") {
			next.Pending, next.Deadline = true, m.Now().Add(10*time.Minute)
		}
		m.state = next
		return "", nil
	}
}

func (m *machine) screen(t *testing.T, line string) (string, int) {
	t.Helper()
	return m.ask(t, console.Request{Words: strings.Fields(line), Source: "console tty1", Confirmed: true})
}

func TestTheWebInterfaceFollowsTheConfiguration(t *testing.T) {
	m := newMachine(t)
	m.store(t, nil)
	step := func(line, listen, allow string) {
		t.Helper()
		if out, code := m.screen(t, line); code != 0 {
			t.Fatal(line, out)
		}
		if s := m.get(t, apiConf); s != "OSBC_API_ARGS=-listen "+listen+" -cert /etc/osbc-api/api.crt -key /etc/osbc-api/api.key -allow "+allow+"\n" {
			t.Fatalf("%s: %s", line, s)
		}
	}
	step("network web-address 10.0.0.5 port 9443", "10.0.0.5:9443", "10.0.0.0/24")
	step("network web-address 10.0.0.5", "10.0.0.5:9443", "10.0.0.0/24") // in force already: no failure, and the port stays
	step("network set-address eth0 2001:db8::5/64", "[2001:db8::5]:9443", "10.0.0.0/24")
	step("network set-address eth0 10.9.0.5/16 gateway 10.9.0.1", "10.9.0.5:9443", "10.0.0.0/24")
	step("network web-allow 10.9.0.0/16,198.51.100.7/32", "10.9.0.5:9443", "10.9.0.0/16,198.51.100.7/32")
	if s := m.get(t, "/etc/issue"); !strings.Contains(s, "https://10.9.0.5:9443 (as of ") || !strings.Contains(s, "Host name       \\n\n") || strings.Contains(s, "TEST") {
		t.Fatalf("the screen above the login: %q", s)
	}
	step("config rollback 7", "10.0.0.5:8443", "10.0.0.0/24")
	before := m.get(t, apiConf)
	for _, bad := range []string{"192.0.2.99", "0.0.0.0"} {
		if _, code := m.screen(t, "network web-address "+bad); code == 0 || m.get(t, apiConf) != before {
			t.Error("the web interface left the management link:", bad)
		}
	}
	if m.exists(waitFile) {
		t.Error("a change made at the screen waits")
	}
}

// systemd calls the service started before it has read its settings: only an answer counts.
func TestAWebInterfaceThatDoesNotAnswerTakesTheChangeBack(t *testing.T) {
	for _, source := range []string{"console tty1", "10.0.0.7"} {
		m := newMachine(t)
		m.store(t, nil)
		before := m.get(t, apiConf)
		m.api = func(a string) error {
			if a != "10.0.0.5:8443" {
				return errors.New("no answer")
			}
			return nil
		}
		out, code := m.ask(t, console.Request{Words: strings.Fields("network set-address eth0 10.0.0.6/24"), Confirmed: true, Source: source})
		if code != exitFailed || !strings.Contains(out, "taken back") || m.get(t, apiConf) != before || !slices.Equal(m.state.Addresses, []string{"10.0.0.5"}) || m.state.Pending || m.exists(waitFile) {
			t.Errorf("%s: %d %s %+v", source, code, out, m.state)
		}
	}
	// a repair of a web interface that did not run before is kept
	m := newMachine(t)
	m.store(t, nil)
	m.api = func(string) error { return errors.New("no answer") }
	if out, code := m.screen(t, "network set-address eth0 10.0.0.6/24"); code != exitFailed || !strings.Contains(out, "still does not run") || !slices.Equal(m.state.Addresses, []string{"10.0.0.6"}) {
		t.Error(code, out)
	}
	// it ended at once: nobody waits two minutes for it
	m = newMachine(t)
	m.apiWait = time.Hour
	m.store(t, nil)
	more := m.say
	m.say = func(p Proc) (string, error) {
		if p.Prog == "systemctl" && p.Args[0] == "show" {
			return "failed\n", nil
		}
		return more(p)
	}
	m.api = func(a string) error {
		if a == "10.0.0.6:8443" {
			return errors.New("no answer")
		}
		return nil
	}
	if _, code := m.screen(t, "network set-address eth0 10.0.0.6/24"); code != exitFailed {
		t.Error(code)
	}
}

func TestNobodyLocksThemselfOut(t *testing.T) {
	m := newMachine(t)
	m.store(t, nil)
	before := m.get(t, apiConf)
	if out, code := m.line(t, "network web-allow 10.9.0.0/16"); code != exitFailed || !strings.Contains(out, "192.0.2.7") || m.get(t, apiConf) != before {
		t.Fatal(out)
	}
	if out, code := m.line(t, "network web-allow 10.9.0.0/16 without-me"); code != 0 {
		t.Fatal(out)
	}
	m = newMachine(t)
	m.store(t, nil)
	if out, code := m.line(t, "network web-allow 192.0.2.7,10.9.0.0/16"); code != 0 {
		t.Fatal(out)
	}
}

func TestAChangeOverSSHWaitsForANewLogin(t *testing.T) {
	const line = "network web-allow 192.0.2.0/24"
	begin := func() *machine {
		m := newMachine(t)
		m.store(t, nil)
		if out, code := m.line(t, line); code != 0 || !strings.Contains(out, "config confirm") || !m.state.Pending || !m.exists(waitFile) {
			t.Fatal(out)
		}
		if !slices.ContainsFunc(m.ran("systemctl"), func(p Proc) bool { return slices.Equal(p.Args, []string{"start", waitTimer}) }) {
			t.Fatal("nothing looks after it")
		}
		return m
	}
	m := begin()
	for _, s := range []string{"12", "", noSession} { // the login that made it, and one that nobody can tell from it
		m.Session = s
		if out, code := m.line(t, "config confirm"); code != exitFailed || !m.state.Pending {
			t.Fatalf("%q: %s", s, out)
		}
	}
	if err := m.Waits(t.Context(), io.Discard); err != nil || !m.exists(waitFile) {
		t.Fatal("the timer ended it early:", err)
	}
	m.Session = "13"
	if out, code := m.line(t, "config confirm"); code != 0 || m.state.Pending || m.exists(waitFile) || !strings.Contains(m.get(t, apiConf), "-allow 192.0.2.0/24\n") {
		t.Fatal(out)
	}
	if _, code := m.line(t, "config confirm"); code != exitFailed {
		t.Error("nothing waited")
	}

	// the screen of the SBC needs no new login
	m = begin()
	if out, code := m.screen(t, "config confirm"); code != 0 || m.state.Pending {
		t.Error(out)
	}
	// taken back by hand
	m = begin()
	if out, code := m.screen(t, "network revert"); code != 0 || m.state.Pending || m.exists(waitFile) || !strings.Contains(m.get(t, apiConf), "-allow 10.0.0.0/24\n") {
		t.Error(out)
	}
	// taken back by the management service at its deadline: the web interface follows
	m = begin()
	if _, err := m.say(Proc{Prog: "osbc-api", Args: []string{"config", "back"}}); err != nil {
		t.Fatal(err)
	}
	if err := m.Waits(t.Context(), io.Discard); err != nil || m.exists(waitFile) || !strings.Contains(m.get(t, apiConf), "-allow 10.0.0.0/24\n") {
		t.Error(err)
	}
	// and by the timer when that service does not run
	m = begin()
	now := m.Now()
	m.Now = func() time.Time { return now.Add(12 * time.Minute) }
	if err := m.Waits(t.Context(), io.Discard); err != nil || m.state.Pending || m.exists(waitFile) || !strings.Contains(m.get(t, apiConf), "-allow 10.0.0.0/24\n") {
		t.Error(err)
	}
	if err := m.Waits(t.Context(), io.Discard); err != nil || !slices.Equal(m.procs[len(m.procs)-1].Args, []string{"stop", waitTimer}) {
		t.Error("the timer goes on for ever")
	}
	if out, code := func() (string, int) { m = newMachine(t); m.store(t, nil); return m.line(t, "network revert") }(); code != 0 || len(m.ran("osbc-apply")) != 1 {
		t.Error("a change that only the host has is not taken back:", out)
	}
}

// ---- the backup ---------------------------------------------------------------------------------

const phrase = "a long passphrase"

// backedUp is a machine whose backup is on its medium, and what the files hold after it was installed again.
func backedUp(t *testing.T, refuse func(p Proc) bool) (m *machine, name string) {
	t.Helper()
	m = newMachine(t)
	m.plug(stick)
	lsblk := m.say
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-api" && len(p.Args) > 1 && p.Args[1] == "export" {
			return `{"the":"configuration"}`, nil
		}
		return lsblk(p)
	}
	m.store(t, func(p Proc) bool { return refuse != nil && m.exists("/again") && refuse(p) })
	m.put(t, "/sys/class/dmi/id/product_uuid", "4C4C4544-0042-5710-8052-B4C04F4D3332\n")
	m.put(t, "/etc/hostname", "sbc-1\n")
	m.put(t, "/etc/osbc/tls/sip.key", "PRIVATE")
	m.put(t, "/etc/osbc/tls/new.key", "ONLY IN THE BACKUP")
	m.put(t, "/etc/osbc-ha/key", "PAIR")
	m.put(t, "/etc/osbc-ha/bmc.cred", "BMC")
	m.put(t, licenseFile, "OLD LICENSE")
	m.put(t, apiKeyForTest, "NOT IN IT")
	if err := os.MkdirAll(m.path(mediumDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, code := m.ask(t, console.Request{Words: []string{"backup", "create"}, Secret: phrase}); code != 0 {
		t.Fatal(out)
	}
	l, err := filepath.Glob(filepath.Join(m.path(mediumDir), "osbc-backup-*.osbc"))
	if err != nil || len(l) != 1 {
		t.Fatal(l, err)
	}
	b, err := os.ReadFile(l[0])
	if err != nil || strings.Contains(string(b), "PRIVATE") {
		t.Fatal("the backup is not encrypted", err)
	}
	m.put(t, "/etc/osbc/tls/sip.key", "ANOTHER")
	m.put(t, apiKeyForTest, "NEW")
	for _, p := range []string{"/etc/osbc/tls/new.key", "/etc/osbc-ha/key", "/etc/osbc-ha/bmc.cred", licenseFile} {
		if err := os.Remove(m.path(p)); err != nil {
			t.Fatal(err)
		}
	}
	m.put(t, "/again", "")
	m.procs = nil
	return m, filepath.Base(l[0])
}

func (m *machine) restore(t *testing.T, name string, more ...string) (string, int) {
	t.Helper()
	return m.ask(t, console.Request{Words: append([]string{"backup", "restore", name}, more...), Secret: phrase, Confirmed: true, Source: "console tty1"})
}

func (m *machine) leftovers(t *testing.T) {
	t.Helper()
	for _, s := range saved {
		if l, _ := filepath.Glob(filepath.Join(m.path(s.dir), ".*")); len(l) != 0 {
			t.Error("files are left:", l)
		}
	}
}

func TestABackupGoesAndComesBack(t *testing.T) {
	m, name := backedUp(t, nil)
	if out, code := m.ask(t, console.Request{Words: []string{"backup", "restore", name}, Secret: "a wrong passphrase", Confirmed: true}); code != exitFailed || !strings.Contains(out, "passphrase is wrong") {
		t.Fatal(out)
	}
	if out, code := m.restore(t, name); code != 0 {
		t.Fatal(out)
	}
	for p, want := range map[string]string{"/etc/osbc/tls/sip.key": "PRIVATE", "/etc/osbc/tls/new.key": "ONLY IN THE BACKUP", "/etc/osbc-ha/key": "PAIR", "/etc/osbc-ha/bmc.cred": "BMC", licenseFile: "OLD LICENSE", apiKeyForTest: "NEW"} {
		if got := m.get(t, p); got != want {
			t.Errorf("%s: %q", p, got)
		}
	}
	m.leftovers(t)
	if !slices.ContainsFunc(m.procs, func(p Proc) bool {
		return p.Prog == "osbc-api" && slices.Equal(p.Args, []string{"config", "import", "-restart-left-over"}) && p.Stdin == `{"the":"configuration"}`
	}) {
		t.Error("the configuration did not come back")
	}
	for _, s := range saved { // keys and passwords are for the one service that uses them
		want := map[string]string{"/etc/osbc/tls": "root:kamailio", "/etc/osbc-ha": "osbc-ha:osbc-ha", "/etc/osbc-logfwd": "osbc-logfwd:osbc-logfwd", "/etc/osbc-api": "root:osbc", "/etc/osbc-api/sso": "root:osbc"}[s.dir]
		if s.owner != want || s.dir != licenseDir && s.mode.Perm()&0o007 != 0 || strings.HasPrefix(s.dir, "/etc/osbc-ha") && s.mode != 0o600 {
			t.Errorf("%+v", s)
		}
	}
	for p, mode := range map[string]os.FileMode{"/etc/osbc/tls/sip.key": 0o640, "/etc/osbc-ha/key": 0o600, "/etc/osbc-ha/bmc.cred": 0o600} {
		if fi, err := os.Stat(m.path(p)); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
}

func TestABackupThatIsRefusedLeavesEverything(t *testing.T) {
	is := func(p Proc, check bool) bool {
		return p.Prog == "osbc-api" && p.Args[1] == "import" && slices.Contains(p.Args, "-check") == check
	}
	for name, refuse := range map[string]func(p Proc) bool{
		"before (a standby, a release that differs, a document that does not fit)": func(p Proc) bool { return is(p, true) },
		"in the commit": func(p Proc) bool { return is(p, false) },
	} {
		m, file := backedUp(t, refuse)
		if out, code := m.restore(t, file); code != exitFailed {
			t.Fatal(name, out)
		}
		if m.get(t, "/etc/osbc/tls/sip.key") != "ANOTHER" || m.exists("/etc/osbc/tls/new.key") || m.exists("/etc/osbc-ha/key") || m.exists(licenseFile) {
			t.Error(name, ": files of the backup are in place")
		}
		m.leftovers(t)
	}
	// and when the web interface does not run with it
	m, file := backedUp(t, nil)
	m.api = func(string) error {
		if m.exists("/etc/osbc/tls/new.key") {
			return errors.New("no answer")
		}
		return nil
	}
	if out, code := m.restore(t, file); code != exitFailed || m.get(t, "/etc/osbc/tls/sip.key") != "ANOTHER" || m.exists("/etc/osbc/tls/new.key") {
		t.Error(out)
	}
	m.leftovers(t)
}

func TestTheLicenseOfABackup(t *testing.T) {
	// a license that counts stays
	m, file := backedUp(t, nil)
	m.put(t, licenseFile, "NEW LICENSE")
	if out, code := m.restore(t, file); code != 0 || m.get(t, licenseFile) != "NEW LICENSE" || !strings.Contains(out, "stays") {
		t.Error(out)
	}
	// one that is refused here is left out, and the rest is taken
	m, file = backedUp(t, func(p Proc) bool { return p.Prog == "osbc-license" })
	m.put(t, licenseFile, "EXPIRED")
	if out, code := m.restore(t, file); code != 0 || m.get(t, licenseFile) != "EXPIRED" || !strings.Contains(out, "is refused") || m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" {
		t.Error(out)
	}
	m.leftovers(t)
}

func TestTheBackupOfAnotherMachine(t *testing.T) {
	for _, id := range []string{"99999999-0042-5710-8052-b4c04f4d3332", ""} {
		m, file := backedUp(t, nil)
		m.put(t, "/sys/class/dmi/id/product_uuid", id)
		if out, code := m.restore(t, file); code != exitFailed || !strings.Contains(out, "sbc-1") || m.get(t, "/etc/osbc/tls/sip.key") != "ANOTHER" {
			t.Fatal(out)
		}
		if out, code := m.restore(t, file, "other-node"); code != 0 || m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" || m.get(t, "/etc/osbc-ha/key") != "PAIR" {
			t.Fatal(out)
		}
		if m.exists(licenseFile) || m.exists("/etc/osbc-ha/bmc.cred") {
			t.Error("the license or the password for the power-off of the other machine is here")
		}
	}
}

func TestThePassphraseOfABackup(t *testing.T) {
	m, _ := backedUp(t, nil)
	if _, code := m.ask(t, console.Request{Words: []string{"backup", "create"}, Secret: "elevenchars"}); code != exitFailed {
		t.Error("a short passphrase")
	}
	if backupRounds < 600000 || maxRounds > 5000000 {
		t.Error("the passphrase is guessed too fast, or a file keeps the SBC busy")
	}
	l, _ := filepath.Glob(filepath.Join(m.path(mediumDir), "osbc-backup-*.osbc"))
	if err := os.Remove(l[0]); err != nil {
		t.Fatal(err)
	}
	m.rounds = 0 // as on an SBC
	if out, code := m.ask(t, console.Request{Words: []string{"backup", "create"}, Secret: phrase}); code != 0 {
		t.Fatal(out)
	}
	l, _ = filepath.Glob(filepath.Join(m.path(mediumDir), "osbc-backup-*.osbc"))
	b, err := os.ReadFile(l[0])
	if err != nil || int(b[8])<<24|int(b[9])<<16|int(b[10])<<8|int(b[11]) != backupRounds {
		t.Error("the backup is made with other rounds", err)
	}
	start := time.Now()
	copy(b[8:], []byte{0x7f, 0xff, 0xff, 0xff})
	if _, err := openBackup(phrase, b); err == nil || time.Since(start) > patience {
		t.Error("a hostile file keeps the SBC busy")
	}
}

// The passwords of the SNMP agent are named in the configuration: a restore without them would leave the monitoring system with no answer.
func TestABackupHasThePasswordsOfTheSNMPAgent(t *testing.T) {
	m, name := backedUp(t, nil)
	const file = "/etc/osbc-snmp-keys/nms-auth.secret"
	m.put(t, file, "the first password")
	_ = os.Remove(m.path(mediumDir + "/" + name))
	if out, code := m.ask(t, console.Request{Words: []string{"backup", "create"}, Secret: phrase}); code != 0 {
		t.Fatal(out)
	}
	m.put(t, file, "another password")
	if out, code := m.restore(t, name); code != 0 {
		t.Fatal(out)
	}
	if b, err := os.ReadFile(m.path(file)); err != nil || string(b) != "the first password" { //nolint:gosec // the test's own file
		t.Errorf("%q %v", b, err)
	}
}
