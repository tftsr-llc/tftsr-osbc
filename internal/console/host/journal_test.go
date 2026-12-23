// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

func (m *machine) restoreOverSSH(t *testing.T, name string) (string, int) {
	t.Helper()
	return m.ask(t, console.Request{Words: []string{"backup", "restore", name}, Secret: phrase, Confirmed: true, Source: "192.0.2.7"})
}

// asBefore checks that every file is the one from before the restore, and that nothing is left of it.
func (m *machine) asBefore(t *testing.T) {
	t.Helper()
	if s := m.get(t, "/etc/osbc/tls/sip.key"); s != "ANOTHER" {
		t.Errorf("sip.key is %q", s)
	}
	for _, p := range []string{"/etc/osbc/tls/new.key", "/etc/osbc-ha/key", "/etc/osbc-ha/bmc.cred", licenseFile, waitFile} {
		if m.exists(p) {
			t.Error(p, "is there")
		}
	}
	m.leftovers(t)
}

func (m *machine) later(d time.Duration) {
	now := m.Now()
	m.Now = func() time.Time { return now.Add(d) }
}

func (m *machine) boots(t *testing.T, id string) {
	t.Helper()
	m.put(t, bootID, id+"\n")
}

// The own check of the web interface comes from its own address, which the access list need not have.
func TestTheWebInterfaceAnswersItsOwnMachine(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := api.NewConnLimit([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, 0).Listener(ln)
	s := &http.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, ReadHeaderTimeout: time.Second} //nolint:gosec // a test
	go func() { _ = s.ServeTLS(l, "", "") }()
	defer func() { _ = s.Close() }()
	if err := (&Env{}).answers(t.Context(), "OSBC_API_ARGS=-listen "+ln.Addr().String()+" -allow 198.51.100.0/24"); err != nil {
		t.Error("a healthy web interface does not answer:", err)
	}
	// a port that is open and speaks no TLS is no answer
	plain, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plain.Close() }()
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
			_ = c.Close()
		}
	}()
	if (&Env{}).answers(t.Context(), "OSBC_API_ARGS=-listen "+plain.Addr().String()) == nil {
		t.Error("a TLS error counts as an answer")
	}
}

func TestARestoreOverSSHThatNobodyConfirmsLeavesNothing(t *testing.T) {
	for _, how := range []string{"the timer", "the management service", "network revert"} {
		m, name := backedUp(t, nil)
		if out, code := m.restoreOverSSH(t, name); code != 0 || !strings.Contains(out, "files are back.") || m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" || !m.exists("/etc/osbc/tls/.was-sip.key") {
			t.Fatal(out)
		}
		if err := m.Waits(t.Context(), io.Discard); err != nil || !m.state.Pending {
			t.Fatal("too early:", err)
		}
		loads := 0
		say := m.say
		m.say = func(p Proc) (string, error) {
			if slices.Contains(p.Args, "load-tls") {
				if loads++; m.get(t, "/etc/osbc/tls/sip.key") != "ANOTHER" {
					t.Error("the certificates of the change are loaded")
				}
			}
			if slices.Equal(p.Args, []string{"config", "back"}) && how != "the management service" && m.get(t, "/etc/osbc/tls/sip.key") != "ANOTHER" {
				t.Error("the earlier configuration starts with the files of the change")
			}
			return say(p)
		}
		want := 0
		switch how {
		case "the timer":
			m.later(9*time.Minute + time.Second) // before the management service does it at ten
		case "the management service":
			if _, err := m.say(Proc{Prog: "osbc-api", Args: []string{"config", "back"}}); err != nil {
				t.Fatal(err)
			}
			want = 1 // it applied the earlier configuration with the certificates of the change
		case "network revert":
			if out, code := m.screen(t, "network revert"); code != 0 {
				t.Fatal(out)
			}
		}
		if err := m.Waits(t.Context(), io.Discard); err != nil || m.state.Pending || loads != want {
			t.Errorf("%s: %v, loaded %d times", how, err, loads)
		}
		m.asBefore(t)
	}

	// and one that is confirmed keeps them
	m, name := backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	m.Session = "13"
	if out, code := m.line(t, "config confirm"); code != 0 || m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" || m.exists(waitFile) {
		t.Error(out)
	}
	m.leftovers(t)
}

// The commit was made, and the command failed after it (the audit log, say).
func TestAnErrorAfterTheCommitTakesEverythingBack(t *testing.T) {
	for _, source := range []string{"console tty1", "192.0.2.7"} {
		m, name := backedUp(t, nil)
		say := m.say
		m.say = func(p Proc) (string, error) {
			s, err := say(p)
			if p.Prog == "osbc-api" && p.Args[1] == "import" && !slices.Contains(p.Args, "-check") && err == nil {
				return "the audit log did not take the record", errExit
			}
			return s, err
		}
		out, code := m.ask(t, console.Request{Words: []string{"backup", "restore", name}, Secret: phrase, Confirmed: true, Source: source})
		if code != exitFailed || !strings.Contains(out, "the change was taken back") || strings.Contains(out, "files are back.") || m.state.Pending || m.state.Version != 9 {
			t.Errorf("%s: %d %s %+v", source, code, out, m.state)
		}
		m.asBefore(t)
	}
}

func TestTheFilesGoBackBeforeTheConfiguration(t *testing.T) {
	for _, source := range []string{"console tty1", "192.0.2.7"} {
		m, name := backedUp(t, nil)
		say, seen := m.say, 0
		m.say = func(p Proc) (string, error) {
			if p.Prog == "osbc-api" && (p.Args[1] == "rollback" || p.Args[1] == "back") {
				if seen++; m.get(t, "/etc/osbc/tls/sip.key") != "ANOTHER" {
					t.Error("the earlier configuration starts with the files of the change")
				}
			}
			return say(p)
		}
		m.api = func(string) error {
			if m.exists("/etc/osbc/tls/new.key") {
				return io.EOF
			}
			return nil
		}
		if out, code := m.ask(t, console.Request{Words: []string{"backup", "restore", name}, Secret: phrase, Confirmed: true, Source: source}); code != exitFailed || seen != 1 || strings.Contains(out, "files are back.") {
			t.Error(out, seen)
		}
		m.asBefore(t)
	}
}

// cutOff makes the power go at a moment of a restore: what the disk holds then is what the next start finds.
func cutOff(t *testing.T, at func(p Proc) bool, after bool, source string) (*machine, string) {
	t.Helper()
	m, name := backedUp(t, nil)
	m.boots(t, "one")
	say, off := m.say, errors.New("no power")
	dead := false
	m.say = func(p Proc) (string, error) {
		if dead {
			return "", off
		}
		if at(p) {
			if after {
				_, _ = say(p)
			}
			dead = true
			m.save(t)
			return "", off
		}
		return say(p)
	}
	_, _ = m.ask(t, console.Request{Words: []string{"backup", "restore", name}, Secret: phrase, Confirmed: true, Source: source})
	if !dead {
		t.Fatal("the power did not go")
	}
	m.load(t)
	m.say = say
	m.boots(t, "two")
	return m, name
}

// save and load keep the files of the machine beside it, and what the store holds.
func (m *machine) save(t *testing.T) {
	t.Helper()
	m.kept = m.state
	if err := os.CopyFS(m.dir+"-kept", os.DirFS(m.dir)); err != nil {
		t.Fatal(err)
	}
}

func (m *machine) load(t *testing.T) {
	t.Helper()
	m.state = m.kept
	if err := errors.Join(os.RemoveAll(m.dir), os.Rename(m.dir+"-kept", m.dir)); err != nil {
		t.Fatal(err)
	}
}

func TestALossOfPowerDuringARestore(t *testing.T) {
	commit := func(p Proc) bool {
		return p.Prog == "osbc-api" && p.Args[1] == "import" && !slices.Contains(p.Args, "-check")
	}
	start := func(p Proc) bool { return p.Prog == "systemctl" && slices.Equal(p.Args, []string{"start", apiUnit}) }
	for name, c := range map[string]struct {
		at     func(p Proc) bool
		after  bool
		source string
	}{
		"before the commit":                   {commit, false, "console tty1"},
		"after the commit, before its follow": {commit, true, "console tty1"},
		"after the commit over SSH":           {commit, true, "192.0.2.7"},
		"before the web interface starts":     {start, false, "console tty1"},
		"while the change waits":              {start, false, "192.0.2.7"},
	} {
		// the start: the files are the earlier ones before a service reads them
		m, _ := cutOff(t, c.at, c.after, c.source)
		if err := m.WaitsBoot(t.Context()); err != nil || m.get(t, "/etc/osbc/tls/sip.key") != "ANOTHER" || m.exists("/etc/osbc/tls/new.key") {
			t.Error(name, ": the services start with the files of the change:", err)
		}
		if err := m.Waits(t.Context(), io.Discard); err != nil || m.state.Pending || !m.exists("/etc/osbc/tls/sip.key") {
			t.Error(name, err)
		}
		if m.state.Version > 7 && m.state.Version != 9 {
			t.Errorf("%s: the configuration of the change is in force: %+v", name, m.state)
		}
		m.asBefore(t)

		// and a second try comes before the timer: it is refused, and the earlier files are still the original ones
		m, file := cutOff(t, c.at, c.after, c.source)
		say := m.say
		m.say = func(p Proc) (string, error) {
			if commit(p) {
				return "refused", errExit
			}
			return say(p)
		}
		if out, code := m.restore(t, file); code != exitFailed {
			t.Error(name, out)
		}
		m.asBefore(t)
	}
}

// The change was cut off before its commit, and somebody commits in the web interface before the timer looks: that commit is theirs.
func TestACommitAfterALossOfPowerStays(t *testing.T) {
	m, _ := cutOff(t, func(p Proc) bool {
		return p.Prog == "osbc-api" && p.Args[1] == "import" && !slices.Contains(p.Args, "-check")
	}, false, "console tty1")
	m.state.Version, m.state.By, m.state.Allow = 8, "vera", []string{"10.0.0.0/8"}
	if err := m.Waits(t.Context(), io.Discard); err != nil || m.state.Version != 8 || !strings.Contains(m.get(t, apiConf), "-allow 10.0.0.0/8\n") {
		t.Errorf("%v %+v %s", err, m.state, m.get(t, apiConf))
	}
	m.asBefore(t)
}

// A start is not a login: nobody has shown that they can get in.
func TestARestartWhileAChangeWaitsTakesItBackAtOnce(t *testing.T) {
	for _, how := range []string{"timer", "config confirm"} {
		m := newMachine(t)
		m.boots(t, "one")
		m.store(t, nil)
		if out, code := m.line(t, "network web-allow 192.0.2.0/24"); code != 0 {
			t.Fatal(out)
		}
		m.boots(t, "two")
		if how == "timer" {
			if err := m.Waits(t.Context(), io.Discard); err != nil {
				t.Error(err)
			}
		} else {
			m.Session = "99"
			if out, code := m.line(t, how); code != exitFailed || !strings.Contains(out, "restarted") {
				t.Error(out)
			}
		}
		if m.state.Pending || m.exists(waitFile) || !strings.Contains(m.get(t, apiConf), "-allow 10.0.0.0/24\n") {
			t.Errorf("%s: %+v", how, m.state)
		}
	}
}

// A commit of the web interface is none of the console: neither the timer nor config confirm touches it.
func TestACommitOfTheWebInterfaceIsLeftAlone(t *testing.T) {
	for _, how := range []string{"timer", "config confirm"} {
		m, name := backedUp(t, nil)
		if out, code := m.restoreOverSSH(t, name); code != 0 {
			t.Fatal(out)
		}
		// confirmed in the web interface, and at once somebody commits there with 30 minutes
		m.state.Version++
		m.state.By, m.state.Allow, m.state.Deadline = "vera", []string{"10.0.0.0/8"}, m.Now().Add(30*time.Minute)
		if how == "timer" {
			for range 2 {
				if err := m.Waits(t.Context(), io.Discard); err != nil {
					t.Fatal(err)
				}
				m.later(12 * time.Minute)
			}
		} else {
			m.Session = "13"
			if out, code := m.line(t, "config confirm"); code != exitFailed {
				t.Error(out)
			}
		}
		if !m.state.Pending || m.exists(waitFile) || m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" || !strings.Contains(m.get(t, apiConf), "-allow 10.0.0.0/8\n") {
			t.Errorf("%s: %+v %s", how, m.state, m.get(t, apiConf))
		}
		m.leftovers(t)
	}
	// nor is anything of the console changed while it waits
	m, name := backedUp(t, nil)
	m.state.Pending = true
	if out, code := m.restore(t, name); code != exitFailed || !strings.Contains(out, "web interface waits") || !m.state.Pending {
		t.Error(out)
	}
	m.asBefore(t)
}

func TestWithoutItsJournalNothingIsChanged(t *testing.T) {
	for _, works := range []bool{true, false} {
		m, name := backedUp(t, nil)
		if !works {
			m.api = func(string) error { return io.EOF }
		}
		if err := os.MkdirAll(m.path(waitFile)+"/x", 0o700); err != nil {
			t.Fatal(err)
		}
		if out, code := m.restoreOverSSH(t, name); code != exitFailed || !strings.Contains(out, "nothing was changed") || m.state.Version != 7 || m.get(t, "/etc/osbc/tls/sip.key") != "ANOTHER" {
			t.Error(out)
		}
		m.leftovers(t)
	}
	// it was written, and the disk is full when the change has to wait: also a repair is taken back then
	m := newMachine(t)
	m.store(t, nil)
	m.api = func(string) error { return io.EOF }
	say := m.say
	m.say = func(p Proc) (string, error) {
		s, err := say(p)
		if slices.Contains(p.Args, "web-allow") {
			if err := errors.Join(os.Remove(m.path(waitFile)), os.MkdirAll(m.path(waitFile)+"/x", 0o700)); err != nil {
				t.Fatal(err)
			}
		}
		return s, err
	}
	if out, code := m.line(t, "network web-allow 192.0.2.0/24"); code != exitFailed || m.state.Pending || !slices.Equal(m.state.Allow, []string{"10.0.0.0/24"}) {
		t.Errorf("%s %+v", out, m.state)
	}
}

func TestOnlyALoginAfterTheChangeConfirmsIt(t *testing.T) {
	m := newMachine(t)
	m.store(t, nil)
	m.put(t, "/proc/77/sessionid", "15\n") // somebody else is logged in
	m.put(t, "/proc/78/sessionid", noSession+"\n")
	if out, code := m.line(t, "network web-allow 192.0.2.0/24"); code != 0 {
		t.Fatal(out)
	}
	for _, s := range []string{"11", "12", "13", "15", "", "x", noSession} {
		m.Session = s
		if out, code := m.line(t, "config confirm"); code != exitFailed || !m.state.Pending {
			t.Errorf("the login %q confirmed: %s", s, out)
		}
	}
	m.Session = "16"
	if out, code := m.line(t, "config confirm"); code != 0 || m.state.Pending {
		t.Error(out)
	}
}

// The command failed after it had confirmed: the change is confirmed, and its earlier files go.
func TestAConfirmationThatFailsAfterItsWork(t *testing.T) {
	m, name := backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	say := m.say
	m.say = func(p Proc) (string, error) {
		s, err := say(p)
		if slices.Contains(p.Args, "confirm") {
			return "the audit log did not take the record", errExit
		}
		return s, err
	}
	m.Session = "13"
	if _, code := m.line(t, "config confirm"); code != exitFailed || m.exists(waitFile) || m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" {
		t.Error("the change waits for ever, or is taken back")
	}
	m.leftovers(t)
}

// same is a machine whose configuration is the one of the backup.
func same(t *testing.T, load func() error) (*machine, string, *int) {
	t.Helper()
	m, name := backedUp(t, nil)
	n := new(int)
	say := m.say
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-api" && p.Args[1] == "import" {
			return "This is in force already", nil
		}
		if slices.Contains(p.Args, "load-tls") {
			*n++
			return "", load()
		}
		return say(p)
	}
	return m, name, n
}

func TestARestoreBesideTheSameConfigurationLoadsTheCertificates(t *testing.T) {
	m, name, n := same(t, func() error { return nil })
	if out, code := m.restore(t, name); code != 0 || *n != 1 || m.state.Version != 7 || m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" || !strings.Contains(out, "service restart ha") {
		t.Error(out, *n)
	}
	m.leftovers(t)
	// nothing changed: nothing is loaded, and nobody is told to restart anything
	if out, code := m.restore(t, name); code != 0 || *n != 1 || strings.Contains(out, "service restart") {
		t.Error(out, *n)
	}
	// a pair that does not match is refused, and the files go back
	m, name, n = same(t, func() error { return errExit })
	if out, code := m.restore(t, name); code != exitFailed || *n < 1 || !strings.Contains(out, "does not take the certificates") || strings.Contains(out, "files are back.") {
		t.Error(out, *n)
	}
	m.asBefore(t)
}

func TestAFileThatCannotBePlacedTakesTheOthersBack(t *testing.T) {
	m, name := backedUp(t, nil)
	if err := os.MkdirAll(m.path("/etc/osbc-ha/bmc.cred")+"/x", 0o700); err != nil {
		t.Fatal(err)
	}
	out, code := m.restore(t, name)
	if code != exitFailed || strings.Contains(out, "files are back.") || m.get(t, "/etc/osbc/tls/sip.key") != "ANOTHER" || m.exists("/etc/osbc/tls/new.key") || m.exists("/etc/osbc-ha/key") || m.state.Version != 7 {
		t.Error(out)
	}
	m.leftovers(t)
}

// The disk fails half way through the files: those that are in place already go back.
func TestAFileThatCannotBeWrittenTakesTheOthersBack(t *testing.T) {
	m, name := backedUp(t, nil)
	placed := false
	m.Chown = func(f *os.File, _, _ int) error {
		b, err := os.ReadFile(f.Name())
		if string(b) != "PAIR" {
			return err
		}
		placed = m.get(t, "/etc/osbc/tls/sip.key") == "PRIVATE"
		return errors.New("no space left")
	}
	if out, code := m.restore(t, name); code != exitFailed || !placed || m.state.Version != 7 {
		t.Error(out, placed)
	}
	m.asBefore(t)
}

func TestTheFilesOfABackupGetTheirOwner(t *testing.T) {
	m, name := backedUp(t, nil)
	ids := map[string]int{"root": 0, "kamailio": 41, "osbc-ha": 42, "osbc": 43, "osbc-logfwd": 44}
	uid := m.UID
	m.UID = func(n string) (int, int, error) {
		if id, ok := ids[n]; ok {
			return id, id, nil
		}
		return uid(n)
	}
	got := map[string][2]int{}
	m.Chown = func(f *os.File, u, g int) error {
		b, err := os.ReadFile(f.Name())
		got[filepath.Base(filepath.Dir(f.Name()))+" "+string(b)] = [2]int{u, g}
		return err
	}
	if out, code := m.restore(t, name); code != 0 {
		t.Fatal(out)
	}
	for k, want := range map[string][2]int{"tls PRIVATE": {0, 41}, "osbc-ha PAIR": {42, 42}, "osbc-ha BMC": {42, 42}} {
		if got[k] != want {
			t.Errorf("%s: %v", k, got[k])
		}
	}
}

func TestALicenseThatStaysAndHasExpiredIsNamed(t *testing.T) {
	for state, told := range map[string]bool{"valid": false, "grace": true, "expired": true} {
		m, name := backedUp(t, nil)
		m.put(t, licenseFile, "PRESENT")
		say := m.say
		m.say = func(p Proc) (string, error) {
			if p.Prog == "osbc-license" {
				return "state: " + state + "\nedition: x\n", nil
			}
			return say(p)
		}
		if out, code := m.restore(t, name); code != 0 || m.get(t, licenseFile) != "PRESENT" || strings.Contains(out, "HAS EXPIRED") != told {
			t.Error(state, out)
		}
	}
}

func TestWhatIsPastedByMistakeIsNamed(t *testing.T) {
	m := newMachine(t)
	out, code := m.ask(t, console.Request{Words: []string{"certificate", "install", "paste"}, Paste: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", Confirmed: true, Source: "console tty1"})
	if code != exitFailed || !strings.Contains(out, "holds a private key") || len(m.ran("osbc-api")) != 0 {
		t.Error(out)
	}
	m, _ = backedUp(t, nil)
	if out, _ := m.ask(t, console.Request{Words: []string{"backup", "create"}, Secret: "elevenchars"}); !strings.Contains(out, "at least 12 characters") {
		t.Error(out)
	}
}

// What cannot be taken back is tried again, more and more seldom, and not for ever.
func TestTheTimerDoesNotStopTheWebInterfaceForEver(t *testing.T) {
	m := newMachine(t)
	m.store(t, nil)
	if out, code := m.line(t, "network web-allow 192.0.2.0/24"); code != 0 {
		t.Fatal(out)
	}
	say := m.say
	m.say = func(p Proc) (string, error) {
		if slices.Contains(p.Args, "back") {
			return "", errExit
		}
		return say(p)
	}
	m.later(11 * time.Minute)
	m.procs = nil
	for range 400 { // more than three hours
		_ = m.Waits(t.Context(), io.Discard)
		m.later(30 * time.Second)
	}
	n := 0
	for _, p := range m.ran("systemctl") {
		if slices.Equal(p.Args, []string{"stop", apiUnit}) {
			n++
		}
	}
	if n != maxTries || !m.exists(waitFile) {
		t.Error("tried", n, "times")
	}
}

func (m *machine) stuck(t *testing.T) string {
	t.Helper()
	return strings.Join(spool.ReadTrouble(m.path(spool.StuckFile)), " ")
}

// givenUp is a machine whose timer gave up on a restore that nobody confirmed. back says whether the configuration can go back now.
func givenUp(t *testing.T) (m *machine, back *bool) {
	t.Helper()
	m, name := backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	say := m.say
	back = new(bool)
	m.say = func(p Proc) (string, error) {
		if (slices.Contains(p.Args, "back") || slices.Contains(p.Args, "rollback")) && !*back {
			return "the pair does not allow it", errExit
		}
		return say(p)
	}
	m.later(9 * time.Minute)
	for i := range maxTries {
		if m.stuck(t) != "" {
			t.Fatal("the alarm is up after", i, "tries")
		}
		_ = m.Waits(t.Context(), io.Discard)
		m.later(time.Hour)
	}
	return m, back
}

func TestWhatCannotBeTakenBackIsTold(t *testing.T) {
	m, back := givenUp(t)
	s := m.stuck(t)
	for _, w := range []string{"files are the earlier ones", "version 8, is still in force", "network revert", "config rollback 7"} {
		if !strings.Contains(s, w) {
			t.Errorf("no %q in %q", w, s)
		}
	}
	if len(s) > 500 {
		t.Error("too long for the alarm:", len(s))
	}
	if fi, err := os.Stat(m.path(spool.StuckFile)); err != nil || fi.Mode().Perm() != 0o644 {
		t.Error("the management service cannot read it:", err)
	}
	if out, _ := m.screen(t, "show status"); !strings.Contains(out, "NOT TAKEN BACK") || strings.Contains(out, "CHANGE WAITS") {
		t.Error(out)
	}
	m.Session = "99"
	if out, code := m.line(t, "config confirm"); code != exitFailed || !m.exists(waitFile) {
		t.Error(out)
	}
	// the management service gives up as well: that is no confirmation
	m.state.Pending = false
	if err := m.Waits(t.Context(), io.Discard); err != nil || m.stuck(t) == "" {
		t.Error("the alarm ended, and the change is in force:", err)
	}
	// a change that fails leaves it, and so does one that is refused
	for _, l := range []string{"network web-address 192.0.2.99", "config rollback 7"} {
		if out, code := m.screen(t, l); code != exitFailed || m.stuck(t) == "" || !m.exists(waitFile) {
			t.Errorf("%s: %s", l, out)
		}
	}
	*back = true
	if out, code := m.screen(t, "network revert"); code != 0 || slices.ContainsFunc(m.ran("osbc-apply"), func(p Proc) bool { return slices.Contains(p.Args, "hostnet-revert") }) || m.stuck(t) != "" || m.exists(waitFile) || !slices.Equal(m.state.Allow, []string{"10.0.0.0/24"}) || m.state.Version != 9 {
		t.Errorf("%s %+v", out, m.state)
	}
	m.asBefore(t)

	// the other command of the text
	m, back = givenUp(t)
	*back, m.state.Pending = true, false
	if out, code := m.screen(t, "config rollback 7"); code != 0 || m.stuck(t) != "" || m.exists(waitFile) {
		t.Error(out)
	}
	// and somebody puts it right in the web interface
	m, _ = givenUp(t)
	m.state.Version, m.state.By, m.state.Pending = 9, "vera", false
	if err := m.Waits(t.Context(), io.Discard); err != nil || m.stuck(t) != "" || m.exists(waitFile) {
		t.Error(err)
	}
}

func TestAFileThatDoesNotGoBackIsTold(t *testing.T) {
	m, name := backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	key := m.path("/etc/osbc/tls/new.key") // there was none, and it cannot be removed: a folder with something in it
	if err := errors.Join(os.Remove(key), os.MkdirAll(key+"/x", 0o700)); err != nil {
		t.Fatal(err)
	}
	m.later(9 * time.Minute)
	for range maxTries {
		_ = m.Waits(t.Context(), io.Discard)
		m.later(time.Hour)
	}
	if s := m.stuck(t); !strings.Contains(s, "new.key") || strings.Contains(s, "sip.key") || !strings.Contains(s, "configuration is the earlier one") || !strings.Contains(s, "each hour") {
		t.Error(s)
	}
	if err := os.RemoveAll(key); err != nil {
		t.Fatal(err)
	}
	if err := m.Waits(t.Context(), io.Discard); err != nil || m.stuck(t) != "" {
		t.Error("it is not tried any more:", err)
	}
	m.asBefore(t)
}

// The journal of a change that was given up stays for days: what somebody puts in place meanwhile is theirs.
func TestAFileThatWentBackIsNotTouchedAgain(t *testing.T) {
	m, back := givenUp(t)
	m.put(t, "/etc/osbc/tls/new.key", "OF THE WEB INTERFACE")
	m.put(t, "/etc/osbc/tls/sip.key", "ALSO NEW")
	m.later(2 * time.Hour)
	_ = m.Waits(t.Context(), io.Discard)
	m.boots(t, "another")
	if err := m.WaitsBoot(t.Context()); err != nil {
		t.Error(err)
	}
	*back = true
	if out, code := m.screen(t, "network revert"); code != 0 {
		t.Error(out)
	}
	if a, b := m.get(t, "/etc/osbc/tls/new.key"), m.get(t, "/etc/osbc/tls/sip.key"); a != "OF THE WEB INTERFACE" || b != "ALSO NEW" {
		t.Error(a, b)
	}
}

// A repair over SSH that nobody confirms goes back to what is still wrong, so it is told again. While it waits, the text would be wrong.
func TestARepairThatNobodyConfirmsLeavesTheAlarm(t *testing.T) {
	m, back := givenUp(t)
	m.state.Pending = false
	end := m.say
	m.say = func(p Proc) (string, error) { // the rollback of the journal is refused once, the one of the operator is not
		if slices.Contains(p.Args, "rollback") && !*back {
			*back = true
			return "", errExit
		}
		return end(p)
	}
	if out, code := m.line(t, "config rollback 7"); code != 0 || !m.state.Pending || m.stuck(t) != "" {
		t.Fatal(out, code, m.stuck(t))
	}
	if out, _ := m.screen(t, "show status"); !strings.Contains(out, "CHANGE WAITS") || strings.Contains(out, "NOT TAKEN BACK") {
		t.Error(out)
	}
	m.later(9 * time.Minute)
	if err := m.Waits(t.Context(), io.Discard); err != nil {
		t.Error(err)
	}
	if s := m.stuck(t); !strings.Contains(s, "config rollback 7") || !m.exists(waitFile) {
		t.Error("nobody is told any more:", s)
	}
}

// With its files and its configuration back, a try that fails still stops the web interface: once an hour, not each half minute.
func TestWhatIsLeftOfTheWebInterfaceIsTriedEachHour(t *testing.T) {
	m, name := backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	conf := m.path(apiConf)
	if err := errors.Join(os.Remove(conf), os.MkdirAll(conf+"/x", 0o700)); err != nil {
		t.Fatal(err)
	}
	m.later(9 * time.Minute)
	for range maxTries {
		_ = m.Waits(t.Context(), io.Discard)
		m.later(time.Hour)
	}
	if s := m.stuck(t); !strings.Contains(s, "NOT BACK: the settings of the web interface") || !strings.Contains(s, "each hour") {
		t.Error(s)
	}
	stops := func() (n int) {
		for _, p := range m.ran("systemctl") {
			if p.Args[0] == "stop" && strings.HasPrefix(p.Args[len(p.Args)-1], "osbc-api") {
				n++
			}
		}
		return n
	}
	_ = m.Waits(t.Context(), io.Discard)
	n := stops()
	if n == 0 {
		t.Fatal("nothing was tried")
	}
	for range 5 {
		m.later(30 * time.Second)
		_ = m.Waits(t.Context(), io.Discard)
	}
	if stops() != n {
		t.Error("the web interface was stopped", stops()-n, "times in three minutes")
	}
}
