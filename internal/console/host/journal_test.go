// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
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
	s := &http.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, ReadHeaderTimeout: patience} //nolint:gosec // a test
	go func() { _ = s.ServeTLS(l, "", "") }()
	defer func() { _ = s.Close() }()
	for end := time.Now().Add(patience); ; { // each try has three seconds, and a start tries for two minutes
		if err := (&Env{}).answers(t.Context(), "OSBC_API_ARGS=-listen "+ln.Addr().String()+" -allow 198.51.100.0/24"); err == nil {
			break
		} else if time.Now().After(end) {
			t.Fatal("a healthy web interface does not answer:", err)
		}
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
		// the start: the files are the earlier ones before a service reads them, and the certificates are those of the configuration in force
		m, _ := cutOff(t, c.at, c.after, c.source)
		if err := m.WaitsBoot(t.Context()); err != nil || m.exists("/etc/osbc-ha/key") {
			t.Error(name, ": the services start with the files of the change:", err)
		}
		m.certsFit(t, name)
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
	if n != maxTries+2 || !m.exists(waitFile) { // then once an hour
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
	for _, w := range []string{"other files are the earlier ones", "NOT BACK: the configuration of the change, version 8, and its certificates", "network revert", "each hour"} {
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
	if _ = m.Waits(t.Context(), io.Discard); m.stuck(t) == "" {
		t.Error("the alarm ended, and the change is in force")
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

	// a rollback to that version tries it as well
	m, back = givenUp(t)
	*back, m.state.Pending = true, false
	if out, code := m.screen(t, "config rollback 7"); code != 0 || m.stuck(t) != "" || m.exists(waitFile) {
		t.Error(out)
	}
	// another configuration ends it, and has the certificates that are in place
	m, _ = givenUp(t)
	m.state.Pending = false
	if out, code := m.screen(t, "network web-allow 10.0.0.0/8"); code != 0 || m.stuck(t) != "" || m.exists(waitFile) || m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" || !m.exists("/etc/osbc/tls/new.key") {
		t.Error(out)
	}
	m.leftovers(t)
	// a backup has files of its own: it has to wait
	m, _ = givenUp(t)
	if out, code := m.restore(t, "x.osbc"); code != exitFailed || !strings.Contains(out, "nothing was changed") || !m.exists("/etc/osbc/tls/.was-sip.key") {
		t.Error(out)
	}
	// and somebody puts it right in the web interface
	m, _ = givenUp(t)
	_ = m.Waits(t.Context(), io.Discard) // the next try is in an hour, and the alarm ends before it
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
	m.put(t, "/etc/osbc-ha/key", "OF SOMEBODY ELSE")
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
	if a, b := m.get(t, "/etc/osbc-ha/key"), m.get(t, "/etc/osbc/tls/sip.key"); a != "OF SOMEBODY ELSE" || b != "ANOTHER" || m.exists("/etc/osbc/tls/new.key") {
		t.Error(a, b)
	}
}

// A repair over SSH that nobody confirms goes back to what is still wrong, so it is told again. While it waits, the text would be wrong.
func TestARepairThatNobodyConfirmsLeavesTheAlarm(t *testing.T) {
	m, back := givenUp(t)
	m.state.Pending = false
	end := m.say
	m.say = func(p Proc) (string, error) { // the rollback of the journal is refused, the one of the operator is not
		*back = slices.Contains(p.Args, "-wait")
		return end(p)
	}
	if out, code := m.line(t, "network web-allow 192.0.2.0/24"); code != 0 || !m.state.Pending || m.stuck(t) != "" {
		t.Fatal(out, code, m.stuck(t))
	}
	if out, _ := m.screen(t, "show status"); !strings.Contains(out, "CHANGE WAITS") || strings.Contains(out, "NOT TAKEN BACK") {
		t.Error(out)
	}
	m.say = func(p Proc) (string, error) { *back = true; return end(p) }
	m.later(9 * time.Minute)
	if err := m.Waits(t.Context(), io.Discard); err != nil {
		t.Error(err)
	}
	if s := m.stuck(t); !strings.Contains(s, "and its certificates") || !m.exists(waitFile) {
		t.Error("nobody is told any more:", s)
	}
	// and the earlier change still has all that its way back needs
	if out, code := m.screen(t, "network revert"); code != 0 || m.state.Pending {
		t.Error(out)
	}
	m.asBefore(t)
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

// The usual case is a new SBC: the configuration of the backup names certificates that were not there. While it is in force they stay, or the signalling service does not start.
func TestTheCertificatesStayAsLongAsTheConfigurationNamesThem(t *testing.T) {
	newKey := "/etc/osbc/tls/new.key"
	m, name := backedUp(t, nil)
	m.boots(t, "one")
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	m.boots(t, "two")
	if err := m.WaitsBoot(t.Context()); err != nil || !m.exists(newKey) || m.exists("/etc/osbc-ha/key") {
		t.Error("at the start:", err)
	}
	say := m.say
	m.say = func(p Proc) (string, error) {
		if slices.Contains(p.Args, "back") && !m.exists(newKey) {
			t.Error("it is gone before the configuration is")
		}
		return say(p)
	}
	if err := m.Waits(t.Context(), io.Discard); err != nil || m.state.Pending {
		t.Error(err)
	}
	m.asBefore(t)

	m, _ = givenUp(t)
	if !m.exists(newKey) || m.exists("/etc/osbc-ha/key") || m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" {
		t.Error("the change was given up, and its configuration has lost a file")
	}
	// somebody else's configuration names it now: then it is theirs
	m.state.Version, m.state.By, m.state.Pending = 9, "vera", false
	if err := m.Waits(t.Context(), io.Discard); err != nil || !m.exists(newKey) || m.exists(waitFile) {
		t.Error(err)
	}
}

// certsFit says whether the signalling service can start: the certificates that the configuration in force names are all there, and are of one time.
func (m *machine) certsFit(t *testing.T, when string) {
	t.Helper()
	want := m.state.By != "" && slices.Contains(m.state.Files, "/etc/osbc/tls/sip.key") && slices.Contains(m.state.Files, "/etc/osbc/tls/new.key")
	for _, f := range m.state.Files {
		b, err := os.ReadFile(m.path(f))
		if err != nil || (string(b) != "ANOTHER") != want {
			t.Errorf("%s: version %d starts with %q as %s (%v)", when, m.state.Version, b, f, err)
		}
	}
}

// The configuration does not go back: its certificates return, and a signalling service that the try has stopped is started again.
func TestAWayBackThatFailsLeavesAServiceThatCanStart(t *testing.T) {
	m, name := backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	say, down, asked := m.say, false, false
	m.say = func(p Proc) (string, error) {
		switch {
		case slices.Contains(p.Args, "back"):
			if asked = true; m.get(t, "/etc/osbc/tls/sip.key") != "ANOTHER" {
				t.Error("the earlier configuration starts with the certificates of the change")
			}
			down = true
			return "", errExit
		case p.Prog == "systemctl" && p.Args[0] == "show" && slices.Contains(p.Args, sipUnit) && down:
			return "ActiveState=failed\nUnitFileState=enabled\n", nil
		case p.Prog == "systemctl" && slices.Equal(p.Args, []string{"start", sipUnit}):
			if down = false; m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" {
				t.Error("it is started with the earlier certificates")
			}
		}
		return say(p)
	}
	m.later(9 * time.Minute)
	for range 2 {
		if err := m.Waits(t.Context(), io.Discard); err == nil || !asked || down {
			t.Error(err, asked, down)
		}
		m.certsFit(t, "after a try")
		m.later(time.Hour)
	}
	m.say = say
	if err := m.Waits(t.Context(), io.Discard); err != nil {
		t.Error(err)
	}
	m.asBefore(t)
}

// A certificate that cannot go back keeps the configuration where it is.
func TestTheConfigurationDoesNotGoBackWithoutItsCertificates(t *testing.T) {
	m, name := backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	m.powerAt = func(op, p string) error {
		if op == "rename" && strings.HasSuffix(p, "/sip.key") {
			return errors.New("the disk does not write")
		}
		return nil
	}
	m.later(9 * time.Minute)
	if err := m.Waits(t.Context(), io.Discard); err == nil || !m.state.Pending {
		t.Error(err)
	}
	m.powerAt = func(string, string) error { return nil }
	m.certsFit(t, "after the try")
	m.later(time.Hour)
	if err := m.Waits(t.Context(), io.Discard); err != nil {
		t.Error(err)
	}
	m.asBefore(t)
}

// The signalling service is down because of a damaged certificate: the backup that repairs it must not be refused because a service that does not run cannot read it again.
func TestARestoreRepairsASignallingServiceThatIsDown(t *testing.T) {
	for _, c := range []struct {
		name, state, enabled string
		setup                func(m *machine)
		bad, fails           bool
		started              bool
		says                 string
	}{
		{name: "failed", state: "failed", enabled: "enabled", started: true, says: "was started"},
		{name: "starting again and again", state: "activating", enabled: "enabled", started: true, says: "was started"},
		{name: "ended", state: "inactive", enabled: "enabled", started: true, says: "was started"},
		{name: "not in use", state: "inactive", enabled: "disabled", says: "is stopped"},
		{name: "a standby", state: "inactive", enabled: "enabled", setup: func(m *machine) { m.put(t, "/etc/osbc-ha-runtime/runtime.json", "{}") }, says: "is stopped"},
		{name: "quiesced", state: "inactive", enabled: "enabled", setup: func(m *machine) {
			m.put(t, filepath.Join(maint.DefaultStateDir, maint.RecordFile), `{"code":503,"since":"2026-12-23T10:00:00Z"}`)
		}, says: "is stopped"},
		{name: "a pair that does not match", state: "failed", enabled: "enabled", bad: true},
		{name: "it does not start", state: "failed", enabled: "enabled", fails: true, started: true, says: "show logs signalling"},
	} {
		m, name, loads := same(t, func() error { return errExit })
		profile := "[server:any]\ncertificate = /etc/osbc/tls/sip.key\nprivate_key = /etc/osbc/tls/sip.key\n"
		if c.bad {
			profile = "[server:any]\ncertificate = /etc/osbc/tls/none.pem\nprivate_key = /etc/osbc/tls/sip.key\n"
		} else {
			profile = strings.ReplaceAll(profile, "sip.key", "pair.pem")
			m.put(t, "/etc/osbc/tls/pair.pem", pairPEM(t))
		}
		m.put(t, "/etc/kamailio/tls.cfg", profile)
		if c.setup != nil {
			c.setup(m)
		}
		say, started := m.say, false
		m.say = func(p Proc) (string, error) {
			if p.Prog == "systemctl" && slices.Contains(p.Args, "kamailio.service") {
				if p.Args[0] == "show" {
					return "ActiveState=" + c.state + "\nUnitFileState=" + c.enabled + "\n", nil
				}
				if p.Args[0] == "start" {
					started = true
					if c.fails {
						return "", errExit
					}
				}
				return "", nil
			}
			return say(p)
		}
		out, code := m.restore(t, name)
		if (code == 0) == c.bad || *loads != 0 || started != c.started || !strings.Contains(out, c.says) {
			t.Errorf("%s: %d, started %v, loads %d: %s", c.name, code, started, *loads, out)
		}
		if want := map[bool]string{true: "ANOTHER", false: "PRIVATE"}[c.bad]; m.get(t, "/etc/osbc/tls/sip.key") != want {
			t.Error(c.name, ": the files are not", want)
		}
	}
}

// pairPEM is a certificate and its key in one file.
func pairPEM(t *testing.T) string {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}))
}

// Whatever is put in place while a change waits would be lost with it.
func TestNothingElseIsChangedWhileAChangeWaits(t *testing.T) {
	during := []string{"service restart", "ha switchover", "ha switchover anyway", "ha takeover", "time sync", "time set", "config confirm", "network revert", "console key remove"}
	for name, a := range actions {
		if a.lock == lockChange && a.during != slices.Contains(during, name) {
			t.Errorf("%s: %v", name, a.during)
		}
	}
	m, name := backedUp(t, nil)
	m.put(t, "/etc/osbc-ha/key", "THE EARLIER PAIR")
	if out, code := m.restoreOverSSH(t, name); code != 0 || !strings.Contains(out, "service restart ha") || !strings.Contains(out, "only after config confirm") {
		t.Fatal(out)
	}
	m, name = backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	n := len(m.procs)
	for _, q := range []console.Request{
		{Words: []string{"license", "install", "paste"}, Paste: "A NEW LICENSE"},
		{Words: []string{"ha", "key", "create"}},
		{Words: []string{"certificate", "install", "paste"}, Paste: "X"},
		{Words: []string{"config", "rollback", "7"}},
	} {
		q.Confirmed, q.Source = true, "console tty1"
		out, code := m.ask(t, q)
		if code != exitFailed || !strings.Contains(out, "waits for config confirm until ") || !strings.Contains(out, "nothing was changed") {
			t.Errorf("%v: %d %s", q.Words, code, out)
		}
	}
	for _, p := range m.procs[n:] {
		if p.Prog != "osbc-api" || p.Args[1] != "state" {
			t.Errorf("%s %v ran", p.Prog, p.Args)
		}
	}
	if out, code := m.screen(t, "service restart ha"); code != 0 {
		t.Error(out)
	}
	if out, code := m.screen(t, "network revert"); code != 0 {
		t.Error(out)
	}
	m.asBefore(t)
	if out, code := m.ask(t, console.Request{Words: []string{"license", "install", "paste"}, Paste: "A NEW LICENSE", Confirmed: true, Source: "console tty1"}); code != 0 || !m.exists(licenseFile) {
		t.Error(out)
	}
	// one that could not be taken back lets a repair through, and nothing else
	m, _ = givenUp(t)
	if out, code := m.ask(t, console.Request{Words: []string{"license", "install", "paste"}, Paste: "A NEW LICENSE", Confirmed: true, Source: "console tty1"}); code != exitFailed || m.exists(licenseFile) || !strings.Contains(out, "show status") {
		t.Error(out)
	}
}

// A journal that is damaged, or of another release, says nothing: it is not guessed at.
func TestADamagedJournalTouchesNothing(t *testing.T) {
	for _, s := range []string{"", "{}", "null", `{"session":"12","deadline":"2026-12-23T10:10:00Z"}`, `{"conf":`, `{"conf":5}`, `{"format":2}`, `{"format":99,"conf":"x"}`} {
		m, name := backedUp(t, nil)
		m.boots(t, "one")
		if out, code := m.restoreOverSSH(t, name); code != 0 {
			t.Fatal(out)
		}
		m.put(t, waitFile, s)
		m.boots(t, "two")
		conf, st := m.get(t, apiConf), m.state
		m.procs = nil
		if err := errors.Join(m.WaitsBoot(t.Context()), m.Waits(t.Context(), io.Discard)); err != nil {
			t.Error(err)
		}
		if a := m.stuck(t); !strings.Contains(a, "damaged") || !strings.Contains(a, "network revert") || len(a) > 500 {
			t.Errorf("%q: %s", s, a)
		}
		for _, l := range []string{"config rollback 7", "ha key create"} {
			if out, code := m.screen(t, l); code != exitFailed || !strings.Contains(out, "nothing was changed") || !strings.Contains(out, "network revert") {
				t.Errorf("%q: %s: %s", s, l, out)
			}
		}
		if m.get(t, apiConf) != conf || !reflect.DeepEqual(m.state, st) || m.get(t, waitFile) != s || m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" || !m.exists("/etc/osbc/tls/.was-sip.key") || len(m.ran("systemctl")) != 0 {
			t.Errorf("%q: something was touched", s)
		}
		m.Session = "99"
		if out, code := m.line(t, "config confirm"); code != exitFailed || !strings.Contains(out, "network revert") {
			t.Error(out)
		}
		out, code := m.screen(t, "network revert")
		if code != 0 || m.exists(waitFile) || m.stuck(t) != "" || m.state.Pending || m.get(t, "/etc/osbc/tls/sip.key") != "ANOTHER" || m.get(t, apiConf) == "" || !strings.Contains(out, "config versions") {
			t.Errorf("%q: %d %s %+v", s, code, out, m.state)
		}
		m.leftovers(t)
	}
}

// The helper takes one configuration in ten seconds, and the way back may come right after the commit.
func TestTheWayBackWaitsForTheHelper(t *testing.T) {
	for _, source := range []string{"console tty1", "192.0.2.7"} {
		m, name := backedUp(t, nil)
		say, tries := m.say, 0
		m.say = func(p Proc) (string, error) {
			if slices.Contains(p.Args, "rollback") || slices.Contains(p.Args, "back") {
				if tries++; tries == 1 {
					return "configurations are applied at most one every 10s", errExit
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
		if out, code := m.ask(t, console.Request{Words: []string{"backup", "restore", name}, Secret: phrase, Confirmed: true, Source: source}); code != exitFailed || tries != 2 || !strings.Contains(out, "the change was taken back") {
			t.Error(tries, out)
		}
		m.asBefore(t)
	}
}

// A cut between the end of a journal and the removal of its earlier files leaves private keys behind.
func TestWhatACutLeavesIsSwept(t *testing.T) {
	rest := []string{"/etc/osbc/tls/.was-sip.key", "/etc/osbc-ha/.osbc-console-123456", "/etc/osbc-license/.new.lic", "/etc/osbc-api/.was-api.key"}
	keep := []string{"/etc/osbc/tls/.was-", "/etc/osbc/tls/.was--x", "/etc/osbc/tls/was-sip.key", "/etc/osbc/tls/.osbc-console-x1", "/etc/osbc/tls/.new.pem", "/etc/osbc/tls/x.was-a", "/root/.was-a"}
	for _, how := range []string{"at the start", "at a change", "a journal is there"} {
		m := newMachine(t)
		m.store(t, nil)
		m.put(t, "/root/secret", "X")
		for _, p := range slices.Concat(rest, keep) {
			m.put(t, p, "X")
		}
		if err := errors.Join(os.Symlink(m.path("/root/secret"), m.path("/etc/osbc/tls/.was-link")), os.Mkdir(m.path("/etc/osbc/tls/.was-dir"), 0o700)); err != nil {
			t.Fatal(err)
		}
		switch how {
		case "at a change":
			if out, code := m.screen(t, "network web-allow 10.0.0.0/8"); code != 0 {
				t.Fatal(out)
			}
		case "a journal is there":
			m.put(t, waitFile, "{}")
			fallthrough
		default:
			if err := m.WaitsBoot(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		for _, p := range rest {
			if m.exists(p) != (how == "a journal is there") {
				t.Errorf("%s: %s is there: %v", how, p, m.exists(p))
			}
		}
		for _, p := range append(keep, "/etc/osbc/tls/.was-link", "/etc/osbc/tls/.was-dir", "/root/secret") {
			if !m.exists(p) {
				t.Errorf("%s: %s is gone", how, p)
			}
		}
	}
}

func TestACertificateIsInstalledWithAJournal(t *testing.T) {
	const crt, key = "THE EARLIER CERTIFICATE", "THE EARLIER KEY"
	for _, how := range []string{"works", "does not start", "power"} {
		m := newMachine(t)
		m.store(t, nil)
		m.boots(t, "one")
		m.plug(stick)
		m.put(t, apiCert, crt)
		m.put(t, apiKey, key)
		m.put(t, mediumDir+"/a.crt", "NEW")
		m.put(t, mediumDir+"/a.key", "NEW")
		bad := func() bool { return m.get(t, apiCert) == "NEW" }
		m.api = func(string) error {
			if how == "does not start" && bad() {
				return io.EOF
			}
			return nil
		}
		say, off := m.say, false
		m.say = func(p Proc) (string, error) {
			if how == "power" && p.Prog == "systemctl" && bad() && !off {
				if !m.exists(waitFile) {
					t.Error("there is no journal")
				}
				off = true
				m.save(t)
			}
			if off {
				return "", errExit
			}
			return say(p)
		}
		out, code := m.screen(t, "certificate install usb a.crt key a.key")
		if (code == 0) != (how == "works") {
			t.Error(how, out)
		}
		if how == "power" {
			m.load(t)
			m.say = say
			m.boots(t, "two")
			if err := m.WaitsBoot(t.Context()); err != nil || bad() {
				t.Error("the web interface starts with the certificate of the change:", err)
			}
			if err := m.Waits(t.Context(), io.Discard); err != nil {
				t.Error(err)
			}
		}
		a, b := m.get(t, apiCert), m.get(t, apiKey)
		if how == "works" && (a != "NEW" || b != "NEW") || how != "works" && (a != crt || b != key) || m.exists(waitFile) {
			t.Error(how, a, b)
		}
		m.leftovers(t)
	}
}

// The removal of the journal is on the disk before the earlier files go: otherwise a start finds a journal without them.
func TestTheEndOfAJournalIsOnTheDiskFirst(t *testing.T) {
	m, name := backedUp(t, nil)
	var ops []string
	m.powerAt = func(op, path string) error {
		ops = append(ops, op+" "+filepath.Base(path))
		return nil
	}
	if out, code := m.restore(t, name); code != 0 {
		t.Fatal(out)
	}
	a, b, c := slices.Index(ops, "remove waits.json"), slices.Index(ops, "sync osbc-console"), slices.Index(ops, "remove .was-sip.key")
	for i := a + 1; i < len(ops) && b < a; i++ {
		if ops[i] == "sync osbc-console" {
			b = i
		}
	}
	for i := a + 1; i < len(ops) && c < a; i++ {
		if ops[i] == "remove .was-sip.key" {
			c = i
		}
	}
	if a < 0 || b < a || c < b {
		t.Errorf("%d %d %d: %v", a, b, c, ops)
	}
}

// alwaysCut are the second cuts that every run makes: where the configuration goes back and the certificates have to go with it. A
// start that leaves the certificates of the change in place passes every first cut; second cuts find it, at these places among others.
var alwaysCut = []string{"config back", "config rollback"}

// The power goes before every single change of a restore, and then before every single change of its way back, also of one that fails. After each cut and start the certificates are
// those of the configuration in force, so that the signalling service can start; at the end all is as before, or all is of the change. The pair of the change is a new file beside
// one that was there with another content, in both orders.
//
// Every first cut is made. Of the second ones, each of which needs its own way back, a run has a spread sample: every 9th with an offset that changes, and those in alwaysCut.
// OSBC_EVERY_CUT=1 makes all of them, which is a step before a release.
func TestEveryCutEndsWhole(t *testing.T) {
	every := 9
	if os.Getenv("OSBC_EVERY_CUT") != "" {
		every = 1
	}
	off := errors.New("no power")
	// cut makes the power go before change n of what do does (0: it does not go), and says which changes there were until then
	cut := func(m *machine, n int, do func()) (went bool, ops []string) {
		say, calm := m.say, m.powerAt
		at := func(what string) error {
			if went {
				return off
			}
			if ops = append(ops, what); len(ops) == n {
				went = true
				m.save(t)
				return off
			}
			return nil
		}
		m.powerAt = func(op, p string) error { return at(op + " " + strings.TrimPrefix(p, m.dir)) }
		m.say = func(p Proc) (string, error) {
			if p.Prog == "osbc-api" && p.Args[0] == "config" && p.Args[1] != "export" {
				if err := at(strings.Join(p.Args, " ")); err != nil {
					return "", err
				}
			}
			return say(p)
		}
		do()
		m.powerAt, m.say = calm, say
		if went {
			m.load(t)
		}
		return went, ops
	}
	for i, v := range []struct{ source, had, none string }{
		{"console tty1", "sip.key", "new.key"}, {"192.0.2.7", "sip.key", "new.key"}, {"192.0.2.7", "new.key", "sip.key"},
	} {
		t.Run(v.source+" "+v.had, func(t *testing.T) {
			t.Parallel()
			total := 0
			had, none := "/etc/osbc/tls/"+v.had, "/etc/osbc/tls/"+v.none
			others := []string{"/etc/osbc-ha/key", "/etc/osbc-ha/bmc.cred", licenseFile}
			m, name := backedUp(t, nil)
			m.boots(t, "one")
			_ = os.Remove(m.path(none))
			m.put(t, had, "ANOTHER")
			m.state.Files = []string{had}
			m.powerAt = func(string, string) error { return nil } // nothing waits for the disk
			refuse, say := false, m.say
			m.say = func(p Proc) (string, error) {
				if refuse && (slices.Contains(p.Args, "back") || slices.Contains(p.Args, "rollback")) {
					return "", errExit
				}
				return say(p)
			}
			first, state := m.dir+"-first", m.state
			if err := os.CopyFS(first, os.DirFS(m.dir)); err != nil {
				t.Fatal(err)
			}
			back := func(from string, st confState) {
				m.state = st
				if err := errors.Join(os.RemoveAll(m.dir), os.CopyFS(m.dir, os.DirFS(from))); err != nil {
					t.Fatal(err)
				}
			}
			whole := func(when string) { // nothing waits any more
				t.Helper()
				m.certsFit(t, when)
				for _, p := range others {
					if m.exists(p) != (m.state.Version == 8) {
						t.Errorf("%s: version %d, %s is there: %v", when, m.state.Version, p, m.exists(p))
					}
				}
				if m.exists(waitFile) || m.state.Pending || m.state.Version != 8 && m.exists(none) {
					t.Errorf("%s: it is not at its end: %+v", when, m.state)
				}
				m.leftovers(t)
			}
			for n := 1; ; n++ {
				back(first, state)
				went, ops := cut(m, n, func() {
					_, _ = m.ask(t, console.Request{Words: []string{"backup", "restore", name}, Secret: phrase, Confirmed: true, Source: v.source})
				})
				if !went {
					break
				}
				where := v.source + " " + v.had + ", " + ops[n-1]
				m.boots(t, "two")
				if err := m.WaitsBoot(t.Context()); err != nil {
					t.Error(err)
				}
				m.certsFit(t, where)
				for _, p := range others[:2] {
					if m.exists(waitFile) && m.exists(p) {
						t.Errorf("%s: %s is there at the start", where, p)
					}
				}
				second, st := m.dir+"-second", m.state
				if err := errors.Join(os.RemoveAll(second), os.CopyFS(second, os.DirFS(m.dir))); err != nil {
					t.Fatal(err)
				}
				for r, refuses := range []bool{false, true} {
					var all []string // the changes of a way back that nothing cuts off
					for k := 0; k <= len(all); k++ {
						if k > 0 && (k+n+4*r+i)%every != 0 && !slices.ContainsFunc(alwaysCut, func(o string) bool { return strings.Contains(all[k-1], o) }) {
							continue
						}
						refuse = refuses
						back(second, st)
						total++
						again, ops := cut(m, k, func() { _ = m.Waits(t.Context(), io.Discard) })
						when := fmt.Sprintf("%s, then the end, refused %v", where, refuse)
						if again {
							when = fmt.Sprintf("%s, then %d %s, refused %v", where, k, ops[k-1], refuse)
						}
						if k == 0 {
							all = ops
						} else if !again {
							t.Fatal(when, "the way back is another one than before")
						}
						if again {
							m.boots(t, "three")
							if err := m.WaitsBoot(t.Context()); err != nil {
								t.Error(when, err)
							}
						}
						m.certsFit(t, when)
						refuse = false
						m.later(2 * time.Hour)
						if err := m.Waits(t.Context(), io.Discard); err != nil {
							t.Error(when, err)
						}
						whole(when)
					}
				}
				refuse = false
			}
			if total < 100 || every == 1 && total < 900 {
				t.Error("only", total, "cuts")
			}
			t.Log(total, "cuts")
		})
	}
}

// A repair that does not even begin leaves the change that it was to repair, and its alarm.
func TestARepairThatDoesNotBeginLeavesTheAlarm(t *testing.T) {
	m, _ := givenUp(t)
	m.state.Pending = false
	say := m.say
	m.say = func(p Proc) (string, error) {
		if p.Prog == "systemctl" && slices.Equal(p.Args, []string{"start", waitTimer}) {
			return "", errExit
		}
		return say(p)
	}
	if out, code := m.screen(t, "network web-allow 10.0.0.0/8"); code != exitFailed || !m.exists(waitFile) || m.stuck(t) == "" {
		t.Error(out)
	}
}

// The way back had begun when the power went: the files go on going back, also when nobody has to confirm the configuration any more.
func TestAWayBackThatBeganGoesOnAtTheStart(t *testing.T) {
	m, name := backedUp(t, nil)
	m.boots(t, "one")
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	w, _, err := m.journal()
	w.Undo, m.state.Pending = true, false
	if err := errors.Join(err, m.keepJournal(w)); err != nil {
		t.Fatal(err)
	}
	m.boots(t, "two")
	if err := m.WaitsBoot(t.Context()); err != nil || m.exists("/etc/osbc-ha/key") || m.get(t, "/etc/osbc/tls/sip.key") != "PRIVATE" {
		t.Error("the files at the start:", err)
	}
}

// The way out of a damaged journal keeps the signalling service able to start as well.
func TestTheWayOutOfADamagedJournalKeepsTheCertificatesOfTheConfiguration(t *testing.T) {
	for _, pending := range []bool{true, false} {
		m, name := backedUp(t, nil)
		if out, code := m.restoreOverSSH(t, name); code != 0 {
			t.Fatal(out)
		}
		m.put(t, waitFile, "{}")
		m.put(t, "/etc/kamailio/tls.cfg", "[server:any]\ncertificate = /etc/osbc/tls/new.key\nprivate_key = /etc/osbc/tls/sip.key\n")
		m.state.Pending = pending
		say := m.say
		m.say = func(p Proc) (string, error) {
			if slices.Contains(p.Args, "back") {
				return "", errExit
			}
			return say(p)
		}
		out, code := m.screen(t, "network revert")
		if (code == 0) == pending || m.exists(waitFile) != pending || strings.Contains(out, "certificates of the change stay") == pending {
			t.Errorf("pending %v: %d %s", pending, code, out)
		}
		m.certsFit(t, out)
	}
}

// A rollback to the configuration before the change is the way back of the change. Beside it, it would start that configuration with the certificates of the change.
func TestARollbackIsNoWayAroundTheCertificates(t *testing.T) {
	m, back := givenUp(t)
	*back, m.state.Pending = true, false
	say, n := m.say, 0
	m.say = func(p Proc) (string, error) {
		if slices.Contains(p.Args, "rollback") {
			if n++; n <= 2 { // the way back, and its second try
				return "", errExit
			}
		}
		return say(p)
	}
	if out, code := m.screen(t, "config rollback 7"); code != exitFailed || m.state.Version != 8 || m.stuck(t) == "" {
		t.Error(out)
	}
	m.certsFit(t, "after the rollback")
}

// A name on the disk whose content is not there yet is an empty certificate, or a damaged journal, after a loss of power: each file that is written is on the disk before it gets
// its name, and a file on a medium before it is said to be written.
func TestEveryFileIsOnTheDiskBeforeItHasItsName(t *testing.T) {
	m, name := backedUp(t, nil)
	var synced []os.FileInfo
	var renamed string
	seen := map[string]bool{}
	has := func(p string) bool { // this very file, with this content, was given to the disk
		fi, err := os.Lstat(p)
		return err == nil && slices.ContainsFunc(synced, func(s os.FileInfo) bool {
			return os.SameFile(s, fi) && s.Size() == fi.Size() && s.ModTime().Equal(fi.ModTime())
		})
	}
	look := func() { // the change before this one was the rename
		if renamed != "" {
			seen[strings.TrimPrefix(renamed, m.dir)] = true
			if there(renamed) && !has(renamed) {
				t.Errorf("%s has its name before it is on the disk", renamed)
			}
			renamed = ""
		}
	}
	m.powerAt = func(op, p string) error {
		look()
		switch op {
		case "rename":
			renamed = p
		case "sync":
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
				synced = append(synced, fi)
			}
		}
		return nil
	}
	if out, code := m.restore(t, name); code != 0 {
		t.Fatal(out)
	}
	look()
	for _, p := range []string{waitFile, "/etc/osbc/tls/sip.key", "/etc/osbc/tls/new.key", "/etc/osbc-ha/key", licenseFile} {
		if !seen[p] {
			t.Errorf("%s was not written: %v", p, seen)
		}
	}

	// the medium
	_ = os.Remove(m.path(mediumDir + "/" + name))
	synced = nil
	if out, code := m.ask(t, console.Request{Words: []string{"backup", "create"}, Secret: phrase}); code != 0 {
		t.Fatal(out)
	}
	if !has(m.path(mediumDir + "/" + name)) {
		t.Error("the backup is said to be written and is not on the medium")
	}

	// a disk that does not take a file: it does not get its name, and the medium does not keep a part of it
	m.powerAt = func(op, p string) error {
		if fi, err := os.Lstat(p); op == "sync" && err == nil && fi.Mode().IsRegular() {
			return errors.New("the disk does not write")
		}
		return nil
	}
	if err := m.writeFile("/etc/osbc/tls/sip.key", []byte("HALF"), 0o600, ""); err == nil || m.get(t, "/etc/osbc/tls/sip.key") == "HALF" {
		t.Error("a file that is not on the disk has its name", err)
	}
	_ = os.Remove(m.path(mediumDir + "/" + name))
	if out, code := m.ask(t, console.Request{Words: []string{"backup", "create"}, Secret: phrase}); code == 0 || m.exists(mediumDir+"/"+name) {
		t.Error(out)
	}

	// on an SBC the disk is asked
	m.powerAt = nil
	f, err := os.Open(m.path("/etc/osbc/tls/sip.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.sync(f); err != nil {
		t.Error(err)
	}
	_ = f.Close()
	if m.sync(f) == nil {
		t.Error("the disk is not asked")
	}
}
