// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
)

// What a command does about a change that has not come to its end. A new command has to be put into passes.
type passing struct {
	waits, givenUp, damaged bool // it runs while the change waits for config confirm, after it could not be taken back, and with a damaged journal
}

var (
	always    = passing{true, true, true}    // it changes nothing that can go back, or it is what ends the change
	apart     = passing{false, true, true}   // it has nothing to do with the files of a change
	upgrading = passing{false, true, true}   // it brings another release, which may be what the change needs to go back; more in TestAnUpgradeWithADamagedJournal
	repair    = passing{false, true, false}  // another configuration ends the change
	refused   = passing{false, false, false} // it has files that the change has too
)

var passes = map[string]passing{
	"setup": refused,

	"show status": always, "show alarms": always, "show services": always, "show logs": always, "show version": always, "show links": always, "show addresses": always,
	"show routes": always, "show ports": always, "show firewall": always, "show disk": always, "show media": always, "show notices": always,

	"service restart": always, "maintenance status": always, "maintenance quiesce": always, "maintenance resume": always,
	"media sessions": always, "media release": always,

	"upgrade status": always, "upgrade verify usb": apart, "upgrade verify upload": apart, "upgrade recover": apart, "upgrade apply usb": upgrading, "upgrade apply upload": upgrading,

	"license show": always, "license host-id": always, "license install paste": refused, "license install usb": refused,

	"ha status": always, "ha switchover": always, "ha switchover anyway": always, "ha takeover": always, "ha key show": always, "ha key create": refused, "ha key enter": refused, "ha leave": refused, "ha join": refused,

	"certificate show": always, "certificate check": always, "certificate request": refused, "certificate self-signed": refused, "certificate install paste": refused,
	"certificate install usb": refused,

	"user list": apart, "user reset": apart,

	"config versions": always, "config export screen": always, "config export usb": apart, "config import paste": repair, "config import usb": repair, "config confirm": always,
	"config rollback": repair,

	"backup create": apart, "backup restore": refused,

	"network revert": always, "network set-address": repair, "network web-address": repair, "network web-allow": repair,

	"net ping": always, "net trace-route": always, "net lookup": always, "net port-check": always, "net sip-check host": always, "net sip-check trunk": always, "net scan": always,
	"net capture": always, "net capture-list": always, "net capture-export": apart, "net capture-delete": always,

	"time show": always, "time sync": always, "time set": always,

	"logdisk list": always, "logdisk use": refused, "logdisk key show": always, "logdisk key delete": refused,

	"audit verify": always, "audit segments": always, "audit anchor": always, "audit forward-again": refused, "audit prune": refused, "audit collector set": refused,
	"audit collector off": refused, "logship show": always, "logship install usb": refused, "logship off": refused,

	"support contents": always, "support make": always, "support status": always, "support delete": always, "support export": apart,

	"console password": apart, "console keyboard list": always, "console keyboard set": refused, "console key list": always, "console key add": apart, "console key remove": always, // a stolen key does not wait

	"restart": always, "poweroff": always, "restart cancel": always, "poweroff cancel": always,
}

func TestWhichCommandsRunWhileAChangeHasNotComeToItsEnd(t *testing.T) {
	for _, k := range slices.Sorted(maps.Keys(actions)) {
		if _, ok := passes[k]; !ok {
			t.Errorf("%s is new: say in passes what it does while a change waits and after one was given up", k)
		}
	}
	for k := range passes {
		if _, ok := actions[k]; !ok {
			t.Errorf("%s is no command", k)
		}
	}
	try := func(when string, m *machine, want func(passing) bool) {
		t.Helper()
		for _, k := range slices.Sorted(maps.Keys(actions)) {
			n := len(m.procs)
			_, err := (&job{Env: m.Env, out: io.Discard, who: who{plain: AdminUser}}).ready(t.Context(), actions[k])
			if p := passes[k]; (err == nil) != want(p) {
				t.Errorf("%s, %s: %v", when, k, err)
			} else if err == nil && p != repair && slices.ContainsFunc(m.procs[n:], func(p Proc) bool { return p.Prog != "osbc-api" || p.Args[1] != "state" }) {
				t.Errorf("%s, %s: something was stopped or changed for it", when, k)
			}
			if !m.exists(waitFile) {
				t.Fatalf("%s, %s: the journal is gone", when, k)
			}
		}
	}
	m, name := backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	try("while it waits", m, func(p passing) bool { return p.waits })
	for _, pending := range []bool{true, false} {
		m, _ = givenUp(t)
		m.state.Pending = pending
		try("given up", m, func(p passing) bool { return p.givenUp })
		m.certsFit(t, "given up")
	}
	m.put(t, waitFile, "{")
	try("damaged", m, func(p passing) bool { return p.damaged })
}

// A way back that failed and was not given up yet is tried first. What has nothing to do with it runs all the same, and an upgrade says when it does.
func TestACommandApartFromAChangeThatIsBeingTakenBack(t *testing.T) {
	m, name := backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	say := m.say
	m.say = func(p Proc) (string, error) {
		if slices.Contains(p.Args, "back") {
			return "", errExit
		}
		return say(p)
	}
	m.later(9 * time.Minute)
	_ = m.Waits(t.Context(), io.Discard)
	if out, code := m.ask(t, console.Request{Words: []string{"console", "password"}, Secret: "another long password", Confirmed: true, Source: "console tty1"}); code != 0 || !strings.Contains(out, "show status") {
		t.Error(code, out)
	}
	if out, code := m.screen(t, "upgrade apply usb"); code != exitFailed || !strings.Contains(out, "half an hour") || len(m.ran("osbc-upgrade")) != 0 {
		t.Error(code, out)
	}
}

// With a damaged journal an upgrade needs a configuration that is at rest, or an alarm that is old enough: no state is left in which only a new installation helps.
func TestAnUpgradeWithADamagedJournal(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(m *machine)
	}{
		{"pending", func(m *machine) { m.state.Pending = true }},
		{"unfinished", func(m *machine) { m.state.Unfinished = true }},
		{"unreadable", func(m *machine) {
			run := m.Run
			m.Run = func(ctx context.Context, p Proc) error {
				if p.Prog == "osbc-api" {
					return errExit
				}
				return run(ctx, p)
			}
		}},
	} {
		m, _ := givenUp(t)
		m.state.Pending = false
		m.put(t, waitFile, "{")
		if err := os.Remove(m.path(spool.StuckFile)); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		try := func() error {
			out.Reset()
			_, err := (&job{Env: m.Env, out: &out, who: who{plain: AdminUser}}).ready(t.Context(), actions["upgrade apply usb"])
			return err
		}
		if c.name != "unreadable" {
			if err := try(); err != nil || !strings.Contains(out.String(), "network revert first") {
				t.Errorf("at rest: %v %s", err, out.String())
			}
		}
		c.set(m)
		if err := try(); err == nil || !strings.Contains(err.Error(), "network revert") || !strings.Contains(err.Error(), "half an hour") || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("%s, without the alarm: %v", c.name, err)
		}
		if err := m.Waits(t.Context(), io.Discard); err != nil || !strings.Contains(m.stuck(t), "upgrade") || len(m.stuck(t)) > 500 {
			t.Error(err, m.stuck(t))
		}
		for _, a := range []struct {
			age  time.Duration
			pass bool
		}{{time.Minute, false}, {29 * time.Minute, false}, {31 * time.Minute, true}, {-time.Hour, true}} { // the last one: the clock was put back
			at := m.Now().Add(-a.age)
			if err := os.Chtimes(m.path(spool.StuckFile), at, at); err != nil {
				t.Fatal(err)
			}
			if err := try(); (err == nil) != a.pass {
				t.Errorf("%s, an alarm of %v: %v", c.name, a.age, err)
			}
		}
	}
}

func TestAKeyIsRemovedWhileAChangeWaits(t *testing.T) {
	m, name := backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	var l []sshkey.Key
	for range 2 {
		s, _ := sshKeyOf(t)
		k, err := sshkey.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		l = append(l, k)
	}
	if err := m.setAdminKeys("x", l); err != nil {
		t.Fatal(err)
	}
	m.put(t, "/etc/shadow", "osbcadmin:!:1::::::\n")
	if out, code := m.screen(t, "console key remove 1"); code != 0 || strings.Contains(m.get(t, sshdKeys), l[0].Line()) {
		t.Error("a stolen key still opens the console:", out)
	}
	if out, code := m.screen(t, "console key remove 1"); code == 0 || !strings.Contains(out, "only key") || !strings.Contains(m.get(t, sshdKeys), l[1].Line()) {
		t.Error("nobody can log in as osbcadmin:", out)
	}
	if !m.exists(waitFile) || !m.state.Pending {
		t.Error("the change does not wait any more")
	}
}

// The hourly try does not run into an upgrade, which the web interface may have started: the console does not hold its lock then.
func TestNoWayBackIsTriedDuringAnUpgrade(t *testing.T) {
	m, back := givenUp(t)
	*back = true
	m.put(t, freeze.File, "")
	n := len(m.procs)
	if err := m.Waits(t.Context(), io.Discard); err != nil || len(m.procs) != n || !m.exists(waitFile) || m.stuck(t) == "" {
		t.Error(err, m.procs[n:])
	}
	m.certsFit(t, "during the upgrade")
	if err := m.remove(m.path(freeze.File)); err != nil {
		t.Fatal(err)
	}
	if err := m.Waits(t.Context(), io.Discard); err != nil || m.exists(waitFile) {
		t.Error(err)
	}
	m.asBefore(t)
}

// The web interface confirms a change that waits, and none whose way back has begun.
func TestTheWebInterfaceConfirmsOnlyWhatWaits(t *testing.T) {
	m, name := backedUp(t, nil)
	if out, code := m.restoreOverSSH(t, name); code != 0 {
		t.Fatal(out)
	}
	if s := spool.TakingBack(m.path(waitFile)); s != "" {
		t.Error("it only waits:", s)
	}
	m.save(t)
	m.state.Pending = false
	if err := m.Waits(t.Context(), io.Discard); err != nil || m.exists(waitFile) || m.state.Version != 8 {
		t.Error("confirmed in the web interface, and it did not stay:", err, m.state)
	}
	m.load(t)
	say := m.say
	m.say = func(p Proc) (string, error) {
		if slices.Contains(p.Args, "back") {
			return "", errExit
		}
		return say(p)
	}
	m.later(9 * time.Minute)
	if err := m.Waits(t.Context(), io.Discard); err == nil {
		t.Fatal("it went back")
	}
	if s := spool.TakingBack(m.path(waitFile)); s == "" {
		t.Error("its way back has begun, and the web interface could confirm it")
	}
	// another configuration of the web interface ends that way back at the next look, or its own confirmation would have to wait
	m.state.Version, m.state.By, m.state.Pending = 9, "vera", true
	if err := m.Waits(t.Context(), io.Discard); err != nil || m.exists(waitFile) || m.state.Version != 9 {
		t.Error(err, m.state)
	}
}

// unfinished is a restore whose commit was made by osbc-apply, and whose answer did not come: the profile of the change may be installed, and the intent stays in the store.
// With power false the machine goes off at that moment.
func unfinished(t *testing.T, power bool) *machine {
	t.Helper()
	m, name := backedUp(t, nil)
	say := m.say
	m.say = func(p Proc) (string, error) {
		switch {
		case p.Prog != "osbc-api" || p.Args[0] != "config" || slices.Contains(p.Args, "-check") || p.Args[1] == "state" || p.Args[1] == "export":
		case p.Args[1] == "import" && !m.state.Unfinished:
			m.state.Unfinished = true
			if !power {
				m.save(t)
			}
			return "", errExit
		case m.state.Unfinished:
			return "a commit waits", errExit
		}
		return say(p)
	}
	out, code := m.ask(t, console.Request{Words: []string{"backup", "restore", name}, Secret: phrase, Confirmed: true, Source: "console tty1"})
	if code != exitFailed || !strings.Contains(out, "show status") {
		t.Fatal(code, out)
	}
	if !power {
		m.load(t)
	}
	return m
}

func TestTheFilesStayAsLongAsACommitIsNotFinished(t *testing.T) {
	stay := func(m *machine, when string) {
		t.Helper()
		if !m.exists(waitFile) || !m.exists("/etc/osbc/tls/new.key") {
			t.Fatalf("%s: the journal or a certificate that the signalling service may use is gone", when)
		}
		m.certsFit(t, when)
	}
	for _, c := range []struct{ power, boot bool }{{true, false}, {true, true}, {false, true}} {
		m := unfinished(t, c.power)
		if c.power {
			stay(m, "after the command")
		}
		if c.boot {
			m.boots(t, "two")
			if err := m.WaitsBoot(t.Context()); err != nil {
				t.Error(err)
			}
			stay(m, "at the start")
		}
		m.later(time.Hour)
		if err := m.Waits(t.Context(), io.Discard); !errors.Is(err, errUnfinished) {
			t.Error(err)
		}
		stay(m, "after the timer")
		if s := spool.TakingBack(m.path(waitFile)); s == "" {
			t.Error("the web interface could confirm it")
		}
		if out, code := m.screen(t, "network web-allow 10.0.0.0/8"); code != exitFailed {
			t.Error(out)
		}
		stay(m, "after a command that was refused")
		if s := m.stuck(t); s != "" {
			t.Error("given up before its time:", s)
		}
		m.state.Unfinished = false // the management service put the earlier configuration in force again
		m.later(time.Hour)
		n := len(m.ran("osbc-api"))
		if err := m.Waits(t.Context(), io.Discard); err != nil || m.exists(waitFile) {
			t.Error(err)
		}
		if !slices.ContainsFunc(m.ran("osbc-api")[n:], func(p Proc) bool { return slices.Contains(p.Args, "load-tls") }) {
			t.Error("the signalling service may still use the certificates of the change")
		}
		m.asBefore(t)
		m.leftovers(t)
	}
	// it never ends: that is told, and says nothing of the configuration that is not known
	m := unfinished(t, true)
	for range maxTries {
		m.later(time.Hour)
		_ = m.Waits(t.Context(), io.Discard)
	}
	stay(m, "given up")
	if s := m.stuck(t); !strings.Contains(s, "did not come to its end") || strings.Contains(s, "is the earlier one") {
		t.Error(s)
	}
	m.state.Unfinished = false
	if out, code := m.screen(t, "network revert"); code != 0 || m.exists(waitFile) || m.stuck(t) != "" {
		t.Error(out)
	}
	m.asBefore(t)
	// a commit of the web interface that is not finished: no change begins, and the certificates of an earlier one wait too
	m, _ = backedUp(t, nil)
	m.state.Unfinished = true
	if out, code := m.screen(t, "network web-allow 10.0.0.0/8"); code != exitFailed || slices.ContainsFunc(m.ran("systemctl"), func(p Proc) bool { return slices.Contains(p.Args, "stop") }) {
		t.Error(out)
	}
	m, _ = givenUp(t)
	m.state.Version, m.state.By, m.state.Pending, m.state.Files, m.state.Unfinished = 9, "vera", false, []string{"/etc/osbc/tls/sip.key"}, true
	if err := m.Waits(t.Context(), io.Discard); !errors.Is(err, errUnfinished) || !m.exists(waitFile) || !m.exists("/etc/osbc/tls/new.key") {
		t.Error(err)
	}
	m.state.Unfinished = false
	if err := m.Waits(t.Context(), io.Discard); err != nil || m.exists(waitFile) || m.exists("/etc/osbc/tls/new.key") {
		t.Error(err)
	}
	// nor does the way out of a damaged journal go past it
	m = unfinished(t, true)
	m.put(t, waitFile, "{")
	if out, code := m.screen(t, "network revert"); code != exitFailed || !m.exists("/etc/osbc/tls/.was-sip.key") || !m.exists("/etc/osbc/tls/new.key") || !m.exists(waitFile) {
		t.Error(out)
	}
}

// A repair of a change that was given up is cut off at every place.
func TestEveryCutOfARepairEndsWhole(t *testing.T) {
	for _, line := range []string{"network web-allow 10.0.0.0/8", "config rollback 7", "network revert"} {
		t.Run(line, func(t *testing.T) {
			t.Parallel()
			m, back := givenUp(t)
			m.state.Pending = false
			m.boots(t, "one")
			first, state, now, say := m.dir+"-first", m.state, m.Now, m.say
			if err := os.CopyFS(first, os.DirFS(m.dir)); err != nil {
				t.Fatal(err)
			}
			for n := 1; ; n++ {
				m.state, m.Now = state, now
				if err := errors.Join(os.RemoveAll(m.dir), os.CopyFS(m.dir, os.DirFS(first))); err != nil {
					t.Fatal(err)
				}
				*back = line != "network web-allow 10.0.0.0/8"
				i, went, where := 0, false, ""
				at := func(what string) error {
					if went {
						return errExit
					}
					if i++; i == n {
						went, where = true, what
						m.save(t)
						return errExit
					}
					return nil
				}
				m.powerAt = func(op, p string) error { return at(op + " " + strings.TrimPrefix(p, m.dir)) }
				m.say = func(p Proc) (string, error) {
					if p.Prog == "osbc-api" && p.Args[0] == "config" && p.Args[1] != "state" && !slices.Contains(p.Args, "-check") {
						if err := at(strings.Join(p.Args, " ")); err != nil {
							return "", err
						}
					}
					return say(p)
				}
				out, _ := m.screen(t, line)
				m.powerAt, m.say = func(string, string) error { return nil }, say
				if !went {
					m.certsFit(t, "without a cut")
					if m.exists(waitFile) || n < 5 {
						t.Error("not at its end after", n-1, "cuts:", out)
					}
					return
				}
				m.load(t)
				m.boots(t, "two")
				if err := m.WaitsBoot(t.Context()); err != nil {
					t.Error(where, err)
				}
				m.certsFit(t, where+" (start)")
				if !m.exists(waitFile) && m.stuck(t) != "" {
					t.Error(where, "an alarm without a journal")
				}
				*back = true
				m.later(2 * time.Hour)
				_ = m.Waits(t.Context(), io.Discard)
				m.certsFit(t, where+" (timer)")
				if m.exists(waitFile) {
					if o, code := m.screen(t, "network revert"); code != 0 {
						t.Error(where, "revert:", o)
					}
				}
				m.certsFit(t, where+" (end)")
				if m.exists(waitFile) || m.stuck(t) != "" {
					t.Error(where, "not at its end")
				}
				m.leftovers(t)
			}
		})
	}
}
