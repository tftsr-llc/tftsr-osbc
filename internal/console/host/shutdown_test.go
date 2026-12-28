// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/shutdown"
)

func (m *machine) commands() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var l []string
	for _, p := range m.procs {
		l = append(l, p.Prog+" "+strings.Join(p.Args, " "))
	}
	return strings.Join(l, "; ")
}

// restart and poweroff wait for the calls first, and need no phrase for that: nothing is cut while they wait.
func TestRestartAndPoweroffWaitForTheCallsFirst(t *testing.T) {
	for command, want := range map[string]string{"restart": "reboot", "poweroff": "poweroff"} {
		m := newMachine(t)
		m.callsUp(t, 3)
		out, code := m.line(t, command)
		if code != exitOK || m.commands() != "systemctl is-system-running; osbc-maint shutdown-wait; systemctl is-system-running; systemctl --no-block "+want {
			t.Fatalf("%s: %d %q %s", command, code, m.commands(), out)
		}
		m.mu.Lock()
		limit := m.procs[1].Limit
		m.mu.Unlock()
		if limit <= 3600e9 {
			t.Errorf("the wait would be ended after %s", limit)
		}
	}
}

// anyway is the forced command: it ends a wait that runs, and waits for nothing itself. It takes the phrase when calls are cut.
func TestAnywayDoesNotWait(t *testing.T) {
	m := newMachine(t)
	m.callsUp(t, 3)
	out, code := m.ask(t, console.Request{Words: []string{"poweroff", "anyway"}, Confirmed: true, Phrase: "3 CALLS LOSE THEIR AUDIO", Source: "console tty1"})
	if code != exitOK || m.commands() != "osbc-maint shutdown-force; systemctl is-system-running; systemctl --no-block poweroff" {
		t.Fatalf("%d %q %s", code, m.commands(), out)
	}
}

// A wait that does not end is not followed by the shutdown, and a shutdown that fails takes calls again.
func TestAShutdownThatDoesNotComeTakesCallsAgain(t *testing.T) {
	m := newMachine(t)
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-maint" && p.Args[0] == "shutdown-wait" {
			return "", errors.New("exit status 1")
		}
		return "", nil
	}
	if out, code := m.line(t, "poweroff"); code == exitOK || m.commands() != "systemctl is-system-running; osbc-maint shutdown-wait" {
		t.Fatalf("%d %q %s", code, m.commands(), out)
	}
	m = newMachine(t)
	m.say = func(p Proc) (string, error) {
		if p.Prog == "systemctl" && p.Args[0] == "--no-block" {
			return "", errors.New("exit status 1")
		}
		return "", nil
	}
	if out, code := m.line(t, "restart"); code == exitOK || m.commands() != "systemctl is-system-running; osbc-maint shutdown-wait; systemctl is-system-running; systemctl --no-block reboot; osbc-maint shutdown-abort" {
		t.Fatalf("%d %q %s", code, m.commands(), out)
	}
}

// A wait that another command forced leaves the shutdown to that command: asking too would turn its poweroff into a restart.
func TestAForcedWaitDoesNotAskForItsOwnShutdown(t *testing.T) {
	m := newMachine(t)
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-maint" && p.Args[0] == "shutdown-wait" {
			if err := shutdown.Force(m.dir, m.Now()); err != nil {
				t.Fatal(err)
			}
		}
		return "", nil
	}
	if out, code := m.line(t, "restart"); code != exitOK || m.commands() != "systemctl is-system-running; osbc-maint shutdown-wait" {
		t.Fatalf("%d %q %s", code, m.commands(), out)
	}
}

func TestRestartAndPoweroffCanBeCancelled(t *testing.T) {
	for _, command := range []string{"restart cancel", "poweroff cancel"} {
		m := newMachine(t)
		m.callsUp(t, 3)
		out, code := m.ask(t, console.Request{Words: strings.Fields(command), Source: "console tty1"}) // taking calls again asks nothing
		if code != exitOK || m.commands() != "osbc-maint shutdown-cancel" {
			t.Fatalf("%s: %d %q %s", command, code, m.commands(), out)
		}
	}
}

// The record of the command says how the wait ended and how many calls were up then.
func TestTheRecordSaysHowTheWaitEnded(t *testing.T) {
	for outcome, fails := range map[shutdown.Outcome]bool{shutdown.Limit: false, shutdown.Forced: false, shutdown.Cancelled: true} {
		m := newMachine(t)
		m.say = func(p Proc) (string, error) {
			if p.Prog == "osbc-maint" && p.Args[0] == "shutdown-wait" {
				m.put(t, "/run/osbc-shutdown/result.json", `{"time":"2026-12-23T10:00:00Z","outcome":"`+string(outcome)+`","calls":2}`)
				if fails {
					return "", errors.New("exit status 1")
				}
			}
			return "", nil
		}
		m.line(t, "poweroff")
		ev := m.events[len(m.events)-1]
		if ev.Detail["outcome"] != string(outcome) || ev.Detail["calls_left"] != "2" {
			t.Errorf("%s: %+v", outcome, ev.Detail)
		}
	}
}

// While systemd stops the system it refuses another shutdown ("destructive transaction"): nothing is asked of it, and nothing is taken back.
func TestWhileTheSystemGoesDownNothingElseIsAskedOfSystemd(t *testing.T) {
	stopping := func(p Proc) (string, error) {
		if p.Prog != "systemctl" {
			return "", nil
		}
		if p.Args[0] == "is-system-running" {
			return "stopping\n", errors.New("exit status 1")
		}
		return "", errors.New("Transaction is destructive")
	}
	for command, want := range map[string]string{
		"restart":         "systemctl is-system-running",
		"poweroff":        "systemctl is-system-running",
		"restart anyway":  "osbc-maint shutdown-force; systemctl is-system-running",
		"poweroff anyway": "osbc-maint shutdown-force; systemctl is-system-running",
	} {
		m := newMachine(t)
		m.callsUp(t, 3)
		m.say = stopping
		out, code := m.ask(t, console.Request{Words: strings.Fields(command), Confirmed: true, Phrase: "3 CALLS LOSE THEIR AUDIO", Source: "console tty1"})
		if code != exitOK || m.commands() != want || !strings.Contains(out, "going down already") {
			t.Errorf("%s: %d %q %s", command, code, m.commands(), out)
		}
	}
}
