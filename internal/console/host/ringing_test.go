// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// A command of the console that changes the configuration cuts a ringing 911 call only when the person types that phrase, after the word anyway.
func TestThePhraseThatCutsARingingCallInTheConsole(t *testing.T) {
	const audio, ringing = "3 CALLS LOSE THEIR AUDIO", keepcalls.CutRingingPhrase
	forced := func(m *machine) int {
		n := 0
		for _, p := range m.procs {
			if p.Prog == "osbc-api" && slices.Contains(p.Args, "-cut-ringing") {
				n++
			}
		}
		return n
	}
	for _, command := range []string{"config rollback 3", "config import paste", "config import usb a.json"} {
		for name, c := range map[string]struct {
			line, said string
			calls      int
			want       bool
		}{
			"the phrase":                 {command + " anyway", ringing, 0, true},
			"with the one for the audio": {command + " anyway", audio + "; " + ringing, 3, true},
			"the audio only":             {command + " anyway", audio, 3, false},
			"something else":             {command + " anyway", "yes", 0, false},
			"without anyway":             {command, ringing, 0, false},
		} {
			m := newMachine(t)
			m.callsUp(t, c.calls)
			m.ask(t, console.Request{Words: strings.Fields(c.line), Confirmed: true, Phrase: c.said, Source: "console tty1", Paste: paste(c.line)})
			ev := m.events[len(m.events)-1]
			if got := ev.Detail["confirmed_911"] == ringing; got != c.want {
				t.Errorf("%s, %s: record %+v", command, name, ev)
			}
			if c.want && c.calls > 0 && ev.Detail["confirmed"] != audio {
				t.Errorf("%s, %s: the audio phrase is not in the record: %+v", command, name, ev)
			}
			if !c.want && forced(m) != 0 {
				t.Errorf("%s, %s: the change was forced: %+v", command, name, m.procs)
			}
		}
	}
	// the phrase alone does not cover audio that would be cut
	m := newMachine(t)
	m.callsUp(t, 3)
	if out, code := m.ask(t, console.Request{Words: strings.Fields("config rollback 3 anyway"), Confirmed: true, Phrase: ringing, Source: "console tty1"}); code == exitOK || len(m.procs) != 0 || !strings.Contains(out, audio) {
		t.Fatalf("%d %s", code, out)
	}
}

// The command the person typed the phrase for is passed on as forced. The way back that the console takes by itself, when the web interface does not come up
// with the change, is not: nobody has said that a call may be cut for it.
func TestOnlyWhatThePersonAskedForIsForced(t *testing.T) {
	args := func(m *machine) (out []string) {
		for _, p := range m.procs {
			if p.Prog == "osbc-api" && len(p.Args) > 1 && p.Args[0] == "config" && (p.Args[1] == "rollback" || p.Args[1] == "back") {
				out = append(out, p.Args[1]+" "+strconv.FormatBool(slices.Contains(p.Args, "-cut-ringing")))
			}
		}
		return out
	}
	ask := func(m *machine, line, said string) (string, int) {
		return m.ask(t, console.Request{Words: strings.Fields(line), Confirmed: true, Phrase: said, Source: "console tty1"})
	}
	m := newMachine(t)
	m.store(t, nil)
	if out, code := ask(m, "config rollback 7 anyway", keepcalls.CutRingingPhrase); code != exitOK || !slices.Equal(args(m), []string{"rollback true"}) {
		t.Fatalf("%d %s %v", code, out, args(m))
	}
	m = newMachine(t)
	m.store(t, nil)
	if out, code := ask(m, "config rollback 7", ""); code != exitOK || !slices.Equal(args(m), []string{"rollback false"}) {
		t.Fatalf("%d %s %v", code, out, args(m))
	}
	m = newMachine(t)
	m.store(t, nil)
	m.api = func(a string) error {
		if a != "10.0.0.5:8443" {
			return errors.New("no answer")
		}
		if len(args(m)) == 1 {
			return errors.New("no answer with the change")
		}
		return nil
	}
	ask(m, "config rollback 7 anyway", keepcalls.CutRingingPhrase)
	got := args(m)
	if len(got) < 2 || got[0] != "rollback true" || slices.ContainsFunc(got[1:], func(s string) bool { return strings.HasSuffix(s, "true") }) {
		t.Fatalf("%v", got)
	}
}

// A commit that did not come to its end, and waits because a 911 call rings, can be put right from the console: network revert, and with anyway and the phrase
// although the call is cut.
func TestNetworkRevertEndsAnUnfinishedChange(t *testing.T) {
	backs := func(m *machine) (out []string) {
		for _, p := range m.procs {
			if p.Prog == "osbc-api" && len(p.Args) > 1 && p.Args[1] == "back" {
				out = append(out, strconv.FormatBool(slices.Contains(p.Args, "-cut-ringing")))
			}
		}
		return out
	}
	for line, c := range map[string]struct {
		said string
		cut  string
	}{"network revert": {"", "false"}, "network revert anyway": {keepcalls.CutRingingPhrase, "true"}} {
		// a commit of the web interface: the console has no record of its own of it
		m := newMachine(t)
		m.store(t, nil)
		m.state.Unfinished = true
		m.ask(t, console.Request{Words: strings.Fields(line), Confirmed: true, Phrase: c.said, Source: "console tty1"})
		if got := backs(m); len(got) == 0 || got[0] != c.cut {
			t.Errorf("%s: %v %+v", line, got, m.procs)
		}
	}
	// a change of the console itself
	m := newMachine(t)
	m.store(t, func(p Proc) bool {
		if p.Prog == "osbc-api" && len(p.Args) > 1 && p.Args[1] == "rollback" {
			m.state.Unfinished = true
			return true
		}
		return false
	})
	m.ask(t, console.Request{Words: strings.Fields("config rollback 7"), Confirmed: true, Source: "console tty1"})
	before := len(backs(m))
	m.ask(t, console.Request{Words: strings.Fields("network revert anyway"), Confirmed: true, Phrase: keepcalls.CutRingingPhrase, Source: "console tty1"})
	if got := backs(m); len(got) <= before || got[before] != "true" {
		t.Errorf("%v %+v", got, m.procs)
	}
}

// The commands that ask about the audio pass on that a person asks, so what was left on other files is restarted by them. A command that does not ask, and the way
// back that the console takes by itself, do not.
func TestOnlyACommandThatAskedAboutTheAudioRestartsWhatWasLeft(t *testing.T) {
	said := func(m *machine) (out []string) {
		for _, p := range m.procs {
			if p.Prog == "osbc-api" && len(p.Args) > 1 && p.Args[0] == "config" {
				switch p.Args[1] {
				case "rollback", "back", "web-allow", "import":
					out = append(out, p.Args[1]+" "+strconv.FormatBool(slices.Contains(p.Args, "-restart-left-over")))
				}
			}
		}
		return out
	}
	ask := func(m *machine, line string) {
		m.ask(t, console.Request{Words: strings.Fields(line), Confirmed: true, Source: "console tty1"})
	}
	m := newMachine(t)
	m.store(t, nil)
	ask(m, "config rollback 7")
	if got := said(m); !slices.Equal(got, []string{"rollback true"}) {
		t.Fatal(got)
	}
	m = newMachine(t)
	m.store(t, nil)
	ask(m, "network web-allow 10.0.0.0/8")
	if got := said(m); len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return strings.HasSuffix(s, "true") }) {
		t.Fatal(got)
	}
	m = newMachine(t)
	m.store(t, nil)
	m.api = func(a string) error {
		if a != "10.0.0.5:8443" {
			return errors.New("no answer")
		}
		if len(said(m)) == 1 {
			return errors.New("no answer with the change")
		}
		return nil
	}
	ask(m, "config rollback 7")
	got := said(m)
	if len(got) < 2 || got[0] != "rollback true" || slices.ContainsFunc(got[1:], func(s string) bool { return strings.HasSuffix(s, "true") }) {
		t.Fatalf("%v", got)
	}
}
