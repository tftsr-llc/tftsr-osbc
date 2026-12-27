// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// callsUp makes the machine one that is set up, with that many calls.
func (m *machine) callsUp(t *testing.T, n int) {
	t.Helper()
	m.CallsUp = nil // as on an SBC
	m.put(t, apiConf, "x")
	now := m.Now()
	b, err := json.Marshal(sigstatus.Status{Version: 1, Time: now, Kamailio: sigstatus.Service{Present: true, Active: true, State: "active"}, Dialogs: &sigstatus.DialogsInfo{Time: now, Count: n}})
	if err != nil {
		t.Fatal(err)
	}
	m.put(t, sigstatus.DefaultFile, string(b))
}

// paste is the text of a command that reads one.
func paste(line string) string {
	if strings.HasPrefix(line, "config import paste") {
		return "{}"
	}
	return ""
}

func TestWhatWouldCutLiveAudioTakesThePhraseInTheConsole(t *testing.T) {
	const phrase = "3 CALLS LOSE THEIR AUDIO"
	for _, command := range []string{"ha leave", "service restart ha", "service restart media", "config rollback 3", "config import paste", "config import usb a.json", "network revert", "upgrade recover"} {
		ask := func(m *machine, line, said string) (string, int) {
			return m.ask(t, console.Request{Words: strings.Fields(line), Confirmed: true, Phrase: said, Source: "console tty1", Paste: paste(line)})
		}
		for _, c := range []struct{ line, said string }{{command, ""}, {command + " anyway", ""}, {command + " anyway", "2 CALLS LOSE THEIR AUDIO"}, {command + " anyway", "hunter2"}, {command, phrase}} {
			m := newMachine(t)
			m.callsUp(t, 3)
			out, code := ask(m, c.line, c.said)
			if code == exitOK || len(m.procs) != 0 {
				t.Fatalf("%q %q: %d %s %+v", c.line, c.said, code, out, m.procs)
			}
			ev := m.events[len(m.events)-1]
			if ev.Detail["audio_calls"] != "3" || ev.Detail["audio_emergency_calls"] != "unknown" || ev.Detail["confirmed"] != "" {
				t.Fatalf("%q %q: %+v", c.line, c.said, ev)
			}
			if !strings.Contains(out, `"`+phrase+`"`) || !strings.Contains(out, "911") || !strings.Contains(out, command+" anyway") {
				t.Fatalf("%q %q: %s", c.line, c.said, out)
			}
			for _, v := range ev.Detail {
				if strings.Contains(v, "hunter2") {
					t.Fatalf("what was typed is in the record: %+v", ev)
				}
			}
		}
		m := newMachine(t)
		m.callsUp(t, 3)
		out, _ := ask(m, command+" anyway", phrase)
		if ev := m.events[len(m.events)-1]; ev.Detail["confirmed"] != phrase || ev.Detail["audio_calls"] != "3" || strings.Contains(out, "nothing was done:") {
			t.Fatalf("%q: %s %+v", command, out, ev)
		}
		// with nothing to lose nobody is asked
		m = newMachine(t)
		m.callsUp(t, 0)
		if out, _ := ask(m, command, ""); strings.Contains(out, "lose their audio") {
			t.Fatalf("%q: %s", command, out)
		}
	}
	// restart and poweroff wait for the calls (shutdown_test.go); the phrase is for the forced form, which does not
	for _, command := range []string{"restart", "poweroff"} {
		m := newMachine(t)
		m.callsUp(t, 3)
		if out, code := m.line(t, command+" anyway"); code == exitOK || len(m.procs) != 0 || !strings.Contains(out, `"`+phrase+`"`) {
			t.Fatalf("%s: %d %s", command, code, out)
		}
	}
	// what cuts no audio is not asked about
	m := newMachine(t)
	m.callsUp(t, 3)
	if out, code := m.line(t, "service restart api"); code != exitOK && strings.Contains(out, "audio") {
		t.Fatalf("%d %s", code, out)
	}
	// calls that cannot be counted are calls that may be lost
	m = newMachine(t)
	m.CallsUp = nil
	m.put(t, apiConf, "x")
	if out, code := m.line(t, "poweroff anyway"); code == exitOK || !strings.Contains(out, "CALLS MAY LOSE THEIR AUDIO") || len(m.procs) != 0 {
		t.Fatalf("%d %s", code, out)
	}
}

func TestTheStandbyAndAConfirmedHandOverAreStoppedWithoutAPhrase(t *testing.T) {
	for name, c := range map[string]struct {
		status string
		asks   bool
	}{
		"the standby":                   {`"role":"standby","term":2`, false},
		"the standby has all the media": {`"role":"active","term":2,"pair":{"quiesced":false,"peer":{"role":"standby","quiesced":"no","paths":[{"name":"link","up":true},{"name":"second","up":true}]},"switchover":{"state":"idle"},"media":{"state":"complete","missing":0,"emergency":0}}`, false},
		"the standby lacks two":         {`"role":"active","term":2,"pair":{"quiesced":false,"peer":{"role":"standby","quiesced":"no","paths":[{"name":"link","up":true},{"name":"second","up":true}]},"switchover":{"state":"idle"},"media":{"state":"incomplete","missing":2,"emergency":1}}`, true},
	} {
		m := newMachine(t)
		m.callsUp(t, 9)
		m.put(t, "/etc/osbc-ha-runtime/runtime.json", "{}")
		m.haStatus(t, `{"time":`+strconv.Quote(m.Now().Format("2006-01-02T15:04:05Z"))+`,"conditions":[],`+c.status+`}`)
		out, code := m.line(t, "poweroff anyway")
		if (code != exitOK) != c.asks {
			t.Errorf("%s: %d %s", name, code, out)
		}
		if c.asks && (!strings.Contains(out, "2 CALLS LOSE THEIR AUDIO") || !strings.Contains(out, "1 of them emergency")) {
			t.Errorf("%s: %s", name, out)
		}
	}
}

// haStatus is the status file of the HA service, in a folder that others cannot write to.
func (m *machine) haStatus(t *testing.T, s string) {
	t.Helper()
	const path = "/run/osbc-ha/status.json"
	m.put(t, path, s)
}

// A session of the media relay without a call record that carries audio is asked about like a call, and a 911 one with the 911 phrase.
func TestASessionWithoutACallRecordThatCarriesAudioTakesThePhraseInTheConsole(t *testing.T) {
	const sos = relay.ConfirmReleaseEmergency
	for _, command := range []string{"restart anyway", "poweroff anyway", "ha leave", "service restart ha", "service restart media", "config rollback 3", "config import paste", "config import usb a.json", "network revert", "upgrade recover"} {
		for _, c := range []struct {
			left   relay.Leftovers
			phrase string
		}{
			{relay.Leftovers{Sessions: 1}, "1 CALL LOSES ITS AUDIO"},
			{relay.Leftovers{Sessions: 1, Emergency: 1}, sos},
			{relay.Leftovers{Sessions: -1}, "CALLS MAY LOSE THEIR AUDIO"},
		} {
			m := newMachine(t)
			m.callsUp(t, 0)
			m.Leftovers = func() relay.Leftovers { return c.left }
			ask := func(line, said string) (string, int) {
				return m.ask(t, console.Request{Words: strings.Fields(line), Confirmed: true, Phrase: said, Source: "console tty1", Paste: paste(line)})
			}
			out, code := ask(command, "")
			said := strings.TrimSuffix(command, " anyway") + " anyway"
			if code == exitOK || len(m.procs) != 0 || !strings.Contains(out, `"`+c.phrase+`"`) {
				t.Fatalf("%q: %d %s", command, code, out)
			}
			out, _ = ask(said, c.phrase)
			if ev := m.events[len(m.events)-1]; ev.Detail["confirmed"] != c.phrase || strings.Contains(out, "nothing was done:") {
				t.Fatalf("%q: %s %+v", command, out, ev)
			}
		}
	}
	// the standby carries no audio and the relay is not asked
	m := newMachine(t)
	m.callsUp(t, 0)
	m.put(t, "/etc/osbc-ha-runtime/runtime.json", "{}")
	m.haStatus(t, `{"time":`+strconv.Quote(m.Now().Format("2006-01-02T15:04:05Z"))+`,"conditions":[],"role":"standby","term":2}`)
	m.Leftovers = func() relay.Leftovers { t.Error("asked"); return relay.Leftovers{Sessions: 1} }
	if out, _ := m.line(t, "ha leave"); strings.Contains(out, "lose") {
		t.Fatal(out)
	}
}
