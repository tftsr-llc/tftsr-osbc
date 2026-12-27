// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// A forced upgrade needs the phrase of its risks; nothing runs without it, and the record has who accepted it and from where.
func TestAForcedUpgradeInTheConsoleNeedsTheRisksAccepted(t *testing.T) {
	for _, command := range []string{"upgrade apply usb", "upgrade apply upload"} {
		ask := func(m *machine, said string) (string, int) {
			return m.ask(t, console.Request{Words: strings.Fields(command + " anyway"), Confirmed: true, Phrase: said, Source: "192.0.2.7"})
		}
		for _, said := range []string{"", "3 CALLS LOSE THEIR AUDIO", "hunter2"} {
			m := newMachine(t)
			out, code := ask(m, said)
			if code == exitOK || len(m.procs) != 0 {
				t.Fatalf("%q %q: %d %s %+v", command, said, code, out, m.procs)
			}
			for _, want := range []string{"nothing was done", "911", "check that the SBC and its audio work", `"` + upgrade.ForcePhrase + `"`, command + " anyway"} {
				if !strings.Contains(out, want) {
					t.Fatalf("%q %q: no %q in %s", command, said, want, out)
				}
			}
			ev := m.events[len(m.events)-1]
			if ev.Detail["force_confirmed"] != "" || ev.Detail["forced"] != "" {
				t.Fatalf("%+v", ev)
			}
			for _, v := range ev.Detail {
				if strings.Contains(v, "hunter2") {
					t.Fatalf("what was typed is in the record: %+v", ev)
				}
			}
		}
		m := newMachine(t)
		m.say = func(p Proc) (string, error) {
			if p.Prog == "helper" { // the upload has no helper to answer it here
				return "no release", errors.New("refused")
			}
			return "", nil
		}
		out, _ := ask(m, upgrade.ForcePhrase)
		ev := m.events[0]
		if ev.Detail["forced"] != "true" || ev.Detail["force_confirmed"] != upgrade.ForcePhrase || ev.Source != "192.0.2.7" || ev.Actor == "" || strings.Contains(out, "nothing was done:") {
			t.Fatalf("%q: %s %+v", command, out, m.events)
		}
	}
}

func TestTheForcedUpgradeRunsTheToolWithTheAcceptedPhrase(t *testing.T) {
	want := []string{"apply", "-iso", "/m", "-drain-wait", "30m", "-force", "-accept", upgrade.ForcePhrase}
	if got := upgradeArgs("apply", "/m", upgrade.ForcePhrase); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if got := upgradeArgs("apply", "/m", ""); slices.Contains(got, "-force") {
		t.Errorf("%q", got)
	}
}

// The upload goes through the helper of the web upgrade, as the management service: the phrase goes with it.
func TestAForcedUpgradeOfTheUploadedImageTellsTheHelper(t *testing.T) {
	for _, forced := range []bool{false, true} {
		m := newMachine(t)
		m.say = func(p Proc) (string, error) {
			if p.Prog == "helper" {
				return "refused for the test", errors.New("refused")
			}
			return "", nil
		}
		line, said := "upgrade apply upload", ""
		want := []string{"as-api", "upgrade-apply"}
		if forced {
			line, said, want = line+" anyway", upgrade.ForcePhrase, append(want, upgrade.ForcePhrase)
		}
		m.ask(t, console.Request{Words: strings.Fields(line), Confirmed: true, Phrase: said, Source: "console tty1"})
		ran := m.ran("helper")
		if len(ran) != 1 || !slices.Equal(ran[0].Args, want) || !slices.Contains(ran[0].Env, "OSBC_SOURCE=console tty1") || ran[0].Actor == "" {
			t.Errorf("forced %v: %+v", forced, ran)
		}
	}
}
