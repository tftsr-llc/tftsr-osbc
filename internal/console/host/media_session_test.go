// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

func TestASessionIsReleasedInTheConsoleOnlyWithThePhrase(t *testing.T) {
	m := newMachine(t)
	if out, code := m.line(t, "media sessions"); code != exitOK || len(m.procs) != 1 || !slices.Equal(m.procs[0].Args, []string{"sessions"}) {
		t.Fatal(code, out, m.procs)
	}
	q := console.Request{Words: []string{"media", "release", "a@h", "1700000000"}, Confirmed: true}
	if _, code := m.ask(t, q); code != exitUsage {
		t.Error("without a phrase:", code)
	}
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-maint" && p.Args[0] == "release-session" {
			return "osbc-maint: last packet at the release: 2026-12-23T09:59:58Z\nosbc-maint: release done\n", nil
		}
		return "", nil
	}
	q.Secret = "yes"
	if out, code := m.ask(t, q); code != exitFailed || !strings.Contains(out, "nothing was released") || len(m.procs) != 1 {
		t.Error("another phrase:", code, out)
	}
	for _, phrase := range []string{relay.ConfirmRelease, relay.ConfirmReleaseEmergency} {
		q.Secret = phrase
		if out, code := m.ask(t, q); code != exitOK || !slices.Equal(m.procs[len(m.procs)-1].Args, []string{"release-session", "-call-id", "a@h", "-confirm", phrase, "-seen", "1700000000"}) {
			t.Error(code, out, m.procs)
		}
	}
	if rec := fmt.Sprintf("%+v", m.events[len(m.events)-1]); !strings.Contains(rec, "last_packet_at_release") || !strings.Contains(rec, "2026-12-23T09:59:58Z") {
		t.Errorf("the record: %s", rec)
	}
	warning := ""
	for _, c := range console.Table {
		if c.Name == "media release" {
			warning = c.Warning
		}
	}
	if !strings.Contains(warning, "CUT") || !strings.Contains(warning, "911") || !strings.Contains(warning, "does not prove") {
		t.Errorf("the warning: %q", warning)
	}
}
