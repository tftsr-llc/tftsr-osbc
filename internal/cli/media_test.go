// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func TestASessionIsListedAndReleasedAtATerminalAfterThePhrase(t *testing.T) {
	h := &helper{}
	e := newEnvWith(t, func(d *api.Deps) {
		d.Maintenance = &api.Maintenance{Helper: h, Record: func() (maint.Record, error) { return h.rec, nil }}
		d.Calls = func() (sigstatus.Dialogs, error) { return sigstatus.Dialogs{Time: time.Now()}, nil }
		d.HeldSessions = func() (relay.HeldList, error) {
			now := time.Now()
			return relay.HeldList{Time: now, Total: 2, Sessions: []relay.HeldSession{
				{CallID: "lost@h", Created: now.Add(-3 * time.Hour), LastPacket: now.Add(-90 * time.Second), Ports: []int{30000, 30001}},
				{CallID: "sos@h", Created: now.Add(-time.Hour), Emergency: true},
			}}, nil
		}
	})
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "media sessions")
	for _, want := range []string{"lost@h", "3h0m", "1m30s", "30000,30001", "sos@h", "EMERGENCY", "never", "as listed", "does not prove that its call is not"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is not shown:\n%s", want, out)
		}
	}
	run(t, s, "api media sessions list")
	// a script is only told
	fails(t, s, "media release lost@h", "terminal")
	s.Interactive = true
	for _, c := range []struct {
		id, typed, fails string
		warns            []string
	}{
		{"lost@h", "\n", "cancelled", []string{"cuts the audio", relay.ConfirmRelease, "3h0m", "30000,30001", "does not prove that its call is not"}},
		{"lost@h", "yes\n", "confirm must be", nil},
		{"sos@h", relay.ConfirmRelease + "\n", "EMERGENCY", []string{"EMERGENCY", relay.ConfirmReleaseEmergency}},
		{"gone@h", relay.ConfirmRelease + "\n", "not in the list", nil},
		{"lost@h", relay.ConfirmRelease + "\n", "", nil},
		{"sos@h", relay.ConfirmReleaseEmergency + "\n", "", nil},
	} {
		out.Reset()
		s.In = bufio.NewReader(strings.NewReader(c.typed))
		if c.fails != "" {
			fails(t, s, "media release "+c.id, c.fails)
		} else {
			run(t, s, "media release "+c.id)
		}
		for _, want := range c.warns {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: %q is not said:\n%s", c.id, want, out)
			}
		}
	}
	// The age is counted when it is printed, so a slow machine says more than the 5 s the relay answered.
	if !strings.Contains(out.String(), "released sos@h") || !regexp.MustCompile(`last packet at the release: ([5-9]|[1-5][0-9])s ago`).MatchString(out.String()) {
		t.Errorf("what was cut is not said:\n%s", out)
	}
	if len(h.released) != 2 {
		t.Fatalf("%q", h.released)
	}
	// never from a shortened word
	s.In = bufio.NewReader(strings.NewReader(relay.ConfirmRelease + "\n"))
	if err := s.Exec(t.Context(), "me rel lost@h"); err == nil || len(h.released) != 2 {
		t.Errorf("a shortened command released: %v %q", err, h.released)
	}
}
