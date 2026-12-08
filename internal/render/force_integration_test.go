// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render_test

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// force quiesces and forces a running SBC with the code of the helper itself.
func force(t *testing.T, s render.ForcedSBC) {
	t.Helper()
	h := &maint.Helper{Root: t.TempDir(), StateDir: t.TempDir(), Now: time.Now, Sleep: time.Sleep, Run: func(name string, args ...string) ([]byte, error) {
		if name == "systemctl" {
			return []byte("ActiveState=active\n"), nil
		}
		return []byte(s.Kamcmd(args[2:]...)), nil // without -s: the harness names its own socket
	}}
	if err := h.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	if err := h.Force(); err != nil {
		t.Fatal(err)
	}
}

func gone(t *testing.T, s render.ForcedSBC) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		stats := s.Kamcmd("stats.get_statistics", "dialog:")
		if s.Slots() == 0 && strings.Contains(stats, "dialog:active_dialogs = 0") && strings.Contains(stats, "dialog:early_dialogs = 0") {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d call slots, and:\n%s", s.Slots(), stats)
		}
	}
}

func TestAForceHangsUpAnAnsweredCallOnBothSides(t *testing.T) {
	s := render.StartForForce(t)
	result := s.Probe("forced-end")
	s.WaitFor("established", 20*time.Second)
	force(t, s)
	if got := result(); got != "trunk=BYE caller=BYE" {
		t.Errorf("%s", got)
	}
	gone(t, s)
}

func TestAForceCancelsARingingCall(t *testing.T) {
	for _, scenario := range []string{"forced-ringing", "forced-ringing-update"} {
		t.Run(scenario, func(t *testing.T) {
			s := render.StartForForce(t)
			result := s.Probe(scenario)
			s.WaitFor("established", 20*time.Second)
			force(t, s)
			if got := result(); got != `trunk=CANCEL caller="SIP/2.0 487 Request Terminated"` {
				t.Errorf("%s", got)
			}
			gone(t, s)
		})
	}
}

func TestAForceOfAnSBCWithoutCallsIsDone(t *testing.T) {
	force(t, render.StartForForce(t))
}
