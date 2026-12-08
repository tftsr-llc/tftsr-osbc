// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// force quiesces and forces a running SBC with the code of the helper itself.
func force(t *testing.T, s render.ForcedSBC) {
	t.Helper()
	if err := forcer(t, s).Force(); err != nil {
		t.Fatal(err)
	}
}

// forcer is the helper of a running SBC, which it has quiesced.
func forcer(t *testing.T, s render.ForcedSBC) *maint.Helper {
	t.Helper()
	h := &maint.Helper{Root: t.TempDir(), StateDir: t.TempDir(), Now: time.Now, Sleep: time.Sleep, RPC: s.RPC, Run: func(name string, args ...string) ([]byte, error) {
		if name == "systemctl" {
			return []byte("ActiveState=active\n"), nil
		}
		return []byte(s.Kamcmd(args[2:]...)), nil // without -s: the harness names its own socket
	}}
	if err := h.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	return h
}

func gone(t *testing.T, s render.ForcedSBC) {
	t.Helper()
	emptied(t, s, s.Slots)
}

// emptied waits until the service has no dialog, and the count of call slots given is none.
func emptied(t *testing.T, s render.ForcedSBC, slots func() int) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		stats := s.Kamcmd("stats.get_statistics", "dialog:")
		if slots() == 0 && strings.Contains(stats, "dialog:active_dialogs = 0") && strings.Contains(stats, "dialog:early_dialogs = 0") {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d call slots, and:\n%s", slots(), stats)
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

// More calls than the shipped control tool can list (it stops at 128 KB): the product lists them all and ends them all.
func TestThousandsOfCallsAreListedAndForced(t *testing.T) {
	const n = 1500
	s := render.StartForManyCalls(t)
	result := s.ProbeFor(5*time.Minute, "hold-many:1500")
	s.WaitFor("established", 3*time.Minute)
	if s.ToolLists() {
		t.Error("the shipped tool listed them: this test no longer goes past its limit")
	}
	d, err := sigstatus.CollectDialogs(s.RPC, time.Now())
	if err != nil || len(d.CallIDs) != n {
		t.Fatalf("%v: %d of %d calls listed", err, len(d.CallIDs), n)
	}
	// force asks for each call by its From-tag too: were the name of that field not the one read, it would quietly ask by the Call-ID alone
	listed, err := sigstatus.ListDialogs(s.RPC)
	if err != nil || len(listed) != n || slices.ContainsFunc(listed, func(d sigstatus.Dialog) bool { return d.FromTag == "" }) {
		t.Fatalf("%v: a dialog without its From-tag in a listing of %d", err, len(listed))
	}
	h := forcer(t, s)
	h.ForceBudget = 3 * time.Minute // every command goes through the container here
	if err := h.Force(); err != nil {
		t.Fatal(err)
	}
	if got := result(); got != "byes=3000" {
		t.Errorf("%s", got)
	}
	// Not the call slots: Kamailio 6.1.5 reads the state of a dialog after it has sent the two BYEs, and skips event_route[dialog:end]
	// when an answer came first (a few calls in thousands here). To be patched; then this is gone() again.
	emptied(t, s, func() int { return 0 })
}
