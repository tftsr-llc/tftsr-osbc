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

// An unanswered 911 call copied to the other node is held there by nothing once its own node is lost: it is removed (by the active node's periodic sweep, or
// by a person), and gives up its license place and its call entry. A call that has its transaction is never removed, however old.
func TestAnUnansweredCallCopiedFromALostNodeIsRemoved(t *testing.T) {
	for name, remove := range map[string]func(t *testing.T, p render.OrphanPair, callID string){
		"by the sweep": func(t *testing.T, p render.OrphanPair, callID string) {
			// the role was switched over: the first node lives, with its transaction and its entries, which the removal on the second must leave
			removed, err := sigstatus.RemoveOrphans(p.RPCB, time.Now(), 0)
			if err != nil || !slices.Equal(removed, []string{callID}) {
				t.Fatalf("removed %v %v", removed, err)
			}
		},
		"by a person": func(t *testing.T, p render.OrphanPair, callID string) {
			h := &maint.Helper{Root: t.TempDir(), StateDir: t.TempDir(), Now: time.Now, Sleep: time.Sleep, RPC: p.RPCB, ForceBudget: 100 * time.Second} // the copy must first be a minute old
			p.LoseA()
			if err := h.EndCall(callID); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := render.StartOrphanPair(t)
			result := p.ProbeA("long-ring-number")
			defer result()
			p.WaitB("the other node holds the ringing call", func(dialogs, slots, licensed int) bool { return dialogs == 1 && slots == 1 && licensed == 1 })
			listed, err := sigstatus.ListDialogs(p.RPCB)
			if err != nil || len(listed) != 1 {
				t.Fatalf("%v %+v", err, listed)
			}
			// on its own node it has its transaction
			if removed, err := sigstatus.RemoveOrphans(p.RPCA, time.Now(), 0); err != nil || len(removed) != 0 {
				t.Fatalf("a ringing call was removed: %v %v", removed, err)
			}
			if removed, err := sigstatus.RemoveOrphans(p.RPCB, time.Now(), time.Hour); err != nil || len(removed) != 0 {
				t.Fatalf("a young dialog was removed: %v %v", removed, err)
			}
			remove(t, p, listed[0].CallID)
			p.WaitB("nothing is held", func(dialogs, slots, licensed int) bool { return dialogs == 0 && slots == 0 && licensed == 0 })
			if name == "by the sweep" {
				time.Sleep(3 * time.Second) // what would have been copied has arrived
				for _, table := range []string{"calls", "src"} {
					if !strings.Contains(p.KamcmdA("htable.dump", table), "name:") {
						t.Errorf("the first node lost its entry of %s", table)
					}
				}
			}
		})
	}
}

// A ringing call is listed with the address it came from and when it began, and a person ends every ringing call from that address.
func TestTheRingingCallsOfASourceAreListedAndEnded(t *testing.T) {
	p := render.StartOrphanPair(t)
	result := p.ProbeA("ring-held")
	p.WaitB("the call rings", func(dialogs, _, _ int) bool { return dialogs == 1 })
	listed, err := sigstatus.ListDialogs(p.RPCA)
	if err != nil || len(listed) != 1 {
		t.Fatalf("%v %+v", err, listed)
	}
	run := func(_ string, args ...string) ([]byte, error) { return []byte(p.KamcmdA(args[2:]...)), nil }
	calls := sigstatus.Calls(run, []string{listed[0].CallID})
	if len(calls) != 1 || calls[0].Source == "" || !calls[0].Answered.IsZero() || time.Since(calls[0].Started) > time.Minute {
		t.Fatalf("%+v", calls)
	}
	h := &maint.Helper{Root: t.TempDir(), StateDir: t.TempDir(), Now: time.Now, Sleep: time.Sleep, RPC: p.RPCA, ForceBudget: 45 * time.Second}
	if err := h.EndSource(calls[0].Source); err != nil {
		t.Fatal(err)
	}
	if got := result(); got != "487" {
		t.Errorf("the caller got %q", got)
	}
	wait := time.Now().Add(20 * time.Second)
	for strings.Contains(p.KamcmdA("htable.dump", "src"), "name:") {
		if time.Now().After(wait) {
			t.Fatal("the entry of the source stays")
		}
		time.Sleep(500 * time.Millisecond)
	}
}
