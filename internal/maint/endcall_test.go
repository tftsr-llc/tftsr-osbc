// SPDX-License-Identifier: AGPL-3.0-only

package maint

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
)

// A person ends one call by its Call-ID, on a node that takes calls (no quiesce): the active node of a pair cannot be quiesced, and nothing else would end a dead call there.
func TestOneCallIsEndedByItsCallIDWithoutAQuiesce(t *testing.T) {
	h, c := forceRig(t, dialog{1, "a@x", 4}, dialog{2, "b@x", 4}, dialog{3, "c@x", 2})
	c.running = ""
	if err := h.h.EndCall("a@x"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.ended, []string{"BYE a@x"}) {
		t.Errorf("%v", c.ended)
	}
	if err := h.h.EndCall("c@x"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.ended, []string{"BYE a@x", "CANCEL c@x"}) {
		t.Errorf("%v", c.ended)
	}
}

func TestEndingACallThatIsNotThereIsRefused(t *testing.T) {
	h, c := forceRig(t, dialog{1, "a@x", 4})
	for _, id := range []string{"nobody@x", "", "a@", strings.Repeat("a", 2000)} {
		if err := h.h.EndCall(id); !errors.Is(err, applyspool.ErrRefused) {
			t.Errorf("%q: %v", id, err)
		}
	}
	if len(c.ended) != 0 {
		t.Errorf("%v", c.ended)
	}
}

// A call that stays is not reported as ended.
func TestACallThatStaysUpIsNotReportedEnded(t *testing.T) {
	h, c := forceRig(t, dialog{1, "a@x", 4})
	c.deafTo = map[string]bool{"a@x": true}
	h.h.ForceBudget = 1
	if err := h.h.EndCall("a@x"); err == nil {
		t.Error("said done")
	}
}

// The standby of a pair lists copies of the calls of the active node: a BYE from it would be sent from a node that does not have the call.
func TestACallIsNotEndedFromTheStandby(t *testing.T) {
	r := newRig(t)
	c := &calls{service: r.svc, dialogs: []dialog{{1, "a@x", 4}}, deafTo: map[string]bool{}, refuse: map[string]bool{}}
	r.h.RPC = c.rpc
	r.pair(t)
	r.haStatus(t, "standby", 1e9)
	if err := r.h.EndCall("a@x"); !errors.Is(err, applyspool.ErrRefused) || len(c.ended) != 0 {
		t.Errorf("%v %v", err, c.ended)
	}
}

// A ringing call that is cancelled is noted for the script, which answers the caller itself if the far end is silent. Once: each note starts its wait again.
func TestACancelledCallIsNotedOnce(t *testing.T) {
	h, c := forceRig(t, dialog{3, "c@x", 2})
	c.deafTo = map[string]bool{"c@x": true}
	h.h.ForceBudget = time.Second
	_ = h.h.EndCall("c@x")
	if len(c.ended) < 2 || !slices.Equal(c.noted, []string{"cxlc@x3"}) {
		t.Errorf("%d commands, noted %v", len(c.ended), c.noted)
	}
}
