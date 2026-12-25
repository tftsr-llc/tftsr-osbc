// SPDX-License-Identifier: AGPL-3.0-only

package maint

import (
	"slices"
	"testing"
	"time"
)

// A ringing call that has no transaction (a copy of the other node's) cannot be cancelled: its dialog is removed, and that is asked once.
func TestEndCallRemovesAnUnansweredDialogWithNoTransaction(t *testing.T) {
	r, c := forceRig(t, dialog{id: 1, call: "orphan@x", state: 2})
	c.orphan = map[string]bool{"orphan@x": true}
	r.h.ForceBudget = time.Minute
	if err := r.h.EndCall("orphan@x"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"orph7:1|tag1|orphan@x"}; !slices.Equal(c.noted, want) {
		t.Errorf("%q", c.noted)
	}
}

// A CANCEL that fails for another reason says nothing about the transaction: the dialog is not removed.
func TestEndCallRemovesNothingWhenTheCancelIsRefused(t *testing.T) {
	r, c := forceRig(t, dialog{id: 1, call: "a@x", state: 2})
	c.refuse["a@x"] = true
	if err := r.h.EndCall("a@x"); err == nil {
		t.Fatal("the call is said to be gone")
	}
	if len(c.noted) != 0 {
		t.Errorf("%q", c.noted)
	}
}

// A dialog made just now is not taken for an orphan, whatever tm.cancel says: its transaction may not be there yet.
func TestEndCallDoesNotRemoveADialogMadeJustNow(t *testing.T) {
	r, c := forceRig(t, dialog{id: 1, call: "new@x", state: 2})
	c.orphan = map[string]bool{"new@x": true}
	c.young = map[int]bool{1: true}
	if err := r.h.EndCall("new@x"); err == nil {
		t.Fatal("the call is said to be gone")
	}
	if len(c.noted) != 0 {
		t.Errorf("%q", c.noted)
	}
}
