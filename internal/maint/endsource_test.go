// SPDX-License-Identifier: AGPL-3.0-only

package maint

import (
	"errors"
	"slices"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
)

// A person ends every call that rings from one address: an answered one is a conversation and stays, as do the calls of other addresses.
func TestEndingASourceEndsItsRingingCallsOnly(t *testing.T) {
	r, c := forceRig(t,
		dialog{id: 1, call: "a@x", state: 2},
		dialog{id: 2, call: "b@x", state: 1},
		dialog{id: 3, call: "up@x", state: 4},
		dialog{id: 4, call: "other@x", state: 2},
	)
	c.from = map[int]string{1: "192.0.2.1", 2: "192.0.2.1", 3: "192.0.2.1", 4: "192.0.2.2"}
	if err := r.h.EndSource("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"CANCEL a@x", "CANCEL b@x"}; !slices.Equal(c.ended, want) {
		t.Errorf("%q", c.ended)
	}
	for _, bad := range []string{"", "host.example", "192.0.2.9"} {
		if err := r.h.EndSource(bad); !errors.Is(err, applyspool.ErrRefused) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// The calls a command ends are those that rang when it was given: one that arrives afterwards from the same address is left.
func TestEndingASourceLeavesCallsThatArriveLater(t *testing.T) {
	r, c := forceRig(t, dialog{id: 1, call: "a@x", state: 2})
	c.from = map[int]string{1: "192.0.2.1", 2: "192.0.2.1"}
	inner := r.h.RPC
	r.h.RPC = func(method string, args ...any) ([]any, error) {
		out, err := inner(method, args...)
		if method == "tm.cancel" && len(c.dialogs) == 1 {
			c.dialogs = append(c.dialogs, dialog{id: 2, call: "later@x", state: 2})
		}
		return out, err
	}
	if err := r.h.EndSource("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"CANCEL a@x"}; !slices.Equal(c.ended, want) {
		t.Errorf("%q", c.ended)
	}
}

// A call that is answered between the look and the act is sent no BYE.
func TestEndingASourceNeverSendsABye(t *testing.T) {
	r, c := forceRig(t, dialog{id: 1, call: "a@x", state: 2})
	c.from = map[int]string{1: "192.0.2.1"}
	reads := 0
	inner := r.h.RPC
	r.h.RPC = func(method string, args ...any) ([]any, error) {
		if method == "dlg.dlg_list" {
			if reads++; reads == 2 { // answered right after it was found ringing
				c.dialogs[0].state = 4
			}
		}
		return inner(method, args...)
	}
	if err := r.h.EndSource("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if len(c.ended) != 0 {
		t.Errorf("%q", c.ended)
	}
}
