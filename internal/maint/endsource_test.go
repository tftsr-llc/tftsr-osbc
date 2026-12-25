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
