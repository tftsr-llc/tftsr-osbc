// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
)

// The HA service reads the helper's record in its own place only: a helper that keeps its record elsewhere (another root or state folder) must not quiesce a
// node of a pair, because the HA service would not see the quiesce and would take over a node that refuses every call.
func TestAHelperThatKeepsItsRecordElsewhereIsNotAskedToQuiesceAPairNode(t *testing.T) {
	if haOwnerFor("/", maint.DefaultStateDir) == nil {
		t.Error("the usual places have no HA owner")
	}
	for _, c := range [][2]string{{"/tmp/x", maint.DefaultStateDir}, {"/", "/tmp/y"}} {
		if haOwnerFor(c[0], c[1]) != nil {
			t.Errorf("%v", c)
		}
	}
}
