// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"testing"
	"time"
)

// ForcedSBC is the harness as the test of the maintenance helper needs it. That test is in the external package render_test, because
// internal/maint imports this one.
type ForcedSBC struct {
	Kamcmd  func(args ...string) string
	Probe   func(scenario string) func() string
	WaitFor func(name string, d time.Duration)
	Slots   func() int
}

// StartForForce starts an SBC for it.
func StartForForce(t *testing.T) ForcedSBC {
	s := startSBC(t, nil)
	return ForcedSBC{Kamcmd: s.kamcmd, Probe: s.probeAsync, WaitFor: s.waitFor, Slots: s.callSlots}
}
