// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// A trunk capped at 3 calls with 1 kept for emergency calls: two regular calls are admitted, the third is refused before the trunk is
// sent anything, an emergency call takes the reserved place, and one more emergency call, known by its marker, is refused (the cap is
// a cap). A call that dials 911 is not: it goes on over the cap. Each is counted.
func TestACappedTrunkKeepsItsReserveForEmergencyCalls(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		emergencyCfg(8, 200, "")(c)
		c.Trunks[0].MaxCalls, c.Trunks[0].EmergencyReserved = 3, 1
		c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
	}, nil)
	got := s.probe("cac")
	for _, want := range []string{"cacA=200,trunk=true", "cacB=200,trunk=true", "cacC=503,trunk=false", "cacD=200,trunk=true", "cacE=503,trunk=false", "cacF=200,trunk=true"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
	for name, want := range map[string]string{"cac_refused": "value: 1", "cac_refused_emergency": "value: 1", "cac_exceeded_emergency": "value: 1"} {
		if out := s.kamcmd("htable.get", "stats", name); !strings.Contains(out, want) {
			t.Errorf("%s = %q, want %q", name, out, want)
		}
	}
}

// Mutation: without the reserve check a regular call takes the reserved place and the emergency call finds the cap reached.
func TestTheCapProbeSeesAMissingReserve(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		emergencyCfg(8, 200, "")(c)
		c.Trunks[0].MaxCalls, c.Trunks[0].EmergencyReserved = 3, 1
		c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
	}, func(f Files) {
		weakenRoutes(t, f, "$var(capn) >= 2", "$var(capn) >= 3")
	})
	got := s.probe("cac")
	if !strings.Contains(got, "cacC=200,trunk=true") || !strings.Contains(got, "cacD=503") {
		t.Errorf("without the reserve a regular call should take the last place and the emergency call be refused:\n%s", got)
	}
}
