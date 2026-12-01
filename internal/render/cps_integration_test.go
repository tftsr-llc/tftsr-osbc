// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func cpsConfig(c *config.Config) {
	emergencyCfg(8, 200, "")(c)
	c.Trunks[0].MaxCPS, c.Trunks[0].CPSBurst = 2, 3
	c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
}

// A trunk limited to 2 calls a second with a burst of 3: a burst of 5 gets 3 through and 2 refused before the trunk is sent anything; after the
// bucket has refilled it holds the burst and no more (4 calls: 3 through, 1 refused); emergency calls are never refused and spend no token (4
// emergency calls and then 4 regular ones: all 4 admitted, and the regular ones still find 3 tokens). Each refusal is counted.
func TestARateLimitedTrunkAdmitsABurstRefusesTheRestAndRefills(t *testing.T) {
	s := startSBCConfig(t, cpsConfig, nil)
	got := s.probe("cps")
	for _, want := range []string{"first{ok=3,refused=2,trunk=3}", "second{ok=3,refused=1,trunk=3}", "regular{ok=3,refused=1,trunk=3}", "emergency{ok=4,refused=0,trunk=4}"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
	if out := s.kamcmd("htable.get", "stats", "cps_refused"); !regexp.MustCompile(`value:\s+4\b`).MatchString(out) {
		t.Errorf("cps_refused = %q, want 4", out)
	}
}

// A retransmission sets a flag that says "not a new call"; it must not survive into the next message that worker handles, or one replayed INVITE
// switches the limit off in that worker for good (and, 60 replays later, in every worker).
func TestAReplayedInviteDoesNotSwitchTheRateLimitOff(t *testing.T) {
	s := startSBCConfig(t, cpsConfig, nil)
	got := s.probe("cps-replay")
	if !strings.Contains(got, "burst{ok=3,refused=2,trunk=3}") {
		t.Errorf("after replays the limit must still hold:\n%s", got)
	}
}

// Mutation: a bucket that is not capped at the burst keeps what it earned while idle, so the second burst gets 4 through.
func TestTheRateProbeSeesAMissingBurstCap(t *testing.T) {
	s := startSBCConfig(t, cpsConfig, func(f Files) {
		f["routes.cfg"] = strings.ReplaceAll(f["routes.cfg"], "if ($var(cpstok) > 3) {", "if ($var(cpstok) > 30) {")
	})
	got := s.probe("cps")
	if !strings.Contains(got, "second{ok=4,refused=0,trunk=4}") {
		t.Errorf("without the cap on the bucket, the second burst should all get through:\n%s", got)
	}
}

// Mutation: without the emergency exemption the emergency calls, which come first in the burst, take the tokens and are refused when they run out.
func TestTheRateProbeSeesAMissingEmergencyExemption(t *testing.T) {
	s := startSBCConfig(t, cpsConfig, func(f Files) {
		f["routes.cfg"] = strings.ReplaceAll(f["routes.cfg"], "if (!isflagset(2)) {", "if (1) {")
	})
	got := s.probe("cps")
	if strings.Contains(got, "emergency{ok=4,refused=0") {
		t.Errorf("without the exemption an emergency call should be refused:\n%s", got)
	}
}

// Mutation: emergency calls that take a token but are not refused leave the regular calls of the same burst with none.
func TestTheRateProbeSeesAnEmergencyCallSpendingAToken(t *testing.T) {
	s := startSBCConfig(t, cpsConfig, func(f Files) {
		r := strings.ReplaceAll(f["routes.cfg"], "if (!isflagset(2)) {", "if (1) {")
		f["routes.cfg"] = strings.ReplaceAll(r, "if ($var(cpsok) == 0) {", "if ($var(cpsok) == 0 && !isflagset(2)) {")
	})
	got := s.probe("cps")
	if strings.Contains(got, "regular{ok=3,refused=1") || !strings.Contains(got, "emergency{ok=4,refused=0") {
		t.Errorf("emergency calls that spend tokens should starve the regular calls of their burst:\n%s", got)
	}
}
