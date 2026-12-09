// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func preemptConfig(c *config.Config) {
	emergencyCfg(8, 200, "")(c)
	c.Trunks[0].MaxCalls, c.Trunks[0].Preemption = 3, true
	c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
}

// A trunk capped at 3 calls with preemption: the regular call over the cap gets the plain 503; an emergency call at the cap ends the call that
// rings (CANCEL, the caller gets 487), then the newest answered regular call (BYE to both legs), each with the Reason of RFC 4411, and reaches the trunk at
// once; with only emergency calls left it is refused with 503 "Emergency Call Failed" and Retry-After 1; no emergency call is ever ended.
func TestAnEmergencyCallAtTheCapEndsRegularCallsNewestFirst(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, nil)
	got := s.probe("preempt")
	for _, want := range []string{
		"D=503,trunk=false",
		"E:cancel=true,noReason=true",
		"E:c487=true,eAtTrunk=true,e200=true",
		"F:byeTrunk=true,reason=preemption;cause=3;text=\"GenericPreemption\",byeCaller=true,reason=preemption;cause=3;text=\"GenericPreemption\",leak=false",
		"F:fAtTrunk=true,noByeForA=true",
		"G:byeTrunk=true,byeCaller=true,gAtTrunk=true,noByeForEmergency=true",
		`H:first="SIP/2.0 503 Emergency Call Failed",retryAfter=1,hAtTrunk=false`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
	for name, want := range map[string]string{"preempt_early": "value: 1", "preempt_established": "value: 2", "preempt_failed": "value: 1", "cac_refused": "value: 1", "cac_refused_emergency": "value: 1"} {
		if out := s.kamcmd("htable.get", "stats", name); !strings.Contains(out, want) {
			t.Errorf("%s = %q, want %q", name, out, want)
		}
	}
}

// Without preemption the same trunk refuses an emergency call at the cap with the plain 503, as before, and ends no call.
func TestWithoutPreemptionAnEmergencyCallAtTheCapIsRefusedAsBefore(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		preemptConfig(c)
		c.Trunks[0].Preemption = false
	}, nil)
	got := s.probe("preempt")
	if !strings.Contains(got, "E:cancel=false") || !strings.Contains(got, "eAtTrunk=false") || strings.Contains(got, "Emergency Call Failed") {
		t.Errorf("an emergency call at the cap preempted without the option:\n%s", got)
	}
}

// Mutation: a registry that takes in emergency calls too would let an emergency call be ended; the kill's own check is the second guard. With the
// registration guard removed, an emergency call is registered, and the probe sees a BYE for one (the kill's flag check is removed as well).
func TestThePreemptProbeSeesAnEmergencyCallAmongTheVictims(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, func(f Files) {
		f["kamailio.cfg"] = strings.ReplaceAll(f["kamailio.cfg"], "if (!isflagset(2)) {\n\t\t\troute(PV_ADD_1);", "if (1) {\n\t\t\troute(PV_ADD_1);")
		f["kamailio.cfg"] = strings.ReplaceAll(f["kamailio.cfg"], `if ($dlg_var(emergency) == "1") {`, `if ($dlg_var(emergency) == "never") {`)
	})
	got := s.probe("preempt")
	if strings.Contains(got, "noByeForEmergency=true") {
		t.Errorf("the probe does not see an emergency call ended:\n%s", got)
	}
}

// Mutation: with the newest-first choice turned to the oldest, the answered call that is ended is A, not B.
func TestThePreemptProbeSeesTheOldestCallChosen(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, func(f Files) {
		f["kamailio.cfg"] = strings.ReplaceAll(f["kamailio.cfg"], "if ($var(kn) > $var(bx)) {", "if ($var(bx) == 0 || $var(kn) < $var(bx)) {")
	})
	got := s.probe("preempt")
	if strings.Contains(got, "F:byeTrunk=true") && strings.Contains(got, "F:fAtTrunk=true,noByeForA=true") {
		t.Errorf("the probe does not see the oldest call chosen:\n%s", got)
	}
}

// Mutation: without the check of the emergency flag, and with the registration open, ... (see above); and without the preemption's Reason the probe sees no Reason.
func TestThePreemptProbeSeesAMissingReason(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, func(f Files) {
		f["kamailio.cfg"] = strings.ReplaceAll(f["kamailio.cfg"], "append_hf(", "xlog(")
	})
	got := s.probe("preempt")
	if strings.Contains(got, `F:byeTrunk=true,reason=preemption;cause=3;text="GenericPreemption"`) {
		t.Errorf("the probe does not see the Reason missing:\n%s", got)
	}
}
