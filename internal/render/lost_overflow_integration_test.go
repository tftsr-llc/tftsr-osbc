// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// LoST overflow in a running SBC (docs/LOST.md): a call routed by location whose chosen trunk (psap-b) cannot take it goes to the default trunk (carrier-a).

func psapBCapped(n int) func(*config.Config) {
	return func(c *config.Config) { c.Trunks[1].MaxCalls = n }
}

// stat is a counter of the signalling service (0 when it was never raised).
func (s *sbc) stat(name string) int {
	s.t.Helper()
	out, err := s.exec("kamcmd", "htable.get", "stats", name)
	if err != nil {
		return 0
	}
	m := regexp.MustCompile(`value:\s*(\d+)`).FindStringSubmatch(out)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// profileSize is the number of calls in a dialog profile.
func (s *sbc) profileSize(profile string) int {
	s.t.Helper()
	out := strings.TrimSpace(s.kamcmd("dlg.profile_get_size", profile))
	m := regexp.MustCompile(`(\d+)\s*$`).FindStringSubmatch(out)
	if m == nil {
		s.t.Fatalf("no size in %q", out)
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func (s *sbc) wantOverflow(got string, wants ...string) {
	s.t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			s.t.Errorf("want %q in\n%s", w, got)
		}
	}
}

const ovWhole = "status=200 anchored=true ack=true bye=true"

// The chosen trunk is at its limit: the call goes to the default trunk with the service URN and a Route to it, as if it had been chosen, and is a whole call
// there. The trunk's place is free again when its own call has ended.
func TestLoSTOverflowsWhenTheChosenTrunkIsFull(t *testing.T) {
	s := startLoST(t, 16, "", nil, psapBCapped(1))
	got := s.probe("lost-overflow:full")
	s.wantOverflow(got, "a=psap-b b=carrier-a ruri=urn:service:sos route=<sip:"+s.ip+":5080;transport=udp;lr> "+ovWhole+" endA=true c=psap-b")
	if n := s.stat("lost_overflow_cac"); n != 1 {
		t.Errorf("lost_overflow_cac = %d, want 1", n)
	}
	if n := s.stat("cac_refused") + s.stat("cac_refused_emergency"); n != 0 {
		t.Errorf("a call that overflowed was counted as refused (%d)", n)
	}
}

// The chosen trunk answers 503 or 408, or not at all: the call goes to the default trunk, where it is a whole call, and the chosen trunk hears nothing more of it.
func TestLoSTOverflowsWhenTheChosenTrunkFailsAtSetup(t *testing.T) {
	for _, how := range []string{"503", "500", "504", "408", "silent"} {
		t.Run(how, func(t *testing.T) {
			s := startLoST(t, 16, "", nil)
			got := s.probe("lost-overflow:" + how)
			s.wantOverflow(got, "first=psap-b second=carrier-a ruri=urn:service:sos route=<sip:"+s.ip+":5080;transport=udp;lr> "+ovWhole)
			if strings.Contains(got, "byeAtChosen") {
				t.Errorf("the chosen trunk got the hang-up: %s", got)
			}
			if n := s.stat("lost_overflow_setup"); n != 1 {
				t.Errorf("lost_overflow_setup = %d, want 1", n)
			}
		})
	}
}

// The call count moves with the call: after the overflow the chosen trunk holds none and the default trunk one, so the next call goes to the chosen trunk.
func TestLoSTOverflowMovesTheCallCount(t *testing.T) {
	s := startLoST(t, 16, "", nil, func(c *config.Config) { c.Trunks[0].MaxCalls, c.Trunks[1].MaxCalls = 1, 1 })
	got := s.probe("lost-overflow:count")
	s.wantOverflow(got, "second=carrier-a", "standing=true")
	if a, b := s.profileSize("cap_1"), s.profileSize("cap_2"); a != 1 || b != 0 {
		t.Errorf("calls held: carrier-a %d, psap-b %d, want 1 and 0", a, b)
	}
	wantCall(t, "the next call", s.probe("lost-call:urn:geo=10"), "psap-b")
}

// (The caller is told 500 where the trunk said 503: a proxy does not forward a 503.)
// A call that rang is not sent on, and neither is one that both trunks refuse: no loop, one INVITE for each trunk.
func TestLoSTOverflowGoesOnceAndNeverAfterRinging(t *testing.T) {
	s := startLoST(t, 16, "", nil)
	if got := s.probe("lost-overflow:ring"); got != "second=false final=500" {
		t.Errorf("ringing: %q", got)
	}
	if got := s.probe("lost-overflow:both"); got != "psap-b=1 carrier-a=1 psap-r=0 final=500" {
		t.Errorf("both trunks refuse: %q", got)
	}
}

// With the chosen trunk the default one there is nowhere to go: the caller gets the refusal, and nothing else is tried.
func TestLoSTOverflowWithTheDefaultTrunkChosenGoesNowhere(t *testing.T) {
	s := startLoST(t, 16, "", nil, func(c *config.Config) { c.LoST.DefaultTrunk = "psap-b" })
	if got := s.probe("lost-overflow:same"); got != "psap-b=1 carrier-a=0 psap-r=0 final=500" {
		t.Errorf("same trunk: %q", got)
	}
	// and a full one too
	s = startLoST(t, 16, "", nil, func(c *config.Config) { c.LoST.DefaultTrunk = "psap-b"; c.Trunks[1].MaxCalls = 1 })
	s.wantOverflow(s.probe("lost-overflow:full"), "b=none final=503")
}

// A CANCEL: while the default trunk has the call it is cancelled there (the caller gets 487, the chosen trunk is not asked again); before the chosen trunk's
// answer is known the call is not sent to the default trunk at all, whatever the chosen trunk then says.
func TestLoSTOverflowAndCancel(t *testing.T) {
	s := startLoST(t, 16, "", nil)
	if got := s.probe("lost-overflow:cancel"); got != "cancel200=true cancelAtDefault=true final=487 moreAtChosen=false" {
		t.Errorf("cancel at the default trunk: %q", got)
	}
	s = startLoST(t, 16, "", nil)
	if got := s.probe("lost-overflow:cancelfirst"); got != "cancel200=true cancelAtChosen=true carrier-a=false final=500" {
		t.Errorf("cancel before the answer: %q", got)
	}
}

// The caller's INVITE sent again while the call moves is absorbed by the call: no INVITE besides the two.
func TestLoSTOverflowAbsorbsRetransmissions(t *testing.T) {
	s := startLoST(t, 16, "", nil)
	if got := s.probe("lost-overflow:retx"); got != "extra=0 "+ovWhole {
		t.Errorf("retransmissions: %q", got)
	}
}

func preemptingPSAPB(c *config.Config) {
	c.Trunks[1].MaxCalls, c.Trunks[1].Preemption = 1, true
	c.Routes = append(c.Routes, config.Route{Name: "regular", Prefix: "7", Trunk: "psap-b"})
}

// The order at a full chosen trunk: an emergency call ends a regular call there when there is one (the location's PSAP is where the call belongs), and goes to the
// default trunk only when there is none to end.
func TestLoSTAnEmergencyCallPreemptsBeforeItOverflows(t *testing.T) {
	s := startLoST(t, 16, "", nil, preemptingPSAPB)
	got := s.probe("lost-overflow:preempt")
	s.wantOverflow(got, "regular=psap-b e1=psap-b e1ok=true byeTrunk=true byeCaller=true e2=carrier-a")
	for name, want := range map[string]int{"lost_overflow_cac": 1, "preempt_established": 1} {
		if n := s.stat(name); n != want && (name != "preempt_established" || s.stat("preempt_early") != want) {
			t.Errorf("%s = %d, want %d", name, n, want)
		}
	}
}

// ---- the probes must be able to fail ---------------------------------------

func weakenRoutes(t *testing.T, f Files, from, to string) {
	t.Helper()
	if !strings.Contains(f["routes.cfg"], from) {
		t.Fatalf("%q not found in routes.cfg; update this test", from)
	}
	f["routes.cfg"] = strings.ReplaceAll(f["routes.cfg"], from, to)
}

func TestProbeDetectsNoOverflowOfAFullTrunk(t *testing.T) {
	s := startLoST(t, 16, "", func(f Files) {
		weakenRoutes(t, f, "if ($var(lostcall) == 1 && $var(ovf) == 0) {", "if ($var(lostcall) == 7) {")
	}, psapBCapped(1))
	got := s.probe("lost-overflow:full")
	t.Log(got)
	if !strings.Contains(got, "b=none") {
		t.Fatalf("the probe does not see a call refused at a full trunk: %q", got)
	}
}

func TestProbeDetectsNoOverflowOfAFailedTrunk(t *testing.T) {
	s := startLoST(t, 16, "", func(f Files) {
		weaken(t, f, `if ($dlg_var(lovf) == "1" && is_method("INVITE")`, `if ($dlg_var(lovf) == "never" && is_method("INVITE")`)
	})
	got := s.probe("lost-overflow:503")
	t.Log(got)
	if !strings.Contains(got, "second=none") {
		t.Fatalf("the probe does not see a failed trunk's call go nowhere: %q", got)
	}
}

func TestProbeDetectsAnOverflowThatLoops(t *testing.T) {
	s := startLoST(t, 16, "", func(f Files) {
		weaken(t, f, `$dlg_var(lovf) = "2";`, `$dlg_var(lovf) = "1";`)
	})
	got := s.probe("lost-overflow:both")
	t.Log(got)
	if got == "psap-b=1 carrier-a=1 psap-r=0 final=500" {
		t.Fatalf("the probe does not see the call asked again and again: %q", got)
	}
}

// (No probe for the guard on a cancelled call: with the guard removed the transaction layer itself runs no failure route for a cancelled call, so the
// guard is a second line and the probe above cannot tell it from the first.)

func TestProbeDetectsAnOverflowOfACallThatRang(t *testing.T) {
	s := startLoST(t, 16, "", func(f Files) {
		weaken(t, f, `$dlg_var(lovf) == "1" && is_method("INVITE") && !t_is_canceled() && $dlg_var(progress) == $null`, `$dlg_var(lovf) == "1" && is_method("INVITE") && !t_is_canceled()`)
	})
	got := s.probe("lost-overflow:ring")
	t.Log(got)
	if !strings.Contains(got, "second=true") {
		t.Fatalf("the probe does not see a call that rang sent on: %q", got)
	}
}

func TestProbeDetectsACallCountThatStaysWithTheChosenTrunk(t *testing.T) {
	s := startLoST(t, 16, "", func(f Files) {
		weaken(t, f, `unset_dlg_profile("cap_2");`, `$var(x) = 0;`)
	}, func(c *config.Config) { c.Trunks[0].MaxCalls, c.Trunks[1].MaxCalls = 1, 1 })
	s.probe("lost-overflow:count")
	if n := s.profileSize("cap_2"); n == 0 {
		t.Fatalf("the probe does not see the chosen trunk keep the call count (%d)", n)
	}
}

func TestProbeDetectsAnOverflowBeforeThePreemption(t *testing.T) {
	s := startLoST(t, 16, "", func(f Files) {
		weakenRoutes(t, f, `if (sht_iterator_next("pvpk")) {`, `if (sht_iterator_next("pvpk") && $var(ovf) == 9) {`)
	}, preemptingPSAPB)
	got := s.probe("lost-overflow:preempt")
	t.Log(got)
	if !strings.Contains(got, "e1=carrier-a") {
		t.Fatalf("the probe does not see an emergency call overflow while a regular call could be ended: %q", got)
	}
}

// A look at the registry that is wrong (here: it always sees a call to end) must not cost the call: at the gate nobody is found, and the call goes to the default trunk.
func TestLoSTAnEmergencyCallThatFindsNobodyToEndAtTheGateOverflows(t *testing.T) {
	s := startLoST(t, 16, "", func(f Files) {
		weakenRoutes(t, f, `if (sht_iterator_next("pvpk")) {`, `if (sht_iterator_next("pvpk") || 1 == 1) {`)
	}, preemptingPSAPB)
	got := s.probe("lost-overflow:preempt")
	s.wantOverflow(got, "e1=psap-b", "e2=carrier-a")
	if n := s.stat("lost_overflow_setup"); n != 1 {
		t.Errorf("lost_overflow_setup = %d, want 1", n)
	}
}

// The look at the registry of the chosen trunk sees a call that is gone (here: it always does), nobody is found at the gate, and the default trunk is at its limit
// with a regular call: the emergency call ends that one there, and is counted once as nothing refused.
func TestLoSTAnEmergencyCallAtTheGateEndsARegularCallOnTheDefaultTrunk(t *testing.T) {
	s := startLoST(t, 16, "", func(f Files) {
		weakenRoutes(t, f, `if (sht_iterator_next("pvpk")) {`, `if (sht_iterator_next("pvpk") || 1 == 1) {`)
	}, func(c *config.Config) {
		c.Trunks[0].MaxCalls, c.Trunks[0].Preemption = 1, true
		c.Trunks[1].MaxCalls, c.Trunks[1].Preemption = 1, true
	})
	got := s.probe("lost-overflow:preempt2")
	s.wantOverflow(got, "regular=carrier-a e0=psap-b e1=carrier-a byeTrunk=true byeCaller=true")
	for _, name := range []string{"cac_refused_emergency", "preempt_failed", "lost_overflow_unavailable_emergency", "lost_overflow_unavailable"} {
		if n := s.stat(name); n != 0 {
			t.Errorf("%s = %d, want 0", name, n)
		}
	}
	if n := s.stat("lost_overflow_setup"); n != 1 {
		t.Errorf("lost_overflow_setup = %d, want 1", n)
	}
}

func TestProbeDetectsNoOverflowWhenThereIsNothingToEnd(t *testing.T) {
	// (with the gate's own fallback removed too, as the refusal at the gate is what the look at the registry prevents)
	s := startLoST(t, 16, "", func(f Files) {
		weakenRoutes(t, f, "if (isflagset(3) && $var(pvany) == 1) {", "if (isflagset(3)) {")
		weaken(t, f, "if ($dlg_var(lovf) == \"1\") {\n\t\t\t$var(ovgate) = 1;", "if ($dlg_var(lovf) == \"never\") {\n\t\t\t$var(ovgate) = 1;")
	}, preemptingPSAPB)
	got := s.probe("lost-overflow:preempt")
	t.Log(got)
	if !strings.Contains(got, "e2=none") {
		t.Fatalf("the probe does not see an emergency call refused with nobody to end: %q", got)
	}
}

func TestProbeDetectsAGateThatCannotServeTheDefaultTrunksNeed(t *testing.T) {
	s := startLoST(t, 16, "", func(f Files) {
		weakenRoutes(t, f, `if (sht_iterator_next("pvpk")) {`, `if (sht_iterator_next("pvpk") || 1 == 1) {`)
		weakenAll(t, f, "$var(ovgate) = 1;", "$var(ovgate) = 0;")
	}, func(c *config.Config) {
		c.Trunks[0].MaxCalls, c.Trunks[0].Preemption = 1, true
		c.Trunks[1].MaxCalls, c.Trunks[1].Preemption = 1, true
	})
	got := s.probe("lost-overflow:preempt2")
	t.Log(got)
	if !strings.Contains(got, "e1=none") {
		t.Fatalf("the probe does not see the call refused at the gate: %q", got)
	}
}
