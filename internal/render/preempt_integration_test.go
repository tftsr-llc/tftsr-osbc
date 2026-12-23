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
// once; with only emergency calls left, one known by its marker is refused with 503 "Emergency Call Failed" and Retry-After 1, and one that dials 911 goes on over the
// cap; no emergency call is ever ended.
func TestAnEmergencyCallAtTheCapEndsRegularCallsNewestFirst(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, nil)
	got := s.probe("preempt")
	for _, want := range []string{
		"D=503,trunk=false",
		"E:cancel=true,noReason=true",
		"E:c487=true,eAtTrunk=true,e200=true",
		"F:byeTrunk=true,reason=preemption;cause=3;text=\"GenericPreemption\",byeCaller=true,reason=preemption;cause=3;text=\"GenericPreemption\",leak=false",
		"F:fAtTrunk=true,noByeForA=true,noCancelForF=true,noByeForE=true",
		"G:byeTrunk=true,byeCaller=true,gAtTrunk=true,noEndForEmergency=true",
		`H:first="SIP/2.0 503 Emergency Call Failed",retryAfter=1,hAtTrunk=false`,
		"I:iAtTrunk=true,i200=true,noEnd=true",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
	if dump := s.kamcmd("htable.dump", "pvd"); strings.Contains(dump, "ttpvE") || strings.Contains(dump, "ttpvF") || strings.Contains(dump, "ttpvG") {
		t.Errorf("an emergency call is in the registry:\n%s", dump)
	}
	for name, want := range map[string]string{"preempt_early": "value: 1", "preempt_established": "value: 2", "preempt_failed": "value: 1", "cac_refused": "value: 1", "cac_refused_emergency": "value: 1", "cac_exceeded_emergency": "value: 1"} {
		if out := s.kamcmd("htable.get", "stats", name); !strings.Contains(out, want) {
			t.Errorf("%s = %q, want %q", name, out, want)
		}
	}
}

// Without preemption an emergency call at the cap ends no call: one that dials 911 goes on over the cap, and one known by its marker gets the plain 503.
func TestWithoutPreemptionAnEmergencyCallAtTheCapEndsNoCall(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		preemptConfig(c)
		c.Trunks[0].Preemption = false
	}, nil)
	got := s.probe("preempt")
	for _, want := range []string{"E:cancel=false", "eAtTrunk=true", "F:byeTrunk=false", "G:byeTrunk=false", `H:first="SIP/2.0 503 Service Unavailable"`, "hAtTrunk=false", "I:iAtTrunk=true,i200=true,noEnd=true"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
}

// Mutation: a registry that takes in emergency calls too would let an emergency call be ended; the kill's own check is the second guard. With the
// registration guard removed, an emergency call is registered, and the probe sees a BYE for one (the kill's flag check is removed as well).
func TestThePreemptProbeSeesAnEmergencyCallAmongTheVictims(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, func(f Files) {
		weaken(t, f, "if (!isflagset(2) && !isflagset(5)) {\n\t\t\t$var(pvinit) = 1;", "if (1) {\n\t\t\t$var(pvinit) = 1;")
		weaken(t, f, `if ($dlg_var(emergency) == "1") {`, `if ($dlg_var(emergency) == "never") {`)
	})
	got := s.probe("preempt")
	// the emergency call's own gate may take its entry first, so the registry itself is what is read: an emergency call has left details in it
	if !strings.Contains(s.kamcmd("htable.dump", "pvd"), "ttpvE") {
		t.Errorf("the probe does not see an emergency call in the registry:\n%s", got)
	}
}

// Mutation: with the newest-first choice turned to the oldest, the answered call that is ended is A, not B.
func TestThePreemptProbeSeesTheOldestCallChosen(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, func(f Files) {
		f["kamailio.cfg"] = strings.ReplaceAll(f["kamailio.cfg"], "if ($var(kn) > $var(bx)) {", "if ($var(bx) == 0 || $var(kn) < $var(bx)) {")
	})
	got := s.probe("preempt")
	if strings.Contains(got, "F:byeTrunk=true") && strings.Contains(got, "F:fAtTrunk=true,noByeForA=true,noCancelForF=true,noByeForE=true") {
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

// A call is ended only once the SBC has accepted the emergency call. With the trunk full (two answered calls and one that rings), an emergency INVITE that
// the SBC refuses for another reason ends none of them: a quiesced SBC (503), the license's limit (503), a Call-ID of a call that is up (482).
func TestAnEmergencyCallThatIsRefusedForAnotherReasonEndsNoCall(t *testing.T) {
	cases := map[string]string{
		"quiesce": "final=503 cancels=0 byes=0 invitesAtTrunk=0",
		"license": "final=503 cancels=0 byes=0 invitesAtTrunk=0",
		"loop":    "final=482 cancels=0 byes=0 invitesAtTrunk=0",
	}
	for kind, want := range cases {
		t.Run(kind, func(t *testing.T) {
			s := startSBCConfig(t, preemptConfig, nil)
			if got := s.probe("preempt-" + kind); got != want {
				t.Errorf("%s: got %q, want %q", kind, got, want)
			}
			if out := s.kamcmd("htable.get", "stats", "preempt_early"); strings.Contains(out, "value: 1") {
				t.Errorf("a ringing call was counted as preempted: %s", out)
			}
		})
	}
}

// An emergency INVITE and its immediate retransmission end exactly one call: the slot of the first is taken before the call is ended.
func TestARetransmittedEmergencyInviteEndsExactlyOneCall(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, nil)
	if got, want := s.probe("preempt-retx"), "final=200 cancels=1 byes=0 invitesAtTrunk=1"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Mutation: with the gate moved back before the slot and the quiesce check (the first order), an emergency call that the quiesce refuses ends a call, and the probe sees it.
func TestThePreemptProbeSeesACallEndedByARefusedEmergencyCall(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, func(f Files) {
		f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], "route(PREEMPT_GATE);", "$var(pvx) = 1;", 1)
		f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], "\t# One call for a Call-ID: the media relay knows", "\troute(PREEMPT_GATE);\n\t# One call for a Call-ID: the media relay knows", 1)
	})
	if got := s.probe("preempt-quiesce"); strings.Contains(got, "cancels=0 byes=0") {
		t.Errorf("the probe does not see a call ended by a refused emergency call: %s", got)
	}
}

// After the call counter is lost the next number follows the highest one of the registry: the three calls keep three entries.
func TestTheCallCounterRestartsFromTheRegistry(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, nil)
	got := s.probe("preempt-seq")
	for _, k := range []string{"name: 1 ", "name: 2 ", "name: 3 "} {
		if strings.Count(got, k) != 1 {
			t.Errorf("want one entry %q in %s", k, got)
		}
	}
}

// Only a strong marker preempts. With the trunk full: a call known as an emergency call only by Priority: emergency or the Resource-Priority namespace
// emergency is refused with the plain 503 and ends nothing; a dialled number, Resource-Priority esnet.* (also a list, also after a weak line) and a call
// with a weak and a strong marker end the call that rings and go through.
func TestOnlyAStrongMarkerPreemptsAtTheCap(t *testing.T) {
	weak := "final=503_Service_Unavailable cancels=0 byes=0"
	strong := "final=200_OK cancels=1 byes=0"
	for v, want := range map[string]string{
		"priority": weak, "rph-emergency": weak,
		"number": strong, "rph": strong, "rph-list": strong, "both": strong, "weak-then-strong": strong,
	} {
		t.Run(v, func(t *testing.T) {
			s := startSBCConfig(t, preemptConfig, nil)
			if got := s.probe("preempt-marker-" + v); got != want {
				t.Errorf("%s: got %q, want %q", v, got, want)
			}
		})
	}
}

// Mutation: with every emergency call taken as strong, the weak-marker call ends a call, and the probe sees it.
func TestThePreemptProbeSeesAWeakMarkerPreempt(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, func(f Files) {
		f["routes.cfg"] = strings.ReplaceAll(f["routes.cfg"], "if (isflagset(3)) {", "if (isflagset(2)) {")
	})
	if got := s.probe("preempt-marker-priority"); !strings.Contains(got, "cancels=1") {
		t.Errorf("the probe does not see a weak marker end a call: %s", got)
	}
}

// A call is ended only when the emergency call is about to be relayed: an emergency INVITE that the media or body checks refuse (two SDP parts, an address
// outside the SDP part, an SDP that is not one, the media relay down) ends no call, though the trunk is full.
func TestAnEmergencyCallRefusedByTheMediaOrBodyChecksEndsNoCall(t *testing.T) {
	for _, kind := range []string{"sdp2", "leak", "garbage", "rtpengine"} {
		t.Run(kind, func(t *testing.T) {
			s := startSBCConfig(t, preemptConfig, nil)
			if got, want := s.probe("preempt-late-"+kind), "refused=true cancels=0 byes=0 invitesAtTrunk=0"; got != want {
				t.Errorf("%s: got %q, want %q", kind, got, want)
			}
		})
	}
}

// A call with a strong marker from a source that is not eligible is never ended (the newest ringing call is that one; the older ringing call goes).
func TestACallWithAStrongMarkerFromAnIneligibleSourceIsNotAVictim(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		preemptConfig(c)
		c.Security.AllowedSources = []string{"127.0.0.1"}
	}, nil)
	if got, want := s.probe("preempt-protect"), "cancelB=true cancelS=false eAtTrunk=true"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A call that dials 911 from an allowed source that may not mark calls is never ended either: it is not in the registry at all.
func TestACallThatDials911IsNeverAVictimWhateverItsSource(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		preemptConfig(c)
		c.Security.AllowedSources = []string{"127.0.0.1"}
	}, nil)
	if got, want := s.probe("preempt-protect-911"), "cancelB=true cancelS=false eAtTrunk=true"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if dump := s.kamcmd("htable.dump", "pvd"); strings.Contains(dump, "ttpvS") {
		t.Errorf("the call to 911 is in the registry:\n%s", dump)
	}
}

// A counter behind the registry (a failback) does not make a new call take the number of one that is up: three calls keep three entries.
func TestAStaleCounterDoesNotOverwriteARegisteredCall(t *testing.T) {
	s := startSBCConfig(t, preemptConfig, nil)
	got := s.probe("preempt-seqstale")
	for _, k := range []string{"name: 1 ", "name: 2 ", "name: 3 "} {
		if strings.Count(got, k) != 1 {
			t.Errorf("want one entry %q in %s", k, got)
		}
	}
}

// With only last-resort calls (a strong marker, a source that may not mark), an emergency call at the cap ends one of them: the newest ringing first, then the next; the
// answered one is left until nothing rings. The counter and the rate-limited log line follow.
func TestAnEmergencyCallEndsALastResortCallWhenNothingElseIsLeft(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		preemptConfig(c)
		c.Security.AllowedSources = []string{"127.0.0.1"}
	}, nil)
	if got, want := s.probe("preempt-lastresort"), "E1:cancelS3=true,cancelS2=false,e1AtTrunk=true E2:cancelS2=true,noByeS1=true,e2AtTrunk=true"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if out := s.kamcmd("htable.get", "stats", "preempt_lastresort"); !strings.Contains(out, "value: 2") {
		t.Errorf("preempt_lastresort = %q", out)
	}
}

// An older answered ordinary call goes before a newer ringing last-resort call, whatever the state of each.
func TestAnAnsweredOrdinaryCallGoesBeforeANewerRingingLastResortCall(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		preemptConfig(c)
		c.Security.AllowedSources = []string{"127.0.0.1"}
	}, nil)
	if got, want := s.probe("preempt-tiers"), "byeB=true,noByeA=true,noCancelS=true,eAtTrunk=true"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
