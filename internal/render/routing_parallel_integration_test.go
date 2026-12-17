// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// forking is destinationList() with the rule for 1555... ringing its three trunks at once (test/siprobe/fork.go).
func forking(change ...func(*config.Config)) func(*config.Config) {
	return destinationList(append([]func(*config.Config){func(c *config.Config) { c.Routing[0].Mode = config.RoutingParallel }}, change...)...)
}

func TestAParallelRuleRingsEveryDestinationAtOnceAndTheFirstToAnswerTakesTheCall(t *testing.T) {
	const whole = "answered=true anchored=true ended=true"
	s := startSBCConfig(t, forking(), nil)
	for answers, want := range map[string]string{
		"ok,silent,silent": "seen=one,two,three " + whole + " cancelled=-",
		"silent,ok,silent": "seen=one,two,three " + whole + " cancelled=-",
		"ring,ring,ok":     "seen=one,two,three " + whole + " cancelled=one,two",
		"ring,ok,silent":   "seen=one,two,three " + whole + " cancelled=one",
		"silent,ring,ok":   "seen=one,two,three " + whole + " cancelled=two",
		"ring,silent,ok":   "seen=one,two,three " + whole + " cancelled=one",
		"ok,late,late":     "seen=one,two,three " + whole + " cancelled=two,three",
	} {
		t.Run(answers, func(t *testing.T) {
			sbc := *s
			sbc.t = t
			if got := sbc.probe("fork:" + answers); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// With no destination answering, the caller gets one final reply, as with a serial list; one that refuses does not end a call that another still rings.
func TestAParallelRuleThatNobodyAnswersFailsOnce(t *testing.T) {
	s := startSBCConfig(t, forking(), nil)
	for answers, want := range map[string]string{
		"503,503,503": "seen=one,two,three final=500 cancelled=-",
		"486,486,486": "seen=one,two,three final=486 cancelled=-",
		"503,486,503": "seen=one,two,three final=486 cancelled=-",
	} {
		t.Run(answers, func(t *testing.T) {
			sbc := *s
			sbc.t = t
			if got := sbc.probe("fork:" + answers); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestARefusalFromOneBranchDoesNotEndTheCallThatAnotherAnswers(t *testing.T) {
	s := startSBCConfig(t, forking(), nil)
	for answers, want := range map[string]string{
		"486,ok,silent": "seen=one,two,three answered=true anchored=true ended=true cancelled=-",
		"503,ring,ok":   "seen=one,two,three answered=true anchored=true ended=true cancelled=two",
	} {
		t.Run(answers, func(t *testing.T) {
			sbc := *s
			sbc.t = t
			if got := sbc.probe("fork:" + answers); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestTheCallerGivingUpCancelsEveryBranch(t *testing.T) {
	if got := startSBCConfig(t, forking(), nil).probe("fork-cancel"); got != "seen=3 cancelled=one,two,three final=487" {
		t.Errorf("got %q", got)
	}
}

// The caller hears the first branch that sends media; the 183 of another branch reaches it without a body.
func TestOnlyTheFirstBranchWithMediaIsHeardWhileTheyRing(t *testing.T) {
	s := startSBCConfig(t, forking(), nil)
	for answers, want := range map[string]string{
		"early,early,ok": "seen=one,two,three answered=true anchored=true ended=true cancelled=one,two provisional=1/2",
		"early,ring,ok":  "seen=one,two,three answered=true anchored=true ended=true cancelled=one,two provisional=1/2",
		"ring,early,ok":  "seen=one,two,three answered=true anchored=true ended=true cancelled=one,two provisional=1/2",
	} {
		t.Run(answers, func(t *testing.T) {
			sbc := *s
			sbc.t = t
			if got := sbc.probe("fork:" + answers); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// A branch that answers after another has the call is acknowledged and ended at once, so no call is left standing at its trunk, and the caller is told
// of one answer only.
func TestABranchThatAnswersSecondIsAcknowledgedAndEnded(t *testing.T) {
	const whole = "seen=one,two,three answered=true anchored=true ended=true cancelled=-"
	s := startSBCConfig(t, forking(), nil)
	for answers, want := range map[string]string{
		"ok,ok2,silent": whole + " extra200=false two=ack:true,bye:true,dialog:true",
		"ok2,ok,ok2":    whole + " extra200=false one=ack:true,bye:true,dialog:true three=ack:true,bye:true,dialog:true",
	} {
		t.Run(answers, func(t *testing.T) {
			sbc := *s
			sbc.t = t
			if got := sbc.probe("fork:" + answers); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// Every fork is counted: the calls that were sent to several trunks, those one of them answered, those that none answered, and the answers that came second.
func TestEveryForkIsCounted(t *testing.T) {
	s := startSBCConfig(t, forking(), nil)
	for _, answers := range []string{"ok,silent,silent", "503,503,503", "ok,ok2,silent"} {
		if got := s.probe("fork:" + answers); got == "" {
			t.Fatalf("%s: no result", answers)
		}
	}
	want := map[string]int{"fork_started": 3, "fork_won": 2, "fork_all_failed": 1, "fork_loser_answered": 1}
	for name, n := range want {
		if got := s.stat(name); got != n {
			t.Errorf("%s is %d, want %d", name, got, n)
		}
	}
}

// A call with an emergency marker to the number of a parallel rule is not forked: the rule is left to calls that carry none.
func TestAMarkedCallIsNotForked(t *testing.T) {
	s := startSBCConfig(t, forking(func(c *config.Config) {
		c.Emergency = &config.Emergency{Numbers: []string{"911"}, MaxInvitePerSec: 100, MaxPerSourcePerSec: 100, TrustedFrom: config.EmergencyFromTrunksAndAllowed}
	}), nil)
	if got := s.probe("fork-marked"); got != "seen=" {
		t.Errorf("got %q, want the call at no trunk of the rule", got)
	}
	// the same number without a marker is forked
	if got := s.probe("fork:ok,silent,silent"); !strings.HasPrefix(got, "seen=one,two,three ") {
		t.Errorf("an unmarked call: %q", got)
	}
}

// A fork holds the place of one call, and it is the place of the trunk that answered, whatever trunk the call was first counted at.
func TestAForkedCallIsCountedAtTheTrunkThatAnsweredIt(t *testing.T) {
	profile := map[string]string{}
	s := startSBCConfig(t, forking(func(c *config.Config) {
		for _, n := range []string{"one", "two", "three"} {
			trunkNamed(c, n).MaxCalls = 1
		}
		for _, n := range []string{"one", "two", "three"} {
			profile[n] = capProfile(*c, *trunkNamed(c, n))
		}
	}), nil)
	held := func() (a, b, c int) {
		return s.profileSize(profile["one"]), s.profileSize(profile["two"]), s.profileSize(profile["three"])
	}
	result := s.probeAsync("fork-hold:silent,ok,silent")
	s.waitFor("established", 20*time.Second)
	if a, b, c := held(); a != 0 || b != 1 || c != 0 {
		t.Errorf("calls held at the trunks: %d, %d, %d; want 0, 1, 0", a, b, c)
	}
	s.signal("continue")
	if got := result(); !strings.HasPrefix(got, "seen=one,two,three answered=true") {
		t.Errorf("%q", got)
	}
	time.Sleep(time.Second)
	if a, b, c := held(); a != 0 || b != 0 || c != 0 {
		t.Errorf("calls left held: %d, %d, %d", a, b, c)
	}
}

// Each destination of a fork is sent the number its own trunk's outbound rules make of it.
func TestEachBranchOfAForkGetsItsOwnTrunksNumber(t *testing.T) {
	s := startSBCConfig(t, forking(func(c *config.Config) {
		c.NumberRules = []config.NumberRule{
			{Name: "nine", Stage: config.NumberOutbound, ToTrunks: []string{"two"}, Pattern: "1555*", AddPrefix: "9"},
			{Name: "cut", Stage: config.NumberOutbound, ToTrunks: []string{"three"}, Pattern: "1555*", RemoveLeft: 1},
		}
	}), nil)
	if got := s.probe("fork-uri"); got != "one=15551234567,two=915551234567,three=5551234567" {
		t.Errorf("got %q", got)
	}
}

// An INVITE that makes no offer (the media is described in the answer) cannot be forked, as each answer would carry its own: it goes to the rule's first
// destination, and is counted.
func TestAnInviteWithNoOfferIsNotForked(t *testing.T) {
	s := startSBCConfig(t, forking(), nil)
	if got := s.probe("fork-lateoffer"); got != "seen=one" {
		t.Errorf("got %q, want the call at the first trunk only", got)
	}
	if n := s.stat("fork_late_offer"); n != 1 {
		t.Errorf("fork_late_offer is %d, want 1", n)
	}
}

// Each part of the fork is held up by a test that fails when it is taken out: a probe that passes a script without it is not looking.
func TestProbeDetectsAForkWithoutWhatHoldsItUp(t *testing.T) {
	for _, c := range []struct {
		name, answers, from, to, good string
	}{
		{"the end of a branch that answers second", "ok,ok2,silent",
			"\t\t\t\tif ($var(fkd) == 1) {\n\t\t\t\t\troute(FORK_LOSER);", "\t\t\t\tif ($var(fkd) == 1) {\n\t\t\t\t\t$var(fkd) = 0;",
			"seen=one,two,three answered=true anchored=true ended=true cancelled=- extra200=false two=ack:true,bye:true,dialog:true"},
		{"one branch's media only", "early,early,ok",
			"$dlg_var(fkem) != $null && $dlg_var(fkem) != $tt) {", "$dlg_var(fkem) != $null && $dlg_var(fkem) == \"\") {",
			"seen=one,two,three answered=true anchored=true ended=true cancelled=one,two provisional=1/2"},
		{"the winner taking the call", "silent,ok,silent",
			"$dlg_var(fkl) != $null && $dlg_var(fkwin) == $null && $cs == $dlg_var(init_cseq)) {", "$dlg_var(fkl) != $null && $dlg_var(fkwin) == $null && $cs == $dlg_var(init_cseq) && $T_branch_idx == 99) {",
			"seen=one,two,three answered=true anchored=true ended=true cancelled=-"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := startSBCConfig(t, forking(), func(f Files) { weaken(t, f, c.from, c.to) })
			if got := w.probe("fork:" + c.answers); got == c.good {
				t.Errorf("the probe saw nothing wrong with a fork that lacks %s: %q", c.name, got)
			}
		})
	}
}

// The ACK and the BYE of a branch that answers second carry the caller's own numbers (the INVITE's for the ACK, the next one for the BYE), and a repeat of its
// 200 is not answered again.
func TestTheEndOfASecondAnswerFollowsTheCallersNumbersAndIsDoneOnce(t *testing.T) {
	const whole = "seen=one,two,three answered=true anchored=true ended=true cancelled=-"
	s := startSBCConfig(t, forking(), nil)
	for probe, want := range map[string]string{
		"fork-cseq:ok,ok2,silent": whole + " extra200=false two=ack:true,bye:true,dialog:true",
		"fork:ok,ok3,silent":      whole + " extra200=false two=ack:true,bye:true,dialog:true,again:false",
	} {
		t.Run(probe, func(t *testing.T) {
			sbc := *s
			sbc.t = t
			if got := sbc.probe(probe); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}
