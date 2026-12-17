// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"testing"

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
