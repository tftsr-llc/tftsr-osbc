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
