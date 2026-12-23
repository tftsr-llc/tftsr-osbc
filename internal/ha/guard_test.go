// SPDX-License-Identifier: AGPL-3.0-only

package ha

import "testing"

// unformed is a standby of a pair whose nodes have never heard each other.
func unformed(f FenceState, pol FencePolicy) Input {
	i := sb(gone, f, pol)
	i.Formed, i.PeerHeard = false, false
	return i
}

func taken(i Input) Input { i.Takeover = true; return i }

func TestTheTableOfTheGuardAndTheTakeover(t *testing.T) {
	noGW := func(i Input) Input { i.Gateway = false; return i }
	for _, c := range []struct {
		name string
		in   Input
		want Action
	}{
		{"never heard, a fence: waits and powers nobody off", unformed(FenceNotTried, HoldOnFenceFailure), Wait},
		{"never heard, a fence, promote: waits too (the fence was not tried, so it did not fail)", unformed(FenceNotTried, PromoteOnFenceFailure), Wait},
		{"never heard, no fence, promote: waits for a person", unformed(FenceNone, PromoteOnFenceFailure), Wait},
		{"never heard, no fence, promote, a person says it is off: takes over", taken(unformed(FenceNone, PromoteOnFenceFailure)), Promote},
		{"never heard, no fence, hold: waits", unformed(FenceNone, HoldOnFenceFailure), Wait},
		{"never heard, a person says it is off: the controller is asked, and powers nobody off", taken(unformed(FenceNotTried, HoldOnFenceFailure)), AskThenPromote},
		{"never heard, a person says it is off, the controller does not answer: takes over", taken(unformed(FenceFailed, HoldOnFenceFailure)), Promote},
		{"never heard, the controller did not answer and no statement stands: waits, with promote too", unformed(FenceFailed, PromoteOnFenceFailure), Wait},
		{"never heard, the controller says it is off: takes over", unformed(FenceDone, HoldOnFenceFailure), Promote},
		{"heard before, no fence, a statement: takes over", taken(sb(gone, FenceNone, HoldOnFenceFailure)), Promote},
		{"heard before, the fence failed, a statement: takes over", taken(sb(gone, FenceFailed, HoldOnFenceFailure)), Promote},
		{"heard before, the fence was not tried: the statement does not take its place", taken(sb(gone, FenceNotTried, HoldOnFenceFailure)), FenceThenPromote},
		{"a fence that runs is waited for", taken(sb(gone, FenceRunning, HoldOnFenceFailure)), Wait},
		{"a statement does nothing with no gateway", noGW(taken(sb(gone, FenceNone, HoldOnFenceFailure))), Stay},
		{"a statement does nothing for a quiesced node", func() Input { i := taken(sb(gone, FenceNone, HoldOnFenceFailure)); i.Quiesced = true; return i }(), Stay},
		{"a statement does nothing over an active peer that is heard", taken(sb(seen(Active, 3), FenceNone, HoldOnFenceFailure)), Stay},
		{"a statement does nothing before the node has listened", func() Input { i := taken(sb(gone, FenceNone, HoldOnFenceFailure)); i.Settled = false; return i }(), Stay},
	} {
		if got := Decide(c.in); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// Every combination of what bears on a silent or heard peer: a peer that was never heard is never powered off, only a person's statement (or the policy of the
// site, or a confirmed power off) makes a node active over a silent peer, and a statement alone never skips a fence that was not tried.
func TestNoInputBreaksTheRulesOfTheGuardAndTheTakeover(t *testing.T) {
	bools := []bool{false, true}
	n := 0
	for _, role := range []Role{Standby, Promoting, Active} {
		for _, p := range []Peer{gone, seen(Active, 3), seen(Standby, 0), seen(Promoting, 4), {OnSecond: true, Role: Active, Term: 9}} {
			for _, f := range []FenceState{FenceUnknown, FenceNone, FenceNotTried, FenceRunning, FenceDone, FenceFailed} {
				for _, pol := range []FencePolicy{PolicyUnset, HoldOnFenceFailure, PromoteOnFenceFailure} {
					for bits := 0; bits < 1<<9; bits++ {
						b := func(i int) bool { return bools[bits>>i&1] }
						in := Input{Role: role, Term: 5, Peer: p, Gateway: b(0), Settled: b(1), Formed: b(2), Takeover: b(3), Quiesced: b(4), PeerHeard: b(5), Grace: b(6),
							Fence: f, FenceFor: 7, Episode: 7, OnFenceFailure: pol, ID: 1, PeerID: 2}
						if b(8) {
							in.ID, in.PeerID = 2, 1
						}
						if b(7) {
							in.FenceFor = 6 // the result of another loss of the peer
						}
						a := Decide(in)
						n++
						silent := !p.OnLink && !p.OnSecond
						fresh := in.FenceFor == in.Episode
						if a == FenceThenPromote && !in.Formed {
							t.Fatalf("a peer that was never heard is powered off: %+v", in)
						}
						if a == FenceThenPromote && in.ID == 2 && !in.PeerHeard && !in.Grace && !in.Takeover {
							t.Fatalf("the higher id does not leave the lower one its time: %+v", in)
						}
						if a == Promote && silent && in.Role != Active && in.ID == 2 && !in.PeerHeard && !in.Grace && !in.Takeover && (f != FenceDone || !fresh) {
							t.Fatalf("the higher id does not wait for the end of its wait: %+v", in)
						}
						if a == AskThenPromote && (in.Formed || !in.Takeover || !silent) {
							t.Fatalf("the controller is asked with no reason: %+v", in)
						}
						if a == Promote && silent && in.Role != Active {
							confirmed := f == FenceDone && fresh
							noWay := f == FenceNone || f == FenceFailed && fresh
							if !in.Gateway || !in.Settled || in.Quiesced || !confirmed && (!noWay || !in.Takeover && (pol != PromoteOnFenceFailure || !in.Formed)) {
								t.Fatalf("active over a silent peer with no ground: %+v", in)
							}
						}
						if in.Takeover && (!silent || in.Role == Active) { // it is about a peer that is silent, and nothing else
							q := in
							q.Takeover = false
							if Decide(q) != a {
								t.Fatalf("a statement changed what is done with a peer that is heard: %+v", in)
							}
						}
					}
				}
			}
		}
	}
	if n != 3*5*6*3*512 {
		t.Errorf("%d combinations", n)
	}
}
