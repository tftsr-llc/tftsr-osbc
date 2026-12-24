// SPDX-License-Identifier: AGPL-3.0-only

package ha

import "testing"

var gone = Peer{}

// seen is a peer heard on both paths, with the role and term it says it has and a gateway that answers.
func seen(role Role, term uint64) Peer {
	return Peer{OnLink: true, OnSecond: true, Role: role, Term: term, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}
}

// sb is a settled standby that reaches the gateway, with the fence tried for the current loss of the peer as the case says.
func sb(p Peer, f FenceState, pol FencePolicy) Input {
	return Input{Role: Standby, Peer: p, Gateway: true, Settled: true, PeerHeard: true, Formed: true, Fence: f, FenceFor: 7, Episode: 7, OnFenceFailure: pol, ID: 1, PeerID: 2}
}

func ac(term uint64, p Peer, id, peerID int) Input {
	return Input{Role: Active, Term: term, Peer: p, Gateway: true, Settled: true, ID: id, PeerID: peerID}
}

func TestTheDecisionTable(t *testing.T) {
	noGW := func(in Input) Input { in.Gateway = false; return in }
	unsettled := func(in Input) Input { in.Settled = false; return in }
	stale := func(in Input) Input { in.FenceFor = 6; return in }
	for _, c := range []struct {
		name string
		in   Input
		want Action
	}{
		// a standby
		{"standby, active peer seen on both paths: stays", sb(seen(Active, 3), FenceNotTried, HoldOnFenceFailure), Stay},
		{"standby, active peer seen only on the HA link: stays", sb(Peer{OnLink: true, Role: Active, Term: 3}, FenceNotTried, HoldOnFenceFailure), Stay},
		{"standby, active peer seen only on the second path: stays (a cut cable is not a dead node)", sb(Peer{OnSecond: true, Role: Active, Term: 3}, FenceNotTried, HoldOnFenceFailure), Stay},
		{"standby, peer silent on both, gateway reachable: fences before it promotes", sb(gone, FenceNotTried, HoldOnFenceFailure), FenceThenPromote},
		{"standby, peer silent, fenced: promotes", sb(gone, FenceDone, HoldOnFenceFailure), Promote},
		{"standby, peer silent, gateway only just back: waits to hear the peer", func() Input { in := sb(gone, FenceNotTried, HoldOnFenceFailure); in.GatewayRecent = true; return in }(), Stay},
		{"standby, peer silent, fence failed, policy hold: waits", sb(gone, FenceFailed, HoldOnFenceFailure), Wait},
		{"standby, peer silent, fence failed, policy promote: promotes", sb(gone, FenceFailed, PromoteOnFenceFailure), Promote},
		{"standby, peer silent, fence failed, policy unset: waits", sb(gone, FenceFailed, PolicyUnset), Wait},
		{"standby, peer silent, fence in progress: waits", sb(gone, FenceRunning, PromoteOnFenceFailure), Wait},
		{"standby, peer silent, no way to fence, policy promote: promotes", sb(gone, FenceNone, PromoteOnFenceFailure), Promote},
		{"no way to fence is never a stale result: with no episode number it still promotes on the policy", func() Input { i := sb(gone, FenceNone, PromoteOnFenceFailure); i.FenceFor = 0; return i }(), Promote},
		{"standby, peer silent, no way to fence, policy hold: waits", sb(gone, FenceNone, HoldOnFenceFailure), Wait},
		{"standby, peer silent, fence state not filled in: waits and never promotes without a fence", sb(gone, FenceUnknown, PromoteOnFenceFailure), Wait},
		{"standby that cannot reach the gateway never fences", noGW(sb(gone, FenceNotTried, HoldOnFenceFailure)), Stay},
		{"standby that cannot reach the gateway never promotes even when fenced before", noGW(sb(gone, FenceDone, HoldOnFenceFailure)), Stay},
		{"a node that has not listened for the dead interval never takes silence for a dead peer", unsettled(sb(gone, FenceNotTried, HoldOnFenceFailure)), Stay},
		{"a fenced result that belongs to an earlier loss of the peer is not used: it fences again", stale(sb(gone, FenceDone, HoldOnFenceFailure)), FenceThenPromote},
		{"a failed result of an earlier loss is not used either: it tries again", stale(sb(gone, FenceFailed, HoldOnFenceFailure)), FenceThenPromote},
		{"fence state not filled in, stale episode: waits, never fences", func() Input { i := sb(gone, FenceUnknown, HoldOnFenceFailure); i.FenceFor = 0; return i }(), Wait},
		{"episode zero: a fence result is never trusted", func() Input { i := sb(gone, FenceDone, HoldOnFenceFailure); i.FenceFor, i.Episode = 0, 0; return i }(), Wait},
		{"a node that passes Promoting back in with the fence done promotes", func() Input { i := sb(gone, FenceDone, HoldOnFenceFailure); i.Role = Promoting; return i }(), Promote},
		{"heard before, but not since start, higher id: does not fence at once", func() Input {
			i := sb(gone, FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID, i.PeerHeard = 2, 1, false
			return i
		}(), Stay},
		{"heard before, but not since start, higher id, after the grace: fences", func() Input {
			i := sb(gone, FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID, i.PeerHeard, i.Grace = 2, 1, false, true
			return i
		}(), FenceThenPromote},
		{"heard before, but not since start, lower id: fences at once", func() Input { i := sb(gone, FenceNotTried, HoldOnFenceFailure); i.PeerHeard = false; return i }(), FenceThenPromote},
		{"both standby, the heartbeat has no gateway field: the lower id still decides", func() Input {
			i := sb(Peer{OnLink: true, OnSecond: true, Role: Standby}, FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID = 2, 1
			return i
		}(), Stay},
		{"a node whose role is unknown does nothing", Input{Role: Unknown, Peer: gone, Gateway: true, Settled: true, Fence: FenceDone, FenceFor: 7, Episode: 7, ID: 1, PeerID: 2}, Stay},
		{"equal ids: a standby does nothing", Input{Role: Standby, Peer: gone, Gateway: true, Settled: true, Fence: FenceDone, FenceFor: 7, Episode: 7, ID: 1, PeerID: 1}, Stay},
		// an active node
		{"active, peer standby seen: stays", ac(5, seen(Standby, 0), 1, 2), Stay},
		{"active, peer silent, gateway reachable: stays", ac(5, gone, 1, 2), Stay},
		{"active, peer silent, gateway lost: the last active node stays active (owner decision)", noGW(ac(5, gone, 1, 2)), Stay},
		{"active, standby seen with no gateway field, gateway lost: stays", noGW(ac(5, Peer{OnLink: true, OnSecond: true, Role: Standby}, 1, 2)), Stay},
		{"active, standby seen and it reaches the gateway, this gateway lost: hands over", noGW(ac(5, seen(Standby, 0), 1, 2)), Demote},
		// a node that handed over, whose peer is a plain standby that did not take the role after the hold-down, takes it back (a standby that cannot take the addresses)
		{"handed over, the peer stayed a ready standby past the hold-down: takes the role back", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID, i.HandedOver = 2, 1, true
			return i
		}(), Promote},
		{"handed over, the peer is a standby but the hold-down is still on: waits", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID, i.HandedOver, i.HoldDown = 2, 1, true, true
			return i
		}(), Stay},
		// a quiesced standby is kept from taking over (owner decision 6, docs/MAINTENANCE.md)
		{"quiesced standby, the peer is silent and was fenced: stays", func() Input { i := sb(gone, FenceDone, HoldOnFenceFailure); i.Quiesced = true; return i }(), Stay},
		{"quiesced standby, the peer is silent and not yet fenced: neither fences nor waits to promote", func() Input { i := sb(gone, FenceNotTried, HoldOnFenceFailure); i.Quiesced = true; return i }(), Stay},
		{"quiesced standby, both standby and it has the lower id: stays", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.Quiesced = true
			return i
		}(), Stay},
		{"quiesced standby, the peer handed over: stays", func() Input {
			p := seen(Standby, 0)
			p.HandedOver = true
			i := sb(p, FenceNotTried, HoldOnFenceFailure)
			i.Quiesced = true
			return i
		}(), Stay},
		{"the peer is quiesced: nothing changes for this node", func() Input { return sb(gone, FenceDone, HoldOnFenceFailure) }(), Promote},
		// a manual switchover asked for by an operator
		{"active, switchover asked, a ready standby that reaches the gateway: hands over", sw(ac(5, seen(Standby, 0), 1, 2)), Demote},
		{"active, switchover asked, the standby has no gateway: stays", sw(ac(5, Peer{OnLink: true, OnSecond: true, Role: Standby, GatewayKnown: true, Ready: true, Fresh: true}, 1, 2)), Stay},
		{"active, switchover asked, the standby is not ready: stays", sw(ac(5, Peer{OnLink: true, OnSecond: true, Role: Standby, Gateway: true, GatewayKnown: true, Fresh: true}, 1, 2)), Stay},
		{"active, switchover asked, the standby is seen on one path only: stays", sw(ac(5, Peer{OnLink: true, Role: Standby, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}, 1, 2)), Stay},
		{"active, switchover asked, the peer is silent: stays", sw(ac(5, gone, 1, 2)), Stay},
		{"active, switchover asked, this node changed role a moment ago: stays", func() Input { i := sw(ac(5, seen(Standby, 0), 1, 2)); i.HoldDown = true; return i }(), Stay},
		{"active, switchover asked, this node has no gateway itself: hands over (the standby has it)", sw(noGW(ac(5, seen(Standby, 0), 1, 2))), Demote},
		{"a standby never hands over on a switchover", func() Input {
			i := sw(sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure))
			i.ID, i.PeerID = 2, 1
			return i
		}(), Stay},
		{"active, standby seen and it has no gateway either, gateway lost: stays", noGW(ac(5, Peer{OnLink: true, OnSecond: true, Role: Standby, GatewayKnown: true}, 1, 2)), Stay},
		{"active, gateway lost, the standby is not seen: stays (the last active node)", noGW(ac(5, gone, 1, 2)), Stay},
		{"active, gateway lost, a heartbeat that says gateway but not that it is known: stays", noGW(ac(5, Peer{OnLink: true, Role: Standby, Gateway: true}, 1, 2)), Stay},
		{"active, gateway lost, a silent peer that last said standby with a gateway: stays", noGW(ac(5, Peer{Role: Standby, Gateway: true, GatewayKnown: true}, 1, 2)), Stay},
		{"active, gateway lost, a peer that is taking over with a gateway: stays", noGW(ac(5, seen(Promoting, 6), 1, 2)), Stay},
		{"active, gateway lost, a peer whose role is not understood: stays", noGW(ac(5, seen(Unknown, 0), 1, 2)), Stay},
		{"active, gateway lost, the standby's report is older than the loss: stays (a common outage must not leave no active node)", noGW(ac(5, func() Peer { q := seen(Standby, 0); q.Fresh = false; return q }(), 1, 2)), Stay},
		{"active, gateway lost, the standby says it cannot take over yet: stays", noGW(ac(5, func() Peer { q := seen(Standby, 0); q.Ready = false; return q }(), 1, 2)), Stay},
		{"active, gateway lost, the standby is seen on one path only: stays", noGW(ac(5, Peer{OnLink: true, Role: Standby, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}, 1, 2)), Stay},
		{"active, gateway lost, the standby seen on the second path only: stays", noGW(ac(5, Peer{OnSecond: true, Role: Standby, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}, 1, 2)), Stay},
		{"active that changed role a moment ago does not hand over", func() Input { i := noGW(ac(5, seen(Standby, 0), 1, 2)); i.HoldDown = true; return i }(), Stay},
		{"the higher id active hands over too", noGW(ac(5, seen(Standby, 0), 2, 1)), Demote},
		{"both standby, the lower id in its hold-down does not take over by id", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.HoldDown = true
			return i
		}(), Stay},
		{"both standby, the peer has no gateway: promotes even in the hold-down", func() Input {
			i := sb(Peer{OnLink: true, OnSecond: true, Role: Standby, GatewayKnown: true, Fresh: true}, FenceNotTried, HoldOnFenceFailure)
			i.HoldDown = true
			return i
		}(), Promote},
		{"the last active node takes the role back when its peer has no gateway either", func() Input {
			i := noGW(sb(Peer{OnLink: true, OnSecond: true, Role: Standby, GatewayKnown: true}, FenceNotTried, HoldOnFenceFailure))
			i.HandedOver, i.HoldDown = true, true
			return i
		}(), Promote},
		{"a standby that did not hand over does not take the role with no gateway", noGW(sb(Peer{OnLink: true, OnSecond: true, Role: Standby, GatewayKnown: true}, FenceNotTried, HoldOnFenceFailure)), Stay},
		{"the last active node does not take the role back while the peer has a gateway", func() Input {
			i := noGW(sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure))
			i.HandedOver = true
			return i
		}(), Stay},
		{"the last active node does not take the role back from an active peer", func() Input {
			i := noGW(sb(Peer{OnLink: true, OnSecond: true, Role: Active, Term: 6, GatewayKnown: true}, FenceNotTried, HoldOnFenceFailure))
			i.HandedOver = true
			return i
		}(), Stay},
		{"the last active node with no heartbeat gateway field does not take the role back", func() Input {
			i := noGW(sb(Peer{OnLink: true, OnSecond: true, Role: Standby}, FenceNotTried, HoldOnFenceFailure))
			i.HandedOver = true
			return i
		}(), Stay},
		{"the last active node does not take the role back on what a silent peer last said", func() Input {
			i := noGW(sb(Peer{Role: Standby, GatewayKnown: true}, FenceNotTried, HoldOnFenceFailure))
			i.HandedOver = true
			i.PeerHeard = false
			i.ID, i.PeerID = 2, 1
			return i
		}(), Stay},
		{"the standby promotes at once, whatever the ids, when the peer says it handed over", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID = 2, 1
			i.Peer.HandedOver = true
			return i
		}(), Promote},
		{"active with its gateway, standby seen: stays", ac(5, seen(Standby, 0), 1, 2), Stay},
		{"active, peer seen with a role it does not understand: stays (the caller alarms)", ac(5, seen(Unknown, 0), 1, 2), Stay},
		// both claim to be active
		{"both active, this one has the higher term: keeps", ac(6, seen(Active, 5), 2, 1), Stay},
		{"both active, this one has the lower term: gives way", ac(5, seen(Active, 6), 1, 2), Demote},
		{"both active, same term, lower id keeps", ac(5, seen(Active, 5), 1, 2), Stay},
		{"both active, same term, higher id gives way", ac(5, seen(Active, 5), 2, 1), Demote},
		{"both active and the peer is seen on one path only: still resolved", ac(5, Peer{OnLink: true, Role: Active, Term: 6}, 1, 2), Demote},
		{"a returning node that claims active with term zero gives way to the real active", ac(0, seen(Active, 4), 2, 1), Demote},
		{"the real active does not give way to a returning node with term zero", ac(4, seen(Active, 0), 1, 2), Stay},
		{"an active node does not give way to a peer that is only taking over (its fence may fail)", ac(5, seen(Promoting, 6), 1, 2), Stay},
		{"equal ids, both active: both stay (the loader refuses equal ids; no pair is left with no active node)", ac(5, seen(Active, 5), 1, 1), Stay},
		{"an active node ignores what a silent peer last said", ac(5, Peer{Role: Active, Term: 9}, 1, 2), Stay},
		// nobody is active (a start of both)
		{"both standby, lower id promotes", sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure), Promote},
		{"both standby, higher id waits when the peer reaches the gateway", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID = 2, 1
			return i
		}(), Stay},
		{"both standby, lower id, no gateway: does not promote", noGW(sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)), Stay},
		{"both standby, the lower id has no gateway: the higher id promotes", func() Input {
			i := sb(Peer{OnLink: true, OnSecond: true, Role: Standby, Gateway: false, GatewayKnown: true, Fresh: true}, FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID = 2, 1
			return i
		}(), Promote},
		{"both standby, the peer said that it has no gateway before it knew of this node's: waits for its next word", func() Input {
			i := sb(Peer{OnLink: true, OnSecond: true, Role: Standby, Gateway: false, GatewayKnown: true}, FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID = 2, 1
			return i
		}(), Stay},
		{"both standby, lower id, the peer said so before it knew of this node's gateway: waits for its next word", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.Peer.Fresh = false
			return i
		}(), Stay},
		{"both standby, the peer handed over before it knew of this node's gateway: waits for its next word", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID, i.Peer.HandedOver, i.Peer.Fresh = 2, 1, true, false
			return i
		}(), Stay},
		{"both standby, lower id, the peer went silent a moment ago: it may have taken the role", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.Peer.Late = true
			return i
		}(), Stay},
		{"the peer handed over and went silent: taken", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID, i.Peer.HandedOver, i.Peer.Late = 2, 1, true, true
			return i
		}(), Promote},
		{"handed over, and the peer went silent a moment ago: it may have taken the role", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID, i.HandedOver, i.Peer.Late = 2, 1, true, true
			return i
		}(), Stay},
		{"handed over, and the peer's word is older than this node's gateway: waits for its next word", func() Input {
			i := sb(seen(Standby, 0), FenceNotTried, HoldOnFenceFailure)
			i.ID, i.PeerID, i.HandedOver, i.Peer.Fresh = 2, 1, true, false
			return i
		}(), Stay},
		{"both standby, a peer seen with no role: left alone", sb(Peer{OnLink: true, OnSecond: true, Gateway: true}, FenceNotTried, HoldOnFenceFailure), Stay},
		{"a standby whose peer is taking over leaves it alone", sb(seen(Promoting, 4), FenceNotTried, HoldOnFenceFailure), Stay},
		{"a node that comes back while the peer is active does not take the address", sb(seen(Active, 4), FenceNotTried, PromoteOnFenceFailure), Stay},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := Decide(c.in); got != c.want {
				t.Errorf("%+v: %v, want %v", c.in, got, c.want)
			}
		})
	}
}

// Over every combination (both roles, five kinds of peer, the gateway, settled or not, every fence state, stale or not, every policy, terms and ids in both
// orders): a standby that cannot reach the gateway or has not settled never promotes or fences, a peer that is seen is never fenced, a fence is never skipped
// when one is configured and the policy is not to promote, an active node never promotes and a standby never gives way.
func TestNoInputBreaksTheRules(t *testing.T) {
	peers := []Peer{gone, seen(Active, 3), seen(Standby, 0), seen(Promoting, 4), {OnLink: true, Role: Active, Term: 3}, {OnSecond: true, Role: Standby, Gateway: true}, seen(Unknown, 0)}
	n := 0
	for _, r := range []Role{Unknown, Standby, Active, Promoting} {
		for _, p := range peers {
			for _, g := range []bool{true, false} {
				for _, settled := range []bool{true, false} {
					for _, f := range []FenceState{FenceUnknown, FenceNone, FenceNotTried, FenceRunning, FenceDone, FenceFailed} {
						for _, forEp := range []uint64{6, 7} {
							for _, pol := range []FencePolicy{PolicyUnset, HoldOnFenceFailure, PromoteOnFenceFailure} {
								for _, ids := range [][2]int{{1, 2}, {2, 1}, {1, 1}} {
									in := Input{Role: r, Term: 5, Peer: p, Gateway: g, Settled: settled, PeerHeard: true, Formed: true, Fence: f, FenceFor: forEp, Episode: 7, OnFenceFailure: pol, ID: ids[0], PeerID: ids[1]}
									a := Decide(in)
									n++
									if r != Active && (!g || !settled) && (a == Promote || a == FenceThenPromote) {
										t.Errorf("no gateway or not settled: %+v -> %v", in, a)
									}
									if (p.OnLink || p.OnSecond) && a == FenceThenPromote {
										t.Errorf("fencing a peer that is seen: %+v", in)
									}
									if r == Active && (a == Promote || a == FenceThenPromote || a == Wait) {
										t.Errorf("an active node %v: %+v", a, in)
									}
									if r != Active && a == Demote {
										t.Errorf("a node that is not active gives way: %+v", in)
									}
									if r != Standby && r != Promoting && a != Stay && a != Demote {
										t.Errorf("a node that is not a standby acts as one: %+v -> %v", in, a)
									}
									// without a settled fence for this loss of the peer, the only way to promote is the policy, and only if the fence failed or none exists
									silent := !p.OnLink && !p.OnSecond
									fenced := f == FenceDone && forEp == 7
									if r == Standby && silent && a == Promote && !fenced && (pol != PromoteOnFenceFailure || (f != FenceNone && (f != FenceFailed || forEp != 7))) {
										t.Errorf("promoted without a fence and without the policy: %+v", in)
									}
									if r == Standby && ids[0] == ids[1] && a != Stay {
										t.Errorf("equal ids: %+v -> %v", in, a)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if n != 4*7*2*2*6*2*3*3 {
		t.Errorf("%d combinations", n)
	}
}

// Two nodes that each run Decide on their own view (each sees the other or not, with every role and gateway and fence result): when they see each other, they
// never both end up active.
func TestTwoNodesThatSeeEachOtherNeverEndUpBothActive(t *testing.T) {
	roles := []Role{Standby, Active}
	for _, ra := range roles {
		for _, rb := range roles {
			for _, aSeesB := range []bool{true, false} {
				for _, bSeesA := range []bool{true, false} {
					for _, ga := range []bool{true, false} {
						for _, gb := range []bool{true, false} {
							for _, fa := range []FenceState{FenceNotTried, FenceDone, FenceFailed} {
								for _, fb := range []FenceState{FenceNotTried, FenceDone, FenceFailed} {
									a := Input{Role: ra, Term: 4, Gateway: ga, Settled: true, Formed: true, Fence: fa, FenceFor: 1, Episode: 1, OnFenceFailure: HoldOnFenceFailure, ID: 1, PeerID: 2}
									b := Input{Role: rb, Term: 4, Gateway: gb, Settled: true, Formed: true, Fence: fb, FenceFor: 1, Episode: 1, OnFenceFailure: HoldOnFenceFailure, ID: 2, PeerID: 1}
									if aSeesB {
										a.Peer = Peer{OnLink: true, OnSecond: true, Role: rb, Term: b.Term, Gateway: gb}
									}
									if bSeesA {
										b.Peer = Peer{OnLink: true, OnSecond: true, Role: ra, Term: a.Term, Gateway: ga}
									}
									na := ra == Active && Decide(a) != Demote || ra != Active && Decide(a) == Promote
									nb := rb == Active && Decide(b) != Demote || rb != Active && Decide(b) == Promote
									if aSeesB && bSeesA && na && nb {
										t.Errorf("both active and they see each other: %+v / %+v", a, b)
									}
								}
							}
						}
					}
				}
			}
		}
	}
}

func TestTheNamesOfTheActionsAreForTheLogs(t *testing.T) {
	for a, want := range map[Action]string{Stay: "stay", Wait: "wait", Promote: "promote", Demote: "demote", FenceThenPromote: "fence-then-promote", AskThenPromote: "ask-then-promote"} {
		if a.String() != want {
			t.Errorf("%d: %s", a, a.String())
		}
	}
}

// sw asks for a switchover on an input.
func sw(i Input) Input { i.Switchover = true; return i }
