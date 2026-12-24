// SPDX-License-Identifier: AGPL-3.0-only

package ha

import "testing"

type simNode struct {
	role      Role
	term      uint64 // the term held (kept when the node gives way)
	maxSeen   uint64 // the highest term this node has seen, its own included
	changed   int    // the round of the last change of role (-100 if none)
	lostAt    int    // the round this node's gateway was last lost (-1 if never)
	gwBefore  bool
	handedOut bool   // handed over on gateway loss and has not since seen a newer active peer
	handedAt  uint64 // the term held at the hand-over
}

// view is what a node said of itself at the start of a round, as its heartbeat would carry it.
type view struct {
	role   Role
	term   uint64
	gw     bool
	handed bool
	ready  bool
	round  int
}

// TestAPairOverManyRoundsOfGatewayLossesAndLaggedViews runs two nodes (the first active) through every pattern of gateway loss over eight rounds and then holds
// the gateways as they were for twelve more, each node seeing the other as it was zero, one or two rounds ago (a lag of its own), with the caller's duties as the
// package comment states them (Fresh from the round of the heartbeat, a hold-down of three rounds after a change of role, the term a node takes the highest it has
// seen plus one and kept when it gives way, HandedOver set on a hand-over and cleared only by a newer active peer) and with the second node not ready to take
// over in the first three rounds in half of the runs. The bounds follow from the lag and the hold-down: the pair is never both active for longer than the larger
// lag allows (the views must catch up before the term and id resolve it), is never without an active node for longer than the hold-down and the lag, and has an
// active node at the end of the held rounds.
func TestAPairOverManyRoundsOfGatewayLossesAndLaggedViews(t *testing.T) {
	t.Parallel() // a simulation of its own: minutes on a slow machine
	const rounds, tail, hold = 8, 12, 3
	for lag0 := 0; lag0 <= 2; lag0++ {
		for lag1 := 0; lag1 <= 2; lag1++ {
			lags := [2]int{lag0, lag1}
			maxLag := max(lag0, lag1)
			for variant := 0; variant < 2; variant++ {
				for pattern := 0; pattern < 1<<(2*rounds); pattern++ {
					nodes := [2]*simNode{{role: Active, term: 1, maxSeen: 1, changed: -100, lostAt: -1, gwBefore: true}, {role: Standby, changed: -100, lostAt: -1, gwBefore: true}}
					var hist [2][]view
					bothRun, noneRun := 0, 0
					for round := 0; round < rounds+tail; round++ {
						p := min(round, rounds-1)
						gw := [2]bool{pattern>>(2*p)&1 == 1, pattern>>(2*p+1)&1 == 1}
						for i := range nodes {
							if !gw[i] && nodes[i].gwBefore {
								nodes[i].lostAt = round
							}
							nodes[i].gwBefore = gw[i]
							ready := variant != 1 || i != 1 || round >= 3
							hist[i] = append(hist[i], view{nodes[i].role, nodes[i].term, gw[i], nodes[i].handedOut, ready, round})
						}
						var act [2]Action
						var peerRole [2]Role
						for i := range nodes {
							o := 1 - i
							pv := hist[o][max(round-lags[i], 0)]
							peerRole[i] = pv.role
							if pv.term > nodes[i].maxSeen {
								nodes[i].maxSeen = pv.term
							}
							if pv.role == Active && pv.term > nodes[i].handedAt {
								nodes[i].handedOut = false
							}
							in := Input{Role: nodes[i].role, Term: nodes[i].term, Gateway: gw[i], Settled: true, PeerHeard: true, Fence: FenceNone, FenceFor: 1, Episode: 1,
								OnFenceFailure: HoldOnFenceFailure, ID: i + 1, PeerID: o + 1, HoldDown: round-nodes[i].changed < hold, HandedOver: nodes[i].handedOut,
								Peer: Peer{OnLink: true, OnSecond: true, Role: pv.role, Term: pv.term, Gateway: pv.gw, GatewayKnown: true, Ready: pv.ready, HandedOver: pv.handed,
									Fresh: pv.round > nodes[i].lostAt}}
							act[i] = Decide(in)
						}
						for i := range nodes {
							switch act[i] {
							case Promote:
								nodes[i].role, nodes[i].term, nodes[i].changed, nodes[i].handedOut = Active, nodes[i].maxSeen+1, round, false
								nodes[i].maxSeen = nodes[i].term
							case Demote:
								nodes[i].role, nodes[i].changed = Standby, round
								// only the node that gave up the role for the gateway, to a peer that did not say active, is the last active one
								if !gw[i] && peerRole[i] != Active {
									nodes[i].handedOut, nodes[i].handedAt = true, nodes[i].term
								}
							}
						}
						a0, a1 := nodes[0].role == Active, nodes[1].role == Active
						if a0 && a1 {
							bothRun++
						} else {
							bothRun = 0
						}
						if !a0 && !a1 {
							noneRun++
						} else {
							noneRun = 0
						}
						if bothRun > maxLag+1 {
							t.Fatalf("lags %v variant %d pattern %b round %d: both active for %d rounds", lags, variant, pattern, round, bothRun)
						}
						if round == rounds+tail-1 && noneRun > 0 {
							t.Fatalf("lags %v variant %d pattern %b: no active node at the end of the held rounds", lags, variant, pattern)
						}
						if noneRun > hold+maxLag {
							t.Fatalf("lags %v variant %d pattern %b round %d: no active node for %d rounds", lags, variant, pattern, round, noneRun)
						}
					}
				}
			}
		}
	}
}
