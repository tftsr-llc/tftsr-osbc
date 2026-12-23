// SPDX-License-Identifier: AGPL-3.0-only

// Package ha decides, for a pair of SBCs of which one is active, what a node does when it hears from its peer or does not. The decision is a pure function of what
// the node knows (Decide), so that its table can be tested for every combination; what acts on it (the address, the fence, the services) is elsewhere.
//
// The rules are the owner's (2026-12-04): a node is told to fail over only when its peer is silent on both heartbeat paths and it can reach the gateway, and the
// old active node is then fenced (powered off through its BMC) before the standby promotes; a standby that cannot reach the gateway never promotes and never
// fences; when both nodes lose each other and the gateway the node that was active stays active; an active node that has lost the gateway while its standby reaches it hands over; a node that comes back is a standby and never takes the address
// from an active peer. Two nodes that both say they are active are resolved by the higher term (a counter that only goes up: a node that promotes takes the highest term it has seen plus one), then by the lower id; wall clocks are never compared.
//
// Caller contract: a process always starts as a standby, never as a persisted active; Settled is false until the node has listened for the dead interval, so a node
// that has not yet heard its peer never takes silence for a dead peer; a fence result belongs to one loss of the peer (Episode, never zero) and is ignored for another; after FenceThenPromote the caller passes the role Standby (or Promoting) again with the result; a heartbeat field that is missing is reported as such (GatewayKnown), never as a no, and a node always sends its gateway; both heartbeat paths must be authenticated, and the caller merges them by sequence number so that an old heartbeat never overrides a newer one; Fresh, HoldDown and HandedOver are the caller duties (a probe sequence echoed by the peer, numbered with the boot epoch of the process so that a restart never makes an old heartbeat look new; a few heartbeat rounds after any change of role; set when this node hands over (gives up the role with no gateway to a peer that did not say active) and cleared only when it sees an active peer whose term is above the term this node held at the hand-over (an older active heartbeat, lagging behind a peer that has since stepped down, must not clear it); the term a node takes on promotion is the highest it has seen plus one, and it keeps its term when it gives way; a restart starts as a standby with the flag clear, so a restart in the middle of a common outage of the gateway leaves no active node until a gateway answers (persisting the flag would need the owner's agreement to a persisted claim); the peer's own HandedOver flag is carried in its heartbeat); the
// zero values of Role, FenceState and FencePolicy are invalid and make a standby wait, so a missing setting is never a decision; two nodes must have different ids
// (the configuration loader refuses equal ones). A pair with no BMC configured never fails over unless the owner sets PromoteOnFenceFailure for the site and its two nodes
// have heard each other once (Formed), or a person says that the peer is powered off (Takeover); under that policy a one-way partition can leave two nodes active until the views heal.
package ha

// Role is what a node is, or what it says it is. The zero value is invalid.
type Role int

// The roles. A peer that has decided to take over and is fencing or has fenced says Promoting, which its peer treats as active.
const (
	Unknown Role = iota
	Standby
	Active
	Promoting
)

// FenceState is where the fencing of the peer stands. The zero value is invalid.
type FenceState int

// The fence is tried only when the standby has decided to take over, and its result is told back to Decide with the Episode it belongs to.
const (
	FenceUnknown  FenceState = iota
	FenceNone                // no way to fence is configured
	FenceNotTried            // one is configured and has not been tried for this loss of the peer
	FenceRunning             // it is being tried
	FenceDone                // the peer is confirmed powered off
	FenceFailed              // it was tried and could not be confirmed
)

// FencePolicy says what a standby does when the peer is silent and cannot be fenced (none configured, or the attempt failed). Hold keeps the standby a standby
// and says so in an alarm; Promote takes over anyway, with the risk of two active nodes. There is no default: it is a decision of the owner's for each site.
type FencePolicy int

// The two policies; the zero value is unset and makes a standby wait.
const (
	PolicyUnset FencePolicy = iota
	HoldOnFenceFailure
	PromoteOnFenceFailure
)

// Peer is what a node knows of the other: whether it was heard on the HA link and on the second path (heard on either is "seen"), the role and the term it says
// it has, and whether it says it reaches the gateway.
type Peer struct {
	OnLink, OnSecond bool
	Role             Role
	Term             uint64
	Gateway          bool // whether it says it reaches the gateway ...
	GatewayKnown     bool // ... and whether the heartbeat said so at all (a missing field is not "no gateway")
	Ready            bool // it says it is settled and able to take over
	HandedOver       bool // it says it handed over on gateway loss and is the last active node
	Quiesced         bool // it says an operator has quiesced it ...
	QuiescedKnown    bool // ... and whether the heartbeat said so at all (an older version does not: that is not "not quiesced")
	Moves            bool // it says that it ends and starts again on other addresses of the paths: it will be silent here and may be healthy
	Fresh            bool // the heartbeat was sent after the peer heard of the last change of this node's gateway (the caller echoes a probe sequence number)
	Late             bool // the last heartbeat is older than a third of the dead time, so at least one after it did not come
}

// Input is everything the decision depends on.
type Input struct {
	Role    Role
	Term    uint64 // this node's term while it is active
	Peer    Peer
	Gateway bool // the upstream gateway answers
	// GatewayRecent: the gateway came back less than the dead time ago. A node that had lost it was cut off from the peer as well, so what it has not heard from
	// the peer in that time says nothing of the peer: it listens for one dead time before it takes silence for a dead peer.
	GatewayRecent  bool
	Settled        bool // this process has listened for at least the dead interval
	PeerHeard      bool // the peer has been heard at least once since this process started
	Formed         bool // the two nodes of this pair have heard each other on the addresses that both paths have now, in this process or an earlier one: only then is a silent peer powered off, or its role taken by the policy of the site
	Takeover       bool // a person said that the peer is powered off, for this loss of the peer, and this node has listened since (takeover.go)
	WasOff         bool // the controller confirmed the power off of the peer, and the peer was not heard since
	Quiesced       bool // this node is quiesced by an operator: a standby does not take over, whatever its peer does (owner decision, docs/MAINTENANCE.md)
	Switchover     bool // an operator asked this node to hand the role to a ready standby (the request is recent)
	SkipLink       bool // the switchover is for new addresses of the HA link, which may be down until this node starts again on them: the second path is enough
	SkipSecond     bool // the same for the second path: the link is enough
	HandedOver     bool // this node handed over on gateway loss and has not since seen an active peer: it is the last active node
	HoldDown       bool // this node changed role a short while ago: it does not hand over, and does not take over by the lower-id rule
	Grace          bool // the extra wait of the higher id for a peer that was not heard since the start has passed (firstfence.go)
	Fence          FenceState
	FenceFor       uint64 // the loss of the peer (Episode) that Fence is about
	Episode        uint64 // the current loss of the peer: a new number (not zero) each time the peer goes silent
	OnFenceFailure FencePolicy
	ID, PeerID     int // different, and the lower id wins a tie
}

// Action is what the node does.
type Action int

// The actions.
const (
	Stay             Action = iota // keep the role and do nothing
	Wait                           // a standby that has decided to take over is waiting for the fence, or for an operator: it stays a standby and says so
	Promote                        // become active, with the term one above the highest seen
	Demote                         // give the address up and become a standby
	FenceThenPromote               // fence the peer; then call Decide again with the result
	AskThenPromote                 // ask the controller of the peer whether it is off, and power nothing off; then call Decide again with the result
)

func (a Action) String() string {
	switch a {
	case Wait:
		return "wait"
	case Promote:
		return "promote"
	case Demote:
		return "demote"
	case FenceThenPromote:
		return "fence-then-promote"
	case AskThenPromote:
		return "ask-then-promote"
	}
	return "stay"
}

// Decide is the arbiter.
func Decide(in Input) Action {
	seen := in.Peer.OnLink || in.Peer.OnSecond
	if in.Role == Active {
		// Only a peer that says it is active makes an active node give way: a silent peer, one that is a standby and one that is only taking over (its fence may
		// yet fail) are no reason, whatever the gateway does (the last active node stays active). A seen peer whose role is not understood changes nothing: the
		// caller alarms on it. With equal ids (refused by the configuration) both stay: availability over a pair with no active node.
		if seen && in.Peer.Role == Active {
			switch {
			case in.Term > in.Peer.Term:
				return Stay
			case in.Term < in.Peer.Term:
				return Demote
			case in.ID <= in.PeerID:
				return Stay
			}
			return Demote
		}
		// Hand-over on gateway loss (owner, 2026-12-04): an active node that has lost the gateway, whose standby says (in a heartbeat sent after the loss, on both
		// paths) that it reaches it and can take over, steps down; the standby then takes over through the rule for two standbys. If both have lost it, or the
		// standby does not say, or the views are stale or one-sided, nothing changes: a common outage of the gateway must never leave the pair with no active node.
		// A switchover asked for by an operator: the standby must be seen on both paths, say it is ready and that it reaches the gateway (what the active node's own
		// gateway does is not the question: the node that takes over is); a path whose addresses change does not count, the other must be alive. Nothing else decides it, and a node that has just changed role does not do it.
		if in.Switchover && seen && (in.Peer.OnLink || in.SkipLink) && (in.Peer.OnSecond || in.SkipSecond) && !in.HoldDown && in.Peer.Role == Standby && in.Peer.GatewayKnown && in.Peer.Gateway && in.Peer.Ready && in.Peer.Fresh {
			return Demote
		}
		if in.Peer.OnLink && in.Peer.OnSecond && !in.Gateway && !in.HoldDown && in.Peer.Role == Standby && in.Peer.GatewayKnown && in.Peer.Gateway && in.Peer.Ready && in.Peer.Fresh {
			return Demote
		}
		return Stay
	}
	// Anything that is not a plain standby with a valid view waits: an unknown role, equal ids, a node that has not listened long enough.
	if (in.Role != Standby && in.Role != Promoting) || in.ID == in.PeerID || !in.Settled {
		return Stay
	}
	// A quiesced standby takes no role and fences nobody: if the active node fails meanwhile, neither node takes calls until an operator resumes this one.
	if in.Quiesced {
		return Stay
	}
	// The last active node takes the role back (owner: the last active node stays active) when it handed over on gateway loss and its peer says it has no gateway
	// either (an old report of that is bad news at worst: the peer may take over too, and the term settles it): a common outage that the two nodes noticed at different times must not leave the pair with no active node.
	if in.HandedOver && seen && in.Peer.Role == Standby && in.Peer.GatewayKnown && !in.Peer.Gateway {
		return Promote
	}
	// A node that handed over and sees its peer stay a plain standby past the hold-down takes the role back: the peer cannot take the addresses (a fault of its
	// own), and the pair would otherwise have no active node. A peer that took the role too is settled by the terms. Not on an old word (Fresh): this node may have
	// lost its gateway and got it back since, and the peer may be taking the role over it; and not on the last word of a peer that has gone silent since (Late): it
	// may have taken the role in the very moment in which the paths went.
	if in.HandedOver && seen && in.Gateway && !in.HoldDown && in.Peer.Role == Standby && !in.Peer.HandedOver && in.Peer.GatewayKnown && in.Peer.Gateway && in.Peer.Fresh && !in.Peer.Late {
		return Promote
	}
	// A standby with no gateway does nothing: if it cannot reach the gateway the fault may be its own.
	if !in.Gateway {
		return Stay
	}
	if seen {
		// Nobody is active (both started): the node that reaches the gateway takes over, and if both do, the lower id. An active or taking-over peer, or one whose
		// role is not understood, is left alone: a node that comes back never takes the address from an active peer. The peer must have said so after it heard that
		// this node has its gateway (Fresh): when both paths go in the moment in which both gateways come back, each would otherwise take the role over a peer that it
		// last heard as a standby without a gateway, or as one that hands over and may have taken the role back. The lower id, which
		// takes the role from a peer that could have it as well, does not go by a last word either (Late).
		if in.Peer.Role == Standby && in.Peer.Fresh && (in.Peer.HandedOver || in.ID < in.PeerID && !in.HoldDown && !in.Peer.Late || in.Peer.GatewayKnown && !in.Peer.Gateway) {
			return Promote
		}
		return Stay
	}
	// A node whose gateway has only just come back has been deaf as well as blind: the silence it saw is its own.
	if in.GatewayRecent && (in.Fence != FenceDone || in.FenceFor != in.Episode) { // a peer confirmed powered off is not a silence of our own
		return Stay
	}
	// The peer is silent on both paths and the gateway answers: the peer is fenced before the standby takes over.
	if in.Episode == 0 || in.Fence == FenceUnknown {
		return Wait
	}
	// A result for another loss of the peer is stale.
	fence := in.Fence
	if fence != FenceNone && in.FenceFor != in.Episode {
		fence = FenceNotTried
	}
	// When both nodes start and neither has heard the other (a switch that comes up late), only the lower id acts at once, so that the two do not fence each other;
	// the higher id acts after the grace. A person who says that the lower id is off ends the wait.
	if !in.PeerHeard && in.ID > in.PeerID && !in.Grace && !in.Takeover {
		switch {
		case fence == FenceNotTried, fence == FenceNone:
			return Stay
		case fence == FenceFailed && in.OnFenceFailure == PromoteOnFenceFailure:
			return Stay // it was tried for a person, who is gone: what the site chose for a failed fence is for the end of the wait
		}
	}
	switch fence {
	case FenceNotTried:
		// A peer that was never heard may be a healthy node of a pair that is being set up (its service does not run yet, its key is another): it is not powered
		// off (owner, 2026-12-23). A person who says that it is off is believed only after its controller was asked, and that asks and changes nothing. The
		// same goes for a peer whose power off was confirmed already: it may have been switched on since, and gets no second order for the first loss.
		switch {
		case in.WasOff:
			return AskThenPromote
		case in.Formed:
			return FenceThenPromote
		case in.Takeover:
			return AskThenPromote
		}
	case FenceRunning:
		return Wait
	case FenceDone:
		return Promote
	case FenceNone, FenceFailed:
		// The statement of a person takes the place of a fence that is missing or failed. The policy of the site is about a pair that works: a peer that was never
		// heard may be a healthy node behind a wrong cable or key, and both would be active, so there it waits for a person too (owner, 2026-12-23).
		if in.Takeover || (in.OnFenceFailure == PromoteOnFenceFailure && (in.Formed || in.WasOff)) {
			return Promote
		}
	}
	return Wait
}
