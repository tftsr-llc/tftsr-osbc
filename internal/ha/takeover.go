// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"errors"
	"fmt"
	"time"
)

// Taking over by hand (docs/HA-REPLICATION.md, "Taking over by hand"): a standby that may not take the role by itself (there is no fence or it failed, and the
// site chose to hold, or the two nodes have never heard each other) becomes active because a person says that the other node is powered off. A wrong statement
// gives two active nodes, so the node does what it can to find out that it is wrong: it refuses while there is any sign of life of the peer, it listens for one
// more dead time, and it asks the controller of the peer when there is one. The statement is about this loss of the peer: it is in memory only and ends when the
// peer is heard, when the role changes, when the node is quiesced, and after takeoverStands.

// TakeoverPhrase is what the person types. The API, the web interface and the command on the host ask for it, and this service checks it again.
const TakeoverPhrase = "THE OTHER NODE IS POWERED OFF"

// takeoverStands is how long a statement stands beyond the dead time it listens for: one try of the fence and room for the gateway to answer.
const takeoverStands = 90 * time.Second

// lastSign is when the peer last showed any life (zero: not in this process, or the tracker does not say).
func (n *Node) lastSign() time.Time {
	if s, ok := n.Peers.(interface{ LastSign() time.Time }); ok {
		return s.LastSign()
	}
	return time.Time{}
}

// RequestTakeover is the statement of a person that the other node is powered off. It is refused, with the reason, when this node could not take over or when
// the other node shows life. The steps that follow act on it. Any goroutine may call it.
func (n *Node) RequestTakeover() error {
	now := n.Now()
	p := n.Peers.Peer(now)
	sign := n.lastSign()
	n.mu.Lock()
	defer n.mu.Unlock()
	switch {
	case n.pub.Role == Active:
		return errors.New("this node is the active node already")
	case n.pub.Role != Standby && n.pub.Role != Promoting: // promoting: a fence is running, and may fail
		return errors.New("this node is not a standby yet: it has only just started")
	case p.OnLink || p.OnSecond:
		return fmt.Errorf("node %d is heard on the heartbeat paths, so it is not powered off: with a healthy pair ask for a switchover instead", n.PeerID)
	case !sign.IsZero() && now.Sub(sign) <= n.Dead:
		return fmt.Errorf("heartbeats of node %d still arrive, so it is not powered off (it does not hear this node)", n.PeerID)
	case n.pub.Quiesced:
		return errors.New("this node is quiesced: resume it first (Maintenance, Take calls again; on the host: osbc-maint resume), then take over")
	case now.Sub(n.start) < n.Dead:
		return errors.New("this node has only just started and has not listened for the other one long enough: ask again in a few seconds")
	case !n.pub.Gateway:
		return errors.New("this node does not reach its gateway, so it could not carry calls: repair its network first")
	}
	if n.tkAt.IsZero() { // one that stands is not begun again: it listens and ends as it would have
		n.tkAt, n.tkFailed, n.tkWhy = now, time.Time{}, ""
	}
	return nil
}

// checkTakeover ends a statement that no longer holds. It is part of every look at the peer, also of the one after a fence has run.
func (n *Node) checkTakeover(now time.Time, seen bool) {
	sign := n.lastSign()
	n.mu.Lock()
	at := n.tkAt
	n.mu.Unlock()
	if at.IsZero() {
		return
	}
	switch {
	case seen || !sign.Before(at):
		n.endTakeover(now, fmt.Sprintf("node %d was heard, so it is not powered off", n.PeerID))
	case n.q:
		n.endTakeover(now, "this node was quiesced")
	case now.Sub(at) > n.Dead+takeoverStands:
		n.endTakeover(now, "this node could not take the role in time (the gateway, the service addresses): look at the alarms and the journal of osbc-ha")
	}
}

// endTakeover ends the statement without a change of role, and says why for a while.
func (n *Node) endTakeover(now time.Time, why string) {
	n.mu.Lock()
	n.tkAt, n.tkFailed, n.tkWhy = time.Time{}, now, why
	n.mu.Unlock()
	if !n.formed && n.Fence != nil {
		n.fence, n.fenceFails, n.fenceCause = FenceNotTried, 0, "" // what the controller said was an answer to this statement
	}
	n.logf("osbc-ha: node %d does not take over by hand: %s", n.ID, why)
}

func (n *Node) takeoverStands() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return !n.tkAt.IsZero()
}

// takeoverDue says whether a statement stands and this node has listened for the dead time since, with its gateway there: a node whose network was away was deaf.
func (n *Node) takeoverDue(now time.Time) bool {
	n.mu.Lock()
	at := n.tkAt
	n.mu.Unlock()
	if at.IsZero() {
		return false
	}
	if n.gwBackAt.After(at) {
		at = n.gwBackAt
	}
	return now.Sub(at) >= n.Dead
}

func (n *Node) logf(format string, args ...any) {
	if n.Logf != nil {
		n.Logf(format, args...)
	}
}

// keepAgain is how long the node waits before it tries again to write down that the pair has formed.
const keepAgain = 10 * time.Second

// goodbyes is how often the peer has said that it goes to other addresses.
func (n *Node) goodbyes() uint64 {
	if g, ok := n.Peers.(interface{ Goodbyes() uint64 }); ok {
		return g.Goodbyes()
	}
	return n.byes
}

// remember keeps on which paths the two nodes have heard each other (heard.go). The pair is formed when that is both of them; it is written down, so that a node that
// starts and does not hear its peer knows that there is a pair. A peer that says that it goes to other addresses is forgotten: it will be silent here and may be healthy.
func (n *Node) remember(now time.Time, p Peer) {
	seen := p.OnLink || p.OnSecond
	was := n.formed
	moves := seen && p.Moves
	n.peerMoves = moves
	if c := n.goodbyes(); c != n.byes {
		n.byes, moves = c, true
	}
	if moves {
		if n.formed || n.heardOn != [2]bool{} || n.proven() != [2]bool{} {
			n.logf("osbc-ha: node %d runs on other addresses of the heartbeat paths than before, or is about to: it is not powered off before the two nodes have heard each other again on both paths", n.PeerID)
			n.keepAt = time.Time{} // the file must not go on saying what was: it is written now
		}
		n.formed, n.heardOn = false, [2]bool{}
		if n.Memory != nil {
			n.Memory.Forget()
		}
		if n.Fence != nil {
			n.fence, n.fenceFails, n.fenceCause, n.fenceHeard = FenceNotTried, 0, "", false // what the controller said was about the time before
		}
	}
	if seen && !p.Moves {
		n.heardOn[PathLink] = n.heardOn[PathLink] || p.OnLink
		n.heardOn[PathSecond] = n.heardOn[PathSecond] || p.OnSecond
		n.formed = n.formed || n.proven() == [2]bool{true, true}
	}
	n.sayUnproven()
	if n.Memory == nil || (!n.Memory.Stale() && (!seen || n.Memory.Formed())) || now.Before(n.keepAt) {
		return
	}
	if err := n.Memory.Keep(n.heardOn); err != nil {
		n.keepAt = now.Add(keepAgain)
		if first := n.keepErr == ""; first {
			n.logf("osbc-ha: it could not be written down on which addresses the two nodes have heard each other: %s", oneLine(err.Error()))
		}
		n.keepErr = oneLine(err.Error())
		return
	}
	n.keepErr = ""
	if n.formed && !was {
		n.logf("osbc-ha: node %d and node %d have heard each other: the pair is formed, and a fence of a silent peer is allowed from now on", n.ID, n.PeerID)
	}
}

// lastLook is called by the service when the last heartbeats are out: a peer that ends at the same time may have said since the last step that it goes to other addresses.
func (n *Node) lastLook() {
	now := n.Now()
	if p := n.Peers.Peer(now); (p.OnLink || p.OnSecond) && p.Moves {
		n.remember(now, p)
	}
}

// proven says on which paths the two nodes have heard each other, with the addresses of now.
func (n *Node) proven() [2]bool {
	out := n.heardOn
	if n.Memory != nil {
		for i, ok := range n.Memory.Proved() {
			out[i] = out[i] || ok
		}
	}
	return out
}

// sayUnproven keeps for the status of the pair (another goroutine reads it) which paths are not proven.
func (n *Node) sayUnproven() {
	p := n.proven()
	n.mu.Lock()
	n.unproven = [2]bool{!p[0], !p[1]}
	n.mu.Unlock()
}

// Leaving is called by the service when it ends, before Stop: whether it starts again on other addresses of the heartbeat paths, which the last heartbeats then say.
func (n *Node) Leaving(other bool) { n.leaving = other }

// byHand is the way out in an alarm of a node that waits for a person.
func (n *Node) byHand() string {
	return fmt.Sprintf("If node %d is dead, power it off, make sure that it is, and take over by hand on this node: Maintenance, Take over by hand, at this node's own management address, or ha takeover in its console (on a host without the console: osbc-ha takeover as root)", n.PeerID)
}

// unformedAlarm is why the guard holds this node, or would when the peer goes silent now, with the way out (empty: it does not).
func (n *Node) unformedAlarm(seen, settled bool) string {
	if n.formed {
		if n.keepErr == "" {
			return ""
		}
		return fmt.Sprintf("node %d and node %d have heard each other, but that cannot be written down (%s): if this service starts again while node %d is dead, it waits for a person instead of taking over", n.ID, n.PeerID, n.keepErr, n.PeerID)
	}
	if n.keepErr != "" && n.Memory.Stale() { // whatever the role is
		return fmt.Sprintf("node %d cannot write down that the two nodes have to hear each other again on both paths (%s), and the old record can not be deleted either. %s. So do not restart the HA service while node %d may run, or this node could believe the old record and power the healthy node off. Repair the disk first (is it full, or read-only?). %s", n.ID, n.keepErr, n.Memory.Why(), n.PeerID, n.byHand())
	}
	if !settled || (!seen && n.role == Active) {
		return ""
	}
	if n.peerMoves {
		return fmt.Sprintf("node %d says that it starts again on other addresses, or has just done so: until it has, and the two nodes hear each other on both paths, no node powers the other off or takes over by itself. That takes some seconds. If it lasts, look at the log of the HA service on node %d (console: show logs ha), and restart the HA service on node %d (console: service restart ha). %s", n.PeerID, n.PeerID, n.PeerID, n.byHand())
	}
	why := "they have not heard each other on both paths since this service started"
	if n.Memory != nil {
		why = n.Memory.Why()
	}
	if n.keepErr != "" {
		why += " (and that cannot be written down: " + n.keepErr + ")"
	}
	if seen {
		return fmt.Sprintf("node %d hears node %d on one path only, and does not power it off or take over by itself if it goes silent now: %s. A new address must be set on both nodes: compare ha.link and ha.second of the two, and look at the cables. This ends by itself when the two nodes hear each other on both paths. Until then a person has to take over by hand if node %d dies", n.ID, n.PeerID, why, n.PeerID)
	}
	return fmt.Sprintf("node %d does not power node %d off and does not take over by itself, because the two nodes are not known to have formed a pair: %s. If node %d runs, find out why it is not heard (the addresses of ha.link and ha.second on both nodes, its service, the cables, the same key on both). If it is not installed yet, this node waits for it, and does so again each time this service starts. %s", n.ID, n.PeerID, why, n.PeerID, n.byHand())
}
