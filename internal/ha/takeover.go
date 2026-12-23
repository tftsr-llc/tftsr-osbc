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

// nowFormed is called while the peer is heard: the pair has formed. The first time it is written down, so that a node that starts and does not hear its peer knows
// that there is a pair.
func (n *Node) nowFormed(now time.Time) {
	first := !n.formed
	n.formed = true
	if n.Memory == nil || n.Memory.Formed() || now.Before(n.keepAt) {
		return
	}
	err := n.Memory.Keep()
	if err == nil {
		n.keepErr = ""
		n.logf("osbc-ha: node %d and node %d have heard each other: the pair is formed, and a fence of a silent peer is allowed from now on", n.ID, n.PeerID)
		return
	}
	n.keepAt = now.Add(keepAgain)
	if n.keepErr = oneLine(err.Error()); first {
		n.logf("osbc-ha: it could not be written down that the pair is formed: %s", n.keepErr)
	}
}

// byHand is the way out in an alarm of a node that waits for a person.
func (n *Node) byHand() string {
	return fmt.Sprintf("If node %d is dead, power it off, make sure that it is, and take over by hand on this node: Maintenance, Take over by hand, at this node's own management address, or `osbc-ha takeover` as root on this host", n.PeerID)
}

// unformedAlarm is why the guard holds this node, with the way out (empty: it does not).
func (n *Node) unformedAlarm(seen, settled bool) string {
	switch {
	case !n.formed && !seen && settled && n.role != Active:
		why := "they have not heard each other since this service started"
		if n.Memory != nil {
			why = n.Memory.Why()
		}
		return fmt.Sprintf("node %d does not power node %d off and does not take over by itself, because the two nodes are not known to have formed a pair: %s. If node %d runs, find out why it is not heard (its service, the cables, the same key on both). If it is not installed yet, this node waits for it, and does so again each time this service starts. %s", n.ID, n.PeerID, why, n.PeerID, n.byHand())
	case n.formed && n.keepErr != "":
		return fmt.Sprintf("node %d and node %d have heard each other, but that cannot be written down (%s): if this service starts again while node %d is dead, it waits for a person instead of taking over", n.ID, n.PeerID, n.keepErr, n.PeerID)
	}
	return ""
}
