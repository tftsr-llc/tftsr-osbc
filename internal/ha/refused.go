// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// Heartbeats that come from the address of the peer and are not the peer's of this pair: made with another key, or with this node's own id. That is how a pair looks
// that was set up with two keys, and the alarm says so. The address of a packet can be forged by a host on the same network, so one packet, or a burst, raises
// nothing: they must go on for refusedFor, and none may be authentic meanwhile (a peer that is heard has the right key, whoever else sends in its name).
const (
	refusedGap   = 15 * time.Second // a longer pause begins a new count: three times the longest interval of the heartbeats
	refusedFor   = 30 * time.Second
	refusedLeast = 5
	refusedClear = time.Minute // the alarm ends when none has come for this long, or as soon as the peer is heard
)

type refusals struct {
	mu          sync.Mutex
	first, last time.Time
	n           int
	ownID       bool
	raised      bool
}

// HeartbeatRefused is told of every packet the runner refuses; any goroutine may call it, and it is cheap.
func (n *Node) HeartbeatRefused(_ Path, err error) {
	own := errors.Is(err, errOwnID)
	if !own && !errors.Is(err, errNotAuthentic) {
		return // from another address, too long, a replay: the log has it
	}
	now := n.Now()
	r := &n.refused
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last.IsZero() || now.Sub(r.last) > refusedGap {
		r.first, r.n = now, 0
	}
	r.last, r.ownID = now, own
	r.n++
}

// look says whether the alarm stands, and whether it is about this node's own id. sign is when an authentic heartbeat of the peer last came.
func (r *refusals) look(now, sign time.Time) (raised, ownID bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.last.IsZero():
	case !sign.IsZero() && !sign.Before(r.first), now.Sub(r.last) > refusedClear:
		r.first, r.last, r.n, r.raised = time.Time{}, time.Time{}, 0, false
	case r.last.Sub(r.first) >= refusedFor && r.n >= refusedLeast:
		r.raised = true
	}
	return r.raised, r.ownID
}

func (n *Node) refusedAlarm(now time.Time) string {
	raised, own := n.refused.look(now, n.lastSign())
	switch {
	case !raised:
		return ""
	case own:
		return fmt.Sprintf("the heartbeats that come from the address of node %d carry the id of this node (%d): the two nodes have the same ha.node_id", n.PeerID, n.ID)
	}
	return fmt.Sprintf("the heartbeats that come from the address of node %d are made with another key, so the two nodes do not hear each other: put the same key on both nodes (/etc/osbc-ha/key)", n.PeerID)
}
