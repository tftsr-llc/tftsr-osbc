// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// AckNote is the acknowledgement of one active alarm, as the active node of a pair tells it to the standby.
type AckNote struct {
	ID  string    `json:"id"`
	Key string    `json:"key,omitempty"`
	By  string    `json:"by"`
	At  time.Time `json:"at"`
}

// ReplicaState is what the standby node needs of the alarms, so that an acknowledged alarm stays acknowledged after a failover and the
// numbers go on: the acknowledgements of the active alarms and the number the next alarm gets. The alarms themselves are not copied: each node
// raises its own from what it sees.
type ReplicaState struct {
	Next uint64    `json:"next"`
	Acks []AckNote `json:"acks,omitempty"`
}

// maxNextJump bounds how far a peer can move the next number: a wrong peer must not be able to use up the numbers.
const maxNextJump = 1 << 32

// maxBy is the longest name of who acknowledged.
const maxBy = 128

// maxNext is the ceiling of the next number: a peer cannot take it beyond what a client outside Go reads exactly, however often it asks.
const maxNext = 1 << 53

// HeldFor is how long an adopted state is used for new alarms: the active node sends it again every few minutes, so an old one is not the active node's word.
const HeldFor = 15 * time.Minute

// SetHeldGate sets the question that says whether this node is the standby. The acknowledgements of the active node are used only while it is true: a node that has
// taken over does not carry the old active node's acknowledgements into alarms nobody there has seen. It is asked with the engine's lock held and must be quick.
func (e *Engine) SetHeldGate(f func() bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.heldGate = f
}

func (e *Engine) heldFor(id, key string, now time.Time) (AckNote, bool) {
	if e.heldGate == nil || now.Sub(e.heldAt) >= HeldFor || !e.heldGate() {
		return AckNote{}, false
	}
	h, ok := e.held[[2]string{id, key}]
	return h, ok
}

// Replica is the state to send to the standby.
func (e *Engine) Replica() ReplicaState {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := ReplicaState{Next: e.f.Next}
	for _, a := range e.f.Active {
		if a.Acked && a.AckedAt != nil {
			r.Acks = append(r.Acks, AckNote{ID: a.ID, Key: a.Key, By: a.AckedBy, At: *a.AckedAt})
		}
	}
	return r
}

func checkReplica(r ReplicaState, next uint64) error {
	if len(r.Acks) > MaxActive {
		return fmt.Errorf("alarm: %d acknowledgements, at most %d", len(r.Acks), MaxActive)
	}
	if r.Next > maxNext || r.Next > next+maxNextJump {
		return errors.New("alarm: the next number is too far ahead")
	}
	seen := map[[2]string]bool{}
	for _, n := range r.Acks {
		if _, ok := Lookup(n.ID); !ok || !keyRe.MatchString(n.Key) {
			return fmt.Errorf("alarm: an acknowledgement names an alarm this build does not know (%q)", n.ID)
		}
		if strings.TrimSpace(n.By) == "" || len(n.By) > maxBy || clean(n.By) != n.By {
			return errors.New("alarm: an acknowledgement does not name who made it")
		}
		if n.At.IsZero() {
			return errors.New("alarm: an acknowledgement has no time")
		}
		k := [2]string{n.ID, n.Key}
		if seen[k] {
			return errors.New("alarm: an alarm is acknowledged twice")
		}
		seen[k] = true
	}
	return nil
}

// Adopt takes what the active node of the pair holds. The state is checked whole and refused whole. The acknowledgements replace those held
// before (the active node's list is the truth), mark the alarms that are active and those raised later, and the next number never goes down.
func (e *Engine) Adopt(r ReplicaState) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := checkReplica(r, e.f.Next); err != nil {
		return err
	}
	held := make(map[[2]string]AckNote, len(r.Acks))
	for _, n := range r.Acks {
		n.At = n.At.UTC()
		held[[2]string{n.ID, n.Key}] = n
	}
	e.held, e.heldAt = held, e.now().UTC()
	changed := false
	for i := range e.f.Active {
		a := &e.f.Active[i]
		if h, ok := held[[2]string{a.ID, a.Key}]; ok && !a.Acked {
			at := h.At
			a.Acked, a.AckedBy, a.AckedAt = true, h.By, &at
			changed = true
		}
	}
	if r.Next > e.f.Next {
		e.f.Next = r.Next
		changed = true
	}
	if changed {
		e.keep()
	}
	return nil
}
