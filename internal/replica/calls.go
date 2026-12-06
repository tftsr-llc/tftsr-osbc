// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

// The alarms about the calls of the pair. The dialogs and the call slots are copied by Kamailio itself (docs/HA-REPLICATION.md); what these alarms watch is
// that the copy keeps up: the active node says how many dialogs it holds, and the standby (and the node that takes over from it) compares.
const (
	// CallsBehindID: the standby holds clearly fewer dialogs than the active node, for a minute or more.
	CallsBehindID = "ha.calls.behind"
	// CallsLostID: the node that took over holds clearly fewer dialogs than the old active node had said it held.
	CallsLostID = "ha.calls.lost"
)

// CallIDs are the alarms the call watch decides.
func CallIDs() []string { return []string{CallsBehindID, CallsLostID} }

// The times and sizes of the call watch.
const (
	// CallsEvery is how often the active node tells its count. A tell that is not through in that time is dropped, not delivered late.
	CallsEvery = 10 * time.Second
	// ToldMaxAge is how old the active node's word may be and still be compared: an older one is not known.
	ToldMaxAge = 2 * time.Minute
	// OwnMaxAge is how old this node's own published count may be and still be compared (the helper publishes every 30 s).
	OwnMaxAge = 75 * time.Second
	// CallsBehindFor is how long the standby must have held clearly fewer dialogs before it is behind.
	CallsBehindFor = time.Minute
	// CallsLostAfter is how long after a take-over the count is taken: the count published before the take-over is the standby's, and the calls of the old active node
	// that did not come over are gone only once the services have run as the active node for a while.
	CallsLostAfter = 40 * time.Second
	// CallsSettle is how long after the take-over a count must have been published to be the node's own as the active one.
	CallsSettle = 10 * time.Second
	// CallsLostFor is how long the alarm of lost calls stays: the calls are gone for good, and the operator must see it.
	CallsLostFor = 15 * time.Minute
	// MaxCalls bounds a count that is told: it is what the helper that counts the dialogs can list (internal/sigstatus), and more is not a count.
	MaxCalls = 200_000
)

// gap is the difference between the count of the active node and the standby's that is not worth an alarm: calls come and go while the copy is on its way.
func gap(told int) int { return max(2, told/20) }

// CallWatch compares the dialogs this node holds with what the active node said it holds. Told is called with the active node's word (on the standby), Step
// every few seconds, and Conditions gives the alarms. It is safe for use by more than one goroutine.
type CallWatch struct {
	mu sync.Mutex

	told   int
	toldAt time.Time
	have   bool

	lastRole    string // "standby", "active" or "" (not known yet)
	behindSince time.Time

	pending    bool // this node took over and the count is to be taken
	promotedAt time.Time
	base       int // what the old active node had said

	behind string // the details of the alarms that are on, "" when off
	lost   string
	lostTo time.Time
}

// Told takes the count of dialogs the active node holds, as it said at the time.
func (w *CallWatch) Told(at time.Time, n int) error {
	if n < 0 || n > MaxCalls {
		return errors.New("calls: the count of dialogs is not a count")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.told, w.toldAt, w.have = n, at, true
	return nil
}

// Step is one look: the role of this node ("" when it is not known), the count of dialogs it holds as the helper published it, when that was, and whether it is
// known. An unknown role leaves what is on as it is, as long as what it rests on is not older than ToldMaxAge.
func (w *CallWatch) Step(now time.Time, role string, own int, ownAt time.Time, ownOK bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	ownUsable := ownOK && !ownAt.After(now) && now.Sub(ownAt) <= OwnMaxAge
	toldUsable := w.have && !w.toldAt.After(now) && now.Sub(w.toldAt) <= ToldMaxAge
	if w.lost != "" && now.After(w.lostTo) { // an alarm with a time ends by it, whatever the role
		w.lost, w.lostTo = "", time.Time{}
	}
	if w.pending && now.Sub(w.promotedAt) > CallsLostAfter+OwnMaxAge { // the count did not come: the check is not made later, on a count of another time
		w.pending = false
	}
	switch role {
	case "standby":
		if w.lastRole == "active" {
			w.pending, w.lost, w.lostTo = false, "", time.Time{}
		}
		w.lastRole = "standby"
		if !toldUsable || !ownUsable || w.told-own <= gap(w.told) {
			w.behindSince, w.behind = time.Time{}, ""
			return
		}
		if w.behindSince.IsZero() {
			w.behindSince = now
		}
		if now.Sub(w.behindSince) >= CallsBehindFor {
			w.behind = fmt.Sprintf("the standby holds %d calls and the active node said it holds %d", own, w.told)
		}
	case "active":
		if w.lastRole != "active" {
			w.behindSince, w.behind = time.Time{}, ""
			// a take-over: judged on what the old active node said last, if it said it lately enough; that word is used for this take-over only
			if w.lastRole == "standby" && toldUsable {
				w.pending, w.promotedAt, w.base = true, now, w.told
			}
			w.have = false
			w.lastRole = "active"
		}
		if w.pending && now.Sub(w.promotedAt) >= CallsLostAfter && ownUsable && ownAt.Sub(w.promotedAt) >= CallsSettle {
			w.pending = false
			if lost := w.base - own; lost > gap(w.base) {
				w.lost = fmt.Sprintf("the old active node held %d calls; this node holds %d of them after the take-over (%d lost)", w.base, own, lost)
				w.lostTo = now.Add(CallsLostFor)
			}
		}
	default:
		// the role is not known: a gap that is on stays only while both counts it rests on are still good and still apart, and what was not seen does not count
		// towards the minute
		w.behindSince = time.Time{}
		if !toldUsable || !ownUsable || w.told-own <= gap(w.told) {
			w.behind = ""
		}
	}
}

// Conditions are the alarms that are true now.
func (w *CallWatch) Conditions() []alarm.Condition {
	w.mu.Lock()
	defer w.mu.Unlock()
	var c []alarm.Condition
	if w.behind != "" {
		c = append(c, alarm.Condition{ID: CallsBehindID, Detail: w.behind})
	}
	if w.lost != "" {
		c = append(c, alarm.Condition{ID: CallsLostID, Detail: w.lost})
	}
	return c
}
