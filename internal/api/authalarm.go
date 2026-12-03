// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// authHold is how long an alarm about logins or users is kept after the last event: a lock lasts auth.LockDuration, and a change of users is something the next
// administrator to look should see.
const authHold = auth.LockDuration + 5*time.Minute

// authIDs are the alarms decided from what the service itself sees of logins and users.
var authIDs = []string{"auth.locked", "auth.users.changed"}

// maxAuthChanges bounds the changes that are alarms at once (the alarm engine holds 500 alarms in all).
const maxAuthChanges = 32

// authTracker remembers the last login lock and the changes of who can get in. It is in memory (an alarm that was raised is kept by the alarm engine, and seed gives
// the hold back after a restart). Each change is an alarm of its own, with a key: a change after an acknowledgement is not hidden behind it, and the same change again
// in the hold is not another alarm.
type authTracker struct {
	mu         sync.Mutex
	lockAt     time.Time
	lockDetail string
	changes    map[string]authChange
}

type authChange struct {
	at     time.Time
	detail string
}

// noteLocked records that a login (or a change of the password) was answered "locked". The alarm names no user and no address: the audit log has them, and
// an address or a name typed by an attacker does not belong in an alarm that goes to other systems.
func (a *authTracker) noteLocked(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lockAt.IsZero() || now.Sub(a.lockAt) >= authHold {
		a.lockDetail = "logins were refused for too many failed attempts, since " + now.UTC().Format("15:04:05Z") + " (the audit log has the source)"
	}
	a.lockAt = now
}

// noteChange records a change of who can get in that went through: who did what to whom, and which role. User names are checked when they are made.
func (a *authTracker) noteChange(now time.Time, action, actor, target, role string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := action + ":" + clip(target, 32)
	detail := fmt.Sprintf("%s by %s on %s", action, clip(actor, 32), clip(target, 32))
	if role != "" {
		key += ":" + clip(role, 12)
		detail += " (role " + clip(role, 32) + ")"
	}
	detail += " at " + now.UTC().Format("15:04:05Z")
	if a.changes == nil {
		a.changes = map[string]authChange{}
	}
	if c, ok := a.changes[key]; ok && now.Sub(c.at) < authHold {
		return // the same change again: the alarm of the first stays as it is
	}
	if len(a.changes) >= maxAuthChanges { // the oldest goes (an expired one first)
		oldest := ""
		for k, c := range a.changes {
			if oldest == "" || c.at.Before(a.changes[oldest].at) {
				oldest = k
			}
		}
		delete(a.changes, oldest)
	}
	a.changes[key] = authChange{at: now, detail: detail}
}

// seed gives the hold back after a restart of the service, with what the alarms said.
func (a *authTracker) seed(now time.Time, active []alarm.Alarm) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range active {
		switch x.ID {
		case "auth.locked":
			if a.lockAt.IsZero() {
				a.lockAt, a.lockDetail = now, x.Detail
			}
		case "auth.users.changed":
			if _, ok := a.changes[x.Key]; !ok && len(a.changes) < maxAuthChanges {
				if a.changes == nil {
					a.changes = map[string]authChange{}
				}
				a.changes[x.Key] = authChange{at: now, detail: x.Detail}
			}
		}
	}
}

func (a *authTracker) conditions(now time.Time) []alarm.Condition {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []alarm.Condition
	if !a.lockAt.IsZero() && now.Sub(a.lockAt) < authHold {
		out = append(out, alarm.Condition{ID: "auth.locked", Detail: a.lockDetail})
	}
	keys := make([]string, 0, len(a.changes))
	for k, c := range a.changes {
		if now.Sub(c.at) < authHold {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, alarm.Condition{ID: "auth.users.changed", Key: k, Detail: a.changes[k].detail})
	}
	return out
}

// clip keeps a name short and printable.
func clip(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if b.Len()+len(string(r)) > n {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
