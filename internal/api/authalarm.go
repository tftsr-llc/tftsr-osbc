// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// authHold is how long an alarm about logins or users is kept after the last event: a lock lasts auth.LockDuration, and a change of users is something the next
// administrator to look should see.
const authHold = auth.LockDuration + 5*time.Minute

// authIDs are the alarms decided from what the service itself sees of logins and users.
var authIDs = []string{"auth.locked", "auth.users.changed", "auth.users.unchecked"}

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
	scanned    bool      // the audit log was read for the changes the host commands made while the service was stopped
	scanning   bool      // a read is running
	scanFailed time.Time // when the last read failed (zero when it did not)
	mark       uint64    // the start of the service the last read covered: the log says so once the alarms have been sent
	more       int       // changes that did not fit and are only counted
	seeded     bool      // the alarms of the last run were given back
	scanTries  int       // reads that failed one after the other (the wait before the next grows)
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
	a.noteChangeLocked(now, action, actor, target, role, "")
}

func (a *authTracker) noteChangeLocked(now time.Time, action, actor, target, role, extra string) {
	key := action + ":" + clip(target, 32)
	detail := fmt.Sprintf("%s by %s on %s", action, clip(actor, 32), clip(target, 32))
	if role != "" {
		key += ":" + clip(role, 12)
		detail += " (role " + clip(role, 32) + ")"
	}
	detail += " at " + now.UTC().Format("15:04:05Z") + extra
	a.putChangeLocked(now, key, detail, true)
}

// noteHostChangeLocked notes a change the host made while the service was stopped. Its key is the record's sequence number: two changes with the same words
// (a user made, deleted and made again) are two alarms, and one that an earlier run raised and somebody acknowledged does not hide a new one.
func (a *authTracker) noteHostChangeLocked(now time.Time, r audit.Record) {
	detail := fmt.Sprintf("%s by %s on %s", r.Action, clip(r.Actor, 32), clip(r.Target, 32))
	if role := r.Detail["role"]; role != "" {
		detail += " (role " + clip(role, 32) + ")"
	}
	detail += " at " + now.UTC().Format("15:04:05Z") + " (recorded " + r.Time.UTC().Format("15:04:05Z") + ")"
	a.putChangeLocked(now, "h"+strconv.FormatUint(r.Seq, 10), detail, false)
}

func (a *authTracker) putChangeLocked(now time.Time, key, detail string, dedup bool) {
	if a.changes == nil {
		a.changes = map[string]authChange{}
	}
	if c, ok := a.changes[key]; dedup && ok && now.Sub(c.at) < authHold {
		return // the same change again: the alarm of the first stays as it is
	}
	if a.held() >= maxAuthChanges-1 { // full: an entry whose hold has ended goes; otherwise the change is only counted (an alarm still in its hold is never dropped)
		oldest := ""
		for k, c := range a.changes {
			if k != moreKey && (oldest == "" || c.at.Before(a.changes[oldest].at)) {
				oldest = k
			}
		}
		if now.Sub(a.changes[oldest].at) < authHold {
			a.addMore(now, 1)
			return
		}
		delete(a.changes, oldest)
	}
	a.changes[key] = authChange{at: now, detail: detail}
}

// moreKey is the alarm that counts the changes that did not fit.
const moreKey = "more"

// held is how many changes are kept one by one (the count of the rest is not one of them).
func (a *authTracker) held() int {
	n := len(a.changes)
	if _, ok := a.changes[moreKey]; ok {
		n--
	}
	return n
}

// addMore counts n changes that did not fit (a.mu is held).
func (a *authTracker) addMore(now time.Time, n int) {
	if a.changes == nil {
		a.changes = map[string]authChange{}
	}
	if c, ok := a.changes[moreKey]; !ok || now.Sub(c.at) >= authHold {
		a.more = 0
	}
	a.more += n
	a.changes[moreKey] = authChange{at: now, detail: fmt.Sprintf("%d more changes of users were made (the audit log has them)", a.more)}
}

// seed gives the hold back after a restart of the service, with what the alarms said.
func (a *authTracker) seed(now time.Time, active []alarm.Alarm) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seeded { // once: an alarm that was dropped or has ended must not come back with a new hold
		return
	}
	a.seeded = true
	for _, x := range active {
		switch x.ID {
		case "auth.locked":
			if a.lockAt.IsZero() {
				a.lockAt, a.lockDetail = now, x.Detail
			}
		case "auth.users.unchecked":
			if a.scanFailed.IsZero() && !a.scanned {
				a.scanFailed = now.Add(-scanRetry) // still unchecked after a restart: read again at once, and the alarm stays until a read succeeds
			}
		case "auth.users.changed":
			if _, ok := a.changes[x.Key]; !ok && len(a.changes) < maxAuthChanges {
				if a.changes == nil {
					a.changes = map[string]authChange{}
				}
				a.changes[x.Key] = authChange{at: now, detail: x.Detail}
				if x.Key == moreKey {
					_, _ = fmt.Sscanf(x.Detail, "%d", &a.more) // the count goes on from what the alarm said
				}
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
	if c, ok := a.changes[moreKey]; ok && now.Sub(c.at) >= authHold {
		delete(a.changes, moreKey)
		a.more = 0
	}
	keys := make([]string, 0, len(a.changes))
	for k, c := range a.changes {
		if now.Sub(c.at) < authHold {
			keys = append(keys, k)
		}
	}
	if !a.scanFailed.IsZero() {
		out = append(out, alarm.Condition{ID: "auth.users.unchecked", Detail: "the audit log does not verify, so the changes of users made on the host while the service was stopped could not be read"})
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

// hostUserActions are the records `osbc-api user ...` writes on the host: the commands run only while the service is stopped (the store and the log
// have one owner), so the service learns of them from the audit log when it starts.
var hostUserActions = map[string]bool{"cli.users.create": true, "cli.users.reset": true, "cli.users.delete": true}

// scanRetry is how long the service waits before it reads a log that did not verify again (a full read of the log is not cheap).
const scanRetry = 5 * time.Minute

// hostChecked is the record the service writes into the audit log once the alarms for the host's changes up to a start of the service have been sent: the
// next start alarms what was recorded after the last of them, so a run that died before it could say anything loses nothing (at least once, never lost).
const hostChecked = "auth.host_users.checked"

// changeSet is the host's changes the walk has seen and not yet counted as covered: the newest maxAuthChanges, how many there were, and how many of them
// are recent.
type changeSet struct {
	recs   []audit.Record
	n      int
	recent int
}

func (c *changeSet) add(r audit.Record, recent bool) {
	c.n++
	if recent {
		c.recent++
	}
	c.recs = append(c.recs, r)
	if len(c.recs) > maxAuthChanges {
		c.recs = c.recs[1:]
	}
}

// afterMark is what is left of the set when a mark says that everything up to the start with sequence number through was alarmed: the records after it,
// and (only when all the records kept are after it, so that the older ones that were dropped may be too) the count of those that were dropped.
func (c changeSet) afterMark(through uint64, now time.Time) changeSet {
	var keep changeSet
	for _, r := range c.recs {
		if r.Seq > through {
			keep.add(r, now.Sub(r.Time) < authHold)
		}
	}
	if len(keep.recs) == len(c.recs) && len(keep.recs) > 0 {
		keep.n += c.n - len(c.recs)
	}
	return keep
}

// system says that a record is one the service wrote itself.
func system(r audit.Record, action string) bool {
	return r.Action == action && r.Actor == "system" && r.Source == "" && r.Result == audit.ResultOK
}

// scanHostChanges starts, when it is due, a background read of the audit log for the changes the host commands made while the service was stopped
// (`osbc-api user create|reset|delete` run only then: the store and the log have one owner). It alarms every change that went through (source "local")
// that no earlier run has said, which is every one since the last mark (hostChecked), or, in a log with no mark yet, since the previous start; a log with
// no earlier start gives the changes within the hold (or all of them when a prune removed the first records). Each is noted at the time the service first
// can say it, so it is held for the whole hold. A log that does not verify is an alarm of its own (auth.users.unchecked), read again after scanRetry.
func (s *Server) scanHostChanges() {
	now := s.deps.Now()
	a := &s.authAl
	a.mu.Lock()
	if a.scanned || a.scanning || (!a.scanFailed.IsZero() && now.Sub(a.scanFailed) < scanRetry<<min(max(a.scanTries-1, 0), 3)) {
		a.mu.Unlock()
		return
	}
	a.scanning = true
	a.mu.Unlock()
	dir, key := s.deps.AuditDir, s.deps.AuditKey
	go func() {
		var cands, legacy changeSet
		var starts int
		var lastStart uint64
		var marked bool
		failed := func(err error) {
			a.mu.Lock()
			a.scanning = false
			a.scanned = false
			a.scanFailed = s.deps.Now()
			a.scanTries++
			a.mu.Unlock()
			s.deps.Logf("api: audit: the host's changes of users could not be read: %v", err)
		}
		defer func() {
			if rec := recover(); rec != nil {
				failed(fmt.Errorf("%v", rec))
			}
		}()
		pruned, err := audit.Walk(dir, key, func(r audit.Record) {
			switch {
			case system(r, "service.start"):
				starts++
				lastStart = r.Seq
				if !marked { // a log with no mark: what was recorded since the previous start
					legacy, cands = cands, changeSet{}
				}
			case system(r, hostChecked):
				through, _ := strconv.ParseUint(r.Detail["through"], 10, 64)
				marked = true
				legacy = changeSet{}
				cands = cands.afterMark(through, now)
			case r.Source == "local" && hostUserActions[r.Action] && r.Result == audit.ResultOK:
				cands.add(r, now.Sub(r.Time) < authHold)
			}
		})
		if err != nil {
			failed(err)
			return
		}
		now = s.deps.Now() // the walk of a big log takes time: the hold runs from when the changes are noted
		set := cands
		switch {
		case marked: // everything since the last mark
		case starts >= 2:
			set = legacy
		default: // the first run: what is recent, or all of it when the log was pruned and its first records are not there
			if starts == 1 {
				set = legacy
			}
			if !pruned {
				var recent changeSet
				for _, r := range set.recs {
					if now.Sub(r.Time) < authHold {
						recent.recs = append(recent.recs, r)
					}
				}
				recent.n = set.recent
				set = recent
			}
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.scanning = false
		a.scanFailed = time.Time{}
		a.scanTries = 0
		for i := len(set.recs) - 1; i >= 0; i-- { // the newest are named; the older ones that do not fit are counted
			r := set.recs[i]
			a.noteHostChangeLocked(now, r)
		}
		if set.n > len(set.recs) {
			a.addMore(now, set.n-len(set.recs))
		}
		if starts > 0 {
			a.mark = lastStart
		}
		a.scanned = true // last: a panic above leaves the read to be made again
	}()
}

// takeMark hands over the start the last read covered, once (0 when there is none).
func (a *authTracker) takeMark() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := a.mark
	a.mark = 0
	return m
}

func (a *authTracker) putMark(m uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.mark == 0 {
		a.mark = m
	}
}

// writeMark records in the audit log that the host's changes up to the start with sequence number through were alarmed (after the sync that carried them).
func (s *Server) writeMark(through uint64) {
	_, err := s.deps.Audit.Append(audit.Event{Actor: "system", Action: hostChecked, Result: audit.ResultOK, Detail: map[string]string{"through": strconv.FormatUint(through, 10)}})
	if err != nil {
		s.authAl.putMark(through)
		s.deps.Logf("api: audit: the mark of the host's changes of users could not be written: %v", err)
	}
}
