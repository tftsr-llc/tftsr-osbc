// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

// A Watcher starts the recordings that the configuration asks for. The signalling service lists the answered calls a rule marked (config: record on a routing
// rule or a trunk); every Tick takes that list and records those calls the service does not record yet. What marks a call is the administrator's
// configuration, never anything a SIP peer sends.
type Watcher struct {
	Svc *Service
	// Pending lists the calls the signalling service marked and has not ended.
	Pending func(ctx context.Context) ([]Pending, error)
	// Find makes the request for a call; ErrNoCall for one that is not answered (yet, or any more).
	Find func(ctx context.Context, callID string) (Request, error)
	// RetryEvery is the wait before a call that was not recorded is dialled again (default 10 s). It doubles with each try, up to maxWait.
	RetryEvery time.Duration
	// MaxTries is how many times a call that is not an emergency call is dialled before it is left (default 6: five minutes). An emergency call is never left:
	// it is dialled for as long as it stands, every maxWait at the end.
	MaxTries int
	// Workers is how many calls that are not emergency calls are dialled at once (default 4): one slow recording server holds up its own calls, not all of them.
	Workers int
	// EmergencyWorkers is how many emergency calls are dialled at once, beside the others (default 8): a new emergency call does not wait for the dials of ordinary
	// ones, however many there are.
	EmergencyWorkers int
	// Logf says what could not be done, at most once a minute for the same kind of failure.
	Logf func(format string, args ...any)
	Now  func() time.Time
	// Standby says whether this node is the standby of a pair: the list of marked calls is copied to it, but the media is on the other node, so it starts nothing and
	// ends what it holds, and records the marked calls when it takes over. Nil is a node that is not one of a pair.
	Standby func() bool

	mu      sync.Mutex
	state   map[string]*watched
	lastLog map[string]time.Time
	// listed is whether the list was read since the node became active. The calls of the first list may have been taken over from the other node, and are kept in
	// inherited (with the time) also when a list that is short for a moment does not have them.
	listed    bool
	listedAt  time.Time // when the first whole list was read (ActiveSince)
	inherited map[string]time.Time
	asked     map[string]Request // calls that nothing marks, whose recording (asked for by hand) was broken off
	repeats   []time.Time        // the repeated tries of the last minute that failed or are under way
	// awaySince is when the first try failed for want of a recording server with none recorded since (zero: none), and started the recordings there were at the
	// last round.
	awaySince time.Time
	started   int64
	round     int // the repeated tries of this round

	ordinary, emergency lane
	running             sync.WaitGroup // the dials under way
}

// lane is the calls that wait to be dialled, and how many are being dialled.
type lane struct {
	wait []candidate
	busy int
}

// next takes the call to dial now: one that was never dialled before those that were. The caller holds the watcher's lock.
func (l *lane) next() (candidate, bool) {
	if len(l.wait) == 0 {
		return candidate{}, false
	}
	i := max(slices.IndexFunc(l.wait, func(c candidate) bool { return c.fresh }), 0)
	c := l.wait[i]
	l.wait = slices.Delete(l.wait, i, i+1)
	return c, true
}

type watched struct {
	fromTag string
	done    bool // recorded once: a later end of the recording (an administrator, the server) is not undone. Or left after the last try.
	tries   int
	looks   int // how often it had nothing to record
	next    time.Time
	// noServer is whether the last try failed at the recording servers, and not at the media relay.
	noServer bool
	// missing is whether the call is to be recorded and is not: the last try failed. emergency is what kind of call it is.
	missing, emergency bool
	// busy is whether the call waits to be dialled or is being dialled, or the recording of an earlier call with its Call-ID is being ended.
	busy bool
	// unfound is how many rounds in a row the call could not be looked up, or was not the one the list names.
	unfound int
	// broken is how many recordings of the call in a row were broken off (CheckCopies), and recordedAt when it was last recorded.
	broken     int
	recordedAt time.Time
	// told is whether it was counted as an emergency call with no recording because there were no media ports.
	told bool
}

const (
	maxWait = 5 * time.Minute
	// maxRepeats is the most repeated tries of all calls in a minute, without those that recorded the call. A first try is not held up.
	maxRepeats = 30
	// maxRound is the most repeated tries in a round.
	maxRound = 10
	// awayFor is how long no recording server took a call before the next recording means that one is back. A server that refuses one call and takes others is not away.
	awayFor = 30 * time.Second
	// maxLookWait bounds the wait before a call with nothing to record is looked at again (it starts at 2 s): it may speak at any time.
	maxLookWait = time.Minute
	// portsWait is the wait after recording had no ports to take.
	portsWait = 30 * time.Second
	// unfoundRounds is after how many rounds a call that is listed and cannot be looked up counts as not recorded.
	unfoundRounds = 3
	// inheritedFor is how long a call of the first list is remembered: longer than a call can last (timers.max_call_seconds is at most 48 h).
	inheritedFor = 49 * time.Hour
)

// growing is the wait after the n-th of a series of tries.
func growing(first time.Duration, n int, most time.Duration) time.Duration {
	d := first
	for ; n > 1 && d < most; n-- {
		d *= 2
	}
	return min(d, most)
}

// Fresh says whether a call was set up on this node while it was active: a list without it was read first. One that was not may have been taken over.
func (w *Watcher) Fresh(callID string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, old := w.inherited[callID]
	return w.listed && !old && w.state[callID] != nil
}

// ActiveSince is since when this node has served the calls, as far as the watcher knows: from its first whole list. Zero is not known.
func (w *Watcher) ActiveSince() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.listed {
		return time.Time{}
	}
	return w.listedAt
}

// NotRecorded is how many calls are up and to be recorded, and are not since every try so far failed or the recording lost its audio, and how many of them are emergency calls.
func (w *Watcher) NotRecorded() (calls, emergency int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, st := range w.state {
		if st.missing {
			calls++
			if st.emergency {
				emergency++
			}
		}
	}
	return calls, emergency
}

// repeat takes one of the repeated tries of this minute, if there is one. The caller holds w.mu.
func (w *Watcher) repeat(now time.Time) bool {
	w.repeats = slices.DeleteFunc(w.repeats, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	if len(w.repeats) >= maxRepeats || w.round >= maxRound {
		return false
	}
	w.round++
	w.repeats = append(w.repeats, now)
	return true
}

// serverBack looks whether a recording was made after the recording servers were away: the calls they did not take are then tried again now, once more those that
// were left. The caller holds w.mu.
func (w *Watcher) serverBack(started int64, now time.Time) {
	if started == w.started {
		return
	}
	w.started = started
	if !w.awaySince.IsZero() && now.Sub(w.awaySince) >= awayFor {
		for _, st := range w.state {
			if st.missing && st.noServer {
				st.done, st.next = false, now
			}
		}
	}
	w.awaySince = time.Time{}
}

// inherit notes the calls of a list that may have been taken over. The caller holds w.mu.
func (w *Watcher) inherit(ids []Pending, whole bool) {
	now := w.now()
	for id, at := range w.inherited {
		if now.Sub(at) > inheritedFor {
			delete(w.inherited, id)
		}
	}
	if w.listed {
		return
	}
	if w.inherited == nil {
		w.inherited = map[string]time.Time{}
	}
	for _, p := range ids {
		w.inherited[p.CallID] = now
	}
	w.listed = whole // the calls that did not fit in the list would be taken for new ones
	w.listedAt = now
}

// maxPending bounds the list a Tick takes: a table that large is not one of calls.
const maxPending = 20000

func (w *Watcher) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// say logs a failure once in a minute for each kind. A table that does not exist (no trunk or rule records) is not a failure.
func (w *Watcher) say(kind string, format string, args ...any) {
	if w.Logf == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lastLog == nil {
		w.lastLog = map[string]time.Time{}
	}
	if last, ok := w.lastLog[kind]; ok && w.now().Sub(last) < time.Minute {
		return
	}
	w.lastLog[kind] = w.now()
	w.Logf(format, args...)
}

type candidate struct {
	p     Pending
	req   Request
	st    *watched
	first bool // it was never dialled, or its recording was broken off for the first time: such a try is not one of the repeated ones, which are limited
	fresh bool // it was never dialled: it comes before the others
	// next is when the call was to be tried (st.next is written by the workers)
	next time.Time
}

// Tick makes one round and waits for its dials.
func (w *Watcher) Tick(ctx context.Context) {
	w.Round(ctx)
	w.running.Wait()
}

// Round reads the list and starts the dials that are due, without waiting for them: the next round finds a new call while they last. It is not called by two at
// once.
func (w *Watcher) Round(ctx context.Context) {
	if w.Standby != nil && w.Standby() {
		w.mu.Lock()
		w.state, w.asked = nil, nil // what the node takes over is recorded afresh
		w.listed = false
		w.ordinary.wait, w.emergency.wait = nil, nil
		w.mu.Unlock()
		w.endLater(w.Svc.takeAll()) // their sessions at the recording servers end; the relay is not told (Subscriber.Left)
		return
	}
	ids, err := w.Pending(ctx)
	if err != nil {
		if !strings.Contains(err.Error(), "no such table") && !strings.Contains(err.Error(), "does not exist") {
			w.say("pending", "siprec: the calls marked for recording could not be listed: %v", err)
			return
		}
		w.mu.Lock()
		w.inherit(nil, true) // no call is marked
		w.mu.Unlock()
		if ids = w.byHand(ctx, nil); len(ids) == 0 {
			return // nothing is started, and nothing is forgotten
		}
		w.start(ctx, ids)
		return
	}
	truncated := len(ids) >= maxPending
	if len(ids) > maxPending {
		ids = ids[:maxPending]
	}
	w.mu.Lock()
	if w.state == nil {
		w.state = map[string]*watched{}
	}
	w.inherit(ids, !truncated)
	listed := make(map[string]bool, len(ids))
	for _, p := range ids {
		listed[p.CallID] = true
	}
	w.mu.Unlock()
	for _, p := range w.byHand(ctx, listed) {
		ids = append(ids, p)
		listed[p.CallID] = true
	}
	w.mu.Lock()
	if !truncated {
		for id := range w.state {
			if !listed[id] {
				delete(w.state, id) // the call has ended, or is no longer marked
			}
		}
		w.Svc.ReleaseUnlisted(listed)
	}
	w.mu.Unlock()
	w.start(ctx, ids)
}

// start has the calls dialled that are due.
func (w *Watcher) start(ctx context.Context, ids []Pending) {
	now := w.now()
	started := w.Svc.Stats().Started
	w.mu.Lock()
	w.serverBack(started, now)
	w.round = 0
	w.mu.Unlock()
	var todo []candidate
	for _, p := range ids {
		if ctx.Err() != nil {
			return
		}
		c, due := w.due(ctx, p, now)
		if !due {
			continue
		}
		if c.fresh && c.req.Emergency {
			w.enqueue(ctx, c) // it does not wait until the rest of a long list is looked up
			continue
		}
		todo = append(todo, c)
	}
	// emergency calls first, then the ones that have waited longest, and a few at a time
	slices.SortStableFunc(todo, func(a, b candidate) int {
		switch {
		case a.req.Emergency && !b.req.Emergency:
			return -1
		case !a.req.Emergency && b.req.Emergency:
			return 1
		}
		return a.next.Compare(b.next)
	})
	for _, c := range todo {
		w.enqueue(ctx, c)
	}
}

// due looks at one call of the list, and says whether it is to be dialled now.
func (w *Watcher) due(ctx context.Context, p Pending, now time.Time) (candidate, bool) {
	held := w.Svc.Held(p.CallID)
	w.mu.Lock()
	st := w.state[p.CallID]
	if held {
		if st != nil {
			st.missing = false // an administrator wants no recording
		}
		w.mu.Unlock()
		return candidate{}, false
	}
	if st != nil && st.fromTag != p.FromTag && !w.Svc.has(p.CallID) {
		st = nil
	}
	if st != nil && st.fromTag != p.FromTag {
		// the Call-ID is used by a new conversation: the old recording is ended, and the call is recorded afresh when it has. The end waits for a recording that is
		// being started, and for the recording server, so nothing is locked meanwhile, and the round goes on.
		st = &watched{fromTag: p.FromTag, busy: true}
		w.state[p.CallID] = st
		w.mu.Unlock()
		w.running.Add(1)
		go func() {
			defer w.running.Done()
			_ = w.Svc.Stop(ctx, p.CallID)
			w.mu.Lock()
			st.busy = false
			w.mu.Unlock()
		}()
		return candidate{}, false
	}
	if st == nil {
		st = &watched{fromTag: p.FromTag}
		w.state[p.CallID] = st
	}
	c := candidate{p: p, st: st, first: st.tries == 0 && st.broken <= 1, fresh: st.tries == 0 && st.broken == 0, next: st.next}
	skip := st.busy || st.done || now.Before(st.next)
	w.mu.Unlock()
	if skip {
		return candidate{}, false
	}
	var err error
	c.req, err = w.Find(ctx, p.CallID)
	switch {
	case errors.Is(err, ErrNoCall):
		w.unfound(st, false, false) // not answered yet: the next round looks again
	case err != nil:
		w.say("find", "siprec: the marked call %s could not be looked up: %v", p.CallID, err)
		w.unfound(st, true, true) // what kind of call it is is not known: it is counted as the worse one
	case p.Unusable || c.req.FromTag != p.FromTag:
		// the list names a tag the dialog does not have: a copy that is wrong, or one that was written by something else. Or a tag that cannot be asked for.
		w.say("tag", "siprec: the marked call %s cannot be recorded: its From-tag is not the one of the dialog, or not one that can be used", p.CallID)
		w.unfound(st, true, c.req.DialogEmergency)
	default:
		w.mu.Lock()
		st.unfound = 0
		asked, byHand := w.asked[p.CallID]
		w.mu.Unlock()
		// a call the dialog does not mark as an emergency call is an ordinary one here, whatever its To header says. One that was recorded by hand stays what it was.
		c.req.Emergency = c.req.DialogEmergency || byHand && asked.Emergency
		return c, true
	}
	return candidate{}, false
}

// unfound notes a round in which a listed call was not found as listed. One round says nothing, as the list and the dialogs are read one after the other; after a
// few the call counts as not recorded, so that no caller avoids the recording without an alarm.
func (w *Watcher) unfound(st *watched, failed, emergency bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !failed {
		st.unfound, st.missing = 0, false
		return
	}
	if st.unfound++; st.unfound >= unfoundRounds {
		st.missing, st.emergency = true, emergency
	}
}

// enqueue has a call dialled, if it may be. It is asked in the order of the round, so that an emergency call gets the ports and the tries there are first.
func (w *Watcher) enqueue(ctx context.Context, c candidate) {
	if err := w.Svc.Ports.Room(c.req.Emergency); err != nil {
		// not a try: it is dialled when there are ports
		w.mu.Lock()
		c.st.missing, c.st.emergency = true, c.req.Emergency
		c.st.next = w.now().Add(portsWait)
		tell := c.req.Emergency && !c.st.told
		c.st.told = c.st.told || tell
		w.mu.Unlock()
		if tell {
			w.Svc.unrecorded(c.p.CallID, err) // once for each call, and not every time it is looked at
		}
		w.say("ports", "siprec: calls are not recorded: %v", err)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !c.first && !w.repeat(w.now()) {
		return // the next rounds look again
	}
	l, workers := &w.ordinary, w.Workers
	if workers <= 0 {
		workers = 4
	}
	if c.req.Emergency {
		if l, workers = &w.emergency, w.EmergencyWorkers; workers <= 0 {
			workers = 8
		}
	}
	c.st.busy = true
	l.wait = append(l.wait, c)
	if l.busy < workers {
		l.busy++
		w.running.Add(1)
		go w.work(ctx, l)
	}
}

// work dials the calls of a lane, one after another, until none waits.
func (w *Watcher) work(ctx context.Context, l *lane) {
	defer w.running.Done()
	for {
		w.mu.Lock()
		c, ok := l.next()
		if !ok {
			l.busy--
			w.mu.Unlock()
			return
		}
		current := w.state[c.p.CallID] == c.st
		w.mu.Unlock()
		// the call may have ended while it waited, the node may have given its role up, and an administrator may have ended the recording
		if current && ctx.Err() == nil && (w.Standby == nil || !w.Standby()) && !w.Svc.Held(c.p.CallID) {
			w.dial(ctx, c)
			if w.Svc.Held(c.p.CallID) {
				_ = w.Svc.Stop(ctx, c.p.CallID) // ended by an administrator at the moment it began
			}
		}
		w.mu.Lock()
		c.st.busy = false
		w.mu.Unlock()
	}
}

func (w *Watcher) dial(ctx context.Context, c candidate) {
	every, maxTries := w.retryEvery(), w.maxTries()
	status, err := w.Svc.Start(ctx, c.req)
	if err == nil {
		err = status.why
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	st, now := c.st, w.now()
	st.emergency = c.req.Emergency
	switch {
	case err == nil && status.Recording:
		st.done, st.missing, st.recordedAt = true, false, now
		if n := len(w.repeats); !c.first && n > 0 {
			w.repeats = w.repeats[:n-1] // it does not count: with the servers back the calls that wait are soon recorded
		}
	case nothingToRecord(err):
		// a call that was not recorded, or whose recording was lost, is so still while it is silent: only the end of its media changes that
		if !errors.Is(err, ErrNoAudio) || st.tries == 0 && st.broken == 0 {
			st.missing = false
		}
		st.looks++
		st.next = now.Add(growing(2*time.Second, st.looks, maxLookWait))
	case errors.Is(err, ErrPorts):
		st.missing = true
		st.told = true // Start has told it
		st.next = now.Add(portsWait)
	default:
		st.missing = true
		st.noServer = !ofTheRelay(err)
		if st.noServer && w.awaySince.IsZero() {
			w.awaySince = now
		}
		st.tries++
		st.next = now.Add(growing(every, st.tries, maxWait))
		if st.tries >= maxTries && !c.req.Emergency {
			st.done = true // left, unless the servers were away and are back
		}
		if st.tries == maxTries && w.Logf != nil {
			w.Logf("siprec: the call %s was not recorded after %d tries: %v", c.p.CallID, st.tries, err)
		}
	}
}
