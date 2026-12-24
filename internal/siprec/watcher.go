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
	// Workers is how many calls are dialled at once (default 4): one slow recording server holds up its own calls, not all of them.
	Workers int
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
	inherited map[string]time.Time
	repeats   []time.Time // the repeated tries of the last minute that failed or are under way
	// awaySince is when the first try failed for want of a recording server with none recorded since (zero: none), and started the recordings there were at the
	// last round.
	awaySince time.Time
	started   int64
	round     int // the repeated tries of this round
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

// NotRecorded is how many calls are up and to be recorded, and are not since every try so far failed, and how many of them are emergency calls.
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
	p   Pending
	req Request
	st  *watched
	// next is when the call was to be tried (st.next is written by the workers)
	next time.Time
}

// Tick makes one round.
func (w *Watcher) Tick(ctx context.Context) {
	if w.Standby != nil && w.Standby() {
		for _, st := range w.Svc.Active() {
			_ = w.Svc.Stop(ctx, st.CallID)
		}
		w.mu.Lock()
		w.state = nil // what the node takes over is recorded afresh
		w.listed = false
		w.mu.Unlock()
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
		return // nothing is started, and nothing is forgotten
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
	if !truncated {
		for id := range w.state {
			if !listed[id] {
				delete(w.state, id) // the call has ended, or is no longer marked
			}
		}
		w.Svc.ReleaseUnlisted(listed)
	}
	w.mu.Unlock()
	every, maxTries, workers := w.RetryEvery, w.MaxTries, w.Workers
	if every <= 0 {
		every = 10 * time.Second
	}
	if maxTries <= 0 {
		maxTries = 6
	}
	if workers <= 0 {
		workers = 4
	}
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
		if !callIDOK(p.CallID) || !callIDOK(p.FromTag) {
			continue
		}
		held := w.Svc.Held(p.CallID)
		w.mu.Lock()
		st := w.state[p.CallID]
		if held {
			if st != nil {
				st.missing = false // an administrator wants no recording
			}
			w.mu.Unlock()
			continue
		}
		if st != nil && st.fromTag != p.FromTag {
			// the Call-ID is used by a new conversation: the old recording is ended and the call is recorded afresh
			_ = w.Svc.Stop(ctx, p.CallID)
			st = nil
		}
		if st == nil {
			st = &watched{fromTag: p.FromTag}
			w.state[p.CallID] = st
		}
		skip, next := st.done || now.Before(st.next), st.next
		w.mu.Unlock()
		if skip {
			continue
		}
		req, err := w.Find(ctx, p.CallID)
		if err != nil {
			if !errors.Is(err, ErrNoCall) {
				w.say("find", "siprec: the marked call %s could not be looked up: %v", p.CallID, err)
			}
			continue // not answered yet: the next round looks again
		}
		if req.FromTag != p.FromTag {
			continue // the list names a tag the dialog does not have: a copy that is wrong, or one that was written by something else
		}
		// a call the dialog does not mark as an emergency call is an ordinary one here, whatever its To header says
		req.Emergency = req.DialogEmergency
		todo = append(todo, candidate{p, req, st, next})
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
	jobs := make(chan candidate)
	var wg sync.WaitGroup
	for i := 0; i < min(workers, len(todo)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				if w.Standby != nil && w.Standby() {
					continue // the node gave the role up while the round was under way
				}
				w.dial(ctx, c, every, maxTries)
			}
		}()
	}
	for _, c := range todo {
		if ctx.Err() != nil {
			break
		}
		if w.may(c) {
			jobs <- c
		}
	}
	close(jobs)
	wg.Wait()
}

// may says whether a call is dialled in this round. It is asked in the order of the round, so that an emergency call gets the ports and the tries there are first.
func (w *Watcher) may(c candidate) bool {
	if err := w.Svc.Ports.Room(c.req.Emergency); err != nil {
		// not a try: it is dialled when there are ports
		w.mu.Lock()
		c.st.missing, c.st.emergency = true, c.req.Emergency
		c.st.next = w.now().Add(portsWait)
		w.mu.Unlock()
		w.say("ports", "siprec: calls are not recorded: %v", err)
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return c.st.tries == 0 || w.repeat(w.now()) // if not, the next rounds look again
}

func (w *Watcher) dial(ctx context.Context, c candidate, every time.Duration, maxTries int) {
	repeated := c.st.tries > 0 // (only this round's worker writes it)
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
		st.done, st.missing = true, false
		if n := len(w.repeats); repeated && n > 0 {
			w.repeats = w.repeats[:n-1] // it does not count: with the servers back the calls that wait are soon recorded
		}
	case nothingToRecord(err):
		st.missing = false
		st.looks++
		st.next = now.Add(growing(2*time.Second, st.looks, maxLookWait))
	case errors.Is(err, ErrPorts):
		st.missing = true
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
