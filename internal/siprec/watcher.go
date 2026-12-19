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
	// RetryEvery is the wait before a call that was not recorded is dialled again (default 10 s).
	RetryEvery time.Duration
	// MaxTries is how many times a call that is not an emergency call is dialled before it is left (default 6). An emergency call is dialled for as long as it stands.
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
}

type watched struct {
	fromTag string
	done    bool // recorded once: a later end of the recording (an administrator, the server) is not undone
	tries   int
	next    time.Time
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
}

// Tick makes one round.
func (w *Watcher) Tick(ctx context.Context) {
	if w.Standby != nil && w.Standby() {
		for _, st := range w.Svc.Active() {
			_ = w.Svc.Stop(ctx, st.CallID)
		}
		w.mu.Lock()
		w.state = nil // what the node takes over is recorded afresh
		w.mu.Unlock()
		return
	}
	ids, err := w.Pending(ctx)
	if err != nil {
		if !strings.Contains(err.Error(), "no such table") && !strings.Contains(err.Error(), "does not exist") {
			w.say("pending", "siprec: the calls marked for recording could not be listed: %v", err)
		}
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
	var todo []candidate
	for _, p := range ids {
		if ctx.Err() != nil {
			return
		}
		if !callIDOK(p.CallID) || !callIDOK(p.FromTag) || w.Svc.Held(p.CallID) {
			continue
		}
		w.mu.Lock()
		st := w.state[p.CallID]
		if st != nil && st.fromTag != p.FromTag {
			// the Call-ID is used by a new conversation: the old recording is ended and the call is recorded afresh
			_ = w.Svc.Stop(ctx, p.CallID)
			st = nil
		}
		if st == nil {
			st = &watched{fromTag: p.FromTag}
			w.state[p.CallID] = st
		}
		skip := st.done || now.Before(st.next)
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
		todo = append(todo, candidate{p, req, st})
	}
	// emergency calls first, then dial a few at a time
	slices.SortStableFunc(todo, func(a, b candidate) int {
		switch {
		case a.req.Emergency && !b.req.Emergency:
			return -1
		case !a.req.Emergency && b.req.Emergency:
			return 1
		}
		return 0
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
		jobs <- c
	}
	close(jobs)
	wg.Wait()
}

func (w *Watcher) dial(ctx context.Context, c candidate, every time.Duration, maxTries int) {
	status, err := w.Svc.Start(ctx, c.req)
	w.mu.Lock()
	defer w.mu.Unlock()
	c.st.tries++
	c.st.next = w.now().Add(every)
	switch {
	case err == nil && status.Recording:
		c.st.done = true
	case err == nil:
		// an emergency call that goes on with no recording: dialled again for as long as it stands
	case c.st.tries >= maxTries && !c.req.Emergency:
		c.st.done = true // left
		if w.Logf != nil {
			w.Logf("siprec: the call %s was not recorded after %d tries: %v", c.p.CallID, c.st.tries, err)
		}
	}
}
