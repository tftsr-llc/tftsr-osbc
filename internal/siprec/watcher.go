// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"time"
)

// A Watcher starts the recordings that the configuration asks for. The signalling service lists the Call-IDs of the answered calls a rule marked
// (config: record on a routing rule or a trunk); every Tick takes that list and records those calls the service does not record yet. What marks a call is the
// administrator's configuration, never anything a SIP peer sends.
type Watcher struct {
	Svc *Service
	// Pending lists the Call-IDs the signalling service marked and has not ended.
	Pending func(ctx context.Context) ([]string, error)
	// Find makes the request for a call; ErrNoCall for one that is not answered (yet, or any more).
	Find func(ctx context.Context, callID string) (Request, error)
	// RetryEvery is the wait before a call that was not recorded is dialled again (default 10 s).
	RetryEvery time.Duration
	// MaxTries is how many times a call that is not an emergency call is dialled before it is left (default 6). An emergency call is dialled for as long as it stands.
	MaxTries int
	Now      func() time.Time

	state map[string]*watched
}

type watched struct {
	done  bool // recorded once: a later end of the recording (an administrator, the server) is not undone
	tries int
	next  time.Time
}

// maxPending bounds the list a Tick takes: a table that large is not one of calls.
const maxPending = 20000

// Tick makes one round.
func (w *Watcher) Tick(ctx context.Context) {
	ids, err := w.Pending(ctx)
	if err != nil {
		return // nothing is started, and nothing is forgotten
	}
	if len(ids) > maxPending {
		ids = ids[:maxPending]
	}
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	if w.state == nil {
		w.state = map[string]*watched{}
	}
	listed := make(map[string]bool, len(ids))
	for _, id := range ids {
		listed[id] = true
	}
	for id := range w.state {
		if !listed[id] {
			delete(w.state, id) // the call has ended, or is no longer marked
		}
	}
	every, maxTries := w.RetryEvery, w.MaxTries
	if every <= 0 {
		every = 10 * time.Second
	}
	if maxTries <= 0 {
		maxTries = 6
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		if !callIDOK(id) {
			continue
		}
		st := w.state[id]
		if st == nil {
			st = &watched{}
			w.state[id] = st
		}
		if st.done || now().Before(st.next) {
			continue
		}
		req, err := w.Find(ctx, id)
		if errors.Is(err, ErrNoCall) || err != nil {
			continue // not answered yet: the next round looks again
		}
		status, err := w.Svc.Start(ctx, req)
		st.tries++
		st.next = now().Add(every)
		switch {
		case err == nil && status.Recording:
			st.done = true
		case err == nil:
			// an emergency call that goes on with no recording: dialled again for as long as it stands
		case st.tries >= maxTries && !req.Emergency:
			st.done = true // left
		}
	}
}
