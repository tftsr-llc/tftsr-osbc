// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// A change of the configuration restarts the signalling service, and a call that is still ringing has no dialog that could be kept. An emergency call is never cut
// by such a change without a person saying so: the change waits for the call, and is refused when it rings on (docs/KEEP-CALLS.md).

// CutRingingPhrase is what a person types to have a change made although it cuts a 911 call that is still ringing.
const CutRingingPhrase = "CUT THE RINGING 911 CALL"

// GuardFile is where the look before a restart says what it found. It names no call.
const GuardFile = "/run/kamailio/osbc-guard.json"

// Guard is what the look before a restart found: how many emergency calls still ring after the wait for them.
type Guard struct {
	Time    time.Time `json:"time"`
	Ringing int       `json:"ringing"`
	// Settled says that it was the last look (Settle) and found none: the stop that follows within SettledFor waits for no ordinary call again.
	Settled bool `json:"settled,omitempty"`
}

// SettledFor is how long after the last look a stop is taken to be the one it was made for.
const SettledFor = 30 * time.Second

// RingingError is a change that was not made because a 911 call is ringing. Calls is how many, -1 when that could not be found out.
type RingingError struct {
	Calls int
	// Late says that it was found by the last look before the restart, when things had been changed and were then put back.
	Late bool
}

func (e *RingingError) Error() string {
	what := "a 911 call is still ringing"
	switch {
	case e.Calls < 0:
		what = "it is not known whether a 911 call is ringing"
	case e.Calls > 1:
		what = fmt.Sprintf("%d calls to 911 are still ringing", e.Calls)
	}
	return fmt.Sprintf("nothing was changed: %s, and the restart would cut it. Try again, or to cut it, confirm with %q", what, CutRingingPhrase)
}

// StaleError is an apply that failed and left the services running other files than the installed ones: a restart that failed had started them on new files, which
// were taken back, and they were not restarted again (a 911 call rang, or that restart failed too). The next apply restarts them, whatever it changes.
type StaleError struct{ Err error }

func (e *StaleError) Error() string {
	return e.Err.Error() + "; the signalling service does not run the installed configuration: it is restarted on it by itself once no 911 call rings, or at once by a rollback to the running version (console: config rollback VERSION anyway)"
}

func (e *StaleError) Unwrap() error { return e.Err }

// Hold waits while an emergency call is being set up, as Drain does (UrgentWait from when it is seen, LongestWait in all), and says how many still ring at the end.
// It does nothing to any call, and refuses no new one: that would not end the wait for a 911 call, and an automatic revert looks again and again for as long as
// one rings. An error is that the service does not say.
func (s *Store) Hold(ctx context.Context, sv Service, sleep func(time.Duration)) (int, error) {
	return s.hold(ctx, sv, sleep, false)
}

// Settle is the last look before the restart. It waits for the other calls that ring too, as long as the stop would (QuietWait), so that the wait is over while the
// change can still be refused for a 911 call that comes in it: the stop then follows at once. No call is answered or ended by it.
//
// As at a stop, new calls are refused once it has waited a while, never one to 911; only while it waits for the other calls, at most QuietWait: with a 911 call
// ringing the change will be refused, or waits long, and everyone is let in. When it ends with none ringing the restart follows, and new calls stay refused until
// then (the new service starts without the refusal, and one that is not restarted forgets it after RefuseFor). Otherwise they are let in again.
func (s *Store) Settle(ctx context.Context, sv Service, sleep func(time.Duration)) (int, error) {
	return s.hold(ctx, sv, sleep, true)
}

func (s *Store) hold(ctx context.Context, sv Service, sleep func(time.Duration), settle bool) (int, error) {
	defer func() { _ = os.Remove(filepath.Join(s.Dir, "hold")) }()
	start := s.Now()
	seen := map[place]time.Time{}
	refused, restarts := false, false
	refuse := func() {
		if settle && !refused && sv.Refuse != nil {
			refused = sv.Refuse() == nil
		}
	}
	allow := func() {
		if refused && sv.Allow != nil {
			_ = sv.Allow() // the table forgets the refusal by itself too (RefuseFor)
		}
		refused = false
	}
	defer func() {
		if !restarts {
			allow()
		}
	}()
	for {
		looking := 0
		if sv.Looking != nil { // before the calls: one that gets its dialog in between is in the listing
			var err error
			if looking, err = sv.Looking(); err != nil {
				return 0, err
			}
		}
		calls, err := s.list(sv.Dump, "hold")
		if err != nil {
			return 0, err
		}
		now := s.Now()
		waited := now.Sub(start)
		n, wait := looking, looking > 0 && waited < LongestWait
		for _, c := range calls {
			if c.up() || c.State >= stateAnswered {
				continue
			}
			if c.Vars["urgent"] != "1" {
				wait = wait || settle && waited < QuietWait
				continue
			}
			n++
			at := place{c.Entry, c.ID}
			if _, is := seen[at]; !is {
				seen[at] = now
			}
			wait = wait || now.Sub(seen[at]) < UrgentWait && waited < LongestWait
		}
		if n > 0 {
			allow()
		}
		if sv.Over != nil && sv.Over() {
			restarts = true
			return 0, nil
		}
		if n == 0 && (!wait || ctx.Err() != nil) {
			refuse() // until the restart, which follows
			restarts = true
			return 0, nil //nolint:nilerr // told to stop waiting: what it knows by then is the answer
		}
		if !wait || ctx.Err() != nil {
			return n, nil //nolint:nilerr // as above
		}
		if n == 0 && waited >= refuseAfter && waited < QuietWait {
			refuse()
		}
		sleep(drainPoll)
	}
}
