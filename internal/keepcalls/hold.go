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
}

// RingingError is a change that was not made because a 911 call is ringing. Calls is how many, -1 when that could not be found out.
type RingingError struct{ Calls int }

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

// Hold waits while an emergency call is being set up, as Drain does (UrgentWait from when it is seen, LongestWait in all), and says how many still ring at the end.
// It does nothing to any call, and refuses no new one: that would not end the wait for a 911 call, and an automatic revert looks again and again for as long as
// one rings. An error is that the service does not say.
func (s *Store) Hold(ctx context.Context, sv Service, sleep func(time.Duration)) (int, error) {
	defer func() { _ = os.Remove(filepath.Join(s.Dir, "hold")) }()
	start := s.Now()
	seen := map[place]time.Time{}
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
			if c.up() || c.State >= stateAnswered || c.Vars["urgent"] != "1" {
				continue
			}
			n++
			at := place{c.Entry, c.ID}
			if _, is := seen[at]; !is {
				seen[at] = now
			}
			wait = wait || now.Sub(seen[at]) < UrgentWait && waited < LongestWait
		}
		if n == 0 || sv.Over != nil && sv.Over() {
			return 0, nil
		}
		if !wait || ctx.Err() != nil {
			return n, nil //nolint:nilerr // told to stop waiting: what it knows by then is the answer
		}
		sleep(drainPoll)
	}
}
