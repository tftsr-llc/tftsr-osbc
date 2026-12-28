// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Before a restart that a change of the configuration asks for: while a 911 call rings it is waited for, and if it rings on, nothing is restarted and nothing is
// done to any call.
func TestNothingIsRestartedWhileA911CallRings(t *testing.T) {
	up := copied
	ringing := strings.Replace(copied, `"state":4`, `"state":2`, 1)
	urgent := strings.NewReplacer(`"state":4`, `"state":1`, `"media":"1"`, `"urgent":"1"`).Replace(copied)
	for name, c := range map[string]struct {
		listing func(time.Duration) string
		ringing int
		waited  time.Duration
	}{
		"no call":                 {func(time.Duration) string { return "" }, 0, 0},
		"an ordinary call rings":  {func(time.Duration) string { return up + ringing }, 0, 0},
		"a 911 call is answered":  {after(40*time.Second, up+urgent, up+up), 0, 40 * time.Second},
		"a 911 call rings on":     {func(time.Duration) string { return up + ringing + urgent }, 1, UrgentWait},
		"a 911 call ends at once": {after(2*time.Second, urgent, ""), 0, 2 * time.Second},
		"a 911 call that is up":   {func(time.Duration) string { return strings.Replace(urgent, `"state":1`, `"state":4`, 1) }, 0, 0},
		"an ended one":            {func(time.Duration) string { return strings.Replace(urgent, `"state":1`, `"state":5`, 1) }, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			start := f.now
			n, err := f.Hold(t.Context(), Service{
				Dump: func(p string) error { return appendTo(c.listing(f.now.Sub(start)))(p) },
				// the wait is for the 911 call alone: refusing other callers would not end it, and an automatic revert looks again and again
				Refuse: func() error { t.Error("new calls were refused"); return nil },
				Reject: func(string, string) error { t.Error("a call was answered before anything was decided"); return nil },
			}, func(d time.Duration) { f.now = f.now.Add(d) })
			if err != nil || n != c.ringing || f.now.Sub(start) != c.waited {
				t.Errorf("%d %v after %v", n, err, f.now.Sub(start))
			}
			if len(f.names()) != 0 {
				t.Errorf("left behind: %v", f.names())
			}
		})
	}
}

func TestTheHoldWhenItCannotGoOn(t *testing.T) {
	f := newFixture(t)
	if _, err := f.Hold(t.Context(), Service{Dump: func(string) error { return errors.New("refused") }}, nil); err == nil {
		t.Error("a service that does not answer was taken to have no ringing call")
	}
	urgent := strings.NewReplacer(`"state":4`, `"state":1`, `"media":"1"`, `"urgent":"1"`).Replace(copied)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if n, err := f.Hold(ctx, Service{Dump: appendTo(urgent)}, nil); err != nil || n != 1 {
		t.Errorf("told to stop waiting: %d %v; the call still rings", n, err)
	}
	// the calls have moved to the other node: this restart cannot cut them
	if n, err := f.Hold(t.Context(), Service{Dump: appendTo(urgent), Over: func() bool { return true }}, nil); err != nil || n != 0 {
		t.Errorf("%d %v", n, err)
	}
}

func TestTheRefusalNamesThePhrase(t *testing.T) {
	for _, c := range []struct {
		n    int
		want string
	}{{1, "a 911 call is still ringing"}, {3, "3 calls to 911 are still ringing"}, {-1, "it is not known whether a 911 call is ringing"}} {
		got := (&RingingError{Calls: c.n}).Error()
		if !strings.Contains(got, c.want) || !strings.Contains(got, `confirm with "`+CutRingingPhrase+`"`) || !strings.HasPrefix(got, "nothing was changed") || len(got) > 300 {
			t.Errorf("%d: %q (%d)", c.n, got, len(got))
		}
	}
}
