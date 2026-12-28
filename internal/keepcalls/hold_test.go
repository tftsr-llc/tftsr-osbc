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

// The last look before the restart also waits for the other calls that ring, as the stop would: a 911 call that comes meanwhile can still be refused the change.
func TestTheLastLookWaitsForTheCallsThatRing(t *testing.T) {
	ringing := strings.Replace(copied, `"state":4`, `"state":2`, 1)
	urgent := strings.NewReplacer(`"state":4`, `"state":1`, `"media":"1"`, `"urgent":"1"`).Replace(copied)
	for name, c := range map[string]struct {
		listing func(time.Duration) string
		ringing int
		waited  time.Duration
		refused bool
	}{
		"no call":                      {func(time.Duration) string { return "" }, 0, 0, false},
		"an ordinary call is answered": {after(5*time.Second, ringing, copied), 0, 5 * time.Second, false},
		"an ordinary call rings on":    {func(time.Duration) string { return ringing }, 0, QuietWait, true},
		"a 911 call comes in the wait": {func(d time.Duration) string {
			if d < 15*time.Second {
				return ringing
			}
			return ringing + urgent
		}, 1, 15*time.Second + UrgentWait, true},
		"a 911 call comes and is answered": {func(d time.Duration) string {
			if d >= 15*time.Second && d < 30*time.Second {
				return ringing + urgent
			}
			if d < 15*time.Second {
				return ringing
			}
			return copied
		}, 0, 30 * time.Second, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			start := f.now
			refused, allowed := 0, 0
			n, err := f.Settle(t.Context(), Service{
				Dump:   func(p string) error { return appendTo(c.listing(f.now.Sub(start)))(p) },
				Refuse: func() error { refused++; return nil },
				Allow:  func() error { allowed++; return nil },
				Reject: func(string, string) error { t.Error("a call was answered before anything was decided"); return nil },
			}, func(d time.Duration) { f.now = f.now.Add(d) })
			if err != nil || n != c.ringing || f.now.Sub(start) != c.waited {
				t.Errorf("%d %v after %v", n, err, f.now.Sub(start))
			}
			// refused while it waits, as a stop does, and let in again at its end, whatever the answer is
			if want := map[bool]int{true: 1}[c.refused]; refused != want || allowed != want {
				t.Errorf("refused %d, allowed %d", refused, allowed)
			}
		})
	}
}

// The stop that follows that look at once does not wait for the other calls again: a 911 call that came in such a wait would be cut with nobody asked.
func TestTheStopAfterTheLastLookWaitsForNoOrdinaryCall(t *testing.T) {
	ringing := strings.Replace(copied, `"state":4`, `"state":2`, 1)
	urgent := strings.NewReplacer(`"state":4`, `"state":1`, `"media":"1"`, `"urgent":"1"`).Replace(copied)
	for name, c := range map[string]struct {
		listing string
		waited  time.Duration
		cut     int
	}{"an ordinary call": {ringing, 0, 1}, "a 911 call": {urgent, UrgentWait, 1}} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			start := f.now
			rejected := 0
			d, err := f.Drain(t.Context(), Service{Settled: true, Dump: appendTo(c.listing), Refuse: func() error { return nil }, Reject: func(string, string) error { rejected++; return nil }},
				func(d time.Duration) { f.now = f.now.Add(d) })
			if err != nil || d.Cut != c.cut || rejected != c.cut || f.now.Sub(start) != c.waited {
				t.Errorf("%+v %v, rejected %d, after %v", d, err, rejected, f.now.Sub(start))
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
