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
	between := func(from, to time.Duration, in, out string) func(time.Duration) string {
		return func(d time.Duration) string {
			if d >= from && d < to {
				return in
			}
			return out
		}
	}
	for name, c := range map[string]struct {
		listing func(time.Duration) string
		ringing int
		waited  time.Duration
		// what was told to the service, and when: refusals are lifted only when no restart follows
		told string
	}{
		"no call":                          {func(time.Duration) string { return "" }, 0, 0, "refuse@0s"},
		"an ordinary call is answered":     {after(5*time.Second, ringing, copied), 0, 5 * time.Second, "refuse@5s"},
		"an ordinary call rings on":        {func(time.Duration) string { return ringing }, 0, QuietWait, "refuse@10s"},
		"a 911 call rings on":              {func(time.Duration) string { return ringing + urgent }, 1, UrgentWait, ""},
		"a 911 call comes in the wait":     {between(15*time.Second, time.Hour, ringing+urgent, ringing), 1, 15*time.Second + UrgentWait, "refuse@10s allow@15s"},
		"a 911 call comes and is answered": {between(15*time.Second, 30*time.Second, ringing+urgent, ringing), 0, 30 * time.Second, "refuse@10s allow@15s refuse@30s"},
		"a short 911 call in the wait":     {between(12*time.Second, 14*time.Second, ringing+urgent, ringing), 0, QuietWait, "refuse@10s allow@12s refuse@14s"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			start := f.now
			var told []string
			note := func(what string) error { told = append(told, what+"@"+f.now.Sub(start).String()); return nil }
			n, err := f.Settle(t.Context(), Service{
				Dump:   func(p string) error { return appendTo(c.listing(f.now.Sub(start)))(p) },
				Refuse: func() error { return note("refuse") },
				Allow:  func() error { return note("allow") },
				Reject: func(string, string) error { t.Error("a call was answered before anything was decided"); return nil },
			}, func(d time.Duration) { f.now = f.now.Add(d) })
			if err != nil || n != c.ringing || f.now.Sub(start) != c.waited {
				t.Errorf("%d %v after %v", n, err, f.now.Sub(start))
			}
			if got := strings.Join(told, " "); got != c.told {
				t.Errorf("told %q, want %q", got, c.told)
			}
		})
	}
}

// A look that fails leads to no restart: who was refused is let in again.
func TestALastLookThatFailsLetsNewCallsIn(t *testing.T) {
	f := newFixture(t)
	start := f.now
	ringing := strings.Replace(copied, `"state":4`, `"state":2`, 1)
	allowed := 0
	_, err := f.Settle(t.Context(), Service{
		Dump: func(p string) error {
			if f.now.Sub(start) > 12*time.Second {
				return errors.New("gone")
			}
			return appendTo(ringing)(p)
		},
		Refuse: func() error { return nil },
		Allow:  func() error { allowed++; return nil },
	}, func(d time.Duration) { f.now = f.now.Add(d) })
	if err == nil || allowed != 1 {
		t.Errorf("%v, allowed %d", err, allowed)
	}
}

// The stop after the last look refuses new calls before it lists those that ring: one that came then would be cut.
func TestTheStopAfterTheLastLookRefusesAtOnce(t *testing.T) {
	f := newFixture(t)
	var order []string
	_, err := f.Drain(t.Context(), Service{Settled: true,
		Dump:   func(p string) error { order = append(order, "list"); return appendTo("")(p) },
		Refuse: func() error { order = append(order, "refuse"); return nil },
	}, func(time.Duration) {})
	if err != nil || strings.Join(order, " ") != "refuse list" {
		t.Errorf("%v %v", order, err)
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
