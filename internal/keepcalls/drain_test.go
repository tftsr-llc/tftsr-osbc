// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTheWaitBeforeARestart(t *testing.T) {
	up := copied
	ringing := strings.Replace(copied, `"state":4`, `"state":2`, 1)
	urgent := strings.NewReplacer(`"state":4`, `"state":1`, `"media":"1"`, `"urgent":"1"`).Replace(copied)
	late := strings.Replace(urgent, `"h_id":6037`, `"h_id":6038`, 1)
	at50 := func(at time.Duration, one, then string) string {
		if at < 50*time.Second {
			return one
		}
		return then
	}
	ended := strings.Replace(copied, `"state":4`, `"state":5`, 1)
	for name, c := range map[string]struct {
		listing func(time.Duration) string
		want    Drained
		refused time.Duration // when new calls began to be refused; -1 is never
	}{
		"no call":               {func(time.Duration) string { return "" }, Drained{}, -1},
		"calls that are up":     {func(time.Duration) string { return up + up + ended }, Drained{Up: 2}, -1},
		"one that is answered":  {after(5*time.Second, up+ringing, up+up), Drained{Up: 2, WaitedSeconds: 5}, -1},
		"answered late":         {after(15*time.Second, up+ringing, up+up), Drained{Up: 2, WaitedSeconds: 15}, 10 * time.Second},
		"one that rings on":     {func(time.Duration) string { return up + ringing }, Drained{Up: 1, Cut: 1, WaitedSeconds: 20}, 10 * time.Second},
		"a 911 call":            {after(40*time.Second, up+urgent, up+up), Drained{Up: 2, WaitedSeconds: 40}, 10 * time.Second},
		"a 911 call rings on":   {func(time.Duration) string { return up + ringing + urgent }, Drained{Up: 1, Cut: 2, CutUrgent: 1, WaitedSeconds: 60}, 10 * time.Second},
		"a 911 call, then none": {after(30*time.Second, urgent+ringing, ringing), Drained{Cut: 1, WaitedSeconds: 30}, 10 * time.Second},
		// it has the time of the first one, not what is left of it
		"a late 911 call": {func(at time.Duration) string { return at50(at, urgent, late) }, Drained{Cut: 1, CutUrgent: 1, WaitedSeconds: 110}, 10 * time.Second},
		"911 calls for ever": {func(at time.Duration) string {
			return strings.ReplaceAll(urgent, `"h_id":6037`, fmt.Sprintf(`"h_id":%d`, 1+int(at/(30*time.Second))))
		}, Drained{Cut: 1, CutUrgent: 1, WaitedSeconds: 150}, 10 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			start, refused := f.now, time.Duration(-1)
			var rejected []string
			got, err := f.Drain(t.Context(), Service{Dump: func(p string) error { return appendTo(c.listing(f.now.Sub(start)))(p) }, Refuse: func() error {
				if refused >= 0 {
					t.Error("asked to refuse twice")
				}
				refused = f.now.Sub(start)
				return nil
			}, Reject: func(callID, cseq string) error {
				rejected = append(rejected, callID+" "+cseq)
				return nil
			}}, func(d time.Duration) { f.now = f.now.Add(d) })
			got.Time = time.Time{}
			if err != nil || got != c.want || refused != c.refused {
				t.Errorf("%+v %v, refused at %v; want %+v, %v", got, err, refused, c.want, c.refused)
			}
			if len(rejected) != c.want.Cut || len(rejected) > 0 && rejected[0] != "kstay@probe 1" {
				t.Errorf("told to try another way: %v", rejected)
			}
			if len(f.names()) != 0 {
				t.Errorf("left behind: %v", f.names())
			}
		})
	}
}

func after(d time.Duration, before, then string) func(time.Duration) string {
	return func(at time.Duration) string {
		if at < d {
			return before
		}
		return then
	}
}

func TestTheWaitEndsWhenItCannotGoOn(t *testing.T) {
	f := newFixture(t)
	if _, err := f.Drain(t.Context(), Service{Dump: func(string) error { return errors.New("refused") }}, nil); err == nil {
		t.Error("a service that does not answer was waited for")
	}
	gone := func(string, string) error { return errors.New("it was answered meanwhile") }
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ringing := strings.Replace(copied, `"state":4`, `"state":2`, 1)
	if d, err := f.Drain(ctx, Service{Dump: appendTo(ringing), Reject: gone}, nil); err != nil || d.Cut != 1 {
		t.Errorf("%+v %v", d, err)
	}
	// new calls that cannot be refused do not end the wait
	start := f.now
	d, err := f.Drain(t.Context(), Service{Dump: appendTo(ringing), Refuse: func() error { return errors.New("no") }, Reject: gone}, func(d time.Duration) { f.now = f.now.Add(d) })
	if err != nil || d.Cut != 1 || f.now.Sub(start) != QuietWait {
		t.Errorf("%+v %v after %v", d, err, f.now.Sub(start))
	}
}

// The calls that are being set up have gone to the other node, or the host goes down: there is nothing to wait for any more, and nobody to answer.
func TestTheWaitEndsWhenTheRoleGoes(t *testing.T) {
	f := newFixture(t)
	start := f.now
	urgent := strings.Replace(copied, `"state":4`, `"state":2`, 1)
	d, err := f.Drain(t.Context(), Service{Dump: appendTo(urgent), Refuse: func() error { return nil }, Reject: func(string, string) error {
		t.Error("the call was answered from an address of the other node")
		return nil
	}, Over: func() bool { return f.now.Sub(start) >= 3*time.Second }}, func(d time.Duration) { f.now = f.now.Add(d) })
	if err != nil || d.Cut != 1 || f.now.Sub(start) != 3*time.Second {
		t.Errorf("%+v %v after %v", d, err, f.now.Sub(start))
	}
}
