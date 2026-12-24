// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTheWaitBeforeARestart(t *testing.T) {
	up := copied
	ringing := strings.Replace(copied, `"state":4`, `"state":2`, 1)
	urgent := strings.NewReplacer(`"state":4`, `"state":1`, `"media":"1"`, `"urgent":"1"`).Replace(copied)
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
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			start, refused := f.now, time.Duration(-1)
			got, err := f.Drain(t.Context(), func(p string) error {
				l := c.listing(f.now.Sub(start))
				if l == "" {
					return nil // the service writes no file when it has no call
				}
				return os.WriteFile(p, []byte(l), 0o600)
			}, func() error {
				if refused >= 0 {
					t.Error("asked to refuse twice")
				}
				refused = f.now.Sub(start)
				return nil
			}, func(d time.Duration) { f.now = f.now.Add(d) })
			got.Time = time.Time{}
			if err != nil || got != c.want || refused != c.refused {
				t.Errorf("%+v %v, refused at %v; want %+v, %v", got, err, refused, c.want, c.refused)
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
	if _, err := f.Drain(t.Context(), func(string) error { return errors.New("refused") }, nil, nil); err == nil {
		t.Error("a service that does not answer was waited for")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ringing := strings.Replace(copied, `"state":4`, `"state":2`, 1)
	if d, err := f.Drain(ctx, func(p string) error { return os.WriteFile(p, []byte(ringing), 0o600) }, nil, nil); err != nil || d.Cut != 1 {
		t.Errorf("%+v %v", d, err)
	}
	// new calls that cannot be refused do not end the wait
	start := f.now
	d, err := f.Drain(t.Context(), func(p string) error { return os.WriteFile(p, []byte(ringing), 0o600) }, func() error { return errors.New("no") }, func(d time.Duration) { f.now = f.now.Add(d) })
	if err != nil || d.Cut != 1 || f.now.Sub(start) != QuietWait {
		t.Errorf("%+v %v after %v", d, err, f.now.Sub(start))
	}
}
