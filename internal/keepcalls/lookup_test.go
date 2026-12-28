// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"errors"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// A call that waits for the answer of the location server has no dialog yet, and only an emergency call waits for one: it is waited for like a call that rings.
func TestACallInItsLocationLookupIsSeen(t *testing.T) {
	entry := func(v int64) binrpc.Struct {
		return binrpc.Struct{{Name: "name", Value: "k"}, {Name: "value", Value: v}}
	}
	table := func(values ...int64) func(string, ...any) ([]any, error) {
		return func(method string, args ...any) ([]any, error) {
			var slot []any
			for _, v := range values {
				slot = append(slot, entry(v))
			}
			return []any{binrpc.Struct{{Name: "slot", Value: slot}}}, nil
		}
	}
	for want, rpc := range map[int]func(string, ...any) ([]any, error){
		2: table(1, 2, 3, 1, 4),
		0: func(string, ...any) ([]any, error) { return nil, &binrpc.Fault{Code: 500, Reason: "No such htable"} },
	} {
		if n, err := Talk(rpc).Looking(); err != nil || n != want {
			t.Errorf("%d %v, want %d", n, err, want)
		}
	}
	for what, err := range map[string]error{"no answer": errors.New("no answer"), "another fault": &binrpc.Fault{Code: 500, Reason: "Internal error creating entry rpc"}} {
		if _, got := Talk(func(string, ...any) ([]any, error) { return nil, err }).Looking(); got == nil {
			t.Error(what, "counts as none")
		}
	}

	empty := func(string) error { return nil }
	for name, c := range map[string]struct {
		ends    time.Duration // when the lookup ends
		ringing int
		waited  time.Duration
	}{
		"it ends":       {3 * time.Second, 0, 3 * time.Second},
		"it never ends": {time.Hour, 1, LongestWait},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			start := f.now
			sv := Service{Dump: empty, Looking: func() (int, error) {
				if f.now.Sub(start) < c.ends {
					return 1, nil
				}
				return 0, nil
			}}
			sleep := func(d time.Duration) { f.now = f.now.Add(d) }
			if n, err := f.Hold(t.Context(), sv, sleep); err != nil || n != c.ringing || f.now.Sub(start) != c.waited {
				t.Errorf("hold: %d %v after %v", n, err, f.now.Sub(start))
			}
			start = f.now
			sv.Refuse = func() error { return nil }
			d, err := f.Drain(t.Context(), sv, sleep)
			if err != nil || d.CutUrgent != c.ringing || d.Cut != c.ringing || f.now.Sub(start) != c.waited {
				t.Errorf("drain: %+v %v after %v", d, err, f.now.Sub(start))
			}
		})
	}
}
