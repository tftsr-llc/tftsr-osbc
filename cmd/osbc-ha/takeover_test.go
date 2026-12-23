// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

func TestTheTakeoverOnTheHost(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	before, after := start.Add(-time.Second), start.Add(time.Second)
	old := &ha.PairStatus{Takeover: &ha.PairTakeover{State: "failed", Since: &before, Reason: "of an earlier request"}}
	failed := &ha.PairStatus{Takeover: &ha.PairTakeover{State: "failed", Since: &after, Reason: "node 1 was heard, so it is not powered off"}}
	waiting := &ha.PairStatus{Takeover: &ha.PairTakeover{State: "in_progress"}}
	for name, c := range map[string]struct {
		euid  int
		in    string
		args  []string
		err   error
		then  []ha.NodeStatus // what the status file says, one a second
		code  int
		asked int
		want  string
	}{
		"typed":                {in: "THE OTHER NODE IS POWERED OFF\n", then: []ha.NodeStatus{{Role: "standby", Pair: waiting}, {Role: "active"}}, asked: 1, want: "active node now"},
		"in the command":       {args: []string{"-confirm", ha.TakeoverPhrase}, then: []ha.NodeStatus{{Role: "active"}}, asked: 1, want: "active node now"},
		"another phrase":       {in: "yes\n", code: 1, want: "the phrase is"},
		"nothing":              {code: 1, want: "the phrase is"},
		"not root":             {euid: 501, args: []string{"-confirm", ha.TakeoverPhrase}, code: 1, want: "for root on the host"},
		"refused":              {args: []string{"-confirm", ha.TakeoverPhrase}, err: &ha.SyncRefused{Reason: "node 1 is heard"}, code: 1, asked: 1, want: "not done: node 1 is heard"},
		"no service":           {args: []string{"-confirm", ha.TakeoverPhrase}, err: errors.New("no such file"), code: 1, asked: 1, want: "is osbc-ha.service active?"},
		"the other was heard":  {args: []string{"-confirm", ha.TakeoverPhrase}, then: []ha.NodeStatus{{Role: "standby", Pair: waiting}, {Role: "standby", Pair: failed}}, code: 1, asked: 1, want: "node 1 was heard"},
		"one failed before":    {args: []string{"-confirm", ha.TakeoverPhrase}, then: []ha.NodeStatus{{Role: "standby", Pair: old}, {Role: "standby", Pair: waiting}, {Role: "active"}}, asked: 1, want: "active node now"},
		"nothing comes of it":  {args: []string{"-confirm", ha.TakeoverPhrase}, then: []ha.NodeStatus{{Role: "standby", Pair: waiting}}, code: 1, asked: 1, want: "journalctl -u osbc-ha"},
		"an argument too many": {args: []string{"now"}, code: 2, want: "usage"},
	} {
		now, asked := start, 0
		var out bytes.Buffer
		code := run(append([]string{"takeover"}, c.args...), &out, &out, env{
			now: func() time.Time { return now }, uidOf: func(string) (int, error) { return 990, nil }, euid: func() int { return c.euid }, stdin: strings.NewReader(c.in),
			takeover: func(_ context.Context, path string, uid int) error {
				if asked++; path != defaultCtlSocket || uid != 990 {
					t.Errorf("%s: %q %d", name, path, uid)
				}
				return c.err
			},
			status: func(string, time.Time, int) (ha.NodeStatus, []alarm.Condition, error) {
				i := min(int(now.Sub(start)/time.Second), len(c.then)-1)
				return c.then[i], nil, nil
			},
			sleep: func(d time.Duration) { now = now.Add(d) },
		})
		if code != c.code || asked != c.asked || !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: code %d, asked %d: %s", name, code, asked, &out)
		}
	}
}

// The takeover on the host is for when the management service does not run: its socket is there without the user of that service too.
func TestTheControlSocketIsThereWithoutAManagementService(t *testing.T) {
	_, args := lab(t)
	s := &served{uidErr: errors.New("no such user")}
	if code, out := exec(t, s, args...); code != 0 || s.w.Control == nil || s.w.Control.UID != 0 || s.w.Relay != nil || s.w.RecordPath != defaultRecord || s.w.ActivePath != defaultActive {
		t.Errorf("%d %s %+v", code, out, s.w)
	}
	s = &served{uid: 4242}
	if code, _ := exec(t, s, args...); code != 0 || s.w.Control.UID != 4242 {
		t.Errorf("%d %+v", code, s.w.Control)
	}
}
