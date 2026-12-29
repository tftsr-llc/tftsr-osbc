// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"strings"
	"testing"
)

func TestTheReportOfARestart(t *testing.T) {
	d, res := Drained{Up: 9, Cut: 2, CutUrgent: 1, WaitedSeconds: 60.2}, Result{Calls: 8, LeftOut: 1, Silent: 2, Problem: "a table\x1b[2J was damaged\n"}
	if report(d, false, res, false) != nil {
		t.Error("a report of nothing")
	}
	r := report(d, true, res, true)
	if want := (Report{Kept: 8, Lost: 1, Silent: 2, Cut: 2, CutUrgent: 1, WaitedSeconds: 60.2, Problem: "a table[2J was damaged"}); *r != want {
		t.Errorf("%+v", *r)
	}
	if got := strings.Join(r.Lines(), "|"); got != "the signalling service was restarted: 8 calls that were up go on|2 of them go on without audio: the media relay does not hold their sessions; nothing ends them, a person or one side does|1 calls that were up could not be kept: a table[2J was damaged|2 calls that were being set up were cut, 1 of them emergency calls (after a wait of 60 s)" {
		t.Error(got)
	}
	if got := (Report{Kept: 3}).Lines(); len(got) != 1 {
		t.Error(got)
	}
}
