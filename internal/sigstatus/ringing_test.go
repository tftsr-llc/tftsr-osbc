// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"slices"
	"testing"
	"time"
)

// Where a call came from and when it began are read from the table src; a call with no answer time and a start is ringing.
func TestARingingCallIsListedWithItsSourceAndStart(t *testing.T) {
	entry := func(v string) string { return "\t\t{\n\t\t\tname: k\n\t\t\tvalue: " + v + "\n\t\t\ttype: str\n\t\t}\n" }
	run := fakeRun(map[string]string{
		"kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump live": "{\n" + entry("1700000100|carrier-a|up@h") + "}\n",
		"kamcmd -s unix:/run/kamailio/kamailio_ctl htable.dump src":  "{\n" + entry("1700000000|198.51.100.7|up@h") + entry("1700000050|2001:db8::1|ring|bar@h") + entry("1700000000|<script>|x@h") + "}\n",
	}, nil)
	got := Calls(run, []string{"up@h", "ring|bar@h", "x@h"})
	want := []Call{
		{CallID: "up@h", Trunk: "carrier-a", Answered: time.Unix(1700000100, 0).UTC(), Source: "198.51.100.7", Started: time.Unix(1700000000, 0).UTC()},
		{CallID: "ring|bar@h", Source: "2001:db8::1", Started: time.Unix(1700000050, 0).UTC()},
		{CallID: "x@h"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
}

func TestTheCallsRingingLongAreCountedBySource(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	got := RingingLong([]Call{
		{CallID: "1", Source: "192.0.2.1", Started: ago(time.Hour)},
		{CallID: "2", Source: "192.0.2.2", Started: ago(RingingLongAge)},
		{CallID: "3", Source: "192.0.2.2", Started: ago(time.Hour)},
		{CallID: "young", Source: "192.0.2.1", Started: ago(time.Minute)},
		{CallID: "up", Source: "192.0.2.1", Started: ago(time.Hour), Answered: ago(time.Minute)},
		{CallID: "unknown"},
	}, now)
	if want := []Ringing{{Source: "192.0.2.2", Calls: 2}, {Source: "192.0.2.1", Calls: 1}}; !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
}
