// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// The two alarms about the sources of media name a few calls, stay while there are any, and are neither raised nor ended when the watch says nothing.
func TestTheAlarmsAboutTheSourcesOfMedia(t *testing.T) {
	var tr sigTracker
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	st := up()
	c, managed := tr.conditions(now, st, nil, nil)
	if _, ok := condOf(c, "media.source.unexpected"); ok || slices.Contains(managed, "media.source.unexpected") {
		t.Error("no report: the alarm is not known either way")
	}
	st.Media = &sigstatus.MediaInfo{Version: 1, Time: now, Unexpected: relay.MediaReport{Total: 7, Now: 5, Since: now.Add(-time.Minute), Names: []string{"a (emergency)", "b", "c"}}}
	c, managed = tr.conditions(now, st, nil, nil)
	got, ok := condOf(c, "media.source.unexpected")
	if want := "5 calls since 11:59:00Z: a (emergency), b, c and 2 more"; !ok || got.Detail != want {
		t.Errorf("got %q, want %q", got.Detail, want)
	}
	if _, ok := condOf(c, "media.source.changed"); ok || !slices.Contains(managed, "media.source.changed") {
		t.Error("no address changed: that alarm is over")
	}
	st.Media.Unexpected, st.Media.Changed = relay.MediaReport{Total: 7}, relay.MediaReport{Total: 1, Now: 1, Since: now, Names: []string{"d"}}
	c, _ = tr.conditions(now, st, nil, nil)
	if got, ok = condOf(c, "media.source.changed"); !ok || !strings.HasPrefix(got.Detail, "1 call since 12:00:00Z: d") || ids(c) != "media.source.changed" {
		t.Errorf("%q, %q", ids(c), got.Detail)
	}
	// who took over the audio of an emergency call is no matter for a warning
	st.Media.ChangedEmergency = relay.MediaReport{Total: 1, Now: 1, Since: now, Names: []string{"e (emergency)"}}
	c, managed = tr.conditions(now, st, nil, nil)
	if got, ok = condOf(c, "media.source.changed.emergency"); !ok || got.Detail != "1 call since 12:00:00Z: e (emergency)" || !slices.Contains(managed, got.ID) {
		t.Errorf("%q, managed %v", got.Detail, managed)
	}
	if d, ok := alarm.Lookup("media.source.changed.emergency"); !ok || d.Severity != alarm.Major {
		t.Errorf("%+v", d)
	}
	for _, id := range []string{"media.source.unexpected", "media.source.changed", "media.source.changed.emergency"} {
		if !hasID(signallingIDs, id) {
			t.Errorf("%s is not among the alarms of the status", id)
		}
	}
}
