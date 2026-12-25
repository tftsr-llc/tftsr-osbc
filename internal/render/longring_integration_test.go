// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// shortRing makes every time of a call that is not answered yet a few seconds: the ring time (30 s is the least a configuration can have), the life of an early
// dialog and that of the call's slot.
func shortRing(t *testing.T) func(Files) {
	return func(f Files) {
		cfg := f["kamailio.cfg"]
		if !strings.Contains(cfg, "30000") {
			t.Fatal("the ring time is not in the configuration")
		}
		cfg = strings.ReplaceAll(cfg, "30000", "4000")
		cfg = regexp.MustCompile(`"early_timeout", \d{2,4}\)`).ReplaceAllString(cfg, `"early_timeout", 5)`)
		f["kamailio.cfg"] = regexp.MustCompile(`= 150;`).ReplaceAllString(cfg, "= 5;")
	}
}

// An unanswered 911 call, dialled or with a strong marker, rings until a side ends it: no timer of the SBC does (owner decision, 2026-12-24). Any other call
// is given up on at the ring time. A destination that gives no sign of life still hands a 911 call to the next one, and there it rings as long.
func TestAnUnanswered911CallRingsUntilASideEndsIt(t *testing.T) {
	ring := func(c *config.Config) {
		c.Timers.RingSeconds = 30
		c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	}
	for name, tc := range map[string]struct{ scenario, want string }{
		"dialled, ringing":     {"long-ring-number", "answered"},
		"dialled, only trying": {"long-ring-number-100", "answered"},
		"marked, ringing":      {"long-ring-marker", "answered"},
		"a regular call":       {"long-ring-regular", "408"},
	} {
		t.Run(name, func(t *testing.T) {
			s := startSBCConfig(t, ring, shortRing(t))
			if got := s.probe(tc.scenario); got != tc.want {
				t.Errorf("%q, want %q", got, tc.want)
			}
		})
	}
	// several destinations: the first says nothing, the call moves and rings at the second
	for name, tc := range map[string]struct {
		how, scenario, want string
		noProgress          int
	}{
		"a list":                           {"route", "long-ring-marker-far", "answered", 0},
		"a list with a wait for a sign":    {"route", "long-ring-marker-far", "answered", 2},
		"addresses":                        {"address", "long-ring-marker-far", "answered", 0},
		"addresses with a wait for a sign": {"address", "long-ring-marker-far", "answered", 2},
		"a list, a regular call":           {"route", "long-ring-regular-far", "408", 2},
		"addresses, a regular call":        {"address", "long-ring-regular-far", "408", 2},
	} {
		t.Run(name, func(t *testing.T) {
			s := startSBCConfig(t, func(c *config.Config) {
				trunk := c.Trunks[0].Host
				ring(c)
				secondTrunk(tc.how)(c, trunk)
				c.Routes = nil            // a marked call takes a fixed route before the rules
				for i := range c.Trunks { // one address for the probe's caller and trunks: it is trusted as a trunk's host
					c.Trunks[i].Sources = nil
				}
				c.Timers.NoProgressSeconds = tc.noProgress
			}, shortRing(t))
			if got := s.probe(tc.scenario); got != tc.want {
				t.Errorf("%q, want %q", got, tc.want)
			}
		})
	}
}

// An early dialog has no time of its own, so a call the SBC refuses after it made the dialog must leave none: one that stayed would count against the license for good.
func TestACallTheSBCRefusesLeavesNoDialog(t *testing.T) {
	for name, scenario := range map[string]string{"a regular call": "long-ring-regular", "a 911 call": "long-ring-number"} {
		t.Run(name, func(t *testing.T) {
			s := startSBCConfig(t, func(c *config.Config) { c.Emergency = &config.Emergency{Numbers: []string{"911"}} }, nil)
			s.stopRTPEngine()
			// refused with no INVITE to the trunk
			if got := s.probe(scenario); got != "FAIL the trunk got no INVITE" {
				t.Fatalf("%q", got)
			}
			time.Sleep(2 * time.Second)
			if l, p := s.kamcmd("dlg.list"), s.kamcmd("dlg.profile_get_size", "licensed"); strings.Contains(l, "call-id") || strings.TrimSpace(p) != "0" {
				t.Errorf("licensed %s, dialogs:\n%s", p, l)
			}
		})
	}
}

// With no ring limit, a caller who hangs up on a trunk that has gone silent must still be told so, and the call must be gone: no timer of the ring would do it.
func TestACallerWhoHangsUpOnADeadTrunkIsReleased(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) { c.Emergency = &config.Emergency{Numbers: []string{"911"}} }, nil)
	if got := s.probe("long-ring-cancel"); got != "487 media=gone" {
		t.Errorf("caller: %q", got)
	}
	time.Sleep(2 * time.Second)
	if n := s.callSlots(); n != 0 {
		t.Errorf("%d call entries stay", n)
	}
	// (state 5 is a dialog that has ended and is not yet freed)
	l, p := s.kamcmd("dlg.list"), strings.TrimSpace(s.kamcmd("dlg.profile_get_size", "licensed"))
	if p != "0" || strings.Contains(l, "call-id") && !strings.Contains(l, "state: 5") {
		t.Errorf("licensed %s, the dialog stays:\n%s", p, l)
	}
}

// The transaction of an unanswered 911 call is given the whole of what it was told (tm.list says in seconds when it ends): 74 hours, not what is left after a wrap.
func TestThe911RingTimeIsNotCutByAWrap(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		c.Emergency = &config.Emergency{Numbers: []string{"911"}}
		c.Timers.RingSeconds = 30
	}, nil)
	end := func(scenario string) (int64, time.Time) {
		done := s.probeAsync(scenario)
		var ends int64
		var at time.Time
		wait(t, 8*time.Second, "the call rings", func() bool {
			// (the latest end of all: a transaction of the call before may still be there)
			for _, m := range regexp.MustCompile(`(?s)method: INVITE.*?lifetime: (\d+)`).FindAllStringSubmatch(s.kamcmd("tm.list"), -1) {
				n, _ := strconv.ParseInt(m[1], 10, 64)
				ends = max(ends, n)
			}
			at = time.Now()
			return ends > 0
		})
		done()
		return ends, at
	}
	regular, at1 := end("long-ring-regular")
	wait(t, 60*time.Second, "the first call's transaction is gone", func() bool { return !strings.Contains(s.kamcmd("tm.list"), "method: INVITE") })
	long, at2 := end("long-ring-number")
	// the difference of the two ends, less the time between the calls: 74 hours less the 30 s of the other call
	hours := float64(long-regular)/3600 - at2.Sub(at1).Hours()
	if hours < 74 || hours > 75 {
		t.Errorf("a 911 call may ring %.1f hours", hours)
	}
}
