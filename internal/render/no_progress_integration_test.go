// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// With timers.no_progress_seconds a destination that sends 100 Trying and nothing more is given up on after that time (test/siprobe/routelist.go).
func TestADestinationThatOnlySends100IsGivenUpOn(t *testing.T) {
	s := startSBCConfig(t, destinationList(func(c *config.Config) { c.Timers.NoProgressSeconds = 3 }), nil)
	start := time.Now()
	got := s.probe("list:trying,ok,ok")
	if want := "seen=one,two ruri=sip:15551234567@" + s.ip + ":5092 status=200 anchored=true ack=true bye=true"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if d := time.Since(start); d < 3*time.Second || d > 12*time.Second {
		t.Errorf("the call moved after %s, not about 3 s", d)
	}
	if n := s.stat("route_failover"); n != 1 {
		t.Errorf("route_failover = %d, want 1", n)
	}
}

// A destination that rang has taken the call: the wait for a first sign of life is not a limit on it (the probe waits longer than that, and the caller
// must hear no 408), and no second destination is tried.
func TestADestinationThatRangKeepsTheCall(t *testing.T) {
	s := startSBCConfig(t, destinationList(func(c *config.Config) { c.Timers.NoProgressSeconds = 3 }), nil)
	if got := s.probe("list:ringing,ok,ok"); got != "seen=one final=none" {
		t.Errorf("got %q: a destination that rang lost its call", got)
	}
}

// Without the setting the 100 Trying is an answer, as before: the call is not moved in the time the setting would take.
func TestWithoutTheLimitA100TryingIsAnAnswer(t *testing.T) {
	got := startSBCConfig(t, destinationList(), nil).probe("list:trying,ok,ok")
	if !strings.HasPrefix(got, "seen=one ") || strings.Contains(got, "two") {
		t.Errorf("got %q", got)
	}
}

// The last destination of the list is not limited: a PSAP that sends 100 and rings after more than the limit keeps the call (first two give up at 3 s each).
func TestTheLastDestinationIsNotGivenUpOn(t *testing.T) {
	s := startSBCConfig(t, destinationList(func(c *config.Config) { c.Timers.NoProgressSeconds = 3 }), nil)
	if got := s.probe("list:trying,trying,slowring"); got != "seen=one,two,three final=none" {
		t.Errorf("got %q: the last destination lost its call", got)
	}
}

// A move starts the ring time again for the destination it moves to: with a 30 s ring time and a 20 s limit the first destination uses two thirds of
// the transaction's lifetime, and the second, ringing, must still have its own 30 s (the probe holds it for 12 s + 6 s + 2 s).
func TestAMoveStartsTheRingTimeAgain(t *testing.T) {
	s := startSBCConfig(t, destinationList(func(c *config.Config) { c.Timers.RingSeconds, c.Timers.NoProgressSeconds = 30, 20 }), nil)
	if got := s.probe("list:trying,ringing12,ok"); got != "seen=one,two final=none" {
		t.Errorf("got %q: the destination that rang was cut off", got)
	}
}
