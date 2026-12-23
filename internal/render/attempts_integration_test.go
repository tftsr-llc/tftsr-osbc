// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The counter of call attempts (docs/MONITORING.md): 0 at the start, one for each new call of a trusted source, whatever became of it, none for a
// retransmission and none for a stranger.
func TestCallAttemptsAreCountedOncePerCallRefusedOnesToo(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		emergencyCfg(8, 200, "")(c)
		c.Trunks[0].MaxCalls, c.Trunks[0].EmergencyReserved = 3, 1
		c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
	}, nil)
	if out := s.kamcmd("htable.get", "stats", "call_attempts"); !strings.Contains(out, "value: 0") {
		t.Errorf("before the first call: %q", out)
	}
	s.probe("cac") // six calls, of which two are refused at the cap
	if n := s.stat("call_attempts"); n != 6 {
		t.Errorf("six calls, two of them refused: %d attempts", n)
	}
}

func TestARetransmissionIsNoCallAttempt(t *testing.T) {
	s := startSBC(t, nil)
	s.signalRTPEngine("STOP") // the first INVITE is still being processed when its retransmission arrives
	s.probe("retransmit")
	s.signalRTPEngine("CONT")
	if n := s.stat("call_attempts"); n != 1 {
		t.Errorf("one call sent twice: %d attempts", n)
	}
}

func TestAStrangersInviteIsNoCallAttempt(t *testing.T) {
	s := startSBC(t, nil)
	if got := s.probe("acl-invite"); strings.Contains(got, "trunk=INVITE") {
		t.Fatalf("the stranger's INVITE was routed: %q", got)
	}
	if n := s.stat("call_attempts"); n != 0 {
		t.Errorf("a stranger's INVITE: %d attempts", n)
	}
}
