// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func referPassTrunk(c *config.Config) { c.Trunks[0].Refer = config.ReferPass }

// The default refuses with 405 and the call goes on.
func TestReferIsRefusedByDefaultAndTheCallGoesOn(t *testing.T) {
	got := startSBC(t, nil).probe("refer:number")
	for _, w := range []string{"refer_reached=false", "status=SIP/2.0_405", "notify_reached=false", "call_up=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
}

// With pass the REFER crosses, pointed at the SBC, and the progress comes back cut to its status.
func TestReferIsPassedWithItsProgressAndNothingOfTheNetworkBehind(t *testing.T) {
	s := startSBCConfig(t, referPassTrunk, nil)
	got := s.probe("refer:number")
	for _, w := range []string{
		"refer_reached=true", "refer_to=<sip:15559990000@" + s.ip + ":5060>", "referred_by=<sip:pbxuser@" + s.ip + ">", "status=SIP/2.0_202",
		"notify_reached=true", "notify_status=true", "notify_leak=false", "call_up=true",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
}

// A refused transfer answers 403 and leaves the call up: an emergency call, an emergency target, Replaces, a name.
func TestRefusedTransfersLeaveTheCallUp(t *testing.T) {
	for _, kind := range []string{"emergency", "911", "replaces", "name"} {
		got := startSBCConfig(t, referPassTrunk, nil).probe("refer:" + kind)
		for _, w := range []string{"refer_reached=false", "status=SIP/2.0_403", "call_up=true"} {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q does not hold: %q", kind, w, got)
			}
		}
	}
}
