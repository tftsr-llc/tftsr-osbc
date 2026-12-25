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

// Header names with white space before the colon are found, checked and rebuilt like the others, and a scheme in capitals leaks nothing.
func TestSpacedHeaderNamesAndCapitalSchemesAreRebuilt(t *testing.T) {
	for _, kind := range []string{"spaced", "spaced-compact", "upper"} {
		s := startSBCConfig(t, referPassTrunk, nil)
		got := s.probe("refer:" + kind)
		for _, w := range []string{
			"refer_reached=true", "refer_to=<sip:15559990000@" + s.ip + ":5060>", "referred_by=<sip:pbxuser@" + s.ip + ">", "refer_leak=false", "call_up=true",
		} {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q does not hold: %q", kind, w, got)
			}
		}
	}
}

// A second Refer-To, spaced or compact, and a NUL byte are refused (by the script, or before it by Kamailio's parser: nothing reaches the other side).
func TestDuplicateAndNulHeadersReachNobody(t *testing.T) {
	for _, kind := range []string{"duplicate", "duplicate-both", "nul", "nul-by"} {
		got := startSBCConfig(t, referPassTrunk, nil).probe("refer:" + kind)
		for _, w := range []string{"refer_reached=false", "call_up=true"} {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q does not hold: %q", kind, w, got)
			}
		}
		if strings.HasPrefix(kind, "duplicate") && !strings.Contains(got, "status=SIP/2.0_403") {
			t.Errorf("%s: %q", kind, got)
		}
	}
}

func TestANotifyWithANulInItsEventIsNotRelayed(t *testing.T) {
	got := startSBCConfig(t, referPassTrunk, nil).probe("refer:notify-nul")
	for _, w := range []string{"refer_reached=true", "notify_reached=false", "call_up=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
}

// The same transfer with a second listen address, and with the topology hidden.
func TestReferIsPassedWithSeveralListenersAndWithTheTopologyHidden(t *testing.T) {
	for name, cfg := range map[string]func(*config.Config){
		"listeners": func(c *config.Config) {
			referPassTrunk(c)
			c.Listen.Addresses = []string{"127.0.0.2"}
		},
		"topology": func(c *config.Config) {
			referPassTrunk(c)
			topologyOn(c)
		},
	} {
		s := startSBCConfig(t, cfg, nil)
		got := s.probe("refer:number")
		for _, w := range []string{
			"refer_reached=true", "refer_to=<sip:15559990000@" + s.ip + ":5060>", "refer_leak=false", "status=SIP/2.0_202",
			"notify_reached=true", "notify_leak=false", "call_up=true",
		} {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q does not hold: %q", name, w, got)
			}
		}
	}
}
