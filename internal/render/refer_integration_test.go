// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func referPassTrunk(c *config.Config) { c.Trunks[0].Refer = config.ReferPass }

func referPSAPTrunk(c *config.Config) {
	referPassTrunk(c)
	c.Trunks[0].PSAP = true
}

// A 911 center's transfer of an emergency call is passed; the same call on a trunk that is not one stays refused (below).
func TestA911CentreTransfersAnEmergencyCall(t *testing.T) {
	got := startSBCConfig(t, referPSAPTrunk, nil).probe("refer:emergency")
	for _, w := range []string{"refer_reached=true", "status=SIP/2.0_202", "notify_reached=true", "call_up=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
}

// The ESInet case: the 911 call arrives on the ESInet's side, the PSAP transfers it with a code, and the REFER reaches the side the call came in on with
// the code as sent and no host of the PSAP's network. The original call stays up.
func TestA911CentreTransfersWithACodeToTheESInet(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		referPSAPTrunk(c)
		c.Routes = append(c.Routes, config.Route{Name: "psap", Prefix: "911", Trunk: "carrier-a"})
	}, nil)
	got := s.probe("refer:fips")
	for _, w := range []string{
		"refer_reached=true", "refer_to=<sip:*48201%23@" + s.ip + ">", "refer_leak=false", "status=SIP/2.0_202", "notify_reached=true", "call_up=true",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
}

// One REFER admits one call: a second INVITE that shares only the transfer call's branch gets no priority.
func TestARecognisedTransferCallIsRecognisedOnce(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		referPSAPTrunk(c)
		c.Trunks[0].ReferTo = config.ReferToSBC
		c.Routes = append(c.Routes, config.Route{Name: "psap", Prefix: "911", Trunk: "carrier-a"})
	}, nil)
	got := s.probe("refer:replay")
	for _, w := range []string{"refer_reached=true", "transfer_reached=true", "call_up=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
	if out := s.kamcmd("htable.get", "stats", "transfer_emergency"); !strings.Contains(out, "value: 1") {
		t.Errorf("transfer_emergency: %q", out)
	}
}

// An expected transfer call ends a set time after its own REFER (a minute; shortened here): a later REFER to the same number does not keep it, so of two
// INVITEs that come after the first has ended only one is recognised.
func TestAnExpectedTransferCallIsNotKeptByALaterRefer(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		referPSAPTrunk(c)
		c.Trunks[0].ReferTo = config.ReferToSBC
		c.Routes = append(c.Routes, config.Route{Name: "psap", Prefix: "911", Trunk: "carrier-a"})
	}, func(f Files) {
		weaken(t, f, "($Ts + 60)", "($Ts + 6)")
	})
	got := s.probe("refer:expiry")
	for _, w := range []string{"refer_reached=true", "second_reached=true", "call_up=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
	if out := s.kamcmd("htable.get", "stats", "transfer_emergency"); !strings.Contains(out, "value: 1") {
		t.Errorf("transfer_emergency: %q", out)
	}
}

// Attended transfer: a Replaces that names a call the SBC holds is passed, and the transfer call reaches that call's trunk, able only to replace.
func TestAnAttendedTransferReachesTheReplacedCall(t *testing.T) {
	s := startSBCConfig(t, referPassTrunk, nil)
	got := s.probe("refer:attended")
	for _, w := range []string{
		"refer_reached=true", "Replaces=rf2%40probe", "refer_leak=false", "status=SIP/2.0_202", "transfer_reached=true", "require=replaces",
		"replaces=rf2@probe;to-tag=frf2;from-tag=ttrf2", "notify_reached=true", "call_up=true",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
}

// The call that replaces one stays on the replaced call's trunk when a rule with a list of destinations matches its number: a destination that says nothing does not move it on.
func TestTheReplacingCallDoesNotFollowARulesList(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		referPassTrunk(c)
		c.Trunks = append(c.Trunks, config.Trunk{Name: "spare", Host: c.Listen.Address, Port: 5091, Transport: "udp", Sources: []string{"203.0.113.50"}})
		c.Routes = nil
		c.Routing = []config.RoutingRule{{Name: "list", Prefix: "1555999", To: []string{"carrier-a", "spare"}}, {Name: "us", Prefix: "1", To: []string{"carrier-a"}}}
	}, nil)
	got := s.probe("refer:attended-list")
	for _, w := range []string{"transfer_reached=true", "spare_reached=false", "call_up=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
}

// A transfer call that is challenged and sent again is still the transfer call, and another INVITE that replaces the same call may only replace. A call to 911 is never
// made refusable that way.
func TestARetriedTransferCallMayStillOnlyReplace(t *testing.T) {
	got := startSBCConfig(t, func(c *config.Config) {
		referPassTrunk(c)
		c.Routes = append(c.Routes, config.Route{Name: "sos", Prefix: "911", Trunk: "carrier-a"})
	}, nil).probe("refer:attended-retry")
	for _, w := range []string{
		"transfer_reached=true", "retry_reached=true retry_require=replaces", "other_reached=true other_require=replaces", "sos_reached=true sos_require= ", "call_up=true",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
}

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

// Owner rule (2026-12-27): a 911 transfer goes over a limit only when it is both a REFER and a FIPS code: a county FIPS code, or one of the 911
// center's transfer_codes. The trunk takes one call and the transferred call holds it: before the REFER the code is refused, after it one call to
// the code goes over (when the SBC performs the transfer), and the next is refused again. When the ESInet performs the transfer (the default) the
// REFER is passed at the full trunk and no call through the SBC is let over.
func TestATransferGoesOverATrunksCapOnlyWithAReferAndAFIPSCode(t *testing.T) {
	for name, tc := range map[string]struct {
		dialled, psap bool
		referTo       string
		codes         []string
		probe, want   string
	}{
		"REFER and a county FIPS code, not listed":   {true, true, config.ReferToSBC, nil, "limit-fips", "before=503 first=up second=503"},
		"REFER and a listed code of another form":    {true, true, config.ReferToSBC, []string{"48XXX"}, "limit-code", "before=503 first=up second=503"},
		"REFER and a code that is neither":           {true, true, config.ReferToSBC, nil, "limit-code", "before=503 first=503 second=503"},
		"the ESInet performs it":                     {true, true, "", nil, "limit-fips", "before=503 first=503 second=503"},
		"a call that is no emergency call":           {false, true, config.ReferToSBC, nil, "limit-plain", "before=503 first=503 second=503"},
		"a REFER from a trunk that is no 911 center": {false, false, "", nil, "limit-plain", "before=503 first=503 second=503"},
	} {
		t.Run(name, func(t *testing.T) {
			s := startSBCConfig(t, func(c *config.Config) {
				referPassTrunk(c)
				c.Trunks[0].PSAP, c.Trunks[0].ReferTo, c.Trunks[0].TransferCodes = tc.psap, tc.referTo, tc.codes
				c.Trunks[0].MaxCalls = 1
				c.Routes = append(c.Routes, config.Route{Name: "fips", Prefix: "48", Trunk: "carrier-a"})
				if tc.dialled {
					c.Routes = append(c.Routes, config.Route{Name: "psap", Prefix: "911", Trunk: "carrier-a"})
				}
			}, nil)
			got := s.probe("refer:" + tc.probe)
			for _, w := range []string{"refer_reached=true", tc.want, "call_up=true"} {
				if !strings.Contains(got, w) {
					t.Errorf("%q does not hold: %q", w, got)
				}
			}
		})
	}
}

// The number of REFERs of one call is the configured one.
func TestTheConfiguredNumberOfRefersIsPassedOn(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		referPSAPTrunk(c)
		c.Trunks[0].ReferTo = config.ReferToSBC
		c.Security.Limits.MaxRefersPerCall = 1
		c.Routes = append(c.Routes, config.Route{Name: "psap", Prefix: "911", Trunk: "carrier-a"})
	}, nil)
	got := s.probe("refer:expiry")
	for _, w := range []string{"refer_reached=true", "second_reached=false", "call_up=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
}
