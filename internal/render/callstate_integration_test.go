// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// What a node must know of a call that it took over (docs/HA-REPLICATION.md, "What a call is on the other node"): Kamailio copies the variables of a dialog when its INVITE goes
// out, and what the script learns later is in a table of its own.

// movedPairWith is movedPair with a change of the configuration of both nodes. trunk is the address of the probe, which both nodes send to.
func movedPairWith(t *testing.T, change func(c *config.Config, trunk string), edit func(id int, f Files)) (a, b *sbc) {
	t.Helper()
	trunk := ""
	a, b = startPairEdited(t, func(c *config.Config) {
		if trunk == "" {
			trunk = c.Trunks[0].Host
		}
		c.Trunks[0].Host = trunk
		change(c, trunk)
	}, edit)
	pairIsUp(t, a, b)
	return a, b
}

// nowhere is an address that answers nothing.
const nowhere = "192.0.2.1"

// secondTrunk is the configurations in which a call goes to an address that does not answer at first, and is answered by the trunk "two" (or the second address of "one").
func secondTrunk(how string) func(c *config.Config, trunk string) {
	return func(c *config.Config, trunk string) {
		one := config.Trunk{Name: "one", Host: nowhere, Port: 5091, Transport: "udp", Sources: []string{nowhere}}
		two := config.Trunk{Name: "two", Host: trunk, Port: 5092, Transport: "udp", Sources: []string{trunk}}
		rule := config.RoutingRule{Name: "all", Prefix: "1555", To: []string{"one", "two"}}
		switch how {
		case "fork":
			rule.Mode = "parallel"
		case "address":
			one.Alternates = []config.Alternate{{Host: trunk, Port: 5092}}
			one.Sources = append(one.Sources, trunk)
			rule.To = []string{"one"}
		}
		c.Trunks = append(c.Trunks, one, two)
		c.Routing = []config.RoutingRule{rule}
	}
}

// The trunk that took a call is not the one its INVITE went to at first. On the node that took the call over, the caller's requests go to the trunk that has the call, and that trunk's
// requests are taken.
func TestACallThatMovedToAnotherTrunkGoesOnAfterATakeover(t *testing.T) {
	for _, how := range []string{"list", "fork", "address"} {
		for _, by := range []string{"caller", "trunk", "reinvite"} {
			t.Run(how+"/"+by, func(t *testing.T) {
				a, b := movedPairWith(t, secondTrunk(how), nil)
				takenOver(t, a, b, "moved-far-"+by, "OK")
			})
		}
	}
}

// takenOver makes the call of the scenario through a, loses a, and says how the call ended through b.
func takenOver(t *testing.T, a, b *sbc, scenario, want string) {
	t.Helper()
	result := a.probeAsync(scenario)
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	a.killKamailio()
	a.moveCallsTo(b)
	if got := result(); got != want {
		t.Errorf("%s: %q, want %q", scenario, got, want)
	}
	wait(t, 10*time.Second, "the call is gone from the node that took it over", func() bool { return b.callSlots() == 0 })
}

// A trunk that is known by a host name and names no sources is believed at the address its answer came from. The node that took the call over knows it too.
func TestATrunkKnownByItsNameIsBelievedAfterATakeover(t *testing.T) {
	for _, by := range []string{"trunk", "reinvite"} {
		t.Run(by, func(t *testing.T) {
			a, b := movedPairWith(t, func(c *config.Config, _ string) {
				c.Trunks[0].Host, c.Trunks[0].Sources = "carrier.test", nil
				c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
			}, func(_ int, f Files) {
				// the name is in /etc/hosts of the containers, which Kamailio reads when its own cache does not ask a DNS server
				f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], "\nauto_aliases=no\n", "\nauto_aliases=no\nuse_dns_cache=off\n", 1)
			})
			takenOver(t, a, b, "moved-"+by, "OK")
		})
	}
}

// A side that names itself by a host name is sent the SBC's own BYE at the address it signals from (route[PEER_NAMES]). The node that took the call over knows it too.
func TestTheByesOfTheNodeThatTookOverReachPeersKnownByName(t *testing.T) {
	skipWhenTopologyIsForced(t, "the names are read in the Contact as the peers wrote it")
	a, b := movedPairWith(t, func(*config.Config, string) {}, nil)
	result := a.probeAsync("moved-named-sbc")
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	time.Sleep(5 * time.Second) // the names are taken into the cache of the other node within seconds
	a.killKamailio()
	a.moveCallsTo(b)
	a.waitFor("moved-1", 10*time.Second)
	b.endAllDialogs()
	if got := result(); got != "trunk=BYE caller=BYE" {
		t.Errorf("the ends of the call: %q", got)
	}
}

// The relay's session of a call whose answer held the offer is released by the node on which the call ends.
func TestALateOfferCallReleasesItsMediaAfterATakeover(t *testing.T) {
	for by, want := range map[string]string{"caller": "OK", "trunk": "OK", "sbc": "trunk=BYE caller=BYE"} {
		t.Run(by, func(t *testing.T) {
			a, b := movedPairWith(t, func(*config.Config, string) {}, nil)
			result := a.probeAsync("moved-late-" + by)
			a.waitFor("established", 20*time.Second)
			heldBy(t, b)
			// the sessions of the relay are copied by a store that these containers do not have
			if got := b.probe("relay-late"); got != "calls=1" {
				t.Fatal(got)
			}
			a.killKamailio()
			a.moveCallsTo(b)
			a.waitFor("moved-1", 10*time.Second)
			if by == "sbc" {
				b.endAllDialogs()
			}
			if got := result(); got != want {
				t.Errorf("the ends of the call: %q, want %q", got, want)
			}
			wait(t, 5*time.Second, "the relay holds nothing", func() bool { return b.probe("ng-count") == "calls=0" })
		})
	}
}

var callCap = regexp.MustCompile(`modparam\("dialog", "default_timeout", \d+\)`)

// shortCap makes the longest call a few seconds long.
func shortCap(_ int, f Files) {
	k := callCap.ReplaceAllString(f["kamailio.cfg"], `modparam("dialog", "default_timeout", 60)`)
	f["kamailio.cfg"] = regexp.MustCompile(`up=>size=14;autoexpire=\d+;`).ReplaceAllString(k, "up=>size=14;autoexpire=7;")
}

// The cap on the length of a call: both ends are told.
func TestBothEndsOfACallAreToldWhenItReachesTheCap(t *testing.T) {
	s := startSBCConfig(t, nil, func(f Files) { shortCap(1, f) })
	if got := s.probe("forced-end"); got != "trunk=BYE caller=BYE" {
		t.Errorf("the ends of the call: %s", got)
	}
	wait(t, 10*time.Second, "nothing is held", func() bool { return s.callSlots() == 0 && strings.HasPrefix(s.probe("ng-count"), "calls=0") })
}

// role writes the file in which osbc-ha says the role of the node.
func (s *sbc) role(r, peer string) {
	s.t.Helper()
	text := `{"time":"2026-01-01T00:00:00Z","conditions":[],"role":"` + r + `","term":2,"pair":{"quiesced":false,"peer":{"role":"` + peer + `","quiesced":"no","paths":[]}}}`
	if out, err := s.exec("sh", "-c", "mkdir -p /run/osbc-ha && echo '"+text+"' > /run/osbc-ha/status.json"); err != nil {
		s.t.Fatalf("%v\n%s", err, out)
	}
}

// ended says whether the node sent the BYEs of the cap itself.
func (s *sbc) endedAtTheCap() bool { return strings.Contains(s.kamcmd("htable.dump", "capm"), "name:") }

// On a pair the node that has the addresses sends the BYEs, also when it took the call over and the other one is there as the standby; the standby sends none. The record says why.
func TestTheNodeThatHasTheCallEndsItAtTheCap(t *testing.T) {
	for _, taken := range []bool{false, true} {
		t.Run(map[bool]string{false: "not taken over", true: "taken over"}[taken], func(t *testing.T) {
			a, b := movedPairWith(t, func(*config.Config, string) {}, shortCap)
			active, standby := a, b
			if taken {
				active, standby = b, a
			}
			active.role("active", "standby")
			standby.role("standby", "active")
			result := a.probeAsync("moved-regular-sbc")
			a.waitFor("established", 20*time.Second)
			heldBy(t, b)
			a.moveCallsTo(active)
			if got := result(); got != "trunk=BYE caller=BYE" {
				t.Errorf("the ends of the call: %s", got)
			}
			if !active.endedAtTheCap() || standby.endedAtTheCap() {
				t.Errorf("the BYEs were sent by the active node: %v, by the standby: %v", active.endedAtTheCap(), standby.endedAtTheCap())
			}
			if r := active.oneRecord(10 * time.Second); r.EndCause != cdr.CauseMaxDuration {
				t.Errorf("the record says %s", r.EndCause)
			}
			if n := len(standby.records()); n != 0 {
				t.Errorf("the standby wrote %d records", n)
			}
			wait(t, 15*time.Second, "nothing is held", func() bool { return a.callSlots() == 0 && b.callSlots() == 0 })
		})
	}
}

// The limit passes while no node is active: the node that was the standby has the call, does nothing, and ends it as soon as it is the active one.
func TestACallWhoseLimitPassedBeforeTheTakeoverEndsAfterIt(t *testing.T) {
	a, b := movedPairWith(t, func(*config.Config, string) {}, func(id int, f Files) {
		shortCap(id, f)
		f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], "up=>size=14;autoexpire=7;", "up=>size=14;autoexpire=18;", 1) // the first node is lost before
	})
	a.role("active", "standby")
	b.role("standby", "active")
	result := a.probeAsyncFor(2*time.Minute, "moved-regular-sbc")
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	a.killKamailio()
	wait(t, 40*time.Second, "the call is at its limit on the standby", func() bool { return strings.Contains(b.kamcmd("htable.dump", "capq"), "name:") })
	time.Sleep(3 * time.Second)
	if n := len(b.dialogStates()); n != 1 || b.endedAtTheCap() || len(b.records()) != 0 {
		t.Fatalf("the standby acted: %d calls, %d records", n, len(b.records()))
	}
	b.role("active", "unknown")
	a.moveCallsTo(b)
	if got := result(); got != "trunk=BYE caller=BYE" {
		t.Errorf("the ends of the call: %s", got)
	}
	if r := b.oneRecord(10 * time.Second); r.EndCause != cdr.CauseMaxDuration {
		t.Errorf("the record says %s", r.EndCause)
	}
}

// An emergency call on a pair: the active node lets go of it at the limit and the standby does nothing of its own. One record, and the active node has it.
func TestTheActiveNodeAloneLetsGoOfAnEmergencyCallAtTheCap(t *testing.T) {
	a, b := movedPairWith(t, func(*config.Config, string) {}, shortCap)
	a.role("active", "standby")
	b.role("standby", "active")
	result := a.probeAsync("moved-sbc")
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	a.moveCallsTo(a)
	if got := result(); got != "trunk=none caller=none" {
		t.Errorf("the ends of the call: %s", got)
	}
	if r := a.oneRecord(10 * time.Second); r.EndCause != cdr.CauseMaxDuration || !r.Emergency {
		t.Errorf("the record: %+v", r)
	}
	if n := len(b.records()); n != 0 {
		t.Errorf("the standby wrote %d records", n)
	}
	wait(t, 10*time.Second, "nothing is held", func() bool { return len(a.dialogStates()) == 0 && len(b.dialogStates()) == 0 })
}

// An emergency call is dropped at the cap and its ends are told nothing: what is to happen there is not decided (docs/EMERGENCY.md). This says what does.
func TestAnEmergencyCallAtTheCapIsDroppedWithoutABYE(t *testing.T) {
	s := startSBCConfig(t, nil, func(f Files) { shortCap(1, f) })
	result := s.probeAsync("moved-sbc")
	s.waitFor("established", 20*time.Second)
	s.moveCallsTo(s)
	if got := result(); got != "trunk=none caller=none" {
		t.Errorf("the ends of the call: %s", got)
	}
	if s.callSlots() != 0 || s.probe("ng-count") != "calls=0" {
		t.Error("the call is still held")
	}
}

// A partner of a release that does not send what is known of a call: a call that needs none of it goes on, as it did.
func TestACallFromAnOlderPartnerGoesOnAsBefore(t *testing.T) {
	a, b := movedPairWith(t, func(*config.Config, string) {}, func(id int, f Files) {
		if id == 1 {
			f["kamailio.cfg"] = regexp.MustCompile(`("up=>size=14;autoexpire=\d+;)dmqreplicate=1;`).ReplaceAllString(f["kamailio.cfg"], "$1")
		}
	})
	takenOver(t, a, b, "moved-caller", "OK")
}

// A call to 911 that finds its trunk full on the node that took the calls over ends the newest regular call, with the reason.
func TestAnEmergencyCallMakesRoomAfterATakeover(t *testing.T) {
	a, b := movedPairWith(t, func(c *config.Config, _ string) { preemptConfig(c) }, nil)
	result := a.probeAsync("moved-preempt")
	a.waitFor("established", 20*time.Second)
	wait(t, 15*time.Second, "the node holds the calls", func() bool { return len(b.dialogStates()) == 3 })
	a.killKamailio()
	a.moveCallsTo(b)
	if got := result(); !strings.HasPrefix(got, "byes=1 trunk=true,") || !strings.Contains(got, "caller=true,") || !strings.HasSuffix(got, "emergency=true") || strings.Count(got, "preemption") != 2 {
		t.Errorf("%s", got)
	}
}
