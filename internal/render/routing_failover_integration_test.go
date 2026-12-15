// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Calls of the caller for 1555... and 911 try the trunks "one", "two" and "three" in turn (test/siprobe/routelist.go).
func destinationList(change ...func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		for i, name := range []string{"one", "two", "three"} {
			c.Trunks = append(c.Trunks, config.Trunk{Name: name, Host: c.Listen.Address, Port: 5091 + i, Transport: "udp"})
		}
		c.Routing = []config.RoutingRule{
			{Name: "us", Prefix: "1555", To: []string{"one", "two", "three"}},
			{Name: "sos", Prefix: "911", To: []string{"one", "two"}},
		}
		for _, ch := range change {
			ch(c)
		}
	}
}

// trunkNamed is the trunk of that name.
func trunkNamed(c *config.Config, name string) *config.Trunk {
	for i := range c.Trunks {
		if c.Trunks[i].Name == name {
			return &c.Trunks[i]
		}
	}
	panic("no trunk " + name)
}

func TestACallMovesAlongTheDestinationsOfItsRule(t *testing.T) {
	const whole = " status=200 anchored=true ack=true bye=true"
	s := startSBCConfig(t, destinationList(), nil)
	for answers, want := range map[string]string{
		"ok,ok,ok":       "seen=one ruri=sip:15551234567@IP:5091" + whole,
		"503,ok,ok":      "seen=one,two ruri=sip:15551234567@IP:5092" + whole,
		"408,ok,ok":      "seen=one,two ruri=sip:15551234567@IP:5092" + whole,
		"silent,ok,ok":   "seen=one,two ruri=sip:15551234567@IP:5092" + whole,
		"503,silent,ok":  "seen=one,two,three ruri=sip:15551234567@IP:5093" + whole,
		"486,ok,ok":      "seen=one final=486",
		"404,ok,ok":      "seen=one final=404",
		"ring503,ok,ok":  "seen=one final=500",
		"503,503,503":    "seen=one,two,three final=500",
		"503,486,ok":     "seen=one,two final=486",
		"silent,503,503": "seen=one,two,three final=500",
	} {
		t.Run(answers, func(t *testing.T) {
			sbc := *s
			sbc.t = t
			if got := sbc.probe("list:" + answers); got != strings.ReplaceAll(want, "IP", s.ip) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// The rule's own list of replies is what moves its calls; no answer always does.
func TestFailoverOnNamesTheRepliesThatMoveACall(t *testing.T) {
	only404 := destinationList(func(c *config.Config) { c.Routing[0].FailoverOn = []int{404} })
	for answers, want := range map[string]string{
		"404,486,ok": "seen=one,two final=486",
		"503,ok,ok":  "seen=one final=500",
	} {
		if got := startSBCConfig(t, only404, nil).probe("list:" + answers); got != want {
			t.Errorf("%s: got %q, want %q", answers, got, want)
		}
	}
}

// The count of calls moves with the call, and the counters say what happened.
func TestAMovedCallIsCountedWhereItWent(t *testing.T) {
	s := startSBCConfig(t, destinationList(func(c *config.Config) {
		trunkNamed(c, "one").MaxCalls, trunkNamed(c, "two").MaxCalls = 1, 1
	}), nil)
	if got := s.probe("list:503,ok,ok"); !strings.HasPrefix(got, "seen=one,two ") {
		t.Fatalf("%q", got)
	}
	if n := s.stat("route_failover"); n != 1 {
		t.Errorf("route_failover = %d, want 1", n)
	}
	time.Sleep(time.Second)
	if a, b := s.profileSize("cap_1"), s.profileSize("cap_2"); a != 0 || b != 0 {
		t.Errorf("calls left held: %d and %d", a, b)
	}
}

func TestACancelStopsTheList(t *testing.T) {
	if got := startSBCConfig(t, destinationList(), nil).probe("list-cancel"); got != "cancelAtTwo=true final=487 more=false" {
		t.Errorf("%q", got)
	}
}

func TestAFullDestinationIsPassedOver(t *testing.T) {
	s := startSBCConfig(t, destinationList(func(c *config.Config) { trunkNamed(c, "one").MaxCalls = 1 }), nil)
	if got := s.probe("list-full"); got != "a=one b=two endA=true endB=true" {
		t.Errorf("%q", got)
	}
	if n := s.stat("route_skipped"); n != 1 {
		t.Errorf("route_skipped = %d, want 1", n)
	}
	if n := s.stat("cac_refused"); n != 0 {
		t.Errorf("a call that went on was counted as refused (%d)", n)
	}
}

func preemptingOne(c *config.Config) {
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	one := trunkNamed(c, "one")
	one.MaxCalls, one.Preemption = 1, true
}

// An emergency call at a full destination ends a regular call there if there is one, and else goes on.
func TestAnEmergencyCallAtAFullDestinationEndsACallOrGoesOn(t *testing.T) {
	for standing, want := range map[string]string{
		"regular":   "a=one b=one ended=true answered=true",
		"emergency": "a=one b=two ended=false answered=true",
	} {
		if got := startSBCConfig(t, destinationList(preemptingOne), nil).probe("list-sos:" + standing); got != want {
			t.Errorf("%s: got %q, want %q", standing, got, want)
		}
	}
}

// The look at the registry before the call is accepted is not exact: when the gate finds nobody to end after all, the call goes on from there.
func TestTheGateMovesAnEmergencyCallThatFindsNobodyToEnd(t *testing.T) {
	s := startSBCConfig(t, destinationList(preemptingOne), func(f Files) {
		weakenRoutes(t, f, "if (isflagset(3) && $var(pvany) == 1) {", "if (isflagset(3)) {")
	})
	if got := s.probe("list-sos:emergency"); got != "a=one b=two ended=false answered=true" {
		t.Errorf("got %q", got)
	}
	if n := s.stat("route_failover"); n != 1 {
		t.Errorf("route_failover = %d, want 1", n)
	}
}

// Mutation: without the move in the failure route, a destination that answers 503 ends the call.
func TestTheListProbeSeesAMissingMove(t *testing.T) {
	s := startSBCConfig(t, destinationList(), func(f Files) {
		const from = "\t\troute(ROUTE_MOVE);\n"
		if !strings.Contains(f["kamailio.cfg"], from) {
			t.Fatalf("%q not found; update this test", from)
		}
		f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], from, "\t\t$var(ovok) = 0;\n", 1)
	})
	if got := s.probe("list:503,ok,ok"); got != "seen=one final=500" {
		t.Errorf("probe failed to detect the missing move: %q", got)
	}
}

// A destination that is full is passed over after a reply too, and the call that goes on is not counted as refused.
func TestAFullDestinationIsPassedOverAfterAReply(t *testing.T) {
	s := startSBCConfig(t, destinationList(func(c *config.Config) {
		trunkNamed(c, "two").MaxCalls = 1
		c.Routing = append(c.Routing, config.RoutingRule{Name: "held", Prefix: "1444", To: []string{"two"}})
	}), nil)
	got := s.probe("list-held:503,ok,ok")
	if want := "held=two ended=true seen=one,three "; !strings.HasPrefix(got, want) || !strings.Contains(got, "status=200") {
		t.Errorf("got %q", got)
	}
	for name, want := range map[string]int{"route_skipped": 1, "cac_refused": 0, "route_failover": 1} {
		if n := s.stat(name); n != want {
			t.Errorf("%s = %d, want %d", name, n, want)
		}
	}
}

// A destination whose name does not resolve cannot be sent to: the call goes on to the one after it.
func TestADestinationThatCannotBeSentToIsPassedOverAfterAReply(t *testing.T) {
	s := startSBCConfig(t, destinationList(func(c *config.Config) { trunkNamed(c, "two").Host = "nowhere.invalid" }), nil)
	if got := s.probe("list:503,ok,ok"); !strings.HasPrefix(got, "seen=one,three ") || !strings.Contains(got, "status=200") {
		t.Errorf("got %q", got)
	}
}

// A first destination whose name does not resolve cannot be sent to at all: the call goes on to the one after it, and the caller is not told 500.
func TestAFirstDestinationThatCannotBeSentToIsPassedOver(t *testing.T) {
	s := startSBCConfig(t, destinationList(func(c *config.Config) { trunkNamed(c, "one").Host = "nowhere.invalid" }), nil)
	waitForNameDown(t, s)
	if got := s.probe("list:ok,ok,ok"); !strings.HasPrefix(got, "seen=two ") || !strings.Contains(got, "status=200") {
		t.Errorf("got %q", got)
	}
	if n := s.stat("route_skipped"); n != 1 {
		t.Errorf("route_skipped = %d, want 1", n)
	}
}

// When no destination of the list resolves, each but the last is passed over and the last is tried as before (tm answers the caller): an emergency call is
// never refused on a lookup that failed.
func TestAListWhoseDestinationsCannotAllBeSentToEndsWithTheLastOne(t *testing.T) {
	s := startSBCConfig(t, destinationList(func(c *config.Config) {
		for _, n := range []string{"one", "two", "three"} {
			trunkNamed(c, n).Host = "nowhere.invalid"
		}
	}), nil)
	waitForNameDown(t, s)
	if got := s.probe("list:ok,ok,ok"); strings.Contains(got, "status=200") || !strings.Contains(got, "final=") {
		t.Errorf("got %q", got)
	}
	if n := s.stat("route_skipped"); n != 2 {
		t.Errorf("route_skipped = %d, want 2", n)
	}
	// the call slot is free again: the next call is not taken for a retransmission
	if got := s.probe("list:ok,ok,ok"); !strings.Contains(got, "final=") {
		t.Errorf("second call: %q", got)
	}
}

// waitForNameDown waits until the resolver has found that a destination's name does not resolve (it runs a few seconds after the start).
func waitForNameDown(t *testing.T, s *sbc) {
	t.Helper()
	for i := 0; i < 60; i++ {
		if strings.Contains(s.kamcmd("htable.dump", "dnsdest"), "down") {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("the resolver never marked the name down:\n%s", s.kamcmd("htable.dump", "dnsdest"))
}

// A move from the failure route passes over a name that did not resolve too, without a send that tm would answer with 478.
func TestAMoveFromTheFailureRoutePassesOverANameThatDoesNotResolve(t *testing.T) {
	s := startSBCConfig(t, destinationList(func(c *config.Config) { trunkNamed(c, "two").Host = "nowhere.invalid" }), nil)
	waitForNameDown(t, s)
	if got := s.probe("list:503,ok,ok"); !strings.HasPrefix(got, "seen=one,three ") || !strings.Contains(got, "status=200") {
		t.Errorf("got %q", got)
	}
	if n := s.stat("route_skipped"); n != 1 {
		t.Errorf("route_skipped = %d, want 1", n)
	}
}
