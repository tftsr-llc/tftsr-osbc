// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The 911 guarantee (docs/EMERGENCY.md) in the rendered script: a call to an emergency number from a trusted source is routed to every trunk whatever the
// rules say, and is refused by no limit. The live checks are the scenarios of that document.

// dispatchOf is route[DISPATCH] of the routes file.
func dispatchOf(t *testing.T, c config.Config) string {
	t.Helper()
	r := mustRender(t, c)["routes.cfg"]
	d := r[strings.Index(r, "route[DISPATCH] {"):]
	return d[:strings.Index(d, "\n}\n")]
}

func routeOf(script, name string) string {
	i := strings.Index(script, "route["+name+"] {")
	if i < 0 {
		return ""
	}
	r := script[i:]
	return r[:strings.Index(r, "\n}\n")]
}

func TestAnEmergencyNumberNoRuleOrRouteTakesGoesToEveryTrunk(t *testing.T) {
	d := dispatchOf(t, base()) // no route starts 911
	i := strings.Index(d, "# routing rule emergency-net-911\n")
	if i < 0 {
		t.Fatalf("no catch-all rule for 911:\n%s", d)
	}
	rule := d[i:]
	rule = rule[:strings.Index(rule, "\t}\n")]
	for _, want := range []string{`$var(found) == 0`, `$var(num) =~ "^911$"`, `$var(rt) = "carrier-a"`, `$var(rn1) = "pbx"`, `$var(rset) =`} {
		if !strings.Contains(rule, want) {
			t.Errorf("the catch-all lacks %q:\n%s", want, rule)
		}
	}
	if strings.Contains(rule, "grpt") || strings.Contains(rule, "grpr") {
		t.Errorf("the catch-all has no limit on where a call comes from:\n%s", rule)
	}
}

func TestTheCatchAllComesAfterEveryWrittenRule(t *testing.T) {
	c := base()
	c.Routing = []config.RoutingRule{{Name: "sos-pbx", FromTrunks: []string{"carrier-a"}, Prefix: "911", To: []string{"pbx"}}}
	d := dispatchOf(t, c)
	own, copyAt, net := strings.Index(d, "# routing rule sos-pbx"), strings.Index(d, "# routing rule emergency-net-sos-pbx-911"), strings.Index(d, "# routing rule emergency-net-911")
	if own < 0 || copyAt < 0 || net < 0 || copyAt >= own || own >= net {
		t.Fatalf("order: exact copy %d, rule %d, catch-all %d", copyAt, own, net)
	}
}

func TestACallThatMovesOnIsTriedOnTheOtherTrunksAtAnyServerFailure(t *testing.T) {
	f := mustRender(t, base())
	k := f["kamailio.cfg"]
	if !strings.Contains(k, `t_check_status("408|500|502|503|504")`) {
		t.Errorf("the replies that move an emergency call on are not in the failure route")
	}
	if !strings.Contains(k, "$dlg_var(rn4)") || !strings.Contains(k, "$dlg_var(rn7)") {
		t.Errorf("a call keeps up to seven destinations after the first")
	}
}

func TestTheGuaranteeNeedsNeitherTheEmergencySectionNorTheLicense(t *testing.T) {
	f, err := Kamailio(base()) // the free renderer
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f["routes.cfg"], "# routing rule emergency-net-911") {
		t.Error("the free tier has no 911 guarantee")
	}
	k := f["kamailio.cfg"]
	if !strings.Contains(k, "route(GUARANTEE);") || !strings.Contains(k, "setflag(5);") {
		t.Error("the free tier does not mark a call to 911")
	}
	if strings.Contains(k, "route[EMERGENCY] {") {
		t.Error("the paid class must not be in the free script")
	}
}

func TestTheGuaranteeReadsTheNumbersAsTheEmergencyClassDoes(t *testing.T) {
	c := base()
	c.Emergency = &config.Emergency{Numbers: []string{"112"}}
	c.Trunks[0].Sources = nil
	g := routeOf(mustRender(t, c)["kamailio.cfg"], "GUARANTEE")
	for _, want := range []string{"911", "112", `^sips?:`, `^tel:`} {
		if !strings.Contains(g, want) {
			t.Errorf("route[GUARANTEE] lacks %q:\n%s", want, g)
		}
	}
	for _, bad := range []string{"urn:service", "Resource-Priority", "Priority"} {
		if strings.Contains(g, bad) {
			t.Errorf("a marker is not a dialled number, route[GUARANTEE] reads %q", bad)
		}
	}
}

func TestACallToAnEmergencyNumberFromATrustedSourceIsExemptFromTheFloodLimits(t *testing.T) {
	for name, c := range map[string]config.Config{"free": base(), "emergency class": emergencyConfig()} {
		k := mustRender(t, c)["kamailio.cfg"]
		fl := routeOf(k, "FLOOD")
		g := strings.Index(fl, "route(GUARANTEE);")
		trusted := strings.Index(fl, `$var(k) = "t:" + $Ts;`)
		if g < 0 || trusted < 0 || g > trusted {
			t.Fatalf("%s: the guarantee must be read before the trusted source's counters (%d, %d):\n%s", name, g, trusted, fl)
		}
		if !regexp.MustCompile(`(?s)if \(\$var\(g911\) == 1\) \{.*?setflag\(5\);.*?return;`).MatchString(fl) {
			t.Errorf("%s: a guaranteed call must skip the per-source and global counters", name)
		}
		// but never without a bound of its own: a stolen address cannot flood the SBC with calls to 911
		if !strings.Contains(fl, "emergency_guarantee_refused") {
			t.Errorf("%s: the guarantee has a cap of its own", name)
		}
	}
}

func TestACallToAnEmergencyNumberFromAnUntrustedSourceStillGets403(t *testing.T) {
	fl := routeOf(mustRender(t, base())["kamailio.cfg"], "FLOOD")
	untrusted := strings.Index(fl, `sl_send_reply("403", "Forbidden")`)
	g := strings.Index(fl, "route(GUARANTEE);")
	if untrusted < 0 || g < untrusted {
		t.Errorf("route[GUARANTEE] must be after the refusal of a source that is not trusted (%d, %d)", g, untrusted)
	}
}

func TestTheCapOfATrunkDoesNotRefuseTheLastDestinationOfACallToAnEmergencyNumber(t *testing.T) {
	for name, c := range map[string]config.Config{"free": cappedBase(), "emergency class": cappedEmergency()} {
		r := mustRender(t, c)["routes.cfg"]
		i := strings.Index(r, "# trunk carrier-a")
		blk := r[i:]
		blk = blk[:strings.Index(blk, "\n\t}\n")]
		if !strings.Contains(blk, "isflagset(5)") {
			t.Errorf("%s: the cap check does not know a guaranteed call:\n%s", name, blk)
		}
		// moving on to the next destination comes first: the guaranteed call exceeds the cap only where nothing is left to try
		pass, next := strings.Index(blk, "isflagset(5)"), strings.Index(blk, "route(NEXT_TRUNK)")
		if next < 0 || next > pass {
			t.Errorf("%s: a trunk at its cap hands the call to the next destination before the cap is waived (%d, %d)", name, next, pass)
		}
		if !strings.Contains(blk, "cac_exceeded_emergency") {
			t.Errorf("%s: a call that exceeds the cap is counted", name)
		}
	}
}

func cappedBase() config.Config {
	c := base()
	c.Trunks[0].MaxCalls = 2
	return c
}

func cappedEmergency() config.Config {
	c := emergencyConfig()
	c.Trunks[0].MaxCalls = 2
	return c
}

func TestTheRateLimitOfATrunkDoesNotRefuseACallToAnEmergencyNumber(t *testing.T) {
	c := base()
	c.Trunks[0].MaxCPS = 1
	r := mustRender(t, c)["routes.cfg"]
	i := strings.Index(r, "# trunk carrier-a")
	blk := r[i:]
	blk = blk[:strings.Index(blk, "\n\t}\n")]
	if !strings.Contains(blk, "if (!isflagset(5)) {") {
		t.Errorf("a guaranteed call takes no token:\n%s", blk)
	}
}

func TestAGuaranteedCallIsNeverAVictimOfPreemption(t *testing.T) {
	c := cappedEmergency()
	c.Trunks[0].Preemption = true
	k := mustRender(t, c)["kamailio.cfg"]
	if !strings.Contains(k, "if (!isflagset(2) && !isflagset(5)) {") {
		t.Error("a call to an emergency number must not be registered as a call that may be ended")
	}
	if !regexp.MustCompile(`(?s)route\[PREEMPT_GATE\].*if \(isflagset\(5\)\) \{[^}]*return;`).MatchString(k) {
		t.Error("a guaranteed call that finds nothing to end goes on, over the cap, instead of being refused")
	}
}

func TestWithoutAnyTrunkNothingIsAddedAndTheScriptStillRenders(t *testing.T) {
	c := base()
	c.Trunks, c.Routes = nil, nil
	f, err := Kamailio(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f["routes.cfg"], "emergency-net") {
		t.Error("a net with no trunk")
	}
}

func TestEveryTrunkIsAFallbackWhereTheRestCanShareItsMedia(t *testing.T) {
	c := base()
	c.Trunks = append(c.Trunks, config.Trunk{Name: "narrow", Host: "203.0.113.9", Port: 5060, Transport: "udp", AllowedCodecs: []string{"PCMU"}})
	d := dispatchOf(t, c)
	if strings.Contains(d, `$var(rn2) = "narrow"`) {
		t.Errorf("a trunk with other media cannot take a call that moved:\n%s", d)
	}
}
