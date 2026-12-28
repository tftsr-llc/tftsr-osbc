// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// The owner's rule: a call ends only when a person ends it or a BYE arrives. Neither the signalling service nor the media relay has a timer that ends an answered call.

func TestNoTimerOfTheSignallingServiceEndsAnAnsweredCall(t *testing.T) {
	c := base()
	c.Timers.MaxCallSeconds = 7200
	cfg := mustRender(t, c)["kamailio.cfg"]
	for _, want := range []string{
		`modparam("dialog", "default_timeout", 315360000)`,
		`modparam("dialog", "noack_timeout", 315360000)`,
		`"age=>size=14;autoexpire=7200;`, // the age at which a call is reported as long
		"event_route[htable:expired:age]",
		"$shtex(calls=>$dlg_var(ckey)) = 315360000;",
		`"calls=>size=14;autoexpire=315360000;`,
		`"up=>size=14;`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("want %q", want)
		}
	}
	for _, gone := range []string{"CAP_CALL", "CAP_TIMER", "htable:expired:up", "dlg_set_timeout", `"up=>size=14;autoexpire=`, "PREEMPT"} {
		if strings.Contains(cfg, gone) {
			t.Errorf("%q is still there", gone)
		}
	}
}

func TestTheRelayEndsNoSessionByTime(t *testing.T) {
	c := base()
	c.Timers.MaxCallSeconds = 7200
	alone := mustRender(t, c)["rtpengine.conf"]
	for _, want := range []string{"\ntimeout = 315360000\n", "\nsilent-timeout = 315360000\n"} {
		if !strings.Contains(alone, want) {
			t.Errorf("want %q in\n%s", want, alone)
		}
	}
	if strings.Contains(alone, "\nfinal-timeout") {
		t.Errorf("a hard limit on the life of a session:\n%s", alone)
	}
	pair, e := haPairConfig()
	f, err := KamailioWith(pair, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f["rtpengine.conf"], "\nredis-expires = 315360000\n") {
		t.Errorf("the session database forgets a call after a day:\n%s", f["rtpengine.conf"])
	}
}

// Preemption is gone: a trunk that asks for it renders as one that does not, and a strongly marked emergency call goes over a full trunk.
func TestAnEmergencyCallGoesOverAFullTrunk(t *testing.T) {
	c := base()
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.Trunks[0].MaxCalls = 3
	render := func() string {
		f, err := KamailioFor(c, nenaLicense())
		if err != nil {
			t.Fatal(err)
		}
		return f["kamailio.cfg"] + f["routes.cfg"]
	}
	plain := render()
	c.Trunks[0].Preemption = true
	if got := render(); got != plain {
		t.Error("preemption still changes the script")
	}
	if !strings.Contains(plain, "(isflagset(7) || isflagset(5))") || !strings.Contains(plain, "cac_exceeded_emergency") {
		t.Error("a strongly marked emergency call is not let in over the cap")
	}
}

// Under a paid license a 911 call is never refused because of the licensed number of calls (owner decision, 2026-12-24): it goes over and is counted. The free
// tier and a trial stay at their hard number, 911 included. What the publisher pushes (lic=>over) takes over from the configuration's.
func TestOnlyAPaidLicenseLetsAnEmergencyCallOverItsNumberOfCalls(t *testing.T) {
	paid, trial := nenaLicense(), nenaLicense()
	paid.Edition, trial.Edition = license.EditionBusiness, license.EditionEvaluation // nenaLicense names the free edition
	for name, tc := range map[string]struct {
		ent  license.Entitlements
		over string
	}{"the free tier": {license.Free(), "0"}, "a trial": {trial, "0"}, "a paid license": {paid, "1"}} {
		c := base()
		if tc.ent.Has(license.FeatureNENA) {
			c.Emergency = &config.Emergency{Numbers: []string{"911"}}
		}
		f, err := KamailioFor(c, tc.ent)
		if err != nil {
			t.Fatal(err)
		}
		k := f["kamailio.cfg"]
		for _, want := range []string{"$var(licover) = " + tc.over + ";", "$var(licover) = $sht(lic=>over);",
			"if ($var(licover) == 1 && (isflagset(7) || isflagset(5))) {", "license_exceeded_emergency",
			// the count and the admission under a small number are one step, so that calls that arrive together cannot pass it
			`modparam("htable", "htable", "admit=>size=1;")`, "if ($var(licap) > 0 && $var(licap) <= 5) {", `sht_lock("admit=>calls");`} {
			if !strings.Contains(k, want) {
				t.Errorf("%s: lacks %q", name, want)
			}
		}
		// the refusal is the one there was: a marked emergency call has its own counter
		if got := strings.Contains(k, "license_refused_emergency"); got != (c.Emergency != nil) {
			t.Errorf("%s: license_refused_emergency %v", name, got)
		}
	}
}

// The calls that are up are listed for a person to end a dead one: the table live holds, for as long as a call, when it was answered and its trunk.
func TestWhatIsKnownOfAnAnsweredCallIsKeptForTheListOfCalls(t *testing.T) {
	f, err := Kamailio(base())
	if err != nil {
		t.Fatal(err)
	}
	k := f["kamailio.cfg"]
	for _, want := range []string{`modparam("htable", "htable", "live=>size=12;dbmode=0;dbtable=../../../run/osbc-calls/live;")`, `$sht(live=>$dlg_var(ckey)) = "" + $TS + "|" + $dlg_var(trunk_id) + "|" + $dlg(callid);`,
		"$sht(live=>$var(ckey)) = $null;", "$sht(live=>$dlg_var(ckey)) = $null;"} {
		if !strings.Contains(k, want) {
			t.Errorf("lacks %q", want)
		}
	}
}

// An unanswered 911 call is not ended by a timer (owner decision, 2026-12-24): its transaction is given the longest times there are, after every relay.
func TestAnUnanswered911CallHasNoRingLimit(t *testing.T) {
	f, err := Kamailio(withNoProgress(failingOver(), 8))
	if err != nil {
		t.Fatal(err)
	}
	k := f["kamailio.cfg"]
	wait := block(t, k, "route[NINE_WAIT] {")
	inOrder(t, wait, "if (!(isflagset(3) || isflagset(5))) {", "t_set_max_lifetime(268000000, 0);", "t_set_fr(268000000, 32000);")
	if n := strings.Count(k, "route(NINE_WAIT);"); n < 3 {
		t.Errorf("set after %d relays", n)
	}
	for _, want := range []string{`modparam("dialog", "early_timeout", 315360000)`, "# an unanswered 911 call may ring as long as any call lasts"} {
		if !strings.Contains(k, want) {
			t.Errorf("lacks %q", want)
		}
	}
}

// Going over a limit needs both an emergency marker and an emergency destination (owner decision, 2026-12-25): a header alone, on a call to any number,
// passes no limit.
func TestAMarkerAloneDoesNotPassALimit(t *testing.T) {
	c := base()
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	k := mustRender(t, c)["kamailio.cfg"]
	em := block(t, k, "route[EMERGENCY] {")
	if n := strings.Count(em, "$var(edest) = 1;"); n != 2 {
		t.Errorf("an emergency destination is the service URN or a configured number: set in %d places", n)
	}
	if !strings.Contains(k, "if ($var(strong) == 1 && $var(edest) == 1) {\n\t\t\tsetflag(7);") {
		t.Error("the flag of the waiver needs the marker and the destination")
	}
}

// Kamailio turns milliseconds into ticks of 1/16 s in 32 bits (MS_TO_TICKS): a longer time wraps round, and 2,000,000,000 ms was 33 hours.
func TestTheLongestRingTimeDoesNotWrapInTicks(t *testing.T) {
	if ticks := uint64(neverRingMS)*16 + 999; ticks >= 1<<32 {
		t.Errorf("%d ms wraps", neverRingMS)
	}
	if neverRingMS < 74*3600*1000 {
		t.Errorf("%d ms is under 74 hours", neverRingMS)
	}
}

// The topology entry of the first early To-tag of an unanswered 911 call lasts as long as it rings; those of further tags, which the far side chooses, do not.
func TestExtraEarlyToTagsAreNotKeptForLong(t *testing.T) {
	c := base()
	c.TopologyHiding = &config.TopologyHiding{}
	k := mustRender(t, c)["kamailio.cfg"]
	if !strings.Contains(k, "if ((isflagset(3) || isflagset(5)) && $(dlg_var(t_early){s.int}) == 1) {") {
		t.Error("every early To-tag is kept as long as a call")
	}
}

// The removal of an orphan changes this node's tables only: a delete or a new expiry in a shared table would also take the other node's live entry after the
// role is switched back. The node sends itself the table module's messages, which are applied and not passed on.
func TestTheRemovalOfAnOrphanIsLocal(t *testing.T) {
	c, e := haPairConfig()
	c.TopologyHiding = &config.TopologyHiding{}
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	route := block(t, f["kamailio.cfg"], "event_route[htable:expired:orph] {")
	if strings.Contains(route, "$sht(") && strings.Contains(route, "= $null") {
		t.Error("a shared table is deleted from directly")
	}
	if strings.Contains(route, "$shtex(") {
		t.Error("a shared table's expiry is set directly")
	}
	for _, table := range []string{"calls", "src", "cdrl", "topo"} {
		if !strings.Contains(route, `$var(orn) = "`+table+`";`) {
			t.Errorf("%s is not removed", table)
		}
	}
}
