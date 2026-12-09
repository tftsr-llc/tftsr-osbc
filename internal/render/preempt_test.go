// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func withPreemption() config.Config {
	c := withCap()
	c.Trunks[0].Preemption = true
	return c
}

func TestAnEmergencyCallAtTheCapPreemptsOrIsToldItFailed(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	block := between(f["routes.cfg"], `$var(trunkid) = "carrier-a"`, "return;")
	for _, want := range []string{
		"route(PREEMPT_1);",
		`$var(sk) = "preempt_failed";`,
		`sl_send_reply("503", "Emergency Call Failed");`,
		`append_to_reply("Retry-After: 1\r\n");`,
		"$var(capn) >= 7", // a regular call is still refused at the cap less the reserve, with the plain 503
		`sl_send_reply("503", "Service Unavailable");`,
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the route to carrier-a lacks %q:\n%s", want, block)
		}
	}
	// the preemption is tried only for an emergency call at the whole cap, and the failure 503 follows only when nothing was preempted
	if i, j := strings.Index(block, "route(PREEMPT_1);"), strings.Index(block, "Emergency Call Failed"); i < 0 || j < i || !strings.Contains(block, "$var(pvdone) == 0") {
		t.Errorf("the refusal must follow the failed preemption:\n%s", block)
	}
}

func TestWithoutPreemptionTheCapIsAsItWas(t *testing.T) {
	f := renderEmergency(t, withCap())
	all := f["kamailio.cfg"] + f["routes.cfg"]
	for _, s := range []string{"PREEMPT", "Emergency Call Failed", "preempt_", "pv_1", "pvd", "preemption"} {
		if strings.Contains(all, s) {
			t.Errorf("%q appears without preemption", s)
		}
	}
}

func TestOnlyRegularCallsAreRegisteredAsVictims(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	k := f["kamailio.cfg"] + f["routes.cfg"]
	set := between(f["routes.cfg"], `$var(trunkid) == "carrier-a"`, "}\n")
	_ = set
	i := strings.Index(k, "route(PV_ADD_1);")
	if i < 0 {
		t.Fatalf("no registration:\n%s", k)
	}
	if guard := k[max(0, i-80):i]; !strings.Contains(guard, "!isflagset(2)") {
		t.Errorf("an emergency call may be registered as a victim:\n%s", guard)
	}
	// defence in depth: the kill itself refuses a dialog flagged as an emergency call
	kill := between(k, "route[PV_KILL] {", "\n}\n")
	if !strings.Contains(kill, `$dlg_var(emergency) == "1"`) || !strings.Contains(kill, "dlg_bye(\"all\")") {
		t.Errorf("the kill does not check the emergency flag:\n%s", kill)
	}
}

func TestNewestFirstAndEarlyBeforeEstablished(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	all := f["routes.cfg"] + f["kamailio.cfg"]
	sel := between(all, "route[PREEMPT_1] {", "\n}\n") + between(all, "route[PV_CLAIM_1] {", "\n}\n")
	for _, want := range []string{"sht_iterator_start", "$var(be)", "$var(bx)", "t_cancel_callid(", "preempt_early", "$sht(pvq=>"} {
		if !strings.Contains(sel, want) {
			t.Errorf("the selection lacks %q:\n%s", want, sel)
		}
	}
	if !strings.Contains(sel, "$var(be) > 0") || strings.Index(sel, "$var(be) > 0") > strings.Index(sel, "$var(bx) > 0") {
		t.Errorf("an early call must be tried before an established one:\n%s", sel)
	}
}

func TestThePreemptedByeCarriesTheReasonOfRFC4411AndNothingInternal(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	k := f["kamailio.cfg"] + f["routes.cfg"]
	lr := between(k, "event_route[tm:local-request] {", "\n}\n")
	if !strings.Contains(lr, `Reason: preemption ;cause=3 ;text=\"Generic Preemption\"`) {
		t.Errorf("the BYE does not carry the Reason:\n%s", lr)
	}
	// the text names nothing of the SBC: no address or trunk name goes in it
	for _, s := range []string{"$si", "$Ri", "trunk_id", "$du"} {
		if i := strings.Index(lr, "Reason:"); i >= 0 && strings.Contains(lr[i:min(len(lr), i+120)], s) {
			t.Errorf("the Reason names %s", s)
		}
	}
	if !strings.Contains(k, `modparam("rtimer", "exec", "timer=preempt;route=PREEMPT_TIMER;")`) {
		t.Error("the timer that ends the established victims is missing")
	}
}

func TestTheVictimTablesAreBoundedAndExpire(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	k := f["kamailio.cfg"]
	for _, want := range []string{`"pv_1=>size=`, `autoexpire=`, `"pvd=>size=`, `"pvq=>size=`} {
		if !strings.Contains(k, want) {
			t.Errorf("lacks %q", want)
		}
	}
	if !strings.Contains(f["routes.cfg"]+k, "$(ci{s.len}) <= 255") {
		t.Error("a long Call-ID is not left out of the registry")
	}
}
