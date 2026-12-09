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

func TestTheCapCheckOnlyNotesThatAnEmergencyCallNeedsRoom(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	block := between(f["routes.cfg"], `$var(trunkid) = "carrier-a"`, "return;")
	if !strings.Contains(block, "$var(pvneed) = 1;") {
		t.Errorf("the cap check does not note the need:\n%s", block)
	}
	// nothing is ended or refused by preemption here: the call is not yet accepted
	for _, bad := range []string{"route(PREEMPT_1);", "Emergency Call Failed", "preempt_failed"} {
		if strings.Contains(block, bad) {
			t.Errorf("the cap check acts before the call is accepted: %q\n%s", bad, block)
		}
	}
	for _, want := range []string{"$var(capn) >= 7", `sl_send_reply("503", "Service Unavailable");`} {
		if !strings.Contains(block, want) {
			t.Errorf("lacks %q:\n%s", want, block)
		}
	}
}

// A call is ended only once nothing is left that could refuse the emergency INVITE but the relay itself: the gate is the last step before the Record-Route
// and the relay, for an initial INVITE; an emergency call that nothing can make room for frees its slot and its media session and is refused there.
func TestAVictimIsEndedOnlyWhenTheCallIsAboutToBeRelayed(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	k := f["kamailio.cfg"]
	if strings.Count(k, "route(PREEMPT_GATE);") != 1 {
		t.Fatalf("the gate is called %d times", strings.Count(k, "route(PREEMPT_GATE);"))
	}
	slot := strings.Index(k, "$sht(calls=>$var(ckey)) = $via0(branch);")
	gate := strings.Index(k, "route(PREEMPT_GATE);")
	rr := strings.Index(k[gate:], "record_route();")
	media := strings.Index(k, "t_on_reply(\"MEDIA_REPLY\");")
	if slot < 0 || gate < slot || rr < 0 || rr > 300 || gate < media {
		t.Fatalf("order wrong: slot %d media reply %d gate %d record_route %d after the gate", slot, media, gate, rr)
	}
	if guard := k[max(0, gate-120):gate]; !strings.Contains(guard, `is_method("INVITE") && !has_totag()`) {
		t.Errorf("the gate is not for an initial INVITE:\n%s", guard)
	}
	if !strings.Contains(k, "$var(pvneed) = 0;\n\troute(DISPATCH);") {
		t.Error("the need is not cleared before the dispatch")
	}
	g := between(k, "route[PREEMPT_GATE] {", "\n}\n")
	for _, want := range []string{"route(PREEMPT_1);", "$var(pvdone) == 0", "$sht(calls=>$var(ckey)) = $null;", "if (isflagset(1)) {\n\t\t\trtpengine_delete();", `$var(sk) = "preempt_failed";`, `$var(sk) = "cac_refused_emergency";`,
		`append_to_reply("Retry-After: 1\r\n");`, `sl_send_reply("503", "Emergency Call Failed");`} {
		if !strings.Contains(g, want) {
			t.Errorf("the gate lacks %q:\n%s", want, g)
		}
	}
}

// An answered victim's BYE must not trail the emergency INVITE by a second: the carrier may count the same channels.
func TestTheTimerRunsTenTimesASecond(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	if !strings.Contains(f["kamailio.cfg"], `"name=preempt;interval=100000u;mode=1;"`) {
		t.Error("the preemption timer is not 100 ms")
	}
}

// A counter that survived on a node that has been passive (a failback) is behind the copied registry: a number that is already in use is skipped.
func TestANumberInUseIsSkipped(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	add := between(f["kamailio.cfg"], "route[PV_ADD_1] {", "\n}\n")
	for _, want := range []string{"while ($var(pvt) < 64 &&", "$sht(pv_1=>$var(pvs)) != $null", "$var(pvs) = $shtinc(pvseq=>seq);"} {
		if !strings.Contains(add, want) {
			t.Errorf("lacks %q:\n%s", want, add)
		}
	}
	if strings.Index(add, "$var(pvt) < 64") > strings.Index(add, "$sht(pv_1=>$var(pvs)) = 1;") {
		t.Error("the number is chosen after it is written")
	}
	if !strings.Contains(add, "$var(pvok) == 0") {
		t.Errorf("a registration that found no free number is not left out:\n%s", add)
	}
}

// A call that bears a strong marker is never a victim, whatever its source: the marker is remembered (flag 4) before the source is judged, and the registration
// leaves such a call out.
func TestACallWithAStrongMarkerIsNeverRegistered(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	k := f["kamailio.cfg"]
	em := between(k, "route[EMERGENCY] {", "\n}\n")
	flag := strings.Index(em, "setflag(4);")
	src := strings.Index(em, "route(EMERG_SRC);")
	if flag < 0 || src < 0 || flag > src || !strings.Contains(em[:flag], "$var(strong) == 1") {
		t.Errorf("the strong marker is not kept before the source is judged:\n%s", em)
	}
	i := strings.Index(k, "route(PV_ADD_1);")
	if i < 0 || !strings.Contains(k[max(0, i-90):i], "!isflagset(2) && !isflagset(4)") {
		t.Errorf("the registration does not leave out a call with a strong marker:\n%s", k[max(0, i-120):i])
	}
}

func TestTheCounterOfAnAnsweredVictimCountsWhenItsByeIsSent(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	k := f["kamailio.cfg"]
	if strings.Contains(between(k, "route[PV_CLAIM_1] {", "\n}\n"), "preempt_established") {
		t.Error("an answered victim is counted before its dialog is found")
	}
	kill := between(k, "route[PV_KILL] {", "\n}\n")
	if !strings.Contains(kill, `if (dlg_bye("all")) {`) || strings.Index(kill, "preempt_established") < strings.Index(kill, "dlg_bye") {
		t.Errorf("the count is not after the BYE:\n%s", kill)
	}
	if !strings.Contains(kill, "could not be ended") {
		t.Errorf("a miss is not logged:\n%s", kill)
	}
}

// After a failover the node that takes over has the copied registry but no counter: it starts from the highest number in it, so a new call can
// neither overwrite a copied entry nor be taken for an older call.
func TestTheSequenceStartsFromTheHighestNumberOfTheRegistry(t *testing.T) {
	c := withPreemption()
	f := renderEmergency(t, c)
	k := f["kamailio.cfg"]
	add := between(k, "route[PV_ADD_1] {", "\n}\n")
	if !strings.Contains(add, "route(PV_SEQINIT);") || strings.Index(add, "route(PV_SEQINIT);") > strings.Index(add, "$shtinc(pvseq=>seq)") {
		t.Errorf("the counter is not started before it is used:\n%s", add)
	}
	init := between(k, "route[PV_SEQINIT] {", "\n}\n")
	for _, want := range []string{`sht_iterator_start("pvsi", "pv_1");`, "$var(sm)", "$sht(pvseq=>seq) = $var(sm);"} {
		if !strings.Contains(init, want) {
			t.Errorf("lacks %q:\n%s", want, init)
		}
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
	if guard := k[max(0, i-90):i]; !strings.Contains(guard, "!isflagset(2)") {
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

// Only strong markers (the service URN, Resource-Priority esnet.*, a dialled emergency number) make a call preempt: a call known as an emergency call only by
// a weak marker keeps its emergency routing and reserve, but at the cap it is refused as without preemption.
func TestOnlyAStrongMarkerPreempts(t *testing.T) {
	f := renderEmergency(t, withPreemption())
	k := f["kamailio.cfg"]
	em := between(k, "route[EMERGENCY] {", "\n}\n")
	// the three strong markers set the strong mark; the Priority header and the emergency namespace of Resource-Priority do not
	for _, want := range []string{
		"^urn:service:sos([.][a-z0-9_.-]+)?(;.*)?$\") {\n\t\t$var(mark) = 1;\n\t\t$var(strong) = 1;",
		"$var(ruri) =~ \"^sips?:911([;][^@]*)?@\" || $var(ruri) =~ \"^tel:911([;]|$)\")) {\n\t\t$var(mark) = 1;\n\t\t$var(strong) = 1;",
		"(^|,)[[:space:]]*esnet[.][0-9]\") {\n\t\t\t\t$var(strong) = 1;",
	} {
		if !strings.Contains(em, want) {
			t.Errorf("the marker code lacks %q:\n%s", want, em)
		}
	}
	prio := between(em, "$hdrc(Priority)", "if ($var(mark) == 0) {\n\t\treturn;")
	if strings.Contains(prio, "strong") {
		t.Errorf("Priority: emergency sets the strong mark:\n%s", prio)
	}
	// a weak mark must not stop the search for a strong one in the following Resource-Priority lines
	if !strings.Contains(em, "while ($var(strong) == 0 && $var(i) < 3 && $var(i) < $var(hc))") {
		t.Errorf("a weak Resource-Priority line ends the search:\n%s", em)
	}
	if !strings.Contains(k, "if ($var(strong) == 1) {\n\t\t\tsetflag(3);") {
		t.Errorf("the strong mark is not kept for the cap check")
	}
	block := between(f["routes.cfg"], `$var(trunkid) = "carrier-a"`, "return;")
	if !strings.Contains(block, "if (isflagset(3)) {\n\t\t\t\t\t\t$var(pvneed) = 1;") || !strings.Contains(block, "} else {") {
		t.Errorf("the cap check does not tell strong from weak:\n%s", block)
	}
	// the weak branch refuses as without preemption
	if i := strings.Index(block, "isflagset(3)"); i < 0 || !strings.Contains(block[i:], `$var(sk) = "cac_refused_emergency";`) {
		t.Errorf("a weak call is not refused as before:\n%s", block)
	}
}
