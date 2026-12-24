// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// overflowConfig is lostRenderConfig with a second LoST trunk, "far", that is not the default one, capped, with preemption.
func overflowConfig(c *config.Config) {
	c.Trunks = append(c.Trunks, config.Trunk{Name: "far", Host: "198.51.100.77", Port: 5060, Transport: "udp", LoSTURIs: []string{"sip:far@esrp.example.com"},
		MaxCalls: 4, EmergencyReserved: 1, Preemption: true})
}

func overflowFiles(t *testing.T, change ...func(*config.Config)) (cfg, routes string) {
	t.Helper()
	f := lostFiles(t, func(c *config.Config) {
		overflowConfig(c)
		for _, ch := range change {
			ch(c)
		}
	})
	return f["kamailio.cfg"], f["routes.cfg"]
}

// block is the part of a script from the line that starts it to the line "}" at the start of a line.
func block(t *testing.T, script, start string) string {
	t.Helper()
	i := strings.Index(script, start)
	if i < 0 {
		t.Fatalf("no %q", start)
	}
	rest := script[i:]
	j := strings.Index(rest, "\n}\n")
	if j < 0 {
		t.Fatalf("%q does not end", start)
	}
	return rest[:j]
}

// dispatchBlock is the setup of one trunk inside route[DISPATCH].
func dispatchBlock(t *testing.T, routes, name string) string {
	t.Helper()
	d := block(t, routes, "route[DISPATCH] {")
	i := strings.Index(d, "\t# trunk "+name+"\n")
	if i < 0 {
		t.Fatalf("no block of trunk %s", name)
	}
	rest := d[i+1:]
	if j := strings.Index(rest, "\t# trunk "); j >= 0 {
		return rest[:j]
	}
	return rest
}

// A trunk that a LoST call can take, other than the default one, hands the call to the default trunk wherever it would refuse it before sending it
// anywhere: over its call limit, over its rate, no verified certificate, no address that is up. Once only, and the default trunk never does.
func TestAChosenTrunksRefusalsOverflowToTheDefaultTrunk(t *testing.T) {
	_, routes := overflowFiles(t, func(c *config.Config) { c.Trunks[2].MaxCPS = 5 })
	far := dispatchBlock(t, routes, "far")
	snippet := "$var(ovf) = 1;"
	if strings.Count(far, snippet) < 3 { // the call limit (the regular call and the emergency call at the whole cap), the rate
		t.Errorf("the refusals of far do not overflow:\n%s", far)
	}
	for _, p := range []string{
		"if ($var(lostcall) == 1 && $var(ovf) == 0) {",
		`$var(sk) = "lost_overflow_cac";`,
		"$var(lost) = \"\";",
		"$ru = $var(oru);",
		"route(DISPATCH);",
	} {
		wantIn(t, "far", far, p)
	}
	// the overflow comes before the refusal's own counters (a call that overflowed was not refused)
	if i, j := strings.Index(far, snippet), strings.Index(far, `$var(sk) = "cac_refused`); i < 0 || j < 0 || i > j {
		t.Errorf("the overflow is not before the refusal's counter (%d, %d)", i, j)
	}
	// the default trunk and the trunks no LoST call can take refuse as before
	if d := dispatchBlock(t, routes, "psap"); strings.Contains(d, "lost_overflow") || strings.Contains(d, "$var(ovf)") {
		t.Errorf("the default trunk overflows:\n%s", d)
	}
	if strings.Contains(routes, "$var(ovf) = 1;") != true {
		t.Error("no overflow at all")
	}
}

// The overflow marks itself before it asks again, so the second pass cannot start a third; the mark is reset for every request.
func TestTheOverflowCannotLoop(t *testing.T) {
	cfg, routes := overflowFiles(t)
	for _, call := range regexp.MustCompile(`(?s)\$var\(ovf\) = 1;.*?route\(DISPATCH\);`).FindAllString(routes, -1) {
		if strings.Count(call, "route(DISPATCH)") != 1 || strings.Contains(call, "$var(ovf) == 0") {
			t.Errorf("not one asking after the mark:\n%s", call)
		}
	}
	wantIn(t, "kamailio.cfg", cfg, "$var(ovf) = 0;")
	init := block(t, cfg, "request_route {")
	if strings.Index(init, "$var(ovf) = 0;") > strings.Index(init, "route(LOST_QUERY);") {
		t.Error("the mark is not reset before the query")
	}
}

// The Request-URI the caller sent is kept, so that the default trunk gets what it would have got if it had been chosen at once (the chosen trunk may have rewritten it).
func TestTheOverflowRestoresTheCallersRequestURI(t *testing.T) {
	cfg, routes := overflowFiles(t)
	wantIn(t, "routes.cfg", routes, "$var(oru) = $ru;")
	i := strings.Index(routes, "$var(oru) = $ru;")
	j := strings.Index(routes, "$ru = $var(oru);")
	k := strings.Index(routes, "# trunk ")
	if i < 0 || j < 0 || i >= k {
		t.Error("the Request-URI is not kept before any trunk rewrites it")
	}
	wantIn(t, "kamailio.cfg", cfg, "$dlg_var(oru) = $var(oru);", `$ru = $dlg_var(oru);`)
}

// A call that was sent to a trunk that then answers 408 or 503, or not at all, and has not rung, goes to the default trunk, once, with its slot,
// its call count and its media kept. A call that was cancelled, that rang, or whose default trunk is the one that failed, is not sent anywhere.
func TestAChosenTrunkThatFailsHandsTheCallOnToTheDefaultTrunk(t *testing.T) {
	cfg, routes := overflowFiles(t)
	fail := block(t, cfg, "failure_route[MEDIA_FAIL] {")
	for _, p := range []string{
		`$dlg_var(lovf) == "1" && is_method("INVITE") && !t_is_canceled() && $dlg_var(progress) == $null`,
		"t_branch_timeout() && !t_branch_replied()",
		`t_check_status("408|500|503|504")`, `t_on_failure("MEDIA_FAIL");`, "t_relay()", "route(LOST_MOVE);",
	} {
		wantIn(t, "MEDIA_FAIL", fail, p)
	}
	move := block(t, cfg, "route[LOST_MOVE] {")
	for _, p := range []string{
		"route(DISPATCH_OVF);", `$var(sk) = "lost_overflow_setup";`, `$var(sk) = "lost_overflow_unavailable";`, `$var(sk) = "lost_overflow_unavailable_emergency";`,
		`$dlg_var(trunk_id) = $var(trunkid);`, `$dlg_var(to_trunk) = $du;`, `$dlg_var(trunk_ip) = $null;`,
		`unset_dlg_profile("cap_1");`, // the call count moves with the call
		"t_reset_fr();",               // the 3 s of the chosen trunk is not the default trunk's
		"$var(pvneed) = $var(ovpv);",  // the default trunk's own need replaces what the chosen trunk noted
		"$var(ovgate) != 1",           // from the gate the refusal is counted by the gate alone
	} {
		wantIn(t, "LOST_MOVE", move, p)
	}
	// once: the state is moved on before the route is asked, and a second failure finds it moved
	if !strings.Contains(move, `$dlg_var(lovf) = "2";`) || strings.Index(move, `$dlg_var(lovf) = "2";`) > strings.Index(move, "route(DISPATCH_OVF);") {
		t.Error("the overflow is not marked as used before it is tried")
	}
	// the alternates of the chosen trunk are tried first (the block of the dispatcher comes before)
	// the default trunk's setup is rendered once more for the failure route, without any statement that answers or ends the script
	ovf := block(t, routes, "route[DISPATCH_OVF] {")
	for _, bad := range []string{"sl_send_reply", "exit;", "sl_reply_error", "$var(pvneed)"} {
		if strings.Contains(ovf, bad) {
			t.Errorf("DISPATCH_OVF holds %q:\n%s", bad, ovf)
		}
	}
	wantIn(t, "DISPATCH_OVF", ovf, "$var(ovfno) = 0;", "$var(ovfno) = 1;", `$var(rt) = "psap";`, `$var(trunkid) = "psap";`, "$var(retx) = 0;", "$avp(lrt) = $null;")
	// the default trunk's setup is the same one the dispatcher has
	if !strings.Contains(dispatchBlock(t, routes, "psap"), `$du = "sip:" + $var(dnsa) + ":5070;transport=tcp";`) || !strings.Contains(ovf, `$du = "sip:" + $var(dnsa) + ":5070;transport=tcp";`) {
		t.Error("the two setups of the default trunk differ")
	}
	// a call that rang is not sent on: progress is remembered for these calls too
	wantIn(t, "kamailio.cfg", cfg, `$dlg_var(failover) == "1" || $dlg_var(lovf) == "1"`)
	// the call's own marks
	wantIn(t, "kamailio.cfg", cfg, `$dlg_var(lovf) = "1";`, "t_set_fr(0, 3000);")
}

// A media session was offered with the chosen trunk's settings: a default trunk that needs others cannot take the call on, and says so.
func TestTheOverflowAfterTheOfferNeedsTheSameMediaSettings(t *testing.T) {
	cfg, _ := overflowFiles(t)
	wantIn(t, "LOST_MOVE", block(t, cfg, "route[LOST_MOVE] {"), `$var(msflags) + "|" + $var(smode) == $var(ovm0) + "|" + $dlg_var(smode)`, `$var(ovok) = 0;`)
}

// The order for an emergency call that finds the chosen trunk at its limit: it ends a regular call on that trunk when there is one; with none, it goes to the
// default trunk instead of being refused.
func TestAnEmergencyCallPreemptsOnTheChosenTrunkBeforeItOverflows(t *testing.T) {
	_, routes := overflowFiles(t)
	far := dispatchBlock(t, routes, "far")
	i := strings.Index(far, "sht_iterator_start(\"pvpk\", \"pv_1\");")
	if i < 0 {
		t.Fatalf("no look for a call to end:\n%s", far)
	}
	wantIn(t, "far", far[i:], "$var(pvneed) = 1;", `$var(sk) = "lost_overflow_cac";`)
	if p, o := strings.Index(far[i:], "$var(pvneed) = 1;"), strings.Index(far[i:], `lost_overflow_cac`); p > o {
		t.Error("the overflow is tried before the preemption")
	}
	// only a call routed by location looks: any other call is judged as before
	wantIn(t, "far", far[:i], "$var(lostcall) == 1")
}

// Nothing of this is in a configuration without LoST.
func TestWithoutLoSTThereIsNoOverflow(t *testing.T) {
	cfg := renderPlain(t)
	// ($var(oru) is the call as the caller sent it, which every routing list keeps too: the 911 safety net is one)
	for _, s := range []string{"lovf", "DISPATCH_OVF", "lost_overflow", "$var(ovf)"} {
		if strings.Contains(cfg, s) {
			t.Errorf("a configuration without lost has %q", s)
		}
	}
	f, err := Kamailio(base())
	if err == nil && strings.Contains(f["routes.cfg"], "DISPATCH_OVF") {
		t.Error("a plain configuration has the overflow route")
	}
}

// With the default trunk the only LoST trunk there is nothing to overflow to.
func TestWithOneLoSTTrunkThereIsNoOverflow(t *testing.T) {
	_, routes := overflowFiles(t, func(c *config.Config) { c.Trunks = c.Trunks[:2] })
	for _, s := range []string{"lost_overflow", "$var(ovf) = 1;"} {
		if strings.Contains(routes, s) {
			t.Errorf("one trunk, and routes.cfg has %q", s)
		}
	}
}

// With several listen addresses, media realms, alternate addresses and a TLS default trunk, the overflow still renders, and the failure route compares what
// the media session was offered with (the realm, the family) and moves the call's sockets.
func TestTheOverflowRendersWithRealmsFailoverAndTLS(t *testing.T) {
	cfg, routes := overflowFiles(t, func(c *config.Config) {
		c.Listen.Addresses = []string{"2001:db8::5"}
		c.RTPEngine.MediaAddresses = []string{c.Listen.Address, "2001:db8::11"}
		c.Trunks[1].Host, c.Trunks[1].Sources = "198.51.100.66", nil
		c.Trunks[1].Alternates = []config.Alternate{{Host: "198.51.100.88", Port: 5060}}
	})
	wantIn(t, "LOST_MOVE", block(t, cfg, "route[LOST_MOVE] {"), `$var(tfam) != $var(ovm0)`, `$dlg_var(tsock) = $var(tsock);`)
	wantIn(t, "MEDIA_FAIL", block(t, cfg, "failure_route[MEDIA_FAIL] {"), `set_send_socket("$dlg_var(tsock)")`)
	ovf := block(t, routes, "route[DISPATCH_OVF] {")
	wantIn(t, "DISPATCH_OVF", ovf, "$var(tfam) = ", "ds_select_dst(")
	for _, bad := range []string{"sl_send_reply", "exit;"} {
		if strings.Contains(ovf, bad) {
			t.Errorf("DISPATCH_OVF holds %q", bad)
		}
	}
}

// A call that takes the default trunk because LoST could not answer is counted (the alarm lost.default_routing and the metrics read the counters): no answer from the
// sidecar, and every worker waiting.
func TestACallThatTakesTheDefaultTrunkWithoutAnAnswerIsCounted(t *testing.T) {
	cfg := lostFiles(t, nil)["kamailio.cfg"]
	q := block(t, cfg, "route[LOST_QUERY] {")
	wantIn(t, "LOST_QUERY", q, `$var(sk) = "lost_default_noanswer";`, "route(STAT_INC);")
	if i, j := strings.Index(q, `$var(sk) = "lost_default_noanswer";`), strings.Index(q, "if ($var(lrc) != 200) {"); i < j {
		t.Error("counted before the answer is known")
	}
	pre := block(t, cfg, "event_route[core:pre-routing] {")
	wantIn(t, "pre-routing", pre, `$var(sk) = "lost_default_noworker";`, "route(STAT_INC);")
}

// A call that overflows forgets what the chosen trunk's cap check noted: it must not end a regular call on the chosen trunk, or be refused for want of one,
// when it goes to the default trunk instead (the snippet is run after the cap check, before the TLS gate and the address check).
func TestAnOverflowForgetsThePreemptionNeed(t *testing.T) {
	_, routes := overflowFiles(t)
	far := dispatchBlock(t, routes, "far")
	i := strings.Index(far, "$var(ovf) = 1;")
	j := strings.Index(far[i:], "route(DISPATCH);")
	if i < 0 || !strings.Contains(far[i:i+j], "$var(pvneed) = 0;") {
		t.Errorf("the need is not reset before the default trunk is set up:\n%s", far)
	}
}

// A call that went for preemption and found nobody to end (the look at the registry is not exact: an entry may be stale, or taken by another call meanwhile)
// goes to the default trunk instead of being refused.
func TestAnEmergencyCallThatCannotPreemptOverflowsAtTheGate(t *testing.T) {
	cfg, _ := overflowFiles(t)
	gate := block(t, cfg+"\n"+lostFiles(t, func(c *config.Config) { overflowConfig(c) })["routes.cfg"], "route[PREEMPT_GATE] {")
	i, j := strings.Index(gate, "route(LOST_MOVE);"), strings.Index(gate, `sl_send_reply("503", "Emergency Call Failed");`)
	if i < 0 || j < 0 || i > j {
		t.Fatalf("the gate does not try the default trunk before it refuses:\n%s", gate)
	}
	wantIn(t, "gate", gate, `$dlg_var(lovf) == "1"`, "$var(ovok) == 1")
	// without LoST the gate is what it was
	if g := block(t, renderPreemptPlain(t), "route[PREEMPT_GATE] {"); strings.Contains(g, "LOST_MOVE") {
		t.Error("a configuration without lost has the overflow in the gate")
	}
}

func renderPreemptPlain(t *testing.T) string {
	t.Helper()
	c := emergencyConfig()
	c.Trunks[0].MaxCalls, c.Trunks[0].Preemption = 2, true
	f, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	return f["routes.cfg"] + f["kamailio.cfg"]
}

// Without LoST, alternates alone add nothing to the reply route: it is as it was.
func TestTheReplyRouteIsUnchangedWithoutLoST(t *testing.T) {
	c := emergencyConfig()
	c.Trunks[0].Host = "203.0.113.5"
	c.Trunks[0].Alternates = []config.Alternate{{Host: "203.0.113.6", Port: 5060}}
	for i := range c.Trunks { // (a trunk with a host name adds the address before it moved)
		c.Trunks[i].Host = fmt.Sprintf("203.0.113.%d", 5+10*i)
	}
	f, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	wantIn(t, "kamailio.cfg", f["kamailio.cfg"], `status != 100 && ($dlg_var(failover) == "1" || $dlg_var(rn1) != $null)) {`)
}

// At the gate a call that finds nobody to end on the chosen trunk goes to the default trunk, and when that one is at its limit too it ends a regular call there (the
// need the default trunk's cap check notes is kept and served by the gate); in the failure route, where nothing can be ended, the same need makes the overflow unavailable.
func TestTheGateServesTheDefaultTrunksPreemptionNeed(t *testing.T) {
	cfg, routes := overflowFiles(t, func(c *config.Config) { c.Trunks[1].MaxCalls, c.Trunks[1].Preemption = 3, true })
	ovf := block(t, routes, "route[DISPATCH_OVF] {")
	wantIn(t, "DISPATCH_OVF", ovf, "$var(ovpv) = 0;", "$var(ovpv) = 2;")
	if strings.Contains(ovf, "$var(pvneed)") {
		t.Error("DISPATCH_OVF sets the need itself")
	}
	gate := block(t, cfg+"\n"+routes, "route[PREEMPT_GATE] {")
	i := strings.Index(gate, "route(LOST_MOVE);")
	if i < 0 {
		t.Fatalf("no overflow in the gate:\n%s", gate)
	}
	wantIn(t, "gate", gate[i:], "$var(ovgate) = 0;", "if ($var(pvneed) == 2) {", "route(PREEMPT_2);")
	wantIn(t, "gate", gate[:i], "$var(ovgate) = 1;")
	wantIn(t, "LOST_MOVE", block(t, cfg, "route[LOST_MOVE] {"), `$var(ovpv) != 0 && $var(ovgate) != 1`, `if ($var(ovgate) != 1) {`)
	if strings.Contains(block(t, cfg, "route[LOST_MOVE] {"), `$var(ovpv) == 0) {`) {
		t.Error("LOST_MOVE counts a move the gate has not served (the ovpv == 0 exception)")
	}
	// the second preemption is only for a call that can be sent: a call ended for a call that is then refused would be ended for nothing; the setup is counted when
	// the call was moved and served, the failure when it was not
	tail := gate[i:]
	k := strings.Index(tail, "route(PREEMPT_2);")
	wantIn(t, "gate", tail[:k], "if ($var(sockok) == 1) {")
	wantIn(t, "gate", tail[k:], `$var(sk) = "lost_overflow_setup";`, `$var(sk) = "lost_overflow_unavailable";`)
	if a, b := strings.Index(tail[k:], `lost_overflow_setup`), strings.Index(tail[k:], `lost_overflow_unavailable`); a > b {
		t.Error("the failure is counted before the setup is")
	}
}

// The alternate addresses of a trunk are tried on the codes the overflow takes, for a call routed by location only.
func TestTheAlternatesAreTriedOnTheOverflowCodesForALoSTCall(t *testing.T) {
	cfg, _ := overflowFiles(t, func(c *config.Config) {
		c.Trunks[2].Host, c.Trunks[2].Sources = "198.51.100.77", nil
		c.Trunks[2].Alternates = []config.Alternate{{Host: "198.51.100.88", Port: 5060}}
	})
	wantIn(t, "MEDIA_FAIL", block(t, cfg, "failure_route[MEDIA_FAIL] {"), `t_check_status("408|503") || ($dlg_var(lostc) != $null && t_check_status("500|504"))`)
}

// Every call routed by location retries the alternate addresses of its trunk on 500 and 504, the default trunk's included.
func TestEveryLoSTCallRetriesItsAlternatesOnTheOverflowCodes(t *testing.T) {
	cfg, _ := overflowFiles(t)
	wantIn(t, "kamailio.cfg", cfg, `$dlg_var(lostc) = "1";`)
}

// A call the gate moved to a default trunk that needs no call ended is counted as set up only when it can be sent. Where the default trunk's send socket cannot
// be set (a render with several listen addresses) nothing was due to be preempted: it is counted lost_overflow_unavailable only and the gate returns, so that the
// main route refuses it as before (not the gate's 503 Emergency Call Failed, with its counters and its L_CRIT line).
func TestTheGateCountsAMoveWithNoPreemptionOnlyWhenTheSocketIsSet(t *testing.T) {
	for _, multi := range []bool{false, true} {
		cfg, routes := overflowFiles(t, func(c *config.Config) {
			if multi {
				c.Listen.Addresses = []string{"192.0.2.99"}
			}
		})
		gate := block(t, cfg+"\n"+routes, "route[PREEMPT_GATE] {")
		i := strings.Index(gate, "route(LOST_MOVE);")
		if i < 0 {
			t.Fatalf("no overflow in the gate:\n%s", gate)
		}
		tail := gate[i:]
		need := strings.Index(tail, "if ($var(pvneed) == 0) {")
		first := strings.Index(tail, "route(PREEMPT_")
		if need < 0 || first < 0 || need > first {
			t.Fatalf("multi=%v: no exit for a call with nothing to preempt before the preemption:\n%s", multi, tail)
		}
		end := need + strings.Index(tail[need:], "return;")
		body := tail[need:end]
		setup, unavail := strings.Index(body, "lost_overflow_setup"), strings.Index(body, "lost_overflow_unavailable")
		ok := strings.Index(body, "if ($var(sockok) == 1) {")
		if ok < 0 || setup < ok || unavail < setup || !strings.Contains(body, "} else {") {
			t.Errorf("multi=%v: the exit does not count the setup when the socket is set and the failure otherwise:\n%s", multi, body)
		}
		if strings.Contains(body, "cac_refused") || strings.Contains(body, "preempt_failed") || strings.Contains(body, "sl_send_reply") {
			t.Errorf("multi=%v: the exit refuses the call:\n%s", multi, body)
		}
	}
}
