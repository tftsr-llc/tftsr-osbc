// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// failingOver is routedByRules() with two rules that try several trunks.
func failingOver() config.Config {
	c := routedByRules()
	c.Routing[0].To = []string{"psap", "spare"}
	c.Routing[1].To = []string{"spare", "pbx", "psap"}
	c.Routing[1].FailoverOn = []int{503, 404}
	return c
}

func inOrder(t *testing.T, body string, wants ...string) {
	t.Helper()
	at := 0
	for _, want := range wants {
		i := strings.Index(body[at:], want)
		if i < 0 {
			t.Fatalf("no %q after offset %d in\n%s", want, at, body)
		}
		at += i + len(want)
	}
}

func TestARuleNotesTheDestinationsThatFollow(t *testing.T) {
	body := routeBody(t, mustRender(t, failingOver()), "DISPATCH")
	inOrder(t, body,
		// $var values outlive the message in a worker
		"$var(rn1) = \"\";\n\t$var(rn2) = \"\";\n\t$var(rn3) = \"\";\n\t$var(rn4) = \"\";\n\t$var(rn5) = \"\";\n\t$var(rn6) = \"\";\n\t$var(rn7) = \"\";\n\t$var(rset) = \"\";\n\t$var(oru) = $ru;\n",
		// the 911 safety net: a copy of the rule that names the number goes on over the other trunks (its own list of replies is the first)
		"# routing rule emergency-net-lab-911-911",
		"$var(rt) = \"psap\";\n\t\t$var(rn1) = \"spare\";\n\t\t$var(rn2) = \"carrier-a\";\n\t\t$var(rn3) = \"pbx\";\n\t\t$var(rset) = \"1\";\n\t\t$var(found) = 1;",
		"# routing rule lab-911",
		"$var(rt) = \"psap\";\n\t\t$var(rn1) = \"spare\";\n\t\t$var(rset) = \"2\";\n\t\t$var(found) = 1;",
		"$var(rt) = \"spare\";\n\t\t$var(rn1) = \"pbx\";\n\t\t$var(rn2) = \"psap\";\n\t\t$var(rset) = \"3\";\n\t\t$var(found) = 1;",
		"# routing rule n11",
		"$var(rt) = \"psap\";\n\t\t$var(found) = 1;",
		"# routing rule emergency-net-911",
	)
}

// A destination that cannot be sent to (full, over its rate, no certificate, no address up) is passed over before anything is sent.
func TestARefusalGoesToTheNextDestinationBeforeSending(t *testing.T) {
	c := failingOver()
	for i := range c.Trunks {
		c.Trunks[i].MaxCalls = 5
	}
	f := mustRender(t, c)
	for _, name := range []string{"psap", "spare", "pbx"} {
		inOrder(t, dispatchBlock(t, f["routes.cfg"], name),
			"if ($var(rn1) =~ \".\") {", "$var(sk) = \"route_skipped\";", "$ru = $var(oru);", "route(NEXT_TRUNK);\n\t\t\t\t\treturn;", "sl_send_reply(\"503\"")
	}
	// (every trunk is a destination of the 911 safety net's list, so every trunk may pass a call on)
	next := block(t, f["routes.cfg"], "route[NEXT_TRUNK] {")
	inOrder(t, next, "$var(rt) = $var(rn1);\n\t$var(rn1) = $var(rn2);\n\t$var(rn2) = $var(rn3);\n\t$var(rn3) = $var(rn4);\n\t$var(rn4) = $var(rn5);\n\t$var(rn5) = $var(rn6);\n\t$var(rn6) = $var(rn7);\n\t$var(rn7) = \"\";", "$var(trunkid) = \"\";")
	for _, want := range []string{"# trunk psap\n", "# trunk spare\n", "# trunk pbx\n", "sl_send_reply(\"404\", \"No route\");"} {
		if !strings.Contains(next, want) {
			t.Errorf("want %q in\n%s", want, next)
		}
	}
}

// In the failure route nothing may answer the caller: a destination that would refuse says so and the next is looked at.
func TestTheFailureRouteTriesTheDestinationsThatFollow(t *testing.T) {
	c := failingOver()
	for i := range c.Trunks {
		c.Trunks[i].MaxCalls = 5
	}
	f := mustRender(t, c)
	alt := block(t, f["routes.cfg"], "route[DISPATCH_ALT] {")
	inOrder(t, alt, "$var(ovfno) = 0;", "$var(rt) = $var(ovrt);", "# trunk pbx\n", "$var(ovfno) = 1;\n\t\t\t\t\treturn;")
	if strings.Contains(alt, "sl_send_reply") || strings.Contains(alt, "NEXT_TRUNK") || strings.Contains(alt, "exit;") {
		t.Errorf("it answers the caller or moves on by itself:\n%s", alt)
	}
	cfg := f["kamailio.cfg"]
	inOrder(t, block(t, cfg, "route[ROUTE_MOVE] {"),
		"while ($var(ovok) == 0 && $dlg_var(rn1) != $null) {",
		"$var(ovrt) = $dlg_var(rn1);", "$dlg_var(rn1) = $dlg_var(rn2);", "$dlg_var(rn2) = $dlg_var(rn3);", "$dlg_var(rn6) = $dlg_var(rn7);", "$dlg_var(rn7) = $null;",
		"$ru = $dlg_var(oru);", "route(DISPATCH_ALT);",
		"$var(sk) = \"route_failover_unavailable\";",
		"$var(sk) = \"route_failover\";",
		"$dlg_var(trunk_id) = $var(trunkid);",
		"$dlg_var(to_trunk) = $du;")
	// no reply moves a call of any rule; a reply moves it when its rule lists it
	inOrder(t, block(t, cfg, "failure_route[MEDIA_FAIL] {"),
		"if ($dlg_var(rn1) != $null && is_method(\"INVITE\") && !t_is_canceled() && $dlg_var(progress) == $null && ((t_branch_timeout() && !t_branch_replied()) || ($dlg_var(rset) == \"1\" && t_check_status(\"408|500|502|503|504\")) || ($dlg_var(rset) == \"2\" && t_check_status(\"408|503\")) || ($dlg_var(rset) == \"3\" && t_check_status(\"404|503\")))) {",
		"route(ROUTE_MOVE);", "t_on_failure(\"MEDIA_FAIL\");", "t_relay()")
	// what the failure route needs is kept with the call, and a destination with others after it gets 3 s to answer
	inOrder(t, cfg, "if ($var(rn1) =~ \".\") {\n\t\t$dlg_var(rn1) = $var(rn1);", "$dlg_var(rset) = $var(rset);", "$dlg_var(oru) = $var(oru);", "t_set_fr(0, 3000);")
	inOrder(t, cfg, "if (status =~ \"^1\" && status != 100", "$dlg_var(rn1) != $null", "$dlg_var(progress) = \"1\";")
}

// An emergency call at a full trunk with others after it ends a call there if there is one to end, else goes on; the gate, where it finds nobody after all, goes on too.
func TestAnEmergencyCallAtAFullDestination(t *testing.T) {
	c := failingOver()
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	for i := range c.Trunks {
		if c.Trunks[i].Name == "psap" {
			c.Trunks[i].MaxCalls, c.Trunks[i].EmergencyReserved, c.Trunks[i].Preemption = 5, 1, true
		}
	}
	f := mustRender(t, c)
	inOrder(t, dispatchBlock(t, f["routes.cfg"], "psap"), "if ($var(rn1) =~ \".\") {\n\t\t\t\t\t\t$var(pvany) = 0;", "sht_iterator_start(\"pvpk\"", "route(NEXT_TRUNK);")
	inOrder(t, block(t, f["kamailio.cfg"]+f["routes.cfg"], "route[PREEMPT_GATE] {"),
		"while ($dlg_var(rn1) != $null) {", "$var(ovgate) = 1;", "route(ROUTE_MOVE);", "$var(ovgate) = 0;", "sl_send_reply(\"503\", \"Emergency Call Failed\");")
}

// With one trunk (the 911 safety net has nowhere to move a call on to) and with none, nothing of this is rendered.
func TestWithoutSeveralDestinationsNothingIsAdded(t *testing.T) {
	one, none := base(), base()
	one.Trunks, one.Routes = one.Trunks[:1], one.Routes[:1]
	none.Trunks, none.Routes = nil, nil
	for name, c := range map[string]config.Config{"one trunk": one, "no trunk": none} {
		f := mustRender(t, c)
		for _, s := range []string{"rn1", "NEXT_TRUNK", "DISPATCH_ALT", "ROUTE_MOVE", "route_fail"} {
			if strings.Contains(f["kamailio.cfg"]+f["routes.cfg"], s) {
				t.Errorf("%s: %q rendered", name, s)
			}
		}
	}
}

// A destination that is passed over is not a refused call: the call may still be delivered, and a refusal counter pages for an emergency call.
func TestADestinationPassedOverIsNotCountedAsARefusal(t *testing.T) {
	c := failingOver()
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	for i := range c.Trunks {
		c.Trunks[i].MaxCalls, c.Trunks[i].MaxCPS = 5, 10
	}
	f := mustRender(t, c)
	alt := block(t, f["routes.cfg"], "route[DISPATCH_ALT] {")
	for _, s := range []string{"route(STAT_INC);", "route(LOG_OK_T);"} {
		if strings.Contains(alt, s) {
			t.Errorf("%q in\n%s", s, alt)
		}
	}
	inOrder(t, block(t, f["kamailio.cfg"], "route[ROUTE_MOVE] {"), "route(DISPATCH_ALT);", "} else {", "$var(sk) = \"route_skipped\";")
}

// A destination that cannot be sent to at all is passed over too.
func TestADestinationThatCannotBeSentToIsPassedOver(t *testing.T) {
	cfg := mustRender(t, failingOver())["kamailio.cfg"]
	inOrder(t, block(t, cfg, "failure_route[MEDIA_FAIL] {"),
		"route(ROUTE_MOVE);\n\t\twhile ($var(ovok) == 1) {", "t_on_failure(\"MEDIA_FAIL\");", "t_relay()", "if (t_is_canceled()) {\n\t\t\t\t$var(ovok) = 0;\n\t\t\t} else {\n\t\t\t\troute(ROUTE_MOVE);\n\t\t\t}")
}

// A destination of a list whose name did not resolve at the last run of the resolver is passed over before anything is sent (tm answers such a send with 478
// itself and runs no failure route): the check is the setup's own refusal, so a move from the failure route and from the emergency gate passes it over too, and
// the SIP worker looks at a table only (the resolver script, in a timer process, fills it).
func TestADestinationWhoseNameDoesNotResolveIsPassedOverBeforeSending(t *testing.T) {
	c := failingOver()
	for i := range c.Trunks {
		if c.Trunks[i].Name == "psap" {
			c.Trunks[i].Host = "psap.example.net"
		}
	}
	f := mustRender(t, c)
	// ahead of the call limit and rate checks: a name that cannot be sent to is no call to admit; with none after it the send is tried
	inOrder(t, dispatchBlock(t, f["routes.cfg"], "psap"), "$var(trunkdyn) = ", "if ($sht(dnsdest=>psap.example.net) == \"down\") {", "if ($var(rn1) =~ \".\") {", "route(NEXT_TRUNK);")
	if strings.Contains(dispatchBlock(t, f["routes.cfg"], "psap"), "if ($sht(dnsdest=>psap.example.net) == \"down\") {\n\t\t\troute(LOG_OK_T);") {
		t.Errorf("a name that is down with nothing after it must not be refused")
	}
	alt := block(t, f["kamailio.cfg"]+f["routes.cfg"], "route[DISPATCH_ALT] {")
	inOrder(t, alt, "# trunk psap", "$var(trunkdyn) = ", "if ($sht(dnsdest=>psap.example.net) == \"down\" && $dlg_var(rn1) != $null) {\n\t\t\t$var(ovfno) = 1;\n\t\t\treturn;", "$du = ")
	if strings.Contains(f["kamailio.cfg"], "dns_query") {
		t.Errorf("a SIP worker must not wait on a resolver")
	}
	inOrder(t, f["kamailio.cfg"]+f["routes.cfg"], "dnsdest=>size=", "route[DNS_REFRESH] {")
	script := f["osbc-dns.sh"]
	inOrder(t, script, "psap.example.net", "getent ahosts", "case $? in 0) v=up ;; 2) v=down ;; *) exit 0 ;; esac", "kamcmd htable.sets dnsdest")
}

// Addresses get none of it.
func TestAnAddressIsNeverChecked(t *testing.T) {
	c := failingOver()
	for i := range c.Trunks {
		if c.Trunks[i].Name == "pbx" {
			c.Trunks[i].Host = "203.0.113.70"
		}
	}
	f := mustRender(t, c)
	for name, s := range map[string]string{"kamailio.cfg": f["kamailio.cfg"], "routes.cfg": f["routes.cfg"], "osbc-dns.sh": f["osbc-dns.sh"]} {
		if strings.Contains(s, "dnsdest") {
			t.Errorf("%s: dnsdest with only addresses", name)
		}
	}
	if _, ok := f["osbc-dns.sh"]; ok {
		t.Errorf("a resolver script with nothing to resolve")
	}
}
