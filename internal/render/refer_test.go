// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"maps"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func referPass(c config.Config, name string) config.Config {
	for i := range c.Trunks {
		if c.Trunks[i].Name == name {
			c.Trunks[i].Refer = config.ReferPass
		}
	}
	return c
}

// Refusing is the default, and nothing of the script changes for it.
func TestARefusingConfigurationRendersTheSameScript(t *testing.T) {
	c := base()
	for i := range c.Trunks {
		c.Trunks[i].Refer = config.ReferRefuse
	}
	without, with := mustRender(t, base()), mustRender(t, c)
	if !maps.Equal(without, with) {
		t.Error("refer: refuse changed the rendered files")
	}
	if m := without["kamailio.cfg"]; strings.Contains(m, "REFER_") || !strings.Contains(m, `is_method("INVITE|ACK|BYE|CANCEL|UPDATE|PRACK|INFO|OPTIONS")`) {
		t.Error("the default script must refuse REFER and NOTIFY with 405 as before")
	}
}

func TestPassRelaysReferAndNotifyOnlyAfterTheGate(t *testing.T) {
	m := mustRender(t, referPass(base(), "carrier-a"))["kamailio.cfg"]
	if !strings.Contains(m, `is_method("INVITE|ACK|BYE|CANCEL|UPDATE|PRACK|INFO|OPTIONS|REFER|NOTIFY")`) {
		t.Fatal("REFER and NOTIFY are not in the in-dialog methods")
	}
	branch := m[strings.Index(m, "if (has_totag()) {\n\t\t# In-dialog"):]
	order := []string{
		"if (!is_known_dlg()) {", "route(INDIALOG_PEER);", "route(REFER_GATE);", "if (!loose_route()) {",
		"$du = $var(peer);", "route(REFER_REWRITE);", "route(RELAY);",
	}
	last := -1
	for _, s := range order {
		i := strings.Index(branch, s)
		if i < 0 || i < last {
			t.Fatalf("%q missing or out of order", s)
		}
		last = i
	}
}

func TestOnlyTheTrunksThatPassMayTransfer(t *testing.T) {
	c := base()
	c.Trunks[0].Sources = []string{"203.0.113.5", "203.0.113.6"}
	m := mustRender(t, referPass(c, "carrier-a"))["kamailio.cfg"]
	r := scriptPart(t, m, "route[REFER_MAY]")
	for _, want := range []string{
		`$dlg_var(trunk_id) =~ "^carrier-a$"`,
		`$dlg_var(caller_ip) == "203.0.113.5"`,
		`$dlg_var(caller_ip) == "203.0.113.6"`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in:\n%s", want, r)
		}
	}
	if strings.Contains(r, `"^pbx$"`) {
		t.Errorf("the refusing trunk may transfer:\n%s", r)
	}
}

// Two trunks behind one address: the address may transfer only if both pass.
func TestAnAddressSharedWithARefusingTrunkMayNotTransfer(t *testing.T) {
	c := base()
	c.Trunks = []config.Trunk{
		{Name: "a", Host: "203.0.113.5", Port: 5060, Transport: "udp", Refer: "pass"},
		{Name: "b", Host: "203.0.113.5", Port: 5080, Transport: "udp"},
	}
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "a"}}
	r := scriptPart(t, mustRender(t, c)["kamailio.cfg"], "route[REFER_MAY]")
	if !strings.Contains(r, `$var(rno) = 1;`) || !strings.Contains(r, "if ($var(rno) == 1) {") {
		t.Errorf("a refusing trunk at the same address must win:\n%s", r)
	}
}

func TestEmergencyCallsAndTargetsAreNeverTransferred(t *testing.T) {
	m := mustRender(t, referPass(base(), "carrier-a"))["kamailio.cfg"]
	g := scriptPart(t, m, "route[REFER_GATE]")
	for _, want := range []string{
		`$dlg_var(urgent) == "1"`, `$dlg_var(emergency) == "1"`, `$dlg_var(g911) == "1"`, `$dlg_var(lostc) == "1"`,
		`$var(rnum) =~ "^[+]?(911)$"`,
	} {
		if !strings.Contains(g, want) {
			t.Errorf("missing %q in:\n%s", want, g)
		}
	}
}

// Every refusal answers the request alone: nothing in these routes ends a call.
func TestATransferRefusalNeverEndsTheCall(t *testing.T) {
	m := mustRender(t, referPass(base(), "carrier-a"))["kamailio.cfg"]
	for _, name := range []string{"route[REFER_GATE]", "route[REFER_REWRITE]", "route[REFER_MAY]", "route[REFER_NO]"} {
		r := scriptPart(t, m, name)
		for _, bad := range []string{"dlg_bye", "ENDCALL", "rtpengine_delete", `"481"`} {
			if strings.Contains(r, bad) {
				t.Errorf("%s holds %q", name, bad)
			}
		}
	}
}

// The target is written anew, at the SBC's own address, so that the transfer call is a new call under every rule.
func TestTheReferToIsRebuiltToPointAtTheSBC(t *testing.T) {
	m := mustRender(t, referPass(base(), "carrier-a"))["kamailio.cfg"]
	r := scriptPart(t, m, "route[REFER_REWRITE]")
	for _, want := range []string{
		`remove_hf_re("^(refer-to|r|referred-by|b)$");`,
		`$var(rhost) = "192.0.2.10";`,
		`append_hf("Refer-To: <sip:$var(rusr)@$var(rhost):$var(rport)$var(rtp)$var(rqs)>\r\n");`,
		`set_body("$var(rfrag)", "message/sipfrag;version=2.0");`,
		"msg_apply_changes();",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in:\n%s", want, r)
		}
	}
}

func TestTheReferToNamesTheMaskAddressWithTopologyHidden(t *testing.T) {
	c := referPass(base(), "carrier-a")
	c.TopologyHiding = &config.TopologyHiding{}
	r := scriptPart(t, mustRender(t, c)["kamailio.cfg"], "route[REFER_REWRITE]")
	if !strings.Contains(r, `$var(rhost) = "192.0.2.10";`) {
		t.Errorf("mask address missing:\n%s", r)
	}
}

// What the receiving side is given of a NOTIFY's event is the one that was checked, never a second header.
func TestTheEventOfANotifyIsRebuilt(t *testing.T) {
	r := scriptPart(t, mustRender(t, referPass(base(), "carrier-a"))["kamailio.cfg"], "route[REFER_REWRITE]")
	for _, want := range []string{`remove_hf_re("^(event|o)$");`, `append_hf("Event: $var(rev)\r\n");`} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in:\n%s", want, r)
		}
	}
}

// With several listeners the address is the one of the side that receives the REFER.
func TestTheReferToNamesTheReceiversLinkWithSeveralListeners(t *testing.T) {
	c := referPass(base(), "carrier-a")
	c.Listen.Addresses = []string{"198.51.100.10"}
	c.Trunks[1].Sources = []string{"203.0.113.9"}
	r := scriptPart(t, mustRender(t, c)["kamailio.cfg"], "route[REFER_REWRITE]")
	for _, want := range []string{`$var(rhost) = "" + $dlg_var(tloc);`, `$var(rhost) = "" + $dlg_var(cri);`} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in:\n%s", want, r)
		}
	}
}

func TestOnlyOneReferToAndOneEventAreRead(t *testing.T) {
	g := scriptPart(t, mustRender(t, referPass(base(), "carrier-a"))["kamailio.cfg"], "route[REFER_GATE]")
	for _, want := range []string{`(refer-to|r)[ \t]*:`, "$var(rcode) = 489;", "t_check_trans();", "$var(refn) >= 10"} {
		if !strings.Contains(g, want) {
			t.Errorf("missing %q in:\n%s", want, g)
		}
	}
}

func TestAParallelRuleNeedsOneReferPolicy(t *testing.T) {
	c := referPass(base(), "carrier-a")
	c.Trunks[1] = config.Trunk{Name: "pbx", Host: "203.0.113.9", Port: 5070, Transport: "udp"}
	c.Routing = []config.RoutingRule{{Name: "both", Prefix: "2", To: []string{"carrier-a", "pbx"}, Mode: config.RoutingParallel}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "refer") {
		t.Errorf("got %v", err)
	}
}

// The match is not case sensitive, so the extraction of the user must not be either: <SIP:user@host> would be left whole, host included.
func TestTheUserIsExtractedWhateverTheCaseOfTheScheme(t *testing.T) {
	m := mustRender(t, referPass(base(), "carrier-a"))["kamailio.cfg"]
	g, r := scriptPart(t, m, "route[REFER_GATE]"), scriptPart(t, m, "route[REFER_REWRITE]")
	for _, want := range []struct{ in, what string }{
		{g, `([@;> 	].*)?$/\3/i})`},
		{r, `@.*$/\1/i})`},
		{r, `if (!($var(rby) =~ "^[+A-Za-z0-9._-]+$")) {`},
	} {
		if !strings.Contains(want.in, want.what) {
			t.Errorf("missing %q in:\n%s", want.what, want.in)
		}
	}
}

// Matching stops at a NUL byte and append_hf copies by length: a value with one is refused before it is matched.
func TestANulByteIsRefusedBeforeAnyValueIsMatched(t *testing.T) {
	g := scriptPart(t, mustRender(t, referPass(base(), "carrier-a"))["kamailio.cfg"], "route[REFER_GATE]")
	order := [][2]string{
		{`$(var(rev){s.encode.hexa}) =~ "^(..)*00"`, `!($var(rev) =~ "^`},
		{`$(mb{s.encode.hexa}) =~ "^(..)*00"`, `$mb =~ "\n(refer-to|r)`},
		{`$(var(rv){s.encode.hexa}) =~ "^(..)*00"`, `$var(rv) =~ "[\r\n%?]"`},
		{`$(var(rbv){s.encode.hexa}) =~ "^(..)*00"`, `$var(refn) = 0;`},
	}
	for _, o := range order {
		nul, match := strings.Index(g, o[0]), strings.Index(g, o[1])
		if nul < 0 || match < 0 || nul > match {
			t.Errorf("%q must be tested before %q (%d, %d) in:\n%s", o[0], o[1], nul, match, g)
		}
	}
}
