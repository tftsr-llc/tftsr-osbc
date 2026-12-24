// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// tlsAlternates is withTLS() with the TLS trunk reached by IP addresses, two of them, and a server name every certificate must name.
func tlsAlternates() config.Config {
	c := withTLS()
	c.Trunks[1].Host = "203.0.113.20"
	c.Trunks[1].TLSServerName = "pbx.example.com"
	c.Trunks[1].Alternates = []config.Alternate{{Host: "203.0.113.21", Port: 5061}}
	c.Trunks[1].Port = 5061
	return c
}

// Each address of a TLS trunk starts out of service and is brought into service by its own probe: the module's state is the
// script's record of which addresses showed a certificate that names the trunk.
func TestTheAddressesOfATLSTrunkStartOutOfService(t *testing.T) {
	list := mustRender(t, tlsAlternates())["dispatcher.list"]
	for _, want := range []string{
		"1 sip:203.0.113.20:5061;transport=tls 1 100 rweight=1\n",
		"1 sip:203.0.113.21:5061;transport=tls 1 99 rweight=1\n",
	} {
		if !strings.Contains(list, want) {
			t.Errorf("dispatcher.list lacks %q:\n%s", want, list)
		}
	}
}

func TestEveryAddressOfATLSTrunkIsProbedOverTLSWithTheTrunksName(t *testing.T) {
	routes := mustRender(t, tlsAlternates())["routes.cfg"]
	k := mustRender(t, tlsAlternates())["kamailio.cfg"]
	all := routes + k
	for _, want := range []string{
		`$uac_req(evparam) = "tlsa|pbx|1|203.0.113.20:5061";`,
		`$uac_req(evparam) = "tlsa|pbx|1|203.0.113.21:5061";`,
		`$uac_req(ruri) = "sip:203.0.113.21:5061;transport=tls";`,
		`$xavp(tls=>server_name) = "pbx.example.com";`,
		`$var(tk) = "pbx|203.0.113.21:5061";`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	// the plain OPTIONS probe of the dispatcher module addresses cannot do the handshake: it does not probe a TLS trunk
	dsprobe := between(all, "route[DSPROBE] {", "\n}\n")
	if strings.Contains(dsprobe, "transport=tls") {
		t.Errorf("the plain probe sends to a TLS address:\n%s", dsprobe)
	}
}

// The answer sets the address's entry and the dispatcher's state together, from the certificate check; a failed check ends both.
func TestTheAnswerOfAnAddressProbeSetsTheEntryAndTheDispatcherState(t *testing.T) {
	all := mustRender(t, tlsAlternates())["routes.cfg"] + mustRender(t, tlsAlternates())["kamailio.cfg"]
	reply := between(all, "event_route[uac:reply] {", "\n}\n")
	for _, want := range []string{`"tlsa|"`, "route(TLSNAME)", "$sht(tlsok=>$var(tk)) = 1;", `$var(dsst) = "a";`, `$var(dsst) = "i";`, "route(DSSET)"} {
		if !strings.Contains(reply, want) {
			t.Errorf("the probe's answer lacks %q:\n%s", want, reply)
		}
	}
	inOrder(t, reply, "if ($uac_req(evtype) == 2 && $sht(tlsok=>$var(tk)) != $null) {", "return;", `$var(dsst) = "i";`)
}

// A call goes only to an address whose entry is set: the gate looks at the address the dispatcher chose, after it chose.
func TestACallToATLSTrunkWithAlternatesChecksTheAddressChosen(t *testing.T) {
	routes := mustRender(t, tlsAlternates())["routes.cfg"]
	blk := between(routes, `if ($var(rt) =~ "^pbx$") {`, "\n\t\treturn;\n\t}\n")
	sel := strings.Index(blk, "ds_select_dst")
	gate := strings.Index(blk, `$var(tlskey) = "pbx|" + $dd + ":" + $dp;`)
	if sel < 0 || gate < sel {
		t.Fatalf("the gate must follow the choice of the address:\n%s", blk)
	}
	for _, want := range []string{"$sht(tlsok=>$var(tlskey)) != $null", "ds_next_dst()", `$var(dsst) = "i";`, "if ($var(tlsgo) != 1) {", `$var(sk) = "tls_gate_refused";`, `sl_send_reply("503"`} {
		if !strings.Contains(blk, want) {
			t.Errorf("the trunk's block lacks %q:\n%s", want, blk)
		}
	}
	if strings.Contains(blk, "$sht(tlsok=>pbx)") {
		t.Error("the whole-trunk gate is kept for a trunk with alternates")
	}
}

func TestTheTLSEntryOfACallFollowsItToTheAddressItWentTo(t *testing.T) {
	m := mustRender(t, tlsAlternates())
	all := m["routes.cfg"] + m["kamailio.cfg"]
	for _, want := range []string{
		"route[TLSALTNEXT]",
		"route(TLSALTNEXT);",
		// a failed check on the answer ends the entry of the address the answer came from and takes it out of service
		`$var(tk) = "pbx|" + $si + ":" + $sp;`,
		"$sht(tlsok=>$var(tk)) = $null;",
		`$var(dsu) = "sip:" + $(var(tk){s.select,1,|}) + ";transport=tls";`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
}

// A TLS trunk without alternates renders as it did.
func TestATLSTrunkWithoutAlternatesKeepsItsWholeTrunkGate(t *testing.T) {
	m := mustRender(t, withTLS())
	all := m["routes.cfg"] + m["kamailio.cfg"]
	for _, gone := range []string{"tlsa|", "$var(tlskey)", "TLSALTNEXT"} {
		if strings.Contains(all, gone) {
			t.Errorf("%q appears without alternates", gone)
		}
	}
	if !strings.Contains(all, "$sht(tlsok=>pbx) == $null") {
		t.Error("the gate of the trunk is gone")
	}
}

// An alternate with an IPv6 address: the entry of an address is "<trunk>|[<host>]:<port>" in the probe, the gate (from $dd and $dp) and
// the answer's check (from the source of the reply, bracketed).
func TestAnIPv6AddressOfATLSTrunkHasTheSameEntryEverywhere(t *testing.T) {
	c := tlsAlternates()
	c.Listen.Address = "2001:db8::10"
	c.Trunks[0].Host = "2001:db8::5"
	c.Trunks[1].Host = "2001:db8::20"
	c.Trunks[1].Alternates = []config.Alternate{{Host: "2001:db8::21", Port: 5061}}
	m := mustRender(t, c)
	all := m["routes.cfg"] + m["kamailio.cfg"]
	for _, want := range []string{
		`$var(tk) = "pbx|[2001:db8::21]:5061";`,
		`"tlsa|pbx|1|[2001:db8::21]:5061"`,
		`$var(tk) = "pbx|[" + $si + "]:" + $sp;`,
		`$var(tlskey) = "pbx|" + $dd + ":" + $dp;`,
		"1 sip:[2001:db8::21]:5061;transport=tls 1 99 rweight=1",
	} {
		if !strings.Contains(all+m["dispatcher.list"], want) {
			t.Errorf("the script lacks %q", want)
		}
	}
}
