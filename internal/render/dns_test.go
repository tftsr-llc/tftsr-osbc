// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostdns"
)

func namedTrunk(listen string, allowed ...string) config.Config {
	c := base()
	c.Listen.Address = listen
	c.Trunks = []config.Trunk{{Name: "t", Host: "Trunk.example.com", Port: 5060, Transport: "udp"}}
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "t"}}
	c.Emergency = nil
	c.Security.AllowedSources = allowed
	return c
}

// The families are those the SBC listens on, IPv4 first where it has both; its own addresses are no answer of DNS (internal/hostdns).
func TestTheResolverIsToldWhatTheSBCCanSendFrom(t *testing.T) {
	for listen, want := range map[string]string{
		"192.0.2.1":              "[4] [192.0.2.1]",
		"2001:db8::1a":           "[6] [2001:db8::1a]",
		"2001:db8::1a 192.0.2.1": "[4 6] [2001:db8::1a 192.0.2.1]",
	} {
		c := namedTrunk(strings.Fields(listen)[0], "PSAP.example.com", "10.0.0.0/8")
		c.Listen.Addresses = strings.Fields(listen)[1:]
		var got hostdns.Config
		if err := json.Unmarshal([]byte(dnsConfig(c)), &got); err != nil {
			t.Fatal(err)
		}
		if s := fmt.Sprint(got.Families, got.Own); s != want || strings.Join(got.Trust, " ") != "psap.example.com trunk.example.com" || strings.Join(got.Send, " ") != "trunk.example.com" {
			t.Errorf("%s: %+v", listen, got)
		}
	}
}

// Every trunk with a host name has the gate, whether or not a rule names it, and the refusal goes the way of the others: to the next destination first.
func TestATrunkWithoutAnAddressIsNotSentTo(t *testing.T) {
	const wait, gate = "if ($sht(dnsname=>trunk.example.com) == $null) {\n", "$var(dnsa) = $sht(dnsname=>trunk.example.com);\n\t\t$var(dnsk) = \"trunk.example.com\";\n\t\tif ($var(dnsa) =~ \"^-$\") {\n"
	c := namedTrunk("192.0.2.1")
	c.Trunks[0].MaxCalls = 4
	f := mustRender(t, c)
	inOrder(t, dispatchBlock(t, f["routes.cfg"], "t"), wait, "route(DNS_WAIT);\n", `sl_send_reply("503", "Service Unavailable");`+"\n\t\t\texit;", gate, "route(DNS_NONE);\n", `sl_send_reply("503", "Service Unavailable");`+"\n\t\t\texit;", "cap", "$du = \"sip:\" + $var(dnsa) + \":5060;transport=udp\";")

	// a name that only a capture feed has is looked up for sending alone, and nobody is trusted by it
	c = namedTrunk("192.0.2.1")
	c.Trunks[0].Host = "203.0.113.5"
	c.Capture = &config.Capture{Feeds: []config.CaptureFeed{{Name: "lab", Type: "hep", Transport: "udp", InsecurePlaintext: true, Address: "Capture.example.com:9060", SIP: true}}}
	var names hostdns.Config
	if err := json.Unmarshal([]byte(mustRender(t, c)["osbc-dns.json"]), &names); err != nil || len(names.Trust) != 0 || strings.Join(names.Send, " ") != "capture.example.com" {
		t.Errorf("%v %+v", err, names)
	}

	c = failingOver()
	for i := range c.Trunks {
		if c.Trunks[i].Name == "psap" {
			c.Trunks[i].Host = "trunk.example.com"
		}
	}
	f = mustRender(t, c)
	inOrder(t, dispatchBlock(t, f["routes.cfg"], "psap"), "$var(trunkdyn) = ", wait, "if ($var(rn1) =~ \".\") {", "route(NEXT_TRUNK);", "route(DNS_WAIT);", gate, "if ($var(rn1) =~ \".\") {", "route(NEXT_TRUNK);", "route(DNS_NONE);")
	alt := block(t, f["kamailio.cfg"]+f["routes.cfg"], "route[DISPATCH_ALT] {")
	inOrder(t, alt[strings.Index(alt, "# trunk psap"):], wait, "$var(ovfno) = 1;\n\t\t\treturn;", gate, "$var(ovfno) = 1;\n\t\t\treturn;", "$du = ")
	if strings.Contains(alt, "DNS_") {
		t.Error("a destination passed over after a reply is not a refused call")
	}
}

// Nothing in the process that handles a packet asks a name server; only the media relay's module does at its start, when the relay has a name, and then briefly.
func TestKamailioHasNoNameServer(t *testing.T) {
	c := namedTrunk("192.0.2.1")
	if m := mustRender(t, c)["kamailio.cfg"]; !strings.Contains(m, "\ndns_servers_no=0\n") || strings.Contains(m, "dns_retr") {
		t.Error("dns_servers_no=0 is missing")
	}
	c.RTPEngine.Socket = "udp:relay.example.com:22222"
	if m := mustRender(t, c)["kamailio.cfg"]; strings.Contains(m, "dns_servers_no") || !strings.Contains(m, "\ndns_retr_time=1\ndns_retr_no=1\n") {
		t.Error("a relay with a name is looked up by its module, with a limit")
	}
}

// The service writes its file of addresses in a directory of its own, which is there after a reboot, and may write there.
func TestTheServiceMayKeepTheAddresses(t *testing.T) {
	dir := filepath.Dir(hostdns.StatePath)
	for file, line := range map[string]string{
		"osbc-tmpfiles.conf":           "\nd " + dir + " 0750 kamailio kamailio -\n",
		"osbc-hardening.conf":          "\nReadWritePaths=/run/kamailio -" + dir + "\n",
		"osbc-hardening-instance.conf": "\nReadWritePaths=/run/kamailio-%i -" + dir + "\n# each instance keeps the addresses of its own host names in a file of its own, and gives them to the control socket kamailio_ctl in its own run directory\n# (/run/kamailio-NAME): the configuration of an instance has to name that one, it cannot write to /run/kamailio\nEnvironment=OSBC_DNS_INSTANCE=%i\n",
		// (the copy in memory outlives a stop)
		"./osbc-hardening-instance.conf": "\nRuntimeDirectoryPreserve=yes\n",
	} {
		b, err := os.ReadFile("../../packaging/sbc/" + file) //nolint:gosec // a file of this repository
		if err != nil || !strings.Contains(string(b), line) {
			t.Errorf("%s lacks %q (%v)", file, line, err)
		}
	}
}

// The names of the configuration are guarded from the first packet on, whatever the resolver has done yet (route[PEER_NAME]).
func TestTheNamesOfTheConfigurationAreGuardedFromTheStart(t *testing.T) {
	f := mustRender(t, namedTrunk("192.0.2.1"))
	inOrder(t, block(t, f["routes.cfg"], "event_route[htable:mod-init] {"), "$sht(dnsown=>trunk.example.com) = 1;", "route(DNS_KNOWN);")
	inOrder(t, block(t, f["kamailio.cfg"], "route[PEER_NAME] {"), "{s.tolower}", "if ($sht(dnsown=>$var(pnn)) != $null) {\n\t\treturn;", "dns.add_")
}

// The probe of a TLS trunk goes to the address a call would go to, keeps the name in its URI, and leaves no address behind for the next trunk's probe.
func TestTheProbeOfANamedTLSTrunkGoesToTheAddressOfTheCalls(t *testing.T) {
	c := namedTrunk("192.0.2.1")
	c.TLSContexts = []config.TLSContext{{Name: "carrier", CAFile: "/etc/osbc/tls/ca.pem", CertificateFile: "/etc/osbc/tls/c.crt", PrivateKeyFile: "/etc/osbc/tls/c.key"}}
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "carrier"
	c.Trunks[0].Host, c.Trunks[0].Transport, c.Trunks[0].TLSContext = "pbx.test", "tls", "carrier"
	routes := mustRender(t, c)["routes.cfg"]
	// the end of an old probe of the address before a move does not remove what a later one has seen there
	inOrder(t, between(block(t, routes, "event_route[uac:reply] {"), `== "tlso|") {`, "\n\t}\n"), `$var(tk) = $var(tn) + "|" + $(uac_req(evparam){s.select,2,|});`,
		"if ($uac_req(evtype) == 2 && $sht(tlsok=>$var(tk)) != $null) {", "return;", "route(TLSNAME);", "$sht(tlsok=>$var(tk)) = $null;")
	probe := block(t, routes, "route[TLSPROBE] {")
	inOrder(t, probe, `$sht(dnsname=>pbx.test) =~ "[.:]"`, `$uac_req(ruri) = "sip:pbx.test:`, "$var(dnsa) = $sht(dnsname=>pbx.test);", `$uac_req(ouri) = "sip:" + $var(dnsa) + ":`, "uac_req_send();", "$uac_req(ouri) = $null;")
}

// The Route of a call that keeps its service URN has the host name of the trunk, not the address it is sent to; with alternates it is the address of the attempt.
func TestTheRouteOfALoSTCallHasTheNameOfItsTrunk(t *testing.T) {
	r := lostFiles(t, func(c *config.Config) { c.Trunks[1].Host = "psap.example.org" })["routes.cfg"]
	h := hostPort(config.Trunk{Host: "psap.example.org", Port: lostRenderConfig().Trunks[1].Port})
	wantIn(t, "routes.cfg", r, `$avp(lrh) = "`+h+`";`)
	f := lostFiles(t, func(c *config.Config) {
		c.Trunks[1].Host = "198.51.100.66"
		c.Trunks[1].Alternates = []config.Alternate{{Host: "198.51.100.88", Port: 5060}}
	})
	if strings.Contains(f["routes.cfg"], `$avp(lrh) = "198`) || !strings.Contains(f["routes.cfg"], "$(avp(lrh)[*]) = $null;") {
		t.Error("the Route of a trunk with alternates does not name the address of the attempt")
	}
	inOrder(t, block(t, f["kamailio.cfg"], "branch_route[LOST_ROUTE] {"), "if ($avp(lrh) != $null) {", "<sip:$avp(lrh);", "} else {", "<sip:$dd:$dp;")
}

// The old address comes before every other destination, and a configuration without a host name has nothing of it.
func TestTheOldAddressComesBeforeTheNextDestination(t *testing.T) {
	c := failingOver()
	c.Trunks[0].Host, c.Trunks[0].Sources = "trunk.example.com", []string{"203.0.113.9"}
	f := mustRender(t, c)
	inOrder(t, block(t, f["kamailio.cfg"], "failure_route[MEDIA_FAIL] {"), "$dlg_var(progress) == $null && ($dlg_var(dnsu) != $null)", "route(DNS_MOVE);", "t_relay()", "route(ROUTE_MOVE);")
	for i := range c.Trunks {
		c.Trunks[i].Host = fmt.Sprintf("203.0.113.%d", i+1)
	}
	for name, text := range mustRender(t, c) {
		if strings.Contains(text, "DNS_MOVE") || strings.Contains(text, "dnsu") {
			t.Errorf("%s", name)
		}
	}
}

// An emergency call leaves the new address after every refusal but "busy" and "cancelled" (owner's decision: the new address first, then the old one); any other
// call only after the replies that say nothing about the call. A demand for a password is noted for the
// caller, and does not keep the call from the next destination.
func TestAnEmergencyCallLeavesTheNewAddressAfterAnyRefusal(t *testing.T) {
	c := failingOver()
	c.Trunks[0].Host, c.Trunks[0].Sources = "trunk.example.com", []string{"203.0.113.9"}
	fail := block(t, mustRender(t, c)["kamailio.cfg"], "failure_route[MEDIA_FAIL] {")
	inOrder(t, fail, "if (is_method(\"INVITE\") && !t_is_canceled() && $dlg_var(progress) == $null && ($dlg_var(dnsu) != $null)",
		`|| ((isflagset(2) || isflagset(5)) && t_check_status("^[456]") && !t_check_status("486|487|600")))`,
		`if ((isflagset(2) || isflagset(5)) && t_check_status("401|407")) {`, `$avp(dnsauth) = "" + $T_reply_code;`, "route(DNS_MOVE);",
		"t_reset_fr();", "if ((isflagset(2) || isflagset(5)) && !t_branch_timeout()) {\n\t\t\tt_set_fr(0, 3000);", "t_relay()", "exit;",
		"if ($dlg_var(rn1) != $null", ` || ($avp(dnsauth) != $null && !t_check_status("^3|486|487|600")))) {`,
		// the demand is dropped only for a destination that can take the call, and is there again when nothing could be sent to it
		"route(ROUTE_MOVE);\n\t\twhile ($var(ovok) == 1) {", "$var(demanded) = $avp(dnsauth);", "$avp(dnsauth) = $null;", "t_relay()", "exit;", "$avp(dnsauth) = $var(demanded);", "route(ROUTE_MOVE);",
		`if ($avp(dnsauth) != $null && $avp(dnsdemand) != "" && !t_is_canceled() && $dlg_var(progress) == $null && !t_check_status("^3|401|407|486|487|600")) {`, `t_reply("407"`)
	// with no_progress_seconds too, an old address that says it is working has the ring time
	c.Timers.NoProgressSeconds = 5
	fail = block(t, mustRender(t, c)["kamailio.cfg"], "failure_route[MEDIA_FAIL] {")
	inOrder(t, fail, fmt.Sprintf("!t_branch_timeout()) {\n\t\t\tt_set_fr(%d, 3000);", c.Timers.Ring()*1000))
}

// $var() is kept from one packet to the next of the same process: a trunk with an IP address must not get the second address of the trunk of the call before.
func TestATrunkWithoutANameHasNoSecondAddress(t *testing.T) {
	c := namedTrunk("192.0.2.1")
	c.Trunks = append(c.Trunks, config.Trunk{Name: "ip", Host: "192.0.2.77", Port: 5060, Transport: "udp"})
	routes := mustRender(t, c)["routes.cfg"]
	begins := 0
	for _, r := range []string{"route[DISPATCH] {", "route[DISPATCH_OVF] {"} {
		if !strings.Contains(routes, r) {
			continue
		}
		begins++
		if before, _, _ := strings.Cut(block(t, routes, r), "if ("); !strings.Contains(before, "\t$var(dnsk) = \"\";\n") {
			t.Errorf("%s does not begin without a second address:\n%s", r, before)
		}
	}
	if begins == 0 {
		t.Error("no route sets a trunk")
	}
}

// The same for a call routed by location that moves to the default trunk.
func TestTheDemandStaysWhenTheDefaultTrunkCannotTakeTheCall(t *testing.T) {
	cfg, _ := overflowFiles(t, func(c *config.Config) { c.Trunks[1].Host = "psap.example.org" })
	inOrder(t, block(t, cfg, "failure_route[MEDIA_FAIL] {"), `$avp(dnsauth) = "" + $T_reply_code;`,
		"route(LOST_MOVE);\n\t\tif ($var(ovok) == 1) {", "$var(demanded) = $avp(dnsauth);", "$avp(dnsauth) = $null;", "t_relay()", "exit;", "$avp(dnsauth) = $var(demanded);", `t_reply("407"`)
}
