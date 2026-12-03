// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// twoAddresses is base() with a second signaling address of the other family and a trunk that sends from it.
func twoAddresses() config.Config {
	c := base()
	c.Trunks[1].Host = "198.51.100.9" // with listeners of both families a trunk is an IP address
	c.Listen.Addresses = []string{"2001:db8::10"}
	c.Trunks = append(c.Trunks, config.Trunk{Name: "v6", Host: "2001:db8:99::1", Port: 5060, Transport: "udp", LocalAddress: "2001:db8::10"})
	c.Routes = append(c.Routes, config.Route{Name: "v6", Prefix: "44", Trunk: "v6"})
	return c
}

func TestEveryListenAddressGetsItsListeners(t *testing.T) {
	k := mustRender(t, twoAddresses())["kamailio.cfg"]
	for _, want := range []string{"\nlisten=udp:192.0.2.10:5060\n", "\nlisten=tcp:192.0.2.10:5060\n", "\nlisten=udp:[2001:db8::10]:5060\n", "\nlisten=tcp:[2001:db8::10]:5060\n", "\ndns_try_ipv6=yes\n"} {
		if !strings.Contains(k, want) {
			t.Errorf("no %q", strings.TrimSpace(want))
		}
	}
}

func TestATrunkSendsFromItsLocalAddressAndTheDialogRemembersBothSockets(t *testing.T) {
	r := mustRender(t, twoAddresses())
	routes := r["routes.cfg"] + r["kamailio.cfg"]
	// each trunk has its socket: the trunk of the second address sends from it
	if !strings.Contains(r["routes.cfg"], `$var(tsock) = "udp:[2001:db8::10]:5060";`) || !strings.Contains(r["routes.cfg"], `$var(tsock) = "udp:192.0.2.10:5060";`) {
		t.Errorf("the sockets of the trunks:\n%s", r["routes.cfg"])
	}
	for _, want := range []string{
		`$dlg_var(tsock) = $var(tsock);`,     // what the trunk's messages leave by, for the whole dialog
		`$dlg_var(csock)`,                    // what the caller's messages leave by: the socket its INVITE came in on
		`set_send_socket("$dlg_var(tsock)")`, // toward the trunk
		`set_send_socket("$dlg_var(csock)")`, // toward the caller
	} {
		if !strings.Contains(routes, want) {
			t.Errorf("no %s", want)
		}
	}
	// an IPv6 receive address is bracketed in a socket
	if !strings.Contains(r["kamailio.cfg"], `"[" + $Ri + "]"`) {
		t.Error("an IPv6 receive address is not bracketed in the socket name")
	}
}

func TestAConfigurationWithOneListenAddressIsRenderedAsItAlwaysWas(t *testing.T) {
	r := mustRender(t, base())
	all := r["routes.cfg"] + r["kamailio.cfg"]
	for _, no := range []string{"set_send_socket", "tsock", "csock"} {
		if strings.Contains(all, no) {
			t.Errorf("a single listener has %q in its configuration", no)
		}
	}
}

func TestTheTLSListenerOfEveryAddressHasItsProfile(t *testing.T) {
	c := withTLS()
	c.Trunks[1].Host = "198.51.100.9" // with listeners of both families a trunk is an IP address
	c.Listen.Addresses = []string{"2001:db8::10"}
	r := mustRender(t, c)
	if !strings.Contains(r["kamailio.cfg"], "\nlisten=tls:[2001:db8::10]:5061\n") {
		t.Error("no TLS listener on the second address")
	}
	tls := r["tls.cfg"]
	for _, want := range []string{"[server:192.0.2.10:5061]", "[server:[2001:db8::10]:5061]"} {
		if !strings.Contains(tls, want) {
			t.Errorf("tls.cfg has no %s:\n%s", want, tls)
		}
	}
}

func TestTheSlice4aReviewFindingsAreInTheScript(t *testing.T) {
	r := mustRender(t, twoAddresses())
	k, routes := r["kamailio.cfg"], r["routes.cfg"]
	// a trunk's messages are believed only on the address of its own link, and the caller's in-dialog requests only on the one its INVITE came in on
	if !strings.Contains(routes, `$var(tloc) = "192.0.2.10";`) || !strings.Contains(routes, `$Ri != $dlg_var(tloc)`) {
		t.Errorf("the trunk's sources are trusted on any listener:\n%s", routes)
	}
	if !strings.Contains(k, `$Ri != $dlg_var(cri)`) || !strings.Contains(k, `$dlg_var(cri) = $Ri;`) {
		t.Error("the caller's in-dialog requests are accepted on any listener")
	}
	// the probes leave from the trunk's address; the retransmitted 2xx by the caller's socket; the send socket is checked; $var(tsock) is reset
	late := k[strings.Index(k, "# Replay the SDP the caller was already given"):]
	if !strings.Contains(late[:strings.Index(late, "onreply_route[MEDIA_REPLY]")], `set_send_socket("$dlg_var(csock)")`) {
		t.Error("a retransmitted 2xx is forwarded from whatever socket the worker has, not the caller's")
	}
	if !strings.Contains(k, `$var(sockok)`) || strings.Contains(k, "\n\t\t\tset_send_socket(\"$dlg_var(tsock)\");\n") {
		t.Error("set_send_socket is not checked: a socket that does not exist falls back to the default one, silently")
	}
	if !strings.Contains(routes, `$var(tsock) = "";`) {
		t.Error("$var(tsock) is not reset: a branch with no socket inherits the last call's")
	}
	if !strings.Contains(k, `address-family=`) {
		t.Error("no address family flag for the relay: an IPv4 caller and an IPv6 trunk get an IPv4 address in the SDP")
	}
}

func TestTheProbesOfATrunkLeaveFromItsLocalAddress(t *testing.T) {
	c := twoAddresses()
	c.Trunks[2].Alternates = []config.Alternate{{Host: "2001:db8:99::2", Port: 5060}}
	r := mustRender(t, c)["routes.cfg"]
	if !strings.Contains(r, `$uac_req(sock) = "udp:[2001:db8::10]:5060";`) {
		t.Errorf("the address probe of a trunk with alternates does not leave from its local address:\n%s", r)
	}
	ct := twoAddresses()
	ct.Listen.TLSPort, ct.Listen.TLSContext = 5061, "server"
	ct.TLSContexts = []config.TLSContext{
		{Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key", CAFile: "/etc/osbc/tls/c.pem", VerifyClient: "required"},
		{Name: "carrier", CAFile: "/etc/osbc/tls/carrier-ca.pem", CertificateFile: "/etc/osbc/tls/client.crt", PrivateKeyFile: "/etc/osbc/tls/client.key"},
	}
	ct.Trunks[1] = config.Trunk{Name: "pbx", Host: "2001:db8:77::1", Port: 5071, Transport: "tls", TLSContext: "carrier", LocalAddress: "2001:db8::10"}
	if tp := mustRender(t, ct)["routes.cfg"]; !strings.Contains(tp, `$uac_req(sock) = "tls:[2001:db8::10]:5061";`) {
		t.Errorf("the TLS probe does not leave from the trunk's local address:\n%s", tp)
	}
}

func TestATrunkSourceIsTrustedOnTheAddressOfItsOwnLinkOnly(t *testing.T) {
	c := twoAddresses()
	c.Trunks[0].Sources = []string{"203.0.113.7"}
	c.Trunks[2].Sources = []string{"2001:db8:99::7"}
	c.Security.AllowedSources = []string{"198.51.100.9"}
	r := mustRender(t, c)
	all := r["routes.cfg"] + r["kamailio.cfg"]
	for _, want := range []string{
		"$sht(trusted=>203.0.113.7@192.0.2.10) = 1;",
		"$sht(trusted=>2001:db8:99::7@2001:db8::10) = 1;",
		"$sht(trusted=>198.51.100.9) = 1;", // the allowed list is not bound to a link
		`$var(sk) = $si + "@" + $Ri;`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(all, "$sht(trusted=>203.0.113.7) = 1;") {
		t.Error("a trunk's source is trusted on every listener")
	}
	// with one listener the table is as it was
	one := mustRender(t, base())["routes.cfg"] + mustRender(t, base())["kamailio.cfg"]
	if strings.Contains(one, "$sht(trusted=>$var(sk))") {
		t.Error("a single listener has the bound lookup")
	}
}

// twoLinksCfg is two listen addresses on two links, each with its media address, and a trunk on each.
func twoLinksCfg() config.Config {
	c := base()
	c.Listen.Addresses = []string{"198.51.100.10"}
	c.RTPEngine.MediaAddresses = []string{"192.0.2.11", "198.51.100.11"}
	c.Interfaces = []config.Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
		{Name: "eno3", Kind: "ethernet", Role: "service", Addresses: []string{"198.51.100.10/24", "198.51.100.11/24"}, Gateway: "198.51.100.1"},
	}
	c.Trunks = []config.Trunk{
		{Name: "carrier-a", Host: "203.0.113.5", Port: 5060, Transport: "udp"},
		{Name: "carrier-b", Host: "198.51.100.77", Port: 5060, Transport: "udp", LocalAddress: "198.51.100.10"},
	}
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}, {Name: "two", Prefix: "2", Trunk: "carrier-b"}}
	return c
}

func TestEachMediaAddressIsAnInterfaceOfTheRelayWithAName(t *testing.T) {
	r := mustRender(t, twoLinksCfg())
	if !strings.Contains(r["rtpengine.conf"], "\ninterface = m0/192.0.2.11;m1/198.51.100.11\n") {
		t.Errorf("the relay's interfaces:\n%s", r["rtpengine.conf"])
	}
	// with one media address, or one listen address, the file is as it was
	one := mustRender(t, base())["rtpengine.conf"]
	if strings.Contains(one, "m0/") {
		t.Errorf("a single realm has names:\n%s", one)
	}
}

func TestACallKnowsTheRealmsOfBothSidesAndTheRelayIsToldTheDirection(t *testing.T) {
	r := mustRender(t, twoLinksCfg())
	routes, k := r["routes.cfg"], r["kamailio.cfg"]
	if !strings.Contains(routes, `$var(trealm) = "m0";`) || !strings.Contains(routes, `$var(trealm) = "m1";`) {
		t.Errorf("the realm of each trunk:\n%s", routes)
	}
	for _, want := range []string{
		`route[CREALM] {`, `if ($Ri == "198.51.100.10") {`, `$var(cr) = "m1";`, // the realm of what came in on a listener
		`$dlg_var(crealm) = $var(cr);`, `$dlg_var(trealm) = $var(trealm);`,
		`" direction=" + $dlg_var(crealm) + " direction=" + $dlg_var(trealm)`, // from the caller: its realm, then the trunk's
		`" direction=" + $dlg_var(trealm) + " direction=" + $dlg_var(crealm)`, // from the trunk: the other way round
	} {
		if !strings.Contains(k, want) && !strings.Contains(routes, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(mustRender(t, base())["kamailio.cfg"], "direction=") {
		t.Error("a single realm has direction flags")
	}
}

func TestATrunkWithItsOwnMediaAddressUsesItsRealm(t *testing.T) {
	c := twoLinksCfg()
	c.Trunks[1].MediaAddress = "192.0.2.11" // a media address of another link: the trunk is reached through that network
	routes := mustRender(t, c)["routes.cfg"]
	i := strings.Index(routes, "# trunk carrier-b")
	if !strings.Contains(routes[i:i+800], `$var(trealm) = "m0";`) {
		t.Errorf("trunk b with media_address 192.0.2.11 is not in the realm m0:\n%s", routes[i:])
	}
}
