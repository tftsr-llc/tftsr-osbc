// SPDX-License-Identifier: AGPL-3.0-only

package hostnet

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// model is a management bond, a service VLAN with IPv4 and IPv6 addresses and the default route, and an HA NIC.
func model() []config.Interface {
	return []config.Interface{
		{Name: "eno1", Kind: "ethernet", MAC: "ac:1f:6b:00:00:01"},
		{Name: "eno2", Kind: "ethernet"},
		{Name: "bond0", Kind: "bond", Members: []string{"eno1", "eno2"}, BondMode: "802.3ad", Role: "management", Addresses: []string{"10.0.0.5/24"},
			Gateway: "10.0.0.1", AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno3", Kind: "ethernet"},
		{Name: "eno3.100", Kind: "vlan", Parent: "eno3", VLANID: 100, Role: "service", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24", "2001:db8::11/64"},
			Gateway: "192.0.2.1", Gateway6: "2001:db8::1", DefaultRoute: true, MTU: 1400},
		{Name: "eno4", Kind: "ethernet", Role: "ha", Addresses: []string{"172.16.0.1/30"}},
	}
}

func files(t *testing.T, m []config.Interface) map[string]string {
	t.Helper()
	f, err := Keyfiles(m)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func section(t *testing.T, doc, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)\[` + regexp.QuoteMeta(name) + `\]\n(.*?)(\n\[|$)`).FindStringSubmatch(doc)
	if m == nil {
		t.Fatalf("no [%s] in:\n%s", name, doc)
	}
	return m[1]
}

func TestEveryLinkOfTheModelGetsOneKeyfileNamedAfterIt(t *testing.T) {
	f := files(t, model())
	for _, n := range []string{"eno1", "eno2", "bond0", "eno3", "eno3.100", "eno4"} {
		if _, ok := f["osbc-"+n+".nmconnection"]; !ok {
			t.Errorf("no keyfile for %s in %v", n, keys(f))
		}
	}
	if len(f) != 6 {
		t.Errorf("%v", keys(f))
	}
}

func keys(m map[string]string) []string {
	var k []string
	for n := range m {
		k = append(k, n)
	}
	return k
}

func TestAddressesAreManualAndNothingIsLeftToDHCPOrRouterAdvertisements(t *testing.T) {
	f := files(t, model())
	svc := f["osbc-eno3.100.nmconnection"]
	v4, v6 := section(t, svc, "ipv4"), section(t, svc, "ipv6")
	for _, want := range []string{"method=manual", "address1=192.0.2.10/24,192.0.2.1", "address2=192.0.2.11/24", "ignore-auto-routes=true", "ignore-auto-dns=true"} {
		if !strings.Contains(v4, want) {
			t.Errorf("ipv4 lacks %q:\n%s", want, v4)
		}
	}
	for _, want := range []string{"method=manual", "address1=2001:db8::11/64,2001:db8::1", "ignore-auto-routes=true", "ignore-auto-dns=true", "addr-gen-mode=eui64"} {
		if !strings.Contains(v6, want) {
			t.Errorf("ipv6 lacks %q:\n%s", want, v6)
		}
	}
	// a link with no IPv6 address has IPv6 disabled: a router advertisement cannot give it an address or a default route
	if got := section(t, f["osbc-eno4.nmconnection"], "ipv6"); !strings.Contains(got, "method=disabled") {
		t.Errorf("the HA link's IPv6:\n%s", got)
	}
	if strings.Contains(f["osbc-eno4.nmconnection"], "auto") && !strings.Contains(f["osbc-eno4.nmconnection"], "autoconnect") {
		t.Errorf("auto somewhere in the HA keyfile:\n%s", f["osbc-eno4.nmconnection"])
	}
	for n, doc := range f {
		if regexp.MustCompile(`method=(auto|dhcp|link-local|shared)`).MatchString(doc) {
			t.Errorf("%s leaves an address to a protocol:\n%s", n, doc)
		}
	}
}

func TestOnlyTheLinkThatHasTheDefaultRouteMayMakeOne(t *testing.T) {
	f := files(t, model())
	for n, doc := range f {
		def := n == "osbc-eno3.100.nmconnection"
		for _, sec := range []string{"ipv4", "ipv6"} {
			got := strings.Contains(section(t, doc, sec), "never-default=true")
			if sec == "ipv6" && !strings.Contains(section(t, doc, sec), "method=manual") {
				continue // a disabled family has no route
			}
			if got == def {
				t.Errorf("%s %s never-default=%v: a connection with a gateway is a default route candidate unless it says otherwise", n, sec, got)
			}
		}
	}
}

func TestABondAndItsMembersAndAVLANAreWrittenAsNetworkManagerExpectsThem(t *testing.T) {
	f := files(t, model())
	bond := f["osbc-bond0.nmconnection"]
	for _, want := range []string{"type=bond", "interface-name=bond0"} {
		if !strings.Contains(section(t, bond, "connection"), want) {
			t.Errorf("bond connection lacks %q", want)
		}
	}
	if !strings.Contains(section(t, bond, "bond"), "mode=802.3ad") {
		t.Errorf("bond mode:\n%s", bond)
	}
	for _, m := range []string{"eno1", "eno2"} {
		c := section(t, f["osbc-"+m+".nmconnection"], "connection")
		if !strings.Contains(c, "master=bond0") || !strings.Contains(c, "slave-type=bond") || !strings.Contains(c, "interface-name="+m) {
			t.Errorf("member %s:\n%s", m, c)
		}
	}
	if !strings.Contains(section(t, f["osbc-eno1.nmconnection"], "ethernet"), "mac-address=AC:1F:6B:00:00:01") {
		t.Errorf("the MAC pins the NIC:\n%s", f["osbc-eno1.nmconnection"])
	}
	vl := f["osbc-eno3.100.nmconnection"]
	if !strings.Contains(section(t, vl, "connection"), "type=vlan") || !strings.Contains(section(t, vl, "vlan"), "id=100") || !strings.Contains(section(t, vl, "vlan"), "parent=eno3") {
		t.Errorf("vlan:\n%s", vl)
	}
	if !strings.Contains(section(t, vl, "ethernet"), "mtu=1400") {
		t.Errorf("mtu:\n%s", vl)
	}
	// a link that only carries others has no address of any family
	if !strings.Contains(section(t, f["osbc-eno3.nmconnection"], "ipv4"), "method=disabled") || !strings.Contains(section(t, f["osbc-eno3.nmconnection"], "ipv6"), "method=disabled") {
		t.Errorf("the VLAN's parent:\n%s", f["osbc-eno3.nmconnection"])
	}
}

func TestEachConnectionHasAStableUUIDOfItsOwn(t *testing.T) {
	a, b := files(t, model()), files(t, model())
	seen := map[string]string{}
	for n, doc := range a {
		u := regexp.MustCompile(`(?m)^uuid=([0-9a-f-]{36})$`).FindStringSubmatch(doc)
		if u == nil {
			t.Fatalf("%s has no uuid", n)
		}
		if other := seen[u[1]]; other != "" {
			t.Errorf("%s and %s share a uuid", n, other)
		}
		seen[u[1]] = n
		if b[n] != doc {
			t.Errorf("%s changes between renders", n)
		}
	}
}

func TestNothingFromTheModelCanBreakOutOfAValue(t *testing.T) {
	m := model()
	m[0].Name = "eno1\n[ipv4]\nmethod=auto" // the validator refuses this; the renderer must not depend on that
	if _, err := Keyfiles(m); err == nil {
		t.Fatal("a name with a newline was written into a keyfile")
	}
	m = model()
	m[4].Addresses = []string{"192.0.2.10/24\naddress2=1.1.1.1/8"}
	if _, err := Keyfiles(m); err == nil {
		t.Fatal("an address with a newline was written into a keyfile")
	}
}

func TestAnEmptyModelRendersNothing(t *testing.T) {
	if f := files(t, nil); len(f) != 0 {
		t.Fatalf("%v", keys(f))
	}
}

func TestKeyfilesAreWrittenForRootOnly(t *testing.T) {
	if FileMode != 0o600 {
		t.Fatalf("%o: a keyfile may hold secrets for other connection types and NetworkManager refuses readable ones", FileMode)
	}
}

// twoServiceLinks is model() with a second service link that has a gateway and is not the default route.
func twoServiceLinks() []config.Interface {
	m := model()
	return append(m, config.Interface{Name: "eno5", Kind: "ethernet", Role: "service", Addresses: []string{"198.51.100.10/24", "2001:db8:51::10/64"},
		Gateway: "198.51.100.1", Gateway6: "2001:db8:51::1"})
}

func TestALinkThatIsNotTheDefaultRouteAndHasAGatewayRoutesItsOwnTraffic(t *testing.T) {
	f := files(t, twoServiceLinks())
	doc := f["osbc-eno5.nmconnection"]
	v4, v6 := section(t, doc, "ipv4"), section(t, doc, "ipv6")
	tab := regexp.MustCompile(`(?m)^route1_options=table=(\d+)$`).FindStringSubmatch(v4)
	if tab == nil {
		t.Fatalf("no route table for the link:\n%s", v4)
	}
	// the link's own default route is in its own table (the main table keeps the connected route, so that anything on the link's network is reached),
	// and what the SBC sends from an address of the link goes by that table
	for _, want := range []string{"route1=0.0.0.0/0,198.51.100.1", "routing-rule1=priority " + strconv.Itoa(RulePriority) + " from 198.51.100.10/32 table " + tab[1], "route2=198.51.100.0/24", "route2_options=table=" + tab[1], "never-default=true"} {
		if !strings.Contains(v4, want) {
			t.Errorf("ipv4 lacks %q:\n%s", want, v4)
		}
	}
	for _, want := range []string{"route1=::/0,2001:db8:51::1", "route1_options=table=" + tab[1], "routing-rule1=priority " + strconv.Itoa(RulePriority) + " from 2001:db8:51::10/128 table " + tab[1], "never-default=true"} {
		if !strings.Contains(v6, want) {
			t.Errorf("ipv6 lacks %q:\n%s", want, v6)
		}
	}
	if strings.Contains(doc, "route-table=") {
		t.Error("route-table moves the connected route out of the main table too")
	}
}

func TestTheDefaultRouteLinkAndALinkWithNoGatewayUseTheMainTable(t *testing.T) {
	f := files(t, twoServiceLinks())
	for _, n := range []string{"eno3.100", "eno4", "eno1", "eno3"} { // the default route link, the HA link, and links that only carry others
		doc := f["osbc-"+n+".nmconnection"]
		if strings.Contains(doc, "route1_options") || strings.Contains(doc, "routing-rule") {
			t.Errorf("%s has a table of its own:\n%s", n, doc)
		}
	}
}

func TestEachLinkWithATableHasADifferentOne(t *testing.T) {
	m := twoServiceLinks()
	m = append(m, config.Interface{Name: "eno6", Kind: "ethernet", Role: "service", Addresses: []string{"203.0.113.10/24"}, Gateway: "203.0.113.1"})
	seen := map[string]string{}
	for n, doc := range files(t, m) {
		tab := regexp.MustCompile(`(?m)^route1_options=table=(\d+)$`).FindStringSubmatch(doc)
		if tab == nil {
			continue
		}
		if prev := seen[tab[1]]; prev != "" {
			t.Errorf("%s and %s share the table %s", n, prev, tab[1])
		}
		seen[tab[1]] = n
		if v, _ := strconv.Atoi(tab[1]); v < 28000 || v >= 30000 {
			t.Errorf("%s: table %s is not in the range kept for the links", n, tab[1])
		}
	}
	if len(seen) != 3 { // the management link has a gateway and is not the default route either
		t.Errorf("%v", seen)
	}
}

func TestATableDoesNotChangeWhenAnotherLinkIsAddedOrTheOrderChanges(t *testing.T) {
	tab := func(m []config.Interface, name string) string {
		return regexp.MustCompile(`(?m)^route1_options=table=(\d+)$`).FindStringSubmatch(files(t, m)[FileName(name)])[1]
	}
	a := twoServiceLinks()
	before := tab(a, "eno5")
	b := append([]config.Interface{{Name: "eno7", Kind: "ethernet", Role: "service", Addresses: []string{"203.0.113.10/24"}, Gateway: "203.0.113.1"}}, a...)
	if got := tab(b, "eno5"); got != before {
		t.Errorf("adding a link at the front moved the table of eno5 from %s to %s", before, got)
	}
	c := append([]config.Interface(nil), a...)
	c[len(c)-1], c[0] = c[0], c[len(c)-1]
	if got := tab(c, "eno5"); got != before {
		t.Errorf("reordering moved the table of eno5 from %s to %s", before, got)
	}
}

// What the SBC sends from a virtual address goes by the table of the link that holds it, as what it sends from the link's own addresses does.
func TestAVirtualAddressOfALinkRoutesByTheTableOfTheLink(t *testing.T) {
	links := twoServiceLinks()
	for i := range links {
		if links[i].Name == "eno5" {
			links[i] = withVirtual(links[i], "198.51.100.20", "2001:db8:51::20")
		}
	}
	doc := files(t, links)["osbc-eno5.nmconnection"]
	v4, v6 := section(t, doc, "ipv4"), section(t, doc, "ipv6")
	tab := regexp.MustCompile(`(?m)^route1_options=table=(\d+)$`).FindStringSubmatch(v4)
	if tab == nil {
		t.Fatalf("no table:\n%s", v4)
	}
	if !strings.Contains(v4, "routing-rule2=priority "+strconv.Itoa(RulePriority)+" from 198.51.100.20/32 table "+tab[1]) {
		t.Errorf("ipv4:\n%s", v4)
	}
	if !strings.Contains(v6, "routing-rule2=priority "+strconv.Itoa(RulePriority)+" from 2001:db8:51::20/128 table "+tab[1]) {
		t.Errorf("ipv6:\n%s", v6)
	}
	// a link with no table of its own (the default route, or no gateway) has no rule, and the address is not written as an address of the link
	for name, d := range files(t, links) {
		if name != "osbc-eno5.nmconnection" && (strings.Contains(d, "198.51.100.20") || strings.Contains(d, "2001:db8:51::20")) {
			t.Errorf("%s:\n%s", name, d)
		}
	}
	if strings.Contains(v4, "address1=198.51.100.20") || strings.Contains(v4, "198.51.100.20/24") {
		t.Errorf("the virtual address is written as an address of the link (the HA service holds it):\n%s", v4)
	}
	// a text that is not an address does not get through NetworkLinks, so it never reaches a keyfile
	if v := withVirtual(links[len(links)-1], "198.51.100.20\nmalicious=1").VirtualOnLink(); len(v) != 0 {
		t.Errorf("%q", v)
	}
}

// withVirtual is the link as NetworkLinks makes it for a pair whose virtual addresses are these (they are on the link's network).
func withVirtual(l config.Interface, addrs ...string) config.Interface {
	var vips []string
	for _, a := range addrs {
		if strings.Contains(a, ":") {
			vips = append(vips, a+"/64")
		} else {
			vips = append(vips, a+"/24")
		}
	}
	c := config.Config{Interfaces: []config.Interface{l}, HA: &config.HA{VIPs: vips}}
	return c.NetworkLinks()[0]
}
