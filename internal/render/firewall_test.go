// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// nicConfig is base() on three links: a management bond, a service VLAN with the SIP and media addresses (192.0.2.10 and 2001:db8::11), an HA NIC.
func nicConfig() config.Config {
	c := base()
	c.Listen = config.Listen{Address: "192.0.2.10", UDPPort: 5060, TCPPort: 5060}
	c.RTPEngine.MediaAddresses = []string{"192.0.2.11", "2001:db8::11"}
	c.Interfaces = []config.Interface{
		{Name: "eno1", Kind: "ethernet"},
		{Name: "eno2", Kind: "ethernet"},
		{Name: "bond0", Kind: "bond", Members: []string{"eno1", "eno2"}, Role: "management", Addresses: []string{"10.0.0.5/24"},
			AllowedSources: []string{"10.0.0.0/24", "203.0.113.7"}, HTTPSPort: 8443, SSHPort: 22},
		{Name: "eno3", Kind: "ethernet"},
		{Name: "eno3.100", Kind: "vlan", Parent: "eno3", VLANID: 100, Role: "service",
			Addresses: []string{"192.0.2.10/24", "192.0.2.11/24", "2001:db8::11/64"}, Gateway: "192.0.2.1", Gateway6: "fe80::1", DefaultRoute: true},
		{Name: "eno4", Kind: "ethernet", Role: "ha", Addresses: []string{"172.16.0.1/30"}},
	}
	return c
}

// chainOf returns the rules of the chain written for a link.
func chainOf(t *testing.T, rules, link string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)\t# link ` + regexp.QuoteMeta(link) + `: [a-z]+\n\tchain link_\d+ \{\n(.*?)\n\t\}`).FindStringSubmatch(rules)
	if m == nil {
		t.Fatalf("no chain for the link %q in:\n%s", link, rules)
	}
	return m[1]
}

func firewall(t *testing.T, c config.Config) string {
	t.Helper()
	files, err := Kamailio(c)
	if err != nil {
		t.Fatal(err)
	}
	return files["osbc.nft"]
}

func TestNoInterfacesMeansNoFirewallFile(t *testing.T) {
	files, err := Kamailio(base())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["osbc.nft"]; ok {
		t.Fatal("a configuration without interfaces must leave the host's firewall alone")
	}
}

func TestTheRulesReplaceOurTableAtomicallyAndDropWhatIsNotAllowed(t *testing.T) {
	r := firewall(t, nicConfig())
	// the table is created, then deleted, then made again in the same file: nft applies one file as one transaction, so there is no moment
	// without rules, and a rule that nft refuses leaves the old table as it was
	want := "table inet osbc\ndelete table inet osbc\ntable inet osbc {"
	if !strings.Contains(r, want) {
		t.Fatalf("the table is not replaced in one step:\n%s", r)
	}
	// the input chain runs before the media relay's own input chain (priority 0, in the table ip filter): with the kernel forwarding module the relay
	// takes a packet in the kernel, so a packet this chain drops must be dropped before the relay sees it; the priority is set, not left to the order
	// in which the two tables were loaded
	for _, s := range []string{
		"type filter hook input priority -100; policy drop;",
		`iifname "lo" accept`,
		"ct state invalid drop",
		"ct state established,related accept",
	} {
		if !strings.Contains(r, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Contains(r, "input priority filter; policy accept") || strings.Contains(r, "flush ruleset") {
		t.Error("the rules must not touch what is not ours or accept by default")
	}
	// forwarding is dropped only from the links this model names: a host that runs containers with published ports keeps its own
	if !strings.Contains(r, "type filter hook forward priority filter; policy accept;\n\t\tiifname { \"bond0\", \"eno3.100\", \"eno4\" } drop") {
		t.Errorf("forward chain:\n%s", r)
	}
	if r != firewall(t, nicConfig()) {
		t.Error("the same configuration gives different rules")
	}
}

func TestTheManagementLinkAcceptsOnlyTheAPIAndSSHFromTheAllowedSourcesToItsOwnAddresses(t *testing.T) {
	c := chainOf(t, firewall(t, nicConfig()), "bond0")
	for _, s := range []string{
		"ip saddr { 10.0.0.0/24, 203.0.113.7/32 } ip daddr { 10.0.0.5 } tcp dport { 22, 8443 } accept",
	} {
		if !strings.Contains(c, s) {
			t.Errorf("missing %q in:\n%s", s, c)
		}
	}
	for _, no := range []string{"5060", "16384", "ip6 saddr {", "ip6 daddr"} {
		if strings.Contains(c, no) {
			t.Errorf("the management link has %q:\n%s", no, c)
		}
	}
	// a custom port is the one in the rule, the default is not also opened
	cfg := nicConfig()
	cfg.Interfaces[2].HTTPSPort, cfg.Interfaces[2].SSHPort = 9443, 2222
	c = chainOf(t, firewall(t, cfg), "bond0")
	if !strings.Contains(c, "tcp dport { 2222, 9443 }") || strings.Contains(c, "8443") || strings.Contains(c, " 22,") {
		t.Errorf("ports:\n%s", c)
	}
}

func TestAnIPv6SourceGetsAnIPv6RuleToTheLinksIPv6AddressesOnly(t *testing.T) {
	cfg := nicConfig()
	cfg.Interfaces[2].Addresses = []string{"10.0.0.5/24", "2001:db8:1::5/64"}
	cfg.Interfaces[2].AllowedSources = []string{"2001:db8:1::/48"}
	c := chainOf(t, firewall(t, cfg), "bond0")
	if !strings.Contains(c, "ip6 saddr { 2001:db8:1::/48 } ip6 daddr { 2001:db8:1::5 } tcp dport { 22, 8443 } accept") {
		t.Errorf("no IPv6 rule:\n%s", c)
	}
	if strings.Contains(c, "ip saddr") {
		t.Errorf("an IPv4 rule for IPv6 sources only:\n%s", c)
	}
}

func TestAServiceLinkAcceptsTheSignalingAndMediaOnTheAddressesThatCarryThem(t *testing.T) {
	c := chainOf(t, firewall(t, nicConfig()), "eno3.100")
	for _, s := range []string{
		"ip daddr { 192.0.2.10 } udp dport 5060 accept",
		"ip daddr { 192.0.2.10 } tcp dport 5060 accept",
		"ip daddr { 192.0.2.11 } udp dport 16384-65535 accept",
		"ip6 daddr { 2001:db8::11 } udp dport 16384-65535 accept",
	} {
		if !strings.Contains(c, s) {
			t.Errorf("missing %q in:\n%s", s, c)
		}
	}
	for _, no := range []string{"8443", "dport 22", "dport { 22"} {
		if strings.Contains(c, no) {
			t.Errorf("a service link has %q:\n%s", no, c)
		}
	}
	// a SIP port is not opened on the media address (192.0.2.11), nor the media range on the SIP address
	if strings.Contains(c, "192.0.2.11 } udp dport 5060") || strings.Contains(c, "192.0.2.10 } udp dport 16384") {
		t.Errorf("ports on the wrong address:\n%s", c)
	}
}

func TestALinkThatCarriesOnlyOneKindOpensOnlyItsPorts(t *testing.T) {
	cfg := nicConfig()
	cfg.Interfaces = []config.Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Carries: []string{"signaling"}, Addresses: []string{"192.0.2.10/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
		{Name: "eno3", Kind: "ethernet", Role: "service", Carries: []string{"media"}, Addresses: []string{"198.51.100.11/24", "2001:db8::11/64"}, Gateway: "198.51.100.1"},
	}
	cfg.RTPEngine.MediaAddresses = []string{"198.51.100.11", "2001:db8::11"}
	rules := firewall(t, cfg)
	sig, media := chainOf(t, rules, "eno2"), chainOf(t, rules, "eno3")
	if !strings.Contains(sig, "5060") || strings.Contains(sig, "16384") {
		t.Errorf("signaling link:\n%s", sig)
	}
	if strings.Contains(media, "5060") || !strings.Contains(media, "16384-65535") {
		t.Errorf("media link:\n%s", media)
	}
}

func TestTheHALinkAcceptsNoServiceUntilItsPeerIsKnown(t *testing.T) {
	c := chainOf(t, firewall(t, nicConfig()), "eno4")
	if strings.Contains(c, "dport") {
		t.Errorf("the HA link accepts a port:\n%s", c)
	}
}

func TestEveryLinkAnswersPingAndNeighbourDiscoveryAndNothingElseUnasked(t *testing.T) {
	rules := firewall(t, nicConfig())
	for _, l := range []string{"bond0", "eno3.100", "eno4"} {
		c := chainOf(t, rules, l)
		for _, s := range []string{"icmp type {", "icmpv6 type {", "nd-neighbor-solicit", "nd-neighbor-advert", "packet-too-big", "limit rate", "mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } ip6 saddr fe80::/10 ip6 hoplimit 1 accept"} {
			if !strings.Contains(c, s) {
				t.Errorf("%s: missing %q:\n%s", l, s, c)
			}
		}
		// a router advertisement is taken only on a link that has an IPv6 router (gateway6): a rogue one elsewhere would give a default route
		if hasRA := strings.Contains(c, "nd-router-advert"); hasRA != (l == "eno3.100") {
			t.Errorf("%s: router advertisements accepted: %v", l, hasRA)
		}
		if strings.Contains(c, "nd-router-solicit") || strings.Contains(c, "nd-redirect") {
			t.Errorf("%s accepts what a host does not take:\n%s", l, c)
		}
	}
}

func TestEachRoledLinkHasAChainAndAnythingElseFallsToThePolicy(t *testing.T) {
	rules := firewall(t, nicConfig())
	for _, l := range []string{"bond0", "eno3.100", "eno4"} {
		if !regexp.MustCompile(`iifname "` + regexp.QuoteMeta(l) + `" jump link_\d+`).MatchString(rules) {
			t.Errorf("no jump for %s", l)
		}
	}
	for _, l := range []string{"eno1", "eno2", "eno3"} { // the NICs that only carry a bond or a VLAN
		if strings.Contains(rules, `"`+l+`"`) {
			t.Errorf("%s is a NIC with no role: it has no rule, so what arrives on it is dropped", l)
		}
	}
}

func TestTheMediaPortRangeOfTheFirewallIsTheRelaysRange(t *testing.T) {
	for _, s := range []string{"port-min = 16384", "port-max = 65535"} {
		if !strings.Contains(rtpengineTemplate, s) {
			t.Fatalf("the relay's range changed (%s): change MediaPortMin and MediaPortMax with it", s)
		}
	}
	if MediaPortMin != 16384 || MediaPortMax != 65535 {
		t.Fatal("the firewall's range is not the relay's")
	}
}

// The rules are only as good as their being loaded at boot and the helper being able to load them: these are the pieces of the image.
func TestThePackagingLoadsTheRulesAtBootAndLetsTheHelperLoadThem(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", p)) //nolint:gosec // fixed paths of the repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	unit := read("packaging/sbc/osbc-firewall.service")
	for _, want := range []string{
		"ConditionPathExists=" + FirewallPath, "ExecStartPre=/usr/sbin/nft -c -f " + FirewallPath, "ExecStart=/usr/sbin/nft -f " + FirewallPath,
		"ExecReload=/usr/sbin/nft -c -f " + FirewallPath, "ExecReload=/usr/sbin/nft -f " + FirewallPath, "After=local-fs.target systemd-sysctl.service nftables.service firewalld.service", "ConditionKernelCommandLine=!osbc.firewall=off",
		"Type=oneshot", "RemainAfterExit=yes",
		"Before=network-pre.target", "CapabilityBoundingSet=CAP_NET_ADMIN", "ProtectSystem=strict", "WantedBy=sysinit.target",
	} {
		if !strings.Contains(unit, want+"\n") {
			t.Errorf("osbc-firewall.service lacks %q", want)
		}
	}
	apply := read("packaging/sbc/osbc-apply.service")
	// the helper starts the unit that loads the rules; it has no capability of its own (a Kamailio check that it runs has none either)
	// the stop removes the table only when the file is gone (a restart must not leave a moment without rules)
	if !strings.Contains(unit, "\nExecStop=/bin/sh -c 'test -e "+FirewallPath+" || ! /usr/sbin/nft list table inet osbc >/dev/null 2>&1 || exec /usr/sbin/nft delete table inet osbc'\n") {
		t.Error("ExecStop does not keep the table while the file exists")
	}
	if !strings.Contains(apply, "\nCapabilityBoundingSet=\n") || !strings.Contains(apply, " -/etc/osbc-firewall ") {
		t.Error("the helper must write the rules' directory and must not hold CAP_NET_ADMIN: the unit loads them")
	}
	if strings.Contains(apply, "/etc/nftables") {
		t.Error("the helper writes into the distribution's nftables directory")
	}
	if !strings.Contains(read("packaging/sbc/osbc-tmpfiles.conf"), "\nd /etc/osbc-firewall 0700 root root -\n") {
		t.Error("the directory of the rules is not made (the helper's namespace needs it to exist)")
	}
	cf, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read("packaging/rpms.list"), "\nsbc nftables\n") {
		t.Error("nftables is not in the set sbc of packaging/rpms.list")
	}
	if !strings.Contains(cf, "osbc-firewall.service") {
		t.Error("the image does not have osbc-firewall.service")
	}
}

func TestAConnectionThatWasOpenBeforeTheRulesChangedDoesNotOutliveTheManagementSources(t *testing.T) {
	r := firewall(t, nicConfig())
	est := strings.Index(r, "ct state established,related accept")
	guard := strings.Index(r, `iifname "bond0" ip daddr { 10.0.0.5 } tcp dport { 22, 8443 } ip saddr != { 10.0.0.0/24, 203.0.113.7/32 } drop`)
	if guard < 0 || guard > est {
		t.Fatalf("no drop of a management port from a source that is not allowed before the established rule (established accepts the sessions of a source that was removed):\n%s", r)
	}
	// an IPv6 address of the link with no IPv6 source: nothing may reach its ports
	cfg := nicConfig()
	cfg.Interfaces[2].Addresses = []string{"10.0.0.5/24", "2001:db8:1::5/64"}
	r = firewall(t, cfg)
	if !strings.Contains(r, `iifname "bond0" ip6 daddr { 2001:db8:1::5 } tcp dport { 22, 8443 } drop`) {
		t.Errorf("an IPv6 address with no allowed IPv6 source keeps its open sessions:\n%s", r)
	}
}

func TestAnEmptyCarriesListMeansBothHereAsInTheValidation(t *testing.T) {
	cfg := nicConfig()
	cfg.Interfaces[4].Carries = []string{}
	c := chainOf(t, firewall(t, cfg), "eno3.100")
	if !strings.Contains(c, "5060") || !strings.Contains(c, "16384-65535") {
		t.Errorf("carries [] drops the signaling and the media of the link:\n%s", c)
	}
}

func TestEveryListenAddressOfALinkGetsItsSIPPorts(t *testing.T) {
	cfg := nicConfig()
	cfg.Trunks[1].Host = "198.51.100.9"                           // with listeners of both families a trunk is an IP address
	cfg.Listen.Addresses = []string{"192.0.2.11", "2001:db8::11"} // the other IPv4 address of the service link, and its IPv6 one
	cfg.RTPEngine.MediaAddresses = []string{"192.0.2.11", "2001:db8::11"}
	c := chainOf(t, firewall(t, cfg), "eno3.100")
	for _, want := range []string{
		"ip daddr { 192.0.2.10 } udp dport 5060 accept",
		"ip daddr { 192.0.2.11 } udp dport 5060 accept",
		"ip6 daddr { 2001:db8::11 } udp dport 5060 accept",
		"ip6 daddr { 2001:db8::11 } tcp dport 5060 accept",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q in:\n%s", want, c)
		}
	}
}

func TestAPacketForAnotherLinksAddressIsDroppedBeforeTheEstablishedRule(t *testing.T) {
	r := firewall(t, nicConfig())
	est := strings.Index(r, "ct state established,related accept")
	// the weak host model accepts a packet for any address of the host on any link, and an established flow is accepted before the link's own chain: a
	// packet that names another link's address is dropped first, so a spoofed source on a link cannot ride a flow of another
	for _, want := range []string{
		`iifname "bond0" fib daddr type local ip daddr != { 10.0.0.5 } drop`,
		`iifname "bond0" fib daddr type local ip6 daddr != { fe80::/10 } drop`,
		`iifname "eno3.100" fib daddr type local ip daddr != { 192.0.2.10, 192.0.2.11 } drop`,
		`iifname "eno3.100" fib daddr type local ip6 daddr != { 2001:db8::11, fe80::/10 } drop`,
		`iifname "eno4" fib daddr type local ip daddr != { 172.16.0.1 } drop`,
	} {
		i := strings.Index(r, want)
		if i < 0 || i > est {
			t.Errorf("no %q before the established rule:\n%s", want, r)
		}
	}
}

// haFirewall renders for a host whose license carries the HA feature.
func haFirewall(t *testing.T, c config.Config) string {
	t.Helper()
	e := license.Free()
	e.Features = append(e.Features, license.FeatureHA)
	files, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	return files["osbc.nft"]
}

func haNICConfig() config.Config {
	c := nicConfig()
	c.Listen.Address = "192.0.2.20" // a pair listens and relays on its virtual addresses
	c.RTPEngine.MediaAddresses = []string{"192.0.2.20"}
	c.HA = &config.HA{
		NodeID: 1, Link: config.HAPath{Local: "172.16.0.1", Peer: "172.16.0.2"}, Second: config.HAPath{Local: "10.0.0.5", Peer: "10.0.0.6"},
		VIPs: []string{"192.0.2.20/24"}, Gateway: "192.0.2.1", OnFenceFailure: "hold",
	}
	return c
}

// The heartbeats are the one thing the HA link and the management link let in for the pair: from the peer's address on that path to this node's, on the port.
func TestThePairsHeartbeatsAreLetInFromThePeerOnTheirOwnPathOnly(t *testing.T) {
	r := haFirewall(t, haNICConfig())
	ha, mgmt, svc := chainOf(t, r, "eno4"), chainOf(t, r, "bond0"), chainOf(t, r, "eno3.100")
	if !strings.Contains(ha, "ip saddr 172.16.0.2 ip daddr 172.16.0.1 udp sport 7911 udp dport 7911 accept") {
		t.Errorf("the HA link:\n%s", ha)
	}
	if !strings.Contains(mgmt, "ip saddr 10.0.0.6 ip daddr 10.0.0.5 udp sport 7911 udp dport 7911 accept") {
		t.Errorf("the management link:\n%s", mgmt)
	}
	if strings.Contains(svc, "7911") {
		t.Errorf("the service link:\n%s", svc)
	}
	// the path of the other link is not let in on this one
	if strings.Contains(ha, "10.0.0.6 ip daddr") || strings.Contains(mgmt, "172.16.0.2 ip daddr") {
		t.Errorf("a path on the wrong link:\n%s\n%s", ha, mgmt)
	}
	// the rules of the management link for the API are as they were
	if !strings.Contains(mgmt, "tcp dport") {
		t.Errorf("the management link lost its rules:\n%s", mgmt)
	}
	// the rule comes before the final drop
	if !strings.HasSuffix(strings.TrimSpace(ha), "drop") {
		t.Errorf("the chain does not end in a drop:\n%s", ha)
	}
}

func TestNoPairMeansNoHeartbeatPort(t *testing.T) {
	if r := firewall(t, nicConfig()); strings.Contains(r, "7911") {
		t.Errorf("a heartbeat port without a pair:\n%s", r)
	}
}

func TestAnIPv6PairGetsIPv6HeartbeatRules(t *testing.T) {
	c := haNICConfig()
	c.Interfaces[5].Addresses = []string{"172.16.0.1/30", "fd00:1::1/126"}
	c.HA.Link = config.HAPath{Local: "fd00:1::1", Peer: "fd00:1::2"}
	if r := chainOf(t, haFirewall(t, c), "eno4"); !strings.Contains(r, "ip6 saddr fd00:1::2 ip6 daddr fd00:1::1 udp sport 7911 udp dport 7911 accept") || strings.Contains(r, "ip saddr 172") {
		t.Errorf("%s", r)
	}
}

// The virtual addresses are addresses of this host on the active node: the guard that drops a packet for an address that is not the link's own must not drop
// them, and only on the service link whose network holds them.
func TestTheVirtualAddressesAreTheServiceLinksOwnForTheWeakHostGuard(t *testing.T) {
	c := haNICConfig()
	c.HA.VIPs = []string{"192.0.2.20/24", "2001:db8::20/64"}
	r := haFirewall(t, c)
	guard4 := regexp.MustCompile(`iifname "eno3.100" fib daddr type local ip daddr != \{ ([^}]*) \} drop`).FindStringSubmatch(r)
	guard6 := regexp.MustCompile(`iifname "eno3.100" fib daddr type local ip6 daddr != \{ ([^}]*) \} drop`).FindStringSubmatch(r)
	if guard4 == nil || !strings.Contains(guard4[1], "192.0.2.20") || !strings.Contains(guard4[1], "192.0.2.10") {
		t.Errorf("the IPv4 guard of the service link: %v\n%s", guard4, r)
	}
	if guard6 == nil || !strings.Contains(guard6[1], "2001:db8::20") {
		t.Errorf("the IPv6 guard of the service link: %v\n%s", guard6, r)
	}
	// not on the other links: a virtual address that comes in on the management link is still dropped
	for _, name := range []string{"bond0", "eno4"} {
		if m := regexp.MustCompile(`iifname "` + name + `" fib daddr type local ip daddr != \{ ([^}]*) \} drop`).FindStringSubmatch(r); m == nil || strings.Contains(m[1], "192.0.2.20") {
			t.Errorf("%s: %v", name, m)
		}
	}
	// and the guard is before the established rule
	if g, e := strings.Index(r, `iifname "eno3.100" fib daddr type local ip daddr`), strings.Index(r, "ct state established"); g < 0 || e < 0 || g > e {
		t.Errorf("order: %d %d", g, e)
	}
	// without a pair the guard is what it was
	if m := regexp.MustCompile(`iifname "eno3.100" fib daddr type local ip daddr != \{ ([^}]*) \} drop`).FindStringSubmatch(firewall(t, nicConfig())); m == nil || strings.Contains(m[1], "192.0.2.20") {
		t.Errorf("no pair: %v", m)
	}
}

func TestTheHeartbeatRuleNamesTheSourcePortAndComesLast(t *testing.T) {
	r := haFirewall(t, haNICConfig())
	for _, link := range []string{"eno4", "bond0"} {
		ch := chainOf(t, r, link)
		lines := strings.Split(strings.TrimSpace(ch), "\n")
		hb := -1
		for i, l := range lines {
			if strings.Contains(l, "7911") {
				hb = i
				if !strings.Contains(l, "udp sport 7911 udp dport 7911 accept") {
					t.Errorf("%s: %s", link, l)
				}
			}
		}
		if hb < 0 || hb != len(lines)-2 || strings.TrimSpace(lines[len(lines)-1]) != "drop" {
			t.Errorf("%s: the heartbeat rule is not the last before the drop:\n%s", link, ch)
		}
	}
	// nothing about the port outside the link chains (the input chain, where the guards are)
	if i := strings.Index(r, "\tchain link_"); i < 0 || strings.Contains(r[:i], "7911") {
		t.Errorf("the port is in the input chain")
	}
}

func TestHeartbeatRuleRefusesWhatCannotBeRight(t *testing.T) {
	own4 := []netip.Addr{netip.MustParseAddr("172.16.0.1")}
	own6 := []netip.Addr{netip.MustParseAddr("fd00:1::1")}
	for name, p := range map[string]config.HAPath{
		"local not the link's": {Local: "172.16.0.9", Peer: "172.16.0.2"},
		"mixed families":       {Local: "172.16.0.1", Peer: "fd00:1::2"},
		"no local":             {Local: "", Peer: "172.16.0.2"},
		"no peer":              {Local: "172.16.0.1", Peer: "x"},
		"a text":               {Local: "172.16.0.1", Peer: "172.16.0.2; drop"},
	} {
		if r := heartbeatRule(p, own4, own6); r != nil {
			t.Errorf("%s: %v", name, r)
		}
	}
	if r := heartbeatRule(config.HAPath{Local: "fd00:1::1", Peer: "fd00:1::2"}, own4, own6); len(r) != 1 || !strings.HasPrefix(r[0], "ip6 saddr fd00:1::2 ip6 daddr fd00:1::1 udp sport 7911") {
		t.Errorf("%v", r)
	}
}

func TestTheSignalingAndMediaOnAVirtualAddressAreLetInOnItsServiceLink(t *testing.T) {
	c := haNICConfig()
	c.HA.VIPs = []string{"192.0.2.20/24", "2001:db8::20/64"}
	c.Listen = config.Listen{Address: "192.0.2.20", UDPPort: 5060, TCPPort: 5060}
	c.RTPEngine.MediaAddresses = []string{"192.0.2.20", "2001:db8::20"}
	r := haFirewall(t, c)
	svc := chainOf(t, r, "eno3.100")
	for _, w := range []string{"ip daddr { 192.0.2.20 } udp dport 5060 accept", "ip daddr { 192.0.2.20 } tcp dport 5060 accept", "ip6 daddr { 2001:db8::20 } udp dport"} {
		if !strings.Contains(svc, w) {
			t.Errorf("%q is not in:\n%s", w, svc)
		}
	}
	if strings.Contains(chainOf(t, r, "bond0"), "192.0.2.20") {
		t.Error("the virtual address on the management link")
	}
}

// The standby does not hold the virtual addresses, and the signalling and the relay are started on both nodes: they bind an address that is not there yet.
func TestTheHostMayBindTheVirtualAddressesBeforeItHoldsThem(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/sysctl-osbc.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"net.ipv4.ip_nonlocal_bind = 1", "net.ipv6.ip_nonlocal_bind = 1"} {
		if !strings.Contains(string(b), w) {
			t.Errorf("%q is not in the sysctl file", w)
		}
	}
}

// The configuration of the pair travels over TCP on the HA link only: new connections from the peer's address on that path to this node's, to the sync port.
func TestTheSyncPortIsLetInOnTheHALinkFromThePeerOnly(t *testing.T) {
	r := haFirewall(t, haNICConfig())
	ha, mgmt, svc := chainOf(t, r, "eno4"), chainOf(t, r, "bond0"), chainOf(t, r, "eno3.100")
	if !strings.Contains(ha, "ip saddr 172.16.0.2 ip daddr 172.16.0.1 tcp dport 7912 ct state new accept") {
		t.Errorf("the HA link:\n%s", ha)
	}
	if strings.Contains(mgmt, "7912") || strings.Contains(svc, "7912") {
		t.Errorf("the sync port is open on a link that is not the HA link:\n%s\n%s", mgmt, svc)
	}
	lines := strings.Split(strings.TrimSpace(ha), "\n")
	if strings.TrimSpace(lines[len(lines)-1]) != "drop" || !strings.Contains(lines[len(lines)-2], "7911") {
		t.Errorf("the heartbeat rule is no longer the last before the drop:\n%s", ha)
	}
	if i := strings.Index(r, "\tchain link_"); i < 0 || strings.Contains(r[:i], "7912") {
		t.Errorf("the port is in the input chain")
	}
}

func TestNoPairMeansNoSyncPort(t *testing.T) {
	if r := firewall(t, nicConfig()); strings.Contains(r, "7912") {
		t.Errorf("a sync port without a pair:\n%s", r)
	}
}

func TestTheSyncRuleIsOnTheFamilyOfThePathAndRefusesWhatCannotBeRight(t *testing.T) {
	own4 := []netip.Addr{netip.MustParseAddr("172.16.0.1")}
	own6 := []netip.Addr{netip.MustParseAddr("fd00:1::1")}
	for name, p := range map[string]config.HAPath{
		"local not the link's": {Local: "172.16.0.9", Peer: "172.16.0.2"},
		"mixed families":       {Local: "172.16.0.1", Peer: "fd00:1::2"},
		"no peer":              {Local: "172.16.0.1", Peer: "x"},
		"a text":               {Local: "172.16.0.1", Peer: "172.16.0.2; drop"},
	} {
		if r := syncRule(p, own4, own6); r != nil {
			t.Errorf("%s: %v", name, r)
		}
	}
	r := syncRule(config.HAPath{Local: "fd00:1::1", Peer: "fd00:1::2"}, own4, own6)
	if len(r) != 1 || r[0] != "ip6 saddr fd00:1::2 ip6 daddr fd00:1::1 tcp dport 7912 ct state new accept" {
		t.Errorf("%v", r)
	}
}

// netip accepts any text in the zone of an IPv6 address: a path with one is no path, whatever the validation before it says.
func TestAPathWithAZoneInAnAddressGivesNoRule(t *testing.T) {
	own6 := []netip.Addr{netip.MustParseAddr("fd00:1::1")}
	for _, p := range []config.HAPath{
		{Local: "fd00:1::1", Peer: "fd00:1::2%x accept\n\t\ttcp dport 22"},
		{Local: "fd00:1::1", Peer: "fd00:1::2%eth0"},
		{Local: "fd00:1::1%eth0", Peer: "fd00:1::2"},
	} {
		if r := syncRule(p, nil, own6); r != nil {
			t.Errorf("sync %q: %v", p.Peer, r)
		}
		if r := heartbeatRule(p, nil, own6); r != nil {
			t.Errorf("heartbeat %q: %v", p.Peer, r)
		}
	}
}

// The copy of the calls to the other node (dialogs and call slots, UDP port 5090) is let in on the HA link only, from the peer's address, before the heartbeat rule.
func TestTheCallReplicationPortIsLetInOnTheHALinkFromThePeerOnly(t *testing.T) {
	r := haFirewall(t, haNICConfig())
	ha, mgmt, svc := chainOf(t, r, "eno4"), chainOf(t, r, "bond0"), chainOf(t, r, "eno3.100")
	if !strings.Contains(ha, "ip saddr 172.16.0.2 ip daddr 172.16.0.1 udp sport 5090 udp dport 5090 accept") {
		t.Errorf("the HA link:\n%s", ha)
	}
	if strings.Contains(mgmt, "5090") || strings.Contains(svc, "5090") {
		t.Errorf("the port is open on a link that is not the HA link:\n%s\n%s", mgmt, svc)
	}
	lines := strings.Split(strings.TrimSpace(ha), "\n")
	if strings.TrimSpace(lines[len(lines)-1]) != "drop" || !strings.Contains(lines[len(lines)-2], "7911") {
		t.Errorf("the heartbeat rule is no longer the last before the drop:\n%s", ha)
	}
	if i := strings.Index(r, "\tchain link_"); i < 0 || strings.Contains(r[:i], "5090") {
		t.Errorf("the port is in the input chain")
	}
	if r := firewall(t, nicConfig()); strings.Contains(r, "5090") {
		t.Errorf("a replication port without a pair:\n%s", r)
	}
}

func TestTheCallReplicationRuleRefusesWhatCannotBeAPath(t *testing.T) {
	own4 := []netip.Addr{netip.MustParseAddr("172.16.0.1")}
	own6 := []netip.Addr{netip.MustParseAddr("fd00:1::1")}
	for name, p := range map[string]config.HAPath{
		"local not the link's": {Local: "172.16.0.9", Peer: "172.16.0.2"},
		"mixed families":       {Local: "172.16.0.1", Peer: "fd00:1::2"},
		"a text":               {Local: "172.16.0.1", Peer: "172.16.0.2; drop"},
		"a zone":               {Local: "fd00:1::1", Peer: "fd00:1::2%x accept"},
	} {
		if r := callRule(p, own4, own6); r != nil {
			t.Errorf("%s: %v", name, r)
		}
	}
	r := callRule(config.HAPath{Local: "fd00:1::1", Peer: "fd00:1::2"}, own4, own6)
	if len(r) != 1 || r[0] != "ip6 saddr fd00:1::2 ip6 daddr fd00:1::1 udp sport 5090 udp dport 5090 accept" {
		t.Errorf("%v", r)
	}
}

// An address of the peer on a path is that peer's only on the link of that path: a packet that claims it on another link is spoofed and is dropped first,
// before any rule that would take it (the replication and the heartbeats are told apart by their source address).
func TestAPacketThatClaimsThePeersAddressOnAnotherLinkIsDroppedFirst(t *testing.T) {
	r := haFirewall(t, haNICConfig())
	ha, mgmt, svc := chainOf(t, r, "eno4"), chainOf(t, r, "bond0"), chainOf(t, r, "eno3.100")
	first := func(chain string) string { return strings.TrimSpace(strings.Split(strings.TrimSpace(chain), "\n")[0]) }
	for name, chain := range map[string]string{"management": mgmt, "service": svc} {
		if !strings.Contains(chain, "ip saddr 172.16.0.2 drop") {
			t.Errorf("%s link does not drop the HA peer's address:\n%s", name, chain)
		}
		if !strings.HasPrefix(first(chain), "ip saddr 172.16.0.2 drop") {
			t.Errorf("%s link: not the first rule: %q", name, first(chain))
		}
	}
	if strings.Contains(ha, "ip saddr 172.16.0.2 drop") {
		t.Errorf("the HA link drops its own peer:\n%s", ha)
	}
	if !strings.Contains(svc, "ip saddr 10.0.0.6 drop") || strings.Contains(mgmt, "ip saddr 10.0.0.6 drop") {
		t.Errorf("the second path's peer is dropped on the links that are not the management link only")
	}
	if r := firewall(t, nicConfig()); strings.Contains(r, "saddr 172.16.0.2 drop") {
		t.Errorf("a pair's rule without a pair")
	}
}

// The peer's relay writes its sessions into this node's database (TCP 6379): the connection is let in on the HA link only, from the peer's address, new
// connections only, before the heartbeat rule; no other link and no pair-less host has the port open.
func TestTheSessionDatabasePortIsLetInOnTheHALinkFromThePeerOnly(t *testing.T) {
	r := haFirewall(t, haNICConfig())
	ha, mgmt, svc := chainOf(t, r, "eno4"), chainOf(t, r, "bond0"), chainOf(t, r, "eno3.100")
	if !strings.Contains(ha, "ip saddr 172.16.0.2 ip daddr 172.16.0.1 tcp dport 6379 ct state new accept") {
		t.Errorf("the HA link:\n%s", ha)
	}
	if strings.Contains(mgmt, "6379") || strings.Contains(svc, "6379") {
		t.Errorf("the port is open on a link that is not the HA link:\n%s\n%s", mgmt, svc)
	}
	lines := strings.Split(strings.TrimSpace(ha), "\n")
	if strings.TrimSpace(lines[len(lines)-1]) != "drop" || !strings.Contains(lines[len(lines)-2], "7911") {
		t.Errorf("the heartbeat rule is no longer the last before the drop:\n%s", ha)
	}
	if i := strings.Index(r, "\tchain link_"); i < 0 || strings.Contains(r[:i], "6379") {
		t.Errorf("the port is in the input chain")
	}
	if r := firewall(t, nicConfig()); strings.Contains(r, "6379") {
		t.Errorf("a database port without a pair:\n%s", r)
	}
}

func TestTheSessionDatabaseRuleRefusesWhatCannotBeAPath(t *testing.T) {
	own4 := []netip.Addr{netip.MustParseAddr("172.16.0.1")}
	own6 := []netip.Addr{netip.MustParseAddr("fd00:1::1")}
	for name, p := range map[string]config.HAPath{
		"local not the link's": {Local: "172.16.0.9", Peer: "172.16.0.2"},
		"mixed families":       {Local: "172.16.0.1", Peer: "fd00:1::2"},
		"a text":               {Local: "172.16.0.1", Peer: "172.16.0.2; drop"},
		"a zone":               {Local: "fd00:1::1", Peer: "fd00:1::2%x accept"},
	} {
		if r := sessionRule(p, own4, own6); r != nil {
			t.Errorf("%s: %v", name, r)
		}
	}
	r := sessionRule(config.HAPath{Local: "fd00:1::1", Peer: "fd00:1::2"}, own4, own6)
	if len(r) != 1 || r[0] != "ip6 saddr fd00:1::2 ip6 daddr fd00:1::1 tcp dport 6379 ct state new accept" {
		t.Errorf("%v", r)
	}
}

func TestTheDatabasePortOfTheFirewallIsTheOneTheDatabaseListensOn(t *testing.T) {
	if !strings.Contains(valkeyConf("172.16.0.1", testSessionPassword), fmt.Sprintf("\nport %d\n", ValkeyPort)) {
		t.Fatal("valkey.conf and the firewall name different ports")
	}
}

// The probe of the peer's database (internal/ha) and the relay, the database's file and the firewall name one port.
func TestTheHAServiceProbesThePortTheDatabaseListensOn(t *testing.T) {
	if ha.SessionDBPort != ValkeyPort {
		t.Fatalf("the probe uses %d, the database listens on %d", ha.SessionDBPort, ValkeyPort)
	}
}

// The MSRP relay's port is let in on the signalling addresses of a service link, and only with the section.
func TestTheMSRPPortIsLetInOnTheSignalingAddressesOnlyWithTheSection(t *testing.T) {
	c := chainOf(t, firewall(t, nicConfig()), "eno3.100")
	if strings.Contains(c, "2855") {
		t.Errorf("the port is open without the section:\n%s", c)
	}
	cfg := nicConfig()
	cfg.Emergency = &config.Emergency{Numbers: []string{"911"}}
	cfg.MSRP = &config.MSRP{Port: 2900}
	cfg.Trunks[0].MSRP = true
	files, err := KamailioFor(cfg, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	c = chainOf(t, files["osbc.nft"], "eno3.100")
	if !strings.Contains(c, "ip daddr { 192.0.2.10 } tcp dport 2900 accept") {
		t.Errorf("missing the relay's port:\n%s", c)
	}
	if strings.Contains(c, "192.0.2.11 } tcp dport 2900") {
		t.Errorf("the port is open on the media address:\n%s", c)
	}
}

// The management address of the pair is an address of the management link for the firewall: the API and SSH are let in to it from the allowed sources (and
// from no other), and a packet for it that comes in on another link is dropped, as for the node's own addresses.
func TestTheManagementVIPIsAcceptedAsADestinationOfTheManagementLink(t *testing.T) {
	cfg := haNICConfig()
	cfg.HA.ManagementVIP = "10.0.0.20/24"
	r := haFirewall(t, cfg)
	mgmt := chainOf(t, r, "bond0")
	if !strings.Contains(mgmt, "ip saddr { 10.0.0.0/24, 203.0.113.7/32 } ip daddr { 10.0.0.5, 10.0.0.20 } tcp dport { 22, 8443 } accept") {
		t.Errorf("the management link does not accept the management address:\n%s", mgmt)
	}
	// before the established rule: a session of a source that is no longer allowed is not kept on the VIP either
	est := strings.Index(r, "ct state established,related accept")
	guard := strings.Index(r, `iifname "bond0" ip daddr { 10.0.0.5, 10.0.0.20 } tcp dport { 22, 8443 } ip saddr != { 10.0.0.0/24, 203.0.113.7/32 } drop`)
	if guard < 0 || guard > est {
		t.Errorf("no drop of a management port of the VIP from a source that is not allowed before the established rule:\n%s", r)
	}
	// the other links do not take it: the weak host guard lists it for the management link only
	for _, name := range []string{"eno3.100", "eno4"} {
		if c := chainOf(t, r, name); strings.Contains(c, "10.0.0.20") {
			t.Errorf("link %s mentions the management address:\n%s", name, c)
		}
	}
	if !strings.Contains(r, `iifname != "bond0" ip daddr { 10.0.0.5, 10.0.0.20 }`) && !strings.Contains(r, "10.0.0.20") {
		t.Errorf("the management address is not in the rules at all:\n%s", r)
	}
	// without it: nothing of it
	cfg.HA.ManagementVIP = ""
	if r := haFirewall(t, cfg); strings.Contains(r, "10.0.0.20") {
		t.Errorf("no management address, but the rules name one:\n%s", r)
	}
}
