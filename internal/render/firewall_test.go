// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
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
	for _, s := range []string{
		"type filter hook input priority filter; policy drop;",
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
	for _, no := range []string{"5060", "30000", "ip6 saddr {", "ip6 daddr"} {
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
		"ip daddr { 192.0.2.11 } udp dport 30000-39999 accept",
		"ip6 daddr { 2001:db8::11 } udp dport 30000-39999 accept",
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
	if strings.Contains(c, "192.0.2.11 } udp dport 5060") || strings.Contains(c, "192.0.2.10 } udp dport 30000") {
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
	if !strings.Contains(sig, "5060") || strings.Contains(sig, "30000") {
		t.Errorf("signaling link:\n%s", sig)
	}
	if strings.Contains(media, "5060") || !strings.Contains(media, "30000-39999") {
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
	for _, s := range []string{"port-min = 30000", "port-max = 39999"} {
		if !strings.Contains(rtpengineTemplate, s) {
			t.Fatalf("the relay's range changed (%s): change MediaPortMin and MediaPortMax with it", s)
		}
	}
	if MediaPortMin != 30000 || MediaPortMax != 39999 {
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
		"Before=network-pre.target", "CapabilityBoundingSet=CAP_NET_ADMIN", "NoNewPrivileges=yes", "ProtectSystem=strict", "WantedBy=sysinit.target",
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
	cf := read("packaging/sbc/Containerfile")
	for _, want := range []string{"nftables", "osbc-firewall.service"} {
		if !strings.Contains(cf, want) {
			t.Errorf("the image does not have %q", want)
		}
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
	if !strings.Contains(c, "5060") || !strings.Contains(c, "30000-39999") {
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
