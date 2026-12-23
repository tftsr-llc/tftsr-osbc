// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpagent"
)

func snmpNIC() (config.Config, Runtime) {
	c := nicConfig()
	c.SNMP = &config.SNMP{AllowedSources: []string{"10.0.0.0/25", "198.51.100.9"}, Users: []config.SNMPUser{{Name: "nms", AuthPasswordFile: config.SNMPKeyDir + "a.secret", PrivPasswordFile: config.SNMPKeyDir + "p.secret"},
		{Name: "second", Auth: "sha512", AuthPasswordFile: config.SNMPKeyDir + "a2.secret", PrivPasswordFile: config.SNMPKeyDir + "p2.secret"}}}
	return c, Runtime{SNMPPasswords: map[string]string{config.SNMPKeyDir + "a.secret": "auth password", config.SNMPKeyDir + "p.secret": "priv password", config.SNMPKeyDir + "a2.secret": "short", config.SNMPKeyDir + "p2.secret": "priv password"}}
}

func TestTheAgentsFileHasWhatTheHostKnows(t *testing.T) {
	c, rt := snmpNIC()
	files, err := KamailioWith(c, license.Free(), rt)
	if err != nil {
		t.Fatal(err)
	}
	var got snmpagent.Config
	if err := json.Unmarshal([]byte(files[SNMPConfigFile]), &got); err != nil {
		t.Fatal(err)
	}
	want := snmpagent.Config{Listen: []string{"10.0.0.5"}, Port: 161, Sources: []string{"10.0.0.0/25", "198.51.100.9/32"}, Users: []snmpagent.User{{Name: "nms", Auth: "sha256", AuthPassword: "auth password", PrivPassword: "priv password"}}, Missing: []string{"second"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	for n, s := range files {
		if n != SNMPConfigFile && (strings.Contains(s, "auth password") || strings.Contains(s, "snmp")) {
			t.Errorf("%s has something of the agent", n)
		}
	}
	// a node that has none of the files takes the configuration all the same
	if files, err = KamailioWith(c, license.Free(), Runtime{}); err != nil || !strings.Contains(files[SNMPConfigFile], `"missing_users"`) {
		t.Errorf("%v %s", err, files[SNMPConfigFile])
	}
	c.SNMP = nil
	if files, _ = KamailioWith(c, license.Free(), rt); files[SNMPConfigFile] != "" {
		t.Error("the agent is off and has a file")
	}
}

// The port is open on the management link, to the link's own address, from the listed sources, and a flow that was open when a source was taken away ends.
func TestTheFirewallOpensTheAgentForItsSourcesOnly(t *testing.T) {
	c, _ := snmpNIC()
	c.SNMP.Port = 1161
	rules := firewall(t, c)
	accept := "ip saddr { 10.0.0.0/25, 198.51.100.9/32 } ip daddr { 10.0.0.5 } udp dport 1161 limit rate 1000/second burst 2000 packets accept"
	guard := `iifname "bond0" ip daddr { 10.0.0.5 } udp dport 1161 ip saddr != { 10.0.0.0/25, 198.51.100.9/32 } drop`
	if !strings.Contains(chainOf(t, rules, "bond0"), accept) || strings.Count(rules, "dport 1161") != 2 {
		t.Errorf("the management link:\n%s", rules)
	}
	if g, e := strings.Index(rules, guard), strings.Index(rules, "ct state established,related accept"); g < 0 || g > e {
		t.Errorf("the guard is missing or after the established rule:\n%s", rules)
	}
	c.SNMP = nil
	if strings.Contains(firewall(t, c), "udp dport 161") {
		t.Error("the port is open and the agent is off")
	}
}

// The shared address of a pair is opened only when the agent is to answer on it.
func TestTheSharedAddressIsOpenedOnlyWhenAsked(t *testing.T) {
	c, _ := snmpNIC()
	c.HA = &config.HA{ManagementVIP: "10.0.0.20/24"}
	if a, _ := snmpRules(c); strings.Contains(strings.Join(a, " "), "10.0.0.20") {
		t.Errorf("%v", a)
	}
	c.SNMP.SharedAddress = true
	if a, g := snmpRules(c); !strings.Contains(strings.Join(a, " "), "{ 10.0.0.5, 10.0.0.20 }") || !strings.Contains(strings.Join(g, " "), "{ 10.0.0.5, 10.0.0.20 }") {
		t.Errorf("%v %v", a, g)
	}
}

// Sources that overlap are one: nft refuses a set that holds an address twice, and with it the whole table.
func TestSourcesThatOverlapAreOne(t *testing.T) {
	c, _ := snmpNIC()
	c.SNMP.AllowedSources = []string{"10.0.0.9", "10.0.0.0/24", "10.0.0.128/25", "10.0.1.0/24"}
	for i := range c.Interfaces {
		if c.Interfaces[i].Role == config.RoleManagement {
			c.Interfaces[i].AllowedSources = []string{"192.0.2.9", "192.0.2.0/24", "198.51.100.7"}
		}
	}
	rules := firewall(t, c)
	for what, n := range map[string]int{"{ 10.0.0.0/24, 10.0.1.0/24 }": 2, "{ 192.0.2.0/24, 198.51.100.7/32 }": 2, "10.0.0.9": 0, "10.0.0.128": 0, "192.0.2.9": 0} {
		if got := strings.Count(rules, what); got != n {
			t.Errorf("%s is there %d times, want %d\n%s", what, got, n, rules)
		}
	}
	v4, v6 := sourceSets([]netip.Prefix{netip.MustParsePrefix("2001:db8::5/128"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/64"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.1.2.3/8")})
	if !slices.Equal(v4, []string{"10.0.0.0/8"}) || !slices.Equal(v6, []string{"2001:db8::/64"}) {
		t.Errorf("%v %v", v4, v6)
	}
}

// The guard is the management link's own: on another link it would name addresses that are not there, and open nothing, but hide a mistake.
func TestOnlyTheManagementLinkHasTheGuardOfTheAgent(t *testing.T) {
	c, _ := snmpNIC()
	n := 0
	for _, l := range c.Interfaces {
		g := snmpGuards(c, l)
		if (len(g) > 0) != (l.Role == config.RoleManagement) {
			t.Errorf("%s (%s): %v", l.Name, l.Role, g)
		}
		n += len(g)
	}
	if n != 1 || strings.Count(firewall(t, c), " udp dport 161 ip saddr != ") != 1 {
		t.Errorf("%d guards", n)
	}
}
