// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/mediafw"
)

// closedConfig has one trunk that states where its audio comes from, and a set with a name and a media element with ports.
func closedConfig() config.Config {
	c := nicConfig()
	c.RTPEngine.MediaAddresses = []string{"192.0.2.11"}
	c.ProxySets = []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{
		{Address: "media.carrier.example", Protocols: []string{"rtp"}},
		{Address: "198.18.0.9", Ports: []string{"30000-30100", "4000"}, Protocols: []string{"rtp"}},
	}}}
	c.Trunks = []config.Trunk{{Name: "a", Host: "203.0.113.5", Port: 5060, Transport: "udp", MediaFromSIP: true, ProxySets: []string{"nodes"}}}
	c.Routes, c.Security.AllowedSources, c.Classification = []config.Route{{Name: "r", Prefix: "1", Trunk: "a"}}, nil, nil
	return c
}

func TestAClosedMediaAddressTakesItsTrustedEndpointsAlone(t *testing.T) {
	c := closedConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	rules := firewall(t, c)
	chain := chainOf(t, rules, "eno3.100")
	set := mediafw.SetName("media.carrier.example", false)
	want := []string{
		"ip saddr { 203.0.113.5/32 } ip daddr { 192.0.2.11 } udp dport 16384-65535 accept",
		"ip saddr 198.18.0.9/32 ip daddr { 192.0.2.11 } udp sport { 4000, 30000-30100 } udp dport 16384-65535 accept",
		"ip saddr @" + set + " ip daddr { 192.0.2.11 } udp dport 16384-65535 accept",
		`ip daddr { 192.0.2.11 } udp dport 16384-65535 counter name "media_dropped" drop`,
	}
	at := -1
	for _, w := range want {
		i := strings.Index(chain, w)
		if i <= at {
			t.Errorf("missing or out of order %q in:\n%s", w, chain)
		}
		at = i
	}
	for _, w := range []string{"\tcounter media_dropped {\n\t}\n", "\tset " + set + " {\n\t\ttype ipv4_addr\n\t}\n", "\ninclude \"" + mediafw.NamesDir + "/*.nft\"\n"} {
		if !strings.Contains(rules, w) {
			t.Errorf("missing %q in:\n%s", w, rules)
		}
	}
	if strings.Index(rules, "include ") < strings.LastIndex(rules, "\n}\n") {
		t.Error("the addresses of the names are loaded before the table is made")
	}
	var f mediafw.Config
	files := mustRender(t, c)
	if err := json.Unmarshal([]byte(files[mediafw.ConfigFile]), &f); err != nil || !slices.Equal(f.Names4, []string{"media.carrier.example"}) || len(f.Names6) != 0 {
		t.Errorf("%v %+v %q", err, f, files[mediafw.ConfigFile])
	}
}

func TestWithoutAStatementThePortsStayOpenAndNothingIsCounted(t *testing.T) {
	c := closedConfig()
	c.Trunks[0].MediaFromSIP = false
	files := mustRender(t, c)
	if r := files["osbc.nft"]; !strings.Contains(r, "ip daddr { 192.0.2.11 } udp dport 16384-65535 accept") || strings.Contains(r, "media_dropped") || strings.Contains(r, "include") {
		t.Error(r)
	}
	if _, ok := files[mediafw.ConfigFile]; ok {
		t.Error("the media filter is configured with nothing closed")
	}
}

func TestClosingAndNarrowingClosedMediaAsks(t *testing.T) {
	of := func(edit ...func(*config.Config)) config.Config {
		c := closedConfig()
		for _, f := range edit {
			f(&c)
		}
		return c
	}
	open := of(func(c *config.Config) { c.Trunks[0].MediaFromSIP = false })
	closed := of()
	element := func(k int, f func(*config.ProxyElement)) func(*config.Config) {
		return func(c *config.Config) { f(&c.ProxySets[0].Elements[k]) }
	}
	for name, k := range map[string]struct {
		from, to config.Config
		want     bool
	}{
		"nothing changed": {closed, closed, false},
		"closed":          {open, closed, true},
		"opened":          {closed, open, false},
		"a name gone":     {closed, of(element(0, func(e *config.ProxyElement) { e.Address = "198.18.0.7" })), true},
		"a name added": {closed, of(func(c *config.Config) {
			c.ProxySets[0].Elements = append(c.ProxySets[0].Elements, config.ProxyElement{Address: "two.carrier.example"})
		}), false},
		"the name's ports":      {closed, of(element(0, func(e *config.ProxyElement) { e.Ports = []string{"4000"} })), true},
		"a port range widened":  {closed, of(element(1, func(e *config.ProxyElement) { e.Ports = []string{"30000-30200", "4000"} })), false},
		"a port range narrowed": {closed, of(element(1, func(e *config.ProxyElement) { e.Ports = []string{"30000-30050", "4000"} })), true},
		"the port limit gone":   {closed, of(element(1, func(e *config.ProxyElement) { e.Ports = nil })), false},
		"a port limit added":    {of(element(1, func(e *config.ProxyElement) { e.Ports = nil })), closed, true},
		"sip addresses to networks that lack one": {closed, of(func(c *config.Config) {
			c.Trunks[0].MediaFromSIP, c.Trunks[0].MediaNetworks = false, []string{"203.0.113.64/26"}
		}), true},
		"and that have it": {closed, of(func(c *config.Config) {
			c.Trunks[0].MediaFromSIP, c.Trunks[0].MediaNetworks = false, []string{"203.0.113.0/24"}
		}), false},
	} {
		if got := NarrowsMedia(k.from, k.to); got != k.want {
			t.Errorf("%s: %v, want %v", name, got, k.want)
		}
	}
}
