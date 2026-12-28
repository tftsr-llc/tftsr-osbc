// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"slices"
	"strings"
	"testing"
)

// Media is closed to trusted endpoints (decision of 2026-12-27): each trunk, and security for the callers that are no trunk, lists its media networks or says
// that its audio comes from its SIP addresses.

func fromSIP(edit func(*Config)) Config {
	c := oneTrunk()
	c.Security.AllowedSources, c.Classification = nil, nil
	c.Trunks[0].MediaFromSIP = true
	if edit != nil {
		edit(&c)
	}
	return c
}

func extras(c Config, media string) []string {
	var out []string
	for _, p := range c.MediaExtra(media) {
		out = append(out, p.String())
	}
	return out
}

func TestMediaFromTheSIPAddresses(t *testing.T) {
	c := fromSIP(nil)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	m := c.MediaOfFirst(t)
	nets, open := c.MediaPeers(m)
	if len(open) != 0 || !slices.Equal(nets, []string{"203.0.113.5/32"}) || len(extras(c, m)) != 0 {
		t.Errorf("its host address: %q, open %q, extra %q", nets, open, extras(c, m))
	}
	// its alternates, sources, the elements of its sets that carry SIP or media, and names
	c = fromSIP(func(c *Config) {
		c.Trunks[0].Alternates = []Alternate{{Host: "203.0.113.6", Port: 5060}}
		c.ProxySets = []ProxySet{{Name: "nodes", Elements: []ProxyElement{
			{Address: "198.51.100.0/24", Ports: []string{"5060"}, Protocols: []string{"sip-udp"}},
			{Address: "Nodes.carrier.example"},
			{Address: "198.18.0.9", Ports: []string{"30000-30100"}, Protocols: []string{"rtp"}},
			{Address: "198.18.0.10", Protocols: []string{"msrp"}},
		}}}
		c.Trunks[0].ProxySets = []string{"nodes"}
	})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	nets, open = c.MediaPeers(m)
	if len(open) != 0 || !slices.Equal(nets, []string{"198.51.100.0/24", "203.0.113.5/32", "203.0.113.6/32"}) {
		t.Errorf("networks %q, open %q", nets, open)
	}
	// ports hold for an element that is for media alone: those of one that carries SIP are the ports of signalling
	if got := extras(c, m); !slices.Equal(got, []string{"198.18.0.9/32 ports 30000-30100", "nodes.carrier.example"}) {
		t.Errorf("extra %q", got)
	}
}

func TestATrunkByNameAloneIsClosedToItsAddresses(t *testing.T) {
	c := fromSIP(func(c *Config) { c.Trunks[0].Host = "sip.carrier.example" })
	m := c.MediaOfFirst(t)
	nets, open := c.MediaPeers(m)
	if len(open) != 0 || len(nets) != 0 || !slices.Equal(extras(c, m), []string{"sip.carrier.example"}) {
		t.Errorf("%q, open %q, extra %q", nets, open, extras(c, m))
	}
}

func TestANameOfAnElementIsLetInBesideTheMediaNetworks(t *testing.T) {
	c := withSet(ProxyElement{Address: "media.carrier.example", Protocols: []string{"rtp"}})
	c.Trunks, c.Routes = c.Trunks[:1], nil
	c.Security.AllowedSources, c.Classification = nil, nil
	c.Trunks[0].MediaNetworks = []string{"203.0.113.0/26"}
	m := c.MediaOfFirst(t)
	nets, open := c.MediaPeers(m)
	if len(open) != 0 || !slices.Equal(nets, []string{"203.0.113.0/26"}) || !slices.Equal(extras(c, m), []string{"media.carrier.example"}) {
		t.Errorf("%q, open %q, extra %q", nets, open, extras(c, m))
	}
}

func TestCallersThatAreNoTrunkStateTheirAudioToo(t *testing.T) {
	c := fromSIP(func(c *Config) {
		c.Security.AllowedSources = []string{"192.0.2.128/25", "pbx.example.net"}
		c.Classification = []ClassificationRule{{Name: "a", Action: ClassAllow, Sources: []string{"198.18.5.0/24"}}}
	})
	m := c.MediaOfFirst(t)
	if _, open := c.MediaPeers(m); len(open) != 1 {
		t.Errorf("not stated: open %q", open)
	}
	if got := c.MediaUnstated(); !slices.Equal(got, []string{"security"}) {
		t.Errorf("unstated %q", got)
	}
	c.Security.MediaFromSIP = true
	nets, open := c.MediaPeers(m)
	if len(open) != 0 || !slices.Equal(nets, []string{"192.0.2.128/25", "198.18.5.0/24", "203.0.113.5/32"}) || !slices.Equal(extras(c, m), []string{"pbx.example.net"}) {
		t.Errorf("%q, open %q, extra %q", nets, open, extras(c, m))
	}
	if got := c.MediaUnstated(); len(got) != 0 {
		t.Errorf("unstated %q", got)
	}
	// a rule that admits by the certificate alone says nothing of where the audio comes from
	c.Classification = append(c.Classification, ClassificationRule{Name: "peer", Action: ClassAllow, TLSPeerName: "peer.example"})
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "carrier-ca"
	c.TLSContexts[0].VerifyClient = "optional"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "media_from_sip_addresses") {
		t.Errorf("got %v", err)
	}
}

func TestWhatIsNotStated(t *testing.T) {
	c := valid()
	c.Security.AllowedSources, c.Classification = nil, nil
	want := []string{"trunk carrier-a", "trunk pbx"}
	if got := c.MediaUnstated(); !slices.Equal(got, want) {
		t.Errorf("unstated %q", got)
	}
	// a stored configuration without the statement still loads and its ports stay open, with a warning
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, open := c.MediaPeers(c.MediaOfFirst(t)); len(open) == 0 {
		t.Error("closed without a statement")
	}
	w, ok := warningOf(c, WarnMediaNotStated)
	if !ok || !strings.Contains(w.Text, "carrier-a") {
		t.Errorf("warning %v %v", w, ok)
	}
	c.Trunks[0].MediaNetworks = []string{"203.0.113.0/26"}
	c.Trunks[1].MediaFromSIP = true
	if got := c.MediaUnstated(); len(got) != 0 {
		t.Errorf("unstated %q", got)
	}
	if _, ok := warningOf(c, WarnMediaNotStated); ok {
		t.Error("warned although stated")
	}
}

func TestWithoutInterfacesTheWarningSaysWhatStaysOpen(t *testing.T) {
	c := fromSIP(nil)
	w, ok := warningOf(c, WarnMediaUnfiltered)
	if !ok || !strings.Contains(w.Text, "any address") {
		t.Errorf("warning %v %v", w, ok)
	}
	c.Interfaces = []Interface{{Name: "eth0", Role: RoleService}}
	if _, ok := warningOf(c, WarnMediaUnfiltered); ok {
		t.Error("warned with a firewall")
	}
	c.RTPEngine.Socket = "udp:192.0.2.200:22222"
	if w, ok := warningOf(c, WarnMediaUnfiltered); !ok || !strings.Contains(w.Text, "another host") {
		t.Errorf("relay elsewhere: %v %v", w, ok)
	}
}

// nftables refuses a set of ports that overlap: they are written merged and in order.
func TestThePortsOfAMediaElementAreMerged(t *testing.T) {
	c := fromSIP(func(c *Config) {
		c.ProxySets = []ProxySet{{Name: "nodes", Elements: []ProxyElement{{Address: "198.18.0.9", Ports: []string{"5000", "4000-4500", "4400-4999", "7000"}, Protocols: []string{"rtp"}}}}}
		c.Trunks[0].ProxySets = []string{"nodes"}
	})
	if got := extras(c, c.MediaOfFirst(t)); !slices.Equal(got, []string{"198.18.0.9/32 ports 4000-5000,7000"}) {
		t.Errorf("%q", got)
	}
}

// A trunk's host is a SIP address also when sources are listed beside it: audio from there is let in.
func TestTheHostIsASIPAddressBesideTheSources(t *testing.T) {
	c := fromSIP(func(c *Config) { c.Trunks[0].Host, c.Trunks[0].Sources = "203.0.113.5", []string{"198.51.100.10"} })
	nets, open := c.MediaPeers(c.MediaOfFirst(t))
	if len(open) != 0 || !slices.Contains(nets, "203.0.113.5/32") || !slices.Contains(nets, "198.51.100.10/32") {
		t.Errorf("%q %q", nets, open)
	}
}

// "Anyone may call" is a choice for SIP. For media it would be a filter that accepts all without saying so: it is refused at a commit, and a stored
// configuration that has it keeps the ports open and says so.
func TestAnyoneAsASIPAddressDoesNotCloseMedia(t *testing.T) {
	for name, edit := range map[string]func(*Config){
		"allowed sources": func(c *Config) { c.Security.AllowedSources = []string{"198.51.100.1", "0.0.0.0/0"} },
		"an allow rule": func(c *Config) {
			c.Classification = []ClassificationRule{{Name: "in", Action: ClassAllow, Sources: []string{"0.0.0.0/0"}}}
		},
	} {
		c := fromSIP(func(c *Config) { c.Security.MediaFromSIP = true; edit(c) })
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: a stored configuration starts: %v", name, err)
		}
		if got := c.MediaAnyone(); len(got) != 1 || !strings.Contains(got[0], "0.0.0.0/0") {
			t.Errorf("%s: %q", name, got)
		}
		if _, open := c.MediaPeers(c.MediaOfFirst(t)); len(open) == 0 {
			t.Errorf("%s: the ports are not open", name)
		}
		w, ok := warningOf(c, WarnMediaPortsOpen)
		if !ok || w.Level != LevelWarning || !strings.Contains(w.Text, "0.0.0.0/0") {
			t.Errorf("%s: %+v", name, c.Warnings())
		}
		c.Security.MediaFromSIP, c.Security.MediaNetworks = false, []string{"198.51.100.0/24"}
		if got := c.MediaAnyone(); len(got) != 0 {
			t.Errorf("%s: with media_networks in its place: %q", name, got)
		}
	}
}
