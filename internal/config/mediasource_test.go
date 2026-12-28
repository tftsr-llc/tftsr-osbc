// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"slices"
	"strings"
	"testing"
)

func oneTrunk() Config {
	c := valid()
	c.Trunks, c.Routes = c.Trunks[:1], nil
	return c
}

func TestTheDefaultOfMediaSourceGivesTheRelayNoWords(t *testing.T) {
	for _, v := range []string{"", MediaSourceAny} {
		if got := MediaSourceFlags(v); got != "" {
			t.Errorf("%q gives the words %q", v, got)
		}
	}
	for v, want := range map[string]string{MediaSourceLearned: "strict-source", MediaSourceSignalled: "endpoint-learning-off strict-source", MediaSourceFollow: "media-handover"} {
		if got := MediaSourceFlags(v); got != want {
			t.Errorf("%q gives %q, want %q", v, got, want)
		}
	}
}

func TestMediaSourceIsOneOfTheChoices(t *testing.T) {
	for _, v := range []string{"", "any", "learned", "signalled", "follow"} {
		c := oneTrunk()
		c.Trunks[0].MediaSource, c.Security.MediaSource = v, v
		if err := c.Validate(); err != nil {
			t.Errorf("media_source %q: %v", v, err)
		}
	}
	for _, v := range []string{"Any", "strict-source", "learned ", `any"; exit; "`} {
		c := valid()
		c.Trunks[0].MediaSource = v
		if err := c.Validate(); err == nil {
			t.Errorf("a trunk took media_source %q", v)
		}
		c = valid()
		c.Security.MediaSource = v
		if err := c.Validate(); err == nil {
			t.Errorf("the security section took media_source %q", v)
		}
	}
}

func TestMediaNetworksAreAddressesOfTheRightFamily(t *testing.T) {
	try := func(n []string) (trunk, security error) {
		c := valid()
		c.Trunks[0].MediaNetworks = n
		trunk = c.Validate()
		c = valid()
		c.Security.MediaNetworks = n
		return trunk, c.Validate()
	}
	if a, b := try([]string{"203.0.113.0/24", "198.51.100.7"}); a != nil || b != nil {
		t.Errorf("good networks: %v, %v", a, b)
	}
	many := make([]string, MaxMediaNetworks+1)
	for i := range many {
		many[i] = "203.0.113." + string(rune('0'+i%10)) + "/32"
	}
	for _, bad := range [][]string{{"media.example.com"}, {"203.0.113.9/24"}, {"0.0.0.0/0"}, {"2001:db8::/32"}, {"203.0.113.0/24", "203.0.113.0/24"}, {"224.0.0.1"}, {""}, {`203.0.113.0/24 }`}, many} {
		if a, b := try(bad); a == nil || b == nil {
			t.Errorf("%q was taken: trunk %v, security %v", bad, a, b)
		}
	}
}

// A caller that is a trunk nobody can tell by its address would get the choice made for the others, which may silence it.
func TestAChoiceForOtherCallersNeedsTheAddressesOfEveryTrunk(t *testing.T) {
	c := oneTrunk()
	c.Trunks[0].Host, c.Trunks[0].Sources = "sip.carrier.example", nil
	c.Security.MediaSource = MediaSourceSignalled
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), c.Trunks[0].Name) {
		t.Errorf("got %v", err)
	}
	c.Trunks[0].Sources = []string{"203.0.113.5"}
	if err := c.Validate(); err != nil {
		t.Errorf("with sources: %v", err)
	}
	c.Trunks[0].Sources, c.Security.MediaSource = nil, MediaSourceAny
	if err := c.Validate(); err != nil {
		t.Errorf("any: %v", err)
	}
}

func TestTheTrunksOfAParallelRuleShareTheirMediaSource(t *testing.T) {
	c := three()
	c.Routing = []RoutingRule{{Name: "ring", Prefix: "1555", To: []string{c.Trunks[0].Name, c.Trunks[1].Name}, Mode: RoutingParallel}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Trunks[0].MediaSource = MediaSourceAny // the same as nothing
	if err := c.Validate(); err != nil {
		t.Errorf("any beside nothing: %v", err)
	}
	c.Trunks[0].MediaSource = MediaSourceLearned
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "media_source") {
		t.Errorf("got %v", err)
	}
	c.Routing[0].Mode = ""
	if err := c.Validate(); err != nil {
		t.Errorf("in order: %v", err)
	}
}

func TestWhoUsesAMediaAddress(t *testing.T) {
	c := valid()
	c.Security.AllowedSources, c.Classification = nil, nil
	c.Trunks = c.Trunks[:1]
	c.Routes = nil
	m := c.MediaOfFirst(t)
	nets, open := c.MediaPeers(m)
	if len(nets) != 0 || len(open) != 1 || !strings.Contains(open[0], c.Trunks[0].Name) {
		t.Errorf("a trunk without networks: %v, open for %v", nets, open)
	}
	c.Trunks[0].MediaNetworks = []string{"203.0.113.0/24", "203.0.113.9", "198.51.100.7"}
	if nets, open = c.MediaPeers(m); len(open) != 0 || !slices.Equal(nets, []string{"198.51.100.7/32", "203.0.113.0/24"}) {
		t.Errorf("a trunk with networks: %v, open for %v", nets, open)
	}
	c.Security.AllowedSources = []string{"192.0.2.0/24"}
	if _, open = c.MediaPeers(m); len(open) != 1 || !strings.Contains(open[0], "security.media_networks") {
		t.Errorf("callers without networks: open for %v", open)
	}
	c.Security.MediaNetworks = []string{"192.0.2.0/25"}
	if nets, open = c.MediaPeers(m); len(open) != 0 || !slices.Equal(nets, []string{"192.0.2.0/25", "198.51.100.7/32", "203.0.113.0/24"}) {
		t.Errorf("both: %v, open for %v", nets, open)
	}
	// nobody is known to use an address: it stays as it is
	if nets, open = c.MediaPeers("2001:db8::77"); len(nets) != 0 || len(open) != 0 {
		t.Errorf("an unused address: %v %v", nets, open)
	}
}

// MediaOfFirst is the media address of the first trunk.
func (c Config) MediaOfFirst(t *testing.T) string {
	t.Helper()
	m := c.Trunks[0].MediaOf(c)
	if m == "" {
		t.Fatal("no media address")
	}
	return m
}

func warningOf(c Config, code string) (Warning, bool) {
	for _, w := range c.Warnings() {
		if w.Code == code {
			return w, true
		}
	}
	return Warning{}, false
}

func TestAWarningWhenTheMediaPortsStayOpen(t *testing.T) {
	c := oneTrunk()
	c.Routes, c.Security.AllowedSources, c.Classification = nil, []string{"192.0.2.0/24"}, nil
	if w, ok := warningOf(c, WarnMediaPortsOpen); ok {
		t.Errorf("nobody asked for a limit: %v", w)
	}
	c.Trunks[0].MediaNetworks = []string{"203.0.113.0/24"}
	w, ok := warningOf(c, WarnMediaPortsOpen)
	if !ok || !strings.Contains(w.Do, "security.media_networks") || strings.Contains(w.String(), "203.0.113") {
		t.Errorf("%v %v", ok, w)
	}
	c.Security.MediaNetworks = []string{"192.0.2.0/24"}
	if w, ok = warningOf(c, WarnMediaPortsOpen); ok {
		t.Errorf("everything is limited: %v", w)
	}
}

// learned fixes on whoever sends first: with ports that are open to everybody that can be a stranger, and the party is then shut out.
func TestAWarningWhenLearnedIsUsedWithOpenPorts(t *testing.T) {
	c := oneTrunk()
	c.Routes, c.Security.AllowedSources, c.Classification = nil, nil, nil
	c.Trunks[0].MediaSource = MediaSourceLearned
	if w, ok := warningOf(c, WarnMediaLearnedOpen); !ok || w.Level != LevelWarning || !strings.Contains(w.Text, c.Trunks[0].Name) {
		t.Errorf("%v %v", ok, w)
	}
	c.Trunks[0].MediaNetworks = []string{"203.0.113.0/24"}
	if w, ok := warningOf(c, WarnMediaLearnedOpen); ok {
		t.Errorf("limited: %v", w)
	}
}

const linkA, linkB = "192.0.2.11", "198.51.100.11" // the media addresses of linksAB

// linksAB is an SBC with two links, each with a listener and a media address of its own, and one trunk on the first.
func linksAB() Config {
	c := oneTrunk()
	c.Listen = Listen{Address: "192.0.2.10", Addresses: []string{"198.51.100.10"}, UDPPort: 5060, TCPPort: 5060}
	c.RTPEngine.MediaAddresses = []string{linkA, linkB}
	c.Interfaces = []Interface{
		{Name: "eno1", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24", linkA + "/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"198.51.100.10/24", linkB + "/24"}},
		{Name: "eno9", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}, HTTPSPort: 8443, SSHPort: 22},
	}
	c.Security.AllowedSources, c.Classification = nil, nil
	c.Trunks[0].Host, c.Trunks[0].Sources, c.Trunks[0].LocalAddress, c.Trunks[0].MediaAddress = "203.0.113.5", nil, "", ""
	return c
}

func usersOf(c Config) [2]int {
	_, a := c.MediaPeers(linkA)
	_, b := c.MediaPeers(linkB)
	return [2]int{len(a), len(b)}
}

// Whoever can have media at an address and has no networks must be found: the address would be limited, and his calls silent.
func TestEveryoneWhoCanUseAMediaAddressIsFound(t *testing.T) {
	for _, k := range []struct {
		name string
		set  func(*Config)
		want [2]int
	}{
		{"a trunk on the first link", func(*Config) {}, [2]int{1, 0}},
		{"a trunk on the second link", func(c *Config) { c.Trunks[0].LocalAddress = "198.51.100.10" }, [2]int{0, 1}},
		// its own side is at the one, a call that comes from it at the address of the listener
		{"a trunk with a media address of its own", func(c *Config) { c.Trunks[0].MediaAddress = linkB }, [2]int{1, 1}},
		{"a trunk with a host name calls in on any link", func(c *Config) { c.Trunks[0].Host = "sip.carrier.example" }, [2]int{1, 1}},
		{"and with sources too", func(c *Config) {
			c.Trunks[0].Host, c.Trunks[0].Sources, c.Trunks[0].LocalAddress = "sip.carrier.example", []string{"203.0.113.5"}, "198.51.100.10"
		}, [2]int{1, 1}},
		{"the allowed list", func(c *Config) { c.Trunks, c.Security.AllowedSources = nil, []string{"192.0.2.0/24"} }, [2]int{1, 1}},
		{"a rule that admits", func(c *Config) {
			c.Trunks, c.Classification = nil, []ClassificationRule{{Name: "x", Action: ClassAllow, Sources: []string{"192.0.2.0/24"}}}
		}, [2]int{1, 1}},
		{"a rule for one listener", func(c *Config) {
			c.Trunks, c.Classification = nil, []ClassificationRule{{Name: "x", Action: ClassAllow, Sources: []string{"192.0.2.0/24"}, LocalAddress: "198.51.100.10"}}
		}, [2]int{0, 1}},
		{"a rule that refuses", func(c *Config) {
			c.Trunks, c.Classification = nil, []ClassificationRule{{Name: "x", Action: ClassReject, Sources: []string{"192.0.2.0/24"}}}
		}, [2]int{0, 0}},
	} {
		c := linksAB()
		k.set(&c)
		if got := usersOf(c); got != k.want {
			t.Errorf("%s: %v, want %v", k.name, got, k.want)
		}
	}
}

// A list that has nothing of the family of the address says nothing about it: the address stays open.
func TestNetworksOfAnotherFamilyDoNotLimitAnAddress(t *testing.T) {
	c := linksAB()
	c.Listen.Addresses, c.RTPEngine.MediaAddresses[1] = []string{"2001:db8::10"}, "2001:db8::11"
	c.Interfaces[1].Addresses = []string{"2001:db8::10/64", "2001:db8::11/64"}
	c.Security.AllowedSources, c.Security.MediaNetworks = []string{"192.0.2.0/24"}, []string{"203.0.113.0/24"}
	if nets, open := c.MediaPeers("2001:db8::11"); len(nets) != 0 || len(open) != 1 {
		t.Errorf("%v, open for %v", nets, open)
	}
	c.Security.MediaNetworks = append(c.Security.MediaNetworks, "2001:db8:7::/48")
	if nets, open := c.MediaPeers("2001:db8::11"); !slices.Equal(nets, []string{"2001:db8:7::/48"}) || len(open) != 0 {
		t.Errorf("%v, open for %v", nets, open)
	}
}

// Trunks that send from the same address cannot be told apart when they are on the same listener, and can be when they are not.
func TestTrunksThatShareAnAddressAndDisagreeAreTakenFromAnywhere(t *testing.T) {
	c := linksAB()
	two := c.Trunks[0]
	two.Name, two.Port = "second", 5090
	c.Trunks[0].MediaSource = MediaSourceSignalled
	c.Trunks = append(c.Trunks, two)
	for _, tr := range c.Trunks {
		if got := c.CallerMediaFlags(tr); got != "" {
			t.Errorf("the same listener, %s: %q", tr.Name, got)
		}
	}
	c.Trunks[1].LocalAddress = "198.51.100.10"
	if a, b := c.CallerMediaFlags(c.Trunks[0]), c.CallerMediaFlags(c.Trunks[1]); a != MediaSourceFlags(MediaSourceSignalled) || b != "" {
		t.Errorf("different listeners: %q %q", a, b)
	}
	c.Trunks[1].LocalAddress, c.Trunks[1].MediaSource = "", MediaSourceSignalled
	if got := c.CallerMediaFlags(c.Trunks[1]); got != MediaSourceFlags(MediaSourceSignalled) {
		t.Errorf("they agree: %q", got)
	}
}

func TestAWarningWhenAStrictTrunkCarriesEmergencyCalls(t *testing.T) {
	for _, v := range []string{MediaSourceSignalled, MediaSourceFollow} {
		c := linksAB()
		c.Trunks[0].MediaSource = v
		c.Routes = []Route{{Name: "sos", Prefix: "911", Trunk: c.Trunks[0].Name}}
		w, ok := warningOf(c, WarnMediaEmergency)
		if !ok || w.Level != LevelWarning || !strings.Contains(w.Text, "trunk "+c.Trunks[0].Name) {
			t.Errorf("%s: %v %v", v, ok, w)
		}
		c.Trunks[0].MediaSource, c.Security.MediaSource = "", v
		if _, ok := warningOf(c, WarnMediaEmergency); ok {
			t.Errorf("%s: a choice for callers there are none of", v)
		}
		c.Security.AllowedSources = []string{"192.0.2.0/24"}
		if w, ok = warningOf(c, WarnMediaEmergency); !ok || !strings.Contains(w.Text, "no trunk") {
			t.Errorf("%s: the other callers can dial 911: %v %v", v, ok, w)
		}
	}
	c := linksAB()
	if w, ok := warningOf(c, WarnMediaEmergency); ok {
		t.Errorf("any: %v", w)
	}
	// a trunk no emergency call is routed to can still send one: any trusted source can dial 911, with or without an emergency section
	far := c.Trunks[0]
	far.Name, far.Host, far.MediaAddress, far.MediaSource = "far", "203.0.113.50", linkB, MediaSourceSignalled
	c.Trunks, c.Emergency = append(c.Trunks, far), nil
	if w, ok := warningOf(c, WarnMediaEmergency); !ok || !strings.Contains(w.Text, "trunk far") {
		t.Errorf("far can dial 911: %v %v", ok, w)
	}
}

func TestANoteForAMediaAddressNobodyUses(t *testing.T) {
	c := linksAB()
	if w, ok := warningOf(c, WarnMediaUnused); ok {
		t.Errorf("nobody asked for a limit: %v", w)
	}
	c.Trunks[0].MediaNetworks = []string{"203.0.113.0/24"}
	if w, ok := warningOf(c, WarnMediaUnused); !ok || w.Level != LevelNote || strings.Contains(w.String(), linkB) {
		t.Errorf("%v %v", ok, w)
	}
	c.Trunks[0].Host = "sip.carrier.example"
	if w, ok := warningOf(c, WarnMediaUnused); ok {
		t.Errorf("both are used: %v", w)
	}
}

// follow helps a party behind NAT only, and gives the audio to whoever sends: whoever chooses it is told, on a trunk with emergency calls or not.
func TestANoteWhereFollowIsChosen(t *testing.T) {
	c := linksAB()
	if w, ok := warningOf(c, WarnMediaFollow); ok {
		t.Errorf("not chosen: %v", w)
	}
	c.Trunks[0].MediaSource = MediaSourceFollow
	if w, ok := warningOf(c, WarnMediaFollow); !ok || w.Level != LevelNote || !strings.Contains(w.Text, "trunk "+c.Trunks[0].Name) || !strings.Contains(w.Text, "NAT") {
		t.Errorf("%v %v", ok, w)
	}
	c.Trunks[0].MediaSource, c.Security.MediaSource = "", MediaSourceFollow
	if _, ok := warningOf(c, WarnMediaFollow); ok {
		t.Error("there are no other callers")
	}
	c.Security.AllowedSources = []string{"192.0.2.0/24"}
	if w, ok := warningOf(c, WarnMediaFollow); !ok || !strings.Contains(w.Text, "no trunk") {
		t.Errorf("%v %v", ok, w)
	}
}

// The sentence somebody who sets a trunk up must see stands beside the field.
func TestTheFormSaysThatMediaNetworksStopEveryStranger(t *testing.T) {
	for _, k := range []string{"trunks[].media_networks", "security.media_networks"} {
		if h := fieldDocs[k].Help; !strings.HasPrefix(h, "The one setting that stops every way a stranger outside these networks has to the audio; a network missing from the list costs that audio.") {
			t.Errorf("%s: %q", k, h)
		}
	}
}

// An incoming call of a trunk is given no choice when the trunk cannot be told by its address: the trunk is named.
func TestAWarningWhenTheCallsFromATrunkAreTakenFromAnywhere(t *testing.T) {
	c := linksAB()
	c.Trunks[0].MediaSource = MediaSourceSignalled
	if w, ok := warningOf(c, WarnMediaCallerAny); ok {
		t.Errorf("an address that is written: %v", w)
	}
	named := c.Trunks[0]
	named.Name, named.Host = "named", "carrier.test"
	c.Trunks = append(c.Trunks, named)
	if w, ok := warningOf(c, WarnMediaCallerAny); !ok || w.Level != LevelWarning || !strings.Contains(w.Text, "named") || strings.Contains(w.Text, c.Trunks[0].Name+",") {
		t.Errorf("a host name without sources: %v %v", ok, w)
	}
	other := c.Trunks[0]
	other.Name, other.Port, other.MediaSource = "other", 5070, ""
	c.Trunks = []Trunk{c.Trunks[0], other}
	if w, ok := warningOf(c, WarnMediaCallerAny); !ok || !strings.Contains(w.Text, "trunk "+c.Trunks[0].Name) || strings.Contains(w.Text, "trunk other") {
		t.Errorf("one address, two choices: %v %v", ok, w)
	}
}
