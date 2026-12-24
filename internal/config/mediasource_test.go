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
