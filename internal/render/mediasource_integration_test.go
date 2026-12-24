// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// A whole call through the real script and the real relay, with a stranger who sends audio to both media ports (test/siprobe/mediasource.go tells the letters).
// The caller is no trunk, so each side has a choice of its own, and what is chosen for one must not reach the other.
func TestMediaSourceThroughTheSBC(t *testing.T) {
	calls := []struct{ name, caller, trunk, number, want string }{
		{"the default", "", "", "15551234567", "first=s early=ce mid=ceij resumed=ce moved=ce tmoved=ce roamed=e"},
		{"the default, an emergency call", "", "", "911", "first=s early=ce mid=ceij resumed=ce moved=ce tmoved=ce roamed=e"},
		{"the trunk learned", "", config.MediaSourceLearned, "15551234567", "first=s early=ce mid=cei resumed=ce moved=ce tmoved=ce roamed=e"},
		{"the trunk signalled, an emergency call", "", config.MediaSourceSignalled, "911", "first=i early=ce mid=cei resumed=ce moved=ce tmoved=ce roamed=e"},
		{"the caller signalled", config.MediaSourceSignalled, "", "15551234567", "first=j early=ce mid=cej resumed=ce moved=ce tmoved=ce roamed=-"},
		{"both signalled", config.MediaSourceSignalled, config.MediaSourceSignalled, "15551234567", "first=- early=ce mid=ce resumed=ce moved=ce tmoved=ce roamed=-"},
		{"the caller follow", config.MediaSourceFollow, config.MediaSourceSignalled, "15551234567", "roamed=ce"},
	}
	for _, k := range calls {
		t.Run(k.name, func(t *testing.T) {
			s := startSBCConfig(t, func(c *config.Config) {
				c.Trunks[0].MediaSource, c.Security.MediaSource = k.trunk, k.caller
				c.Security.AllowedSources = []string{"127.0.0.1"}
				c.Emergency = &config.Emergency{Numbers: []string{"911"}}
				c.Routes = append(c.Routes, config.Route{Name: "sos", Prefix: "911", Trunk: c.Trunks[0].Name})
			}, nil)
			got := s.probe("media-source:" + k.number)
			if k.caller == config.MediaSourceFollow { // while the stranger and the caller both send it is chance who is heard
				if len(got) < len(k.want) || got[len(got)-len(k.want):] != k.want {
					t.Errorf("got  %s\nwant ... %s", got, k.want)
				}
				return
			}
			if got != k.want {
				t.Errorf("got  %s\nwant %s", got, k.want)
			}
		})
	}
}

// A call that moves on from a trunk that does not answer takes the choice of the trunk it goes to, and leaves the other's behind.
func TestMediaSourceAfterAFailover(t *testing.T) {
	for _, k := range []struct{ name, first, second, want string }{
		{"from any to signalled", "", config.MediaSourceSignalled, "first=i early=ce mid=cei resumed=ce moved=ce tmoved=ce roamed=e"},
		{"from signalled to any", config.MediaSourceSignalled, "", "first=s early=ce mid=ceij resumed=ce moved=ce tmoved=ce roamed=e"},
	} {
		t.Run(k.name, func(t *testing.T) {
			s := startSBCConfig(t, func(c *config.Config) {
				c.Trunks[0].MediaSource = k.second
				c.Trunks = append(c.Trunks, config.Trunk{Name: "gone", Host: c.Listen.Address, Port: 5091, Transport: "udp", MediaSource: k.first})
				c.Routing = []config.RoutingRule{{Name: "us", Prefix: "1555", To: []string{"gone", c.Trunks[0].Name}}}
				c.Security.AllowedSources = []string{"127.0.0.1"}
			}, nil)
			if got := s.probe("media-source:15551234567"); got != k.want {
				t.Errorf("got  %s\nwant %s", got, k.want)
			}
		})
	}
}

// A caller whose address is known only because a host name resolved to it is given no choice of anybody's: with the one for the other callers he would be silent
// after his address changes.
func TestMediaSourceOfACallerKnownByName(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		c.Trunks = append(c.Trunks, config.Trunk{Name: "named", Host: "carrier.test", Sources: []string{"203.0.113.77"}, Port: 5060, Transport: "udp"})
		c.Security.MediaSource, c.Security.AllowedSources = config.MediaSourceSignalled, nil
	}, nil)
	s.kamcmd("htable.sets", "dnstrusted", "127.0.0.1", "1") // as osbc-dns.sh does it
	if got, want := s.probe("media-source:15551234567"), "first=s early=ce mid=ceij resumed=ce moved=ce tmoved=ce roamed=e"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
