// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func TestWhichChangesRestartTheRelayOfThisHost(t *testing.T) {
	base := func() config.Config {
		var c config.Config
		c.RTPEngine.Socket = "udp:127.0.0.1:2223"
		c.RTPEngine.MediaAddresses = []string{"192.0.2.20"}
		return c
	}
	for name, x := range map[string]struct {
		change func(*config.Config)
		want   bool
	}{
		"nothing":            {func(*config.Config) {}, false},
		"the listen address": {func(c *config.Config) { c.Listen.Address = "192.0.2.99" }, false},
		"a media address":    {func(c *config.Config) { c.RTPEngine.MediaAddresses = []string{"192.0.2.21"} }, true},
		"the port":           {func(c *config.Config) { c.RTPEngine.Socket = "udp:127.0.0.1:2224" }, true},
		"a pair is added":    {func(c *config.Config) { c.HA = &config.HA{Link: config.HAPath{Peer: "172.16.0.2"}} }, true},
		"the relay moves":    {func(c *config.Config) { c.RTPEngine.Socket = "udp:192.0.2.50:2223" }, true},
	} {
		to := base()
		x.change(&to)
		if got := RelayRestarts(base(), to); got != x.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	away := base()
	away.RTPEngine.Socket = "udp:192.0.2.50:2223"
	if RelayRestarts(away, base()) {
		t.Error("a relay that was not ours carries no audio of ours")
	}
}
