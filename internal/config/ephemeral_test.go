// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

// The kernel's ephemeral range is the one packaging/sbc/sysctl-osbc.conf sets. A fixed listener inside it can lose its port to an outgoing
// connection that the kernel gave out first.
func TestAFixedListenerInTheEphemeralRangeIsRefused(t *testing.T) {
	for _, p := range []int{EphemeralPortMin, 12000, EphemeralPortMax} {
		for name, set := range map[string]func(*Listen){
			"udp_port": func(l *Listen) { l.UDPPort = p },
			"tcp_port": func(l *Listen) { l.TCPPort = p },
			"tls_port": func(l *Listen) { l.TLSPort = p },
		} {
			l := valid().Listen
			l.UDPPort, l.TCPPort, l.TLSPort = 0, 0, 0
			set(&l)
			if err := l.validate(); err == nil || !strings.Contains(err.Error(), "ephemeral") {
				t.Errorf("%s %d: %v", name, p, err)
			}
		}
	}
}

// Ports just outside the ephemeral range are not refused for that reason.
func TestPortsJustOutsideTheEphemeralRangeAreAccepted(t *testing.T) {
	for _, p := range []int{EphemeralPortMin - 1, EphemeralPortMax + 1} {
		l := valid().Listen
		l.UDPPort, l.TCPPort, l.TLSPort = p, 0, 0
		if err := l.validate(); err != nil {
			t.Errorf("udp_port %d: %v", p, err)
		}
	}
}

// The management link's ports are fixed listeners too: https_port and ssh_port inside the ephemeral range are refused.
func TestAManagementPortInTheEphemeralRangeIsRefused(t *testing.T) {
	for _, set := range []func(*Config){
		func(c *Config) { c.Interfaces[2].HTTPSPort = EphemeralPortMin },
		func(c *Config) { c.Interfaces[2].SSHPort = 12000 },
		func(c *Config) { c.Interfaces[2].HTTPSPort = EphemeralPortMax },
	} {
		c := withNICs()
		set(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "ephemeral") {
			t.Errorf("accepted or wrong error: %v", err)
		}
	}
}
