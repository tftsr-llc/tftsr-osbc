// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The script of proxy sets is read by the real signalling service: networks, names, port ranges and several listeners.
func TestRenderedProxySetsPassKamailioCheck(t *testing.T) {
	plain := memberConfig()
	two := memberConfig()
	two.Listen.Addresses = []string{"192.0.2.20"}
	two.Emergency = &config.Emergency{Numbers: []string{"911"}}
	for _, c := range []config.Config{plain, two} {
		checkWithKamailio(t, mustRender(t, c))
	}
}

// A host name of a proxy set is trusted on its ports and transports only, through the table of names and addresses the resolver fills. The probe's stranger is
// 127.0.0.1, which the name is given in the container's hosts file.
func TestAHostNameOfAProxySetIsTrustedOnItsPortsOnly(t *testing.T) {
	member := func(ports ...string) func(*config.Config) {
		return func(c *config.Config) {
			c.ProxySets = []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{{Address: "nodes.test", Ports: ports, Protocols: []string{"sip-udp"}},
				{Address: "198.51.100.0/24", Ports: []string{"5060", "6000-6010"}}}}}
			c.Trunks[0].ProxySets = []string{"nodes"}
		}
	}
	for name, k := range map[string]struct {
		ports []string
		want  string
	}{
		"any of its ports": {[]string{"1-65535"}, "trunk=INVITE"},
		"another port":     {[]string{"9"}, `resp="SIP/2.0 403`},
	} {
		t.Run(name, func(t *testing.T) {
			s := startSBCConfig(t, member(k.ports...), nil)
			if out, err := s.exec("sh", "-c", `printf '127.0.0.1 nodes.test\n' >> /etc/hosts`); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			time.Sleep(5 * time.Second) // a name with no address is asked for again every 2 s
			if dump := s.kamcmd("htable.dump", "dnsby"); !strings.Contains(dump, "nodes.test::127.0.0.1") {
				t.Fatalf("the name is not bound to its address:\n%s", dump)
			}
			if dump := s.kamcmd("htable.dump", "dnstrusted"); strings.Contains(dump, "127.0.0.1") {
				t.Fatalf("the address is trusted on every port:\n%s", dump)
			}
			if got := s.probe("acl-invite"); !strings.Contains(got, k.want) {
				t.Fatalf("want %q, got %q", k.want, got)
			}
		})
	}
}

// A transfer of a 911 call whose caller is known only as a member of a proxy set (a network, a name, or both at once, which are two sides): the transfer call
// from the caller's address is recognised. The trunk that answers is known by a name, so that the probe's one address is written for no trunk.
func TestATransferCallOfACallerThatIsAMemberIsRecognised(t *testing.T) {
	for name, k := range map[string]struct{ network, host bool }{"a network": {network: true}, "a name": {host: true}, "both": {true, true}} {
		t.Run(name, func(t *testing.T) {
			s := startSBCConfig(t, memberCallerConfig(k.network, k.host), nil)
			if out, err := s.exec("sh", "-c", `printf '%s psap.test nodes.test\n' "$1" >> /etc/hosts`, "sh", s.ip); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			time.Sleep(5 * time.Second) // a name with no address is asked for again every 2 s
			got := s.probe("refer:replay")
			for _, w := range []string{"refer_reached=true", "transfer_reached=true", "call_up=true"} {
				if !strings.Contains(got, w) {
					t.Errorf("%q does not hold: %q", w, got)
				}
			}
			if out := s.kamcmd("htable.get", "stats", "transfer_emergency"); !strings.Contains(out, "value: 1") {
				t.Errorf("transfer_emergency: %q", out)
			}
		})
	}
}

// memberCallerConfig has the trunk that passes transfers on as a 911 center, and the caller's address as a member of other trunks' sets.
func memberCallerConfig(network, host bool) func(*config.Config) {
	return func(c *config.Config) {
		own := netip.MustParseAddr(c.Listen.Address)
		c.Trunks = []config.Trunk{{Name: "carrier-a", Host: "psap.test", Port: 5080, Transport: "udp", Refer: config.ReferPass, PSAP: true, ReferTo: config.ReferToSBC}}
		c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}, {Name: "psap", Prefix: "911", Trunk: "carrier-a"}}
		add := func(trunk, other, address string) {
			c.Trunks = append(c.Trunks, config.Trunk{Name: trunk, Host: other, Port: 5060, Transport: "udp", ProxySets: []string{trunk}})
			c.ProxySets = append(c.ProxySets, config.ProxySet{Name: trunk, Elements: []config.ProxyElement{{Address: address}}})
		}
		if network {
			prefix, _ := own.Prefix(24)
			add("net", "203.0.113.7", prefix.String())
		}
		if host {
			add("named", "203.0.113.8", "nodes.test")
		}
	}
}
