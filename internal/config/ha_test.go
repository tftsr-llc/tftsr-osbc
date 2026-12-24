// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// withHA is the configuration with interfaces and an HA section for node 1 of a pair: the HA link 172.16.0.1/30 to 172.16.0.2, the second heartbeat path on
// the management network (10.0.0.5 to 10.0.0.6), two virtual addresses on the service link and the BMC of the peer.
func withHA() Config {
	c := withHAOwn()
	c.Listen.Address = "192.0.2.20"
	c.RTPEngine.MediaAddresses = []string{"192.0.2.20", "2001:db8::20"}
	return c
}

// withHAOwn is withHA with the signalling and the media on the node's own addresses: not a pair that can share its configuration (Validate refuses it), and
// the base of the tests of the other rules of the section.
func withHAOwn() Config {
	c := withNICs()
	c.HA = &HA{
		NodeID:         1,
		Link:           HAPath{Local: "172.16.0.1", Peer: "172.16.0.2"},
		Second:         HAPath{Local: "10.0.0.5", Peer: "10.0.0.6"},
		VIPs:           []string{"192.0.2.20/24", "2001:db8::20/64"},
		Gateway:        "192.0.2.1",
		Fence:          &HAFence{Method: "ipmi", Address: "10.0.0.60", User: "fence", CredentialsFile: "/etc/osbc-ha/bmc-peer.cred", SystemGUID: "1111aaaa-bbbb-cccc-dddd-eeeeffff0000"}, //nolint:gosec // a test value
		OnFenceFailure: "hold",
	}
	return c
}

func TestAnHASectionThatFollowsTheRulesIsAccepted(t *testing.T) {
	if err := withHA().Validate(); err != nil {
		t.Fatal(err)
	}
	// no fence is a decision, not an omission: it needs the policy said out loud
	c := withHA()
	c.HA.Fence = nil
	c.HA.OnFenceFailure = "hold"
	if err := c.Validate(); err != nil {
		t.Fatalf("a pair without a way to fence, held: %v", err)
	}
	c.HA.OnFenceFailure = "promote"
	if err := c.Validate(); err != nil {
		t.Fatalf("a pair without a way to fence, promoting: %v", err)
	}
	// node 2 mirrors node 1
	c = withHA()
	c.HA.NodeID = 2
	c.Interfaces[5].Addresses = []string{"172.16.0.2/30"}
	c.Interfaces[2].Addresses = []string{"10.0.0.6/24"}
	c.HA.Link = HAPath{Local: "172.16.0.2", Peer: "172.16.0.1"}
	c.HA.Second = HAPath{Local: "10.0.0.6", Peer: "10.0.0.5"}
	if err := c.Validate(); err != nil {
		t.Fatalf("node 2: %v", err)
	}
	// no ha section: as it always was
	c = withHAOwn()
	c.HA = nil
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAnHASectionIsRefused(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"node id 0":                              func(c *Config) { c.HA.NodeID = 0 },
		"node id 3":                              func(c *Config) { c.HA.NodeID = 3 },
		"no interfaces: the paths are not known": func(c *Config) { c.Interfaces = nil },
		"link local address is not the HA NIC's": func(c *Config) { c.HA.Link.Local = "172.16.0.9" },
		"link local address on the service link": func(c *Config) { c.HA.Link.Local = "192.0.2.10" },
		"link peer outside the HA link network":  func(c *Config) { c.HA.Link.Peer = "172.16.1.2" },
		"link peer equal to local":               func(c *Config) { c.HA.Link.Peer = "172.16.0.1" },
		"link peer not an address":               func(c *Config) { c.HA.Link.Peer = "peer.example.com" },
		"link peer unspecified":                  func(c *Config) { c.HA.Link.Peer = "0.0.0.0" },
		"second path on the HA link too":         func(c *Config) { c.HA.Second = HAPath{Local: "172.16.0.1", Peer: "172.16.0.2"} },
		"second path on the service link":        func(c *Config) { c.HA.Second = HAPath{Local: "192.0.2.10", Peer: "192.0.2.77"} },
		"second path local not the management's": func(c *Config) { c.HA.Second.Local = "10.0.0.99" },
		"second path peer outside the network":   func(c *Config) { c.HA.Second.Peer = "10.9.9.9" },
		"no virtual address":                     func(c *Config) { c.HA.VIPs = nil },
		"too many virtual addresses": func(c *Config) {
			c.HA.VIPs = []string{"192.0.2.20/24", "192.0.2.21/24", "192.0.2.22/24", "192.0.2.23/24", "192.0.2.24/24", "192.0.2.25/24", "192.0.2.26/24", "192.0.2.27/24", "192.0.2.28/24"}
		},
		"virtual address twice":                        func(c *Config) { c.HA.VIPs = []string{"192.0.2.20/24", "192.0.2.20/24"} },
		"virtual address without a prefix":             func(c *Config) { c.HA.VIPs = []string{"192.0.2.20"} },
		"virtual address on no service link":           func(c *Config) { c.HA.VIPs = []string{"198.18.0.20/24"} },
		"virtual address on the HA link":               func(c *Config) { c.HA.VIPs = []string{"172.16.0.1/30"} },
		"virtual address is a real address":            func(c *Config) { c.HA.VIPs = []string{"192.0.2.10/24"} },
		"virtual address prefix of another size":       func(c *Config) { c.HA.VIPs = []string{"192.0.2.20/16"} },
		"virtual address is the network address":       func(c *Config) { c.HA.VIPs = []string{"192.0.2.0/24"} },
		"virtual address is the broadcast":             func(c *Config) { c.HA.VIPs = []string{"192.0.2.255/24"} },
		"virtual address loopback":                     func(c *Config) { c.HA.VIPs = []string{"127.0.0.1/8"} },
		"no gateway":                                   func(c *Config) { c.HA.Gateway = "" },
		"gateway not an address":                       func(c *Config) { c.HA.Gateway = "gw.example.com" },
		"gateway outside the service networks":         func(c *Config) { c.HA.Gateway = "198.18.0.1" },
		"gateway is a virtual address":                 func(c *Config) { c.HA.Gateway = "192.0.2.20" },
		"fence method not ipmi":                        func(c *Config) { c.HA.Fence.Method = "ssh" },
		"fence address a host name":                    func(c *Config) { c.HA.Fence.Address = "bmc.example.com" },
		"fence address on the service link":            func(c *Config) { c.HA.Fence.Address = "192.0.2.60" },
		"fence address outside every link":             func(c *Config) { c.HA.Fence.Address = "203.0.113.9" },
		"fence user empty":                             func(c *Config) { c.HA.Fence.User = "" },
		"fence user with a space":                      func(c *Config) { c.HA.Fence.User = "fence user" },
		"fence user with a quote":                      func(c *Config) { c.HA.Fence.User = `fence"` },
		"fence user too long":                          func(c *Config) { c.HA.Fence.User = strings.Repeat("a", 33) },
		"no system guid":                               func(c *Config) { c.HA.Fence.SystemGUID = "" },
		"system guid of the wrong shape":               func(c *Config) { c.HA.Fence.SystemGUID = "1234" },
		"system guid with a newline":                   func(c *Config) { c.HA.Fence.SystemGUID = "1111aaaa-bbbb-cccc-dddd-eeeeffff0000\n" },
		"system guid all zero":                         func(c *Config) { c.HA.Fence.SystemGUID = "00000000-0000-0000-0000-000000000000" },
		"system guid all f":                            func(c *Config) { c.HA.Fence.SystemGUID = "ffffffff-ffff-ffff-ffff-ffffffffffff" },
		"cipher suite 5":                               func(c *Config) { c.HA.Fence.CipherSuite = 5 },
		"cipher suite 1":                               func(c *Config) { c.HA.Fence.CipherSuite = 1 },
		"cipher suite negative":                        func(c *Config) { c.HA.Fence.CipherSuite = -3 },
		"credentials file relative":                    func(c *Config) { c.HA.Fence.CredentialsFile = "bmc.cred" },
		"credentials file with dots":                   func(c *Config) { c.HA.Fence.CredentialsFile = "/etc/osbc-ha/../shadow" },
		"credentials file outside /etc/osbc-ha":        func(c *Config) { c.HA.Fence.CredentialsFile = "/etc/shadow" },
		"credentials file with a newline":              func(c *Config) { c.HA.Fence.CredentialsFile = "/etc/osbc-ha/a\nb" },
		"policy missing":                               func(c *Config) { c.HA.OnFenceFailure = "" },
		"policy unknown":                               func(c *Config) { c.HA.OnFenceFailure = "maybe" },
		"heartbeat too fast":                           func(c *Config) { c.HA.HeartbeatMS = 50 },
		"heartbeat too slow":                           func(c *Config) { c.HA.HeartbeatMS = 10000 },
		"dead time under five heartbeats":              func(c *Config) { c.HA.HeartbeatMS, c.HA.DeadMS = 500, 2000 },
		"dead time five heartbeats without the margin": func(c *Config) { c.HA.HeartbeatMS, c.HA.DeadMS = 500, 2500 },
		"dead time too long":                           func(c *Config) { c.HA.DeadMS = 120000 },
	} {
		c := withHA()
		mut(&c)
		err := c.Validate()
		if err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Each of these is refused for the rule it breaks, not for another one that happens to fire first.
func TestAnHASectionIsRefusedForTheRightReason(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(*Config)
		why  string
	}{
		{"a virtual address that is the router of the service link", func(c *Config) { c.HA.VIPs = []string{"192.0.2.1/24"} }, "router"},
		{"an IPv6 virtual address that is the anycast address of its subnet", func(c *Config) { c.HA.VIPs = []string{"2001:db8::/64"} }, "anycast"},
		{"a non-canonical IPv6 virtual address", func(c *Config) { c.HA.VIPs = []string{"2001:db8:0::20/64"} }, "prefix length"},
		{"a mapped IPv4 virtual address", func(c *Config) { c.HA.VIPs = []string{"::ffff:192.0.2.20/120"} }, "prefix length"},
		{"the gateway is the broadcast address", func(c *Config) { c.HA.Gateway = "192.0.2.255" }, "broadcast"},
		{"the gateway is the network address", func(c *Config) { c.HA.Gateway = "192.0.2.0" }, "broadcast"},
		{"the gateway is an address of this node", func(c *Config) { c.HA.Gateway = "192.0.2.10" }, "not an address of this node"},
		{"the gateway in capitals", func(c *Config) { c.HA.Gateway = "2001:DB8::1" }, "must be an address"},
		{"the link peer is the broadcast address of the /30", func(c *Config) { c.HA.Link.Peer = "172.16.0.3" }, "broadcast"},
		{"the link peer is the network address of the /30", func(c *Config) { c.HA.Link.Peer = "172.16.0.0" }, "broadcast"},
		{"the second peer is the management router", func(c *Config) { c.HA.Second.Peer = "10.0.0.1" }, "router"},
		{"the second peer is the management broadcast address", func(c *Config) { c.HA.Second.Peer = "10.0.0.255" }, "broadcast"},
		{"the peer address in capitals", func(c *Config) { c.HA.Link.Peer = "2001:DB8::2" }, "other than the local"},
		{"the fence address is this node's own", func(c *Config) { c.HA.Fence.Address = "10.0.0.5" }, "not an address of this node"},
		{"the fence address is the peer's own address", func(c *Config) { c.HA.Fence.Address = "10.0.0.6" }, "peer's own address"},
		{"the fence address is the management router", func(c *Config) { c.HA.Fence.Address = "10.0.0.1" }, "router"},
		{"the fence address is the management broadcast address", func(c *Config) { c.HA.Fence.Address = "10.0.0.255" }, "broadcast"},
		{"a fence user that begins with a dash", func(c *Config) { c.HA.Fence.User = "-oFoo" }, "1 to 16"},
		{"a fence user of two dots", func(c *Config) { c.HA.Fence.User = ".." }, "1 to 16"},
		{"a fence user of 17 characters", func(c *Config) { c.HA.Fence.User = strings.Repeat("a", 17) }, "1 to 16"},
		{"a credentials file that is the folder", func(c *Config) { c.HA.Fence.CredentialsFile = "/etc/osbc-ha/.." }, "credentials_file"},
		{"a credentials file of three dots is not a name here", func(c *Config) { c.HA.Fence.CredentialsFile = "/etc/osbc-ha/..." }, "credentials_file"},
		{"a credentials file in a sub folder", func(c *Config) { c.HA.Fence.CredentialsFile = "/etc/osbc-ha/a/b" }, "credentials_file"},
		{"a multicast link peer", func(c *Config) { c.HA.Link.Peer = "224.0.0.5" }, "other than the local"},
		{"a loopback second peer", func(c *Config) { c.HA.Second.Peer = "127.0.0.1" }, "other than the local"},
		{"a management link with two networks: the peer is in the other one", func(c *Config) {
			c.Interfaces[2].Addresses = []string{"10.0.0.5/24", "10.1.0.5/24"}
			c.HA.Second.Peer = "10.1.0.6"
		}, "network of the local address"},
	} {
		cfg := withHAOwn()
		c.mut(&cfg)
		err := cfg.Validate()
		if err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v (want %q)", c.name, err, c.why)
		}
	}
}

func TestTheHeartbeatDefaultsAreWhatTheArbiterAssumes(t *testing.T) {
	h := HA{}
	if h.Heartbeat() != 500 || h.Dead() != 3000 {
		t.Errorf("%d %d", h.Heartbeat(), h.Dead())
	}
	h = HA{HeartbeatMS: 300, DeadMS: 1700}
	if h.Heartbeat() != 300 || h.Dead() != 1700 {
		t.Errorf("%d %d", h.Heartbeat(), h.Dead())
	}
}

// What unlocks the BMC is in a file; the configuration (the exported one, the candidate, the audit log) only names it. A document that tries to carry a
// password is refused as an unknown field.
func TestTheConfigurationHasNoFieldForABMCPassword(t *testing.T) {
	b, err := json.Marshal(withHA())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(strings.NewReader(string(b))); err != nil {
		t.Fatalf("the HA section does not round-trip: %v", err)
	}
	for _, field := range []string{"password", "secret", "token", "passphrase"} {
		doc := strings.Replace(string(b), `"method":"ipmi"`, `"method":"ipmi","`+field+`":"hunter2"`, 1)
		if _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("a %s in the fence was accepted", field)
		}
	}
}

// The peers reach the pair on the virtual addresses: the signalling listens on them and the relay's media address is one, on the service link that holds them.
func TestAVirtualAddressMayBeAListenAddressAndAMediaAddress(t *testing.T) {
	c := withHA()
	c.Listen.Address = "192.0.2.20"
	c.RTPEngine.MediaAddresses = []string{"192.0.2.20", "2001:db8::20"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// one of the node's own addresses beside it is as before
	c.Listen.Addresses = []string{"192.0.2.10"}
	c.Trunks[1].Host = "203.0.113.9" // a trunk with a host name needs sources when there are several listen addresses
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "virtual address of the pair") {
		t.Fatalf("a pair that also listens on a node's own address: %v", err)
	}
	// without a pair there are no virtual addresses
	c = withNICs()
	c.Listen.Address = "192.0.2.20"
	if err := c.Validate(); err == nil {
		t.Error("a listen address that is nobody's")
	}
	// the address must be one the section holds, on a link that carries what the service is
	c = withHA()
	c.Listen.Address = "192.0.2.21"
	if err := c.Validate(); err == nil {
		t.Error("an address that is not a virtual one")
	}
	c = withHA()
	for i := range c.Interfaces {
		if c.Interfaces[i].Role == RoleService {
			c.Interfaces[i].Carries = []string{CarriesMedia}
		}
	}
	c.Listen.Address = "192.0.2.20"
	c.RTPEngine.MediaAddresses = []string{"192.0.2.11"}
	if err := c.Validate(); err == nil {
		t.Error("a signalling address on a link that carries only media")
	}
}

// Two service links, each with a virtual address: the SIP address of a link goes with the media address of its own link, whether they are real or virtual.
func TestTwoServiceLinksWithVirtualAddressesPairTheirMediaAddresses(t *testing.T) {
	c := withHA()
	c.Interfaces = append(c.Interfaces, Interface{Name: "eno5", Kind: "ethernet", Role: RoleService, Addresses: []string{"198.51.100.10/24"}, Gateway: "198.51.100.1"})
	c.HA.VIPs = []string{"192.0.2.20/24", "198.51.100.20/24"}
	c.Listen.Address = "192.0.2.20"
	c.Listen.Addresses = []string{"198.51.100.20"}
	c.RTPEngine.MediaAddresses = []string{"192.0.2.20", "198.51.100.20"}
	c.Trunks[1].Host = "203.0.113.9" // a host name needs sources with several listen addresses
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.MediaAddressFor("198.51.100.20"); got != "198.51.100.20" {
		t.Errorf("the media address of the second link: %q", got)
	}
	if got := c.MediaAddressFor("192.0.2.20"); got != "192.0.2.20" {
		t.Errorf("the media address of the first link: %q", got)
	}
	// a real SIP address goes with the virtual media address of its own link
	c.Listen.Address = "192.0.2.10"
	c.Listen.Addresses = []string{"198.51.100.10"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "virtual address of the pair") {
		t.Errorf("real SIP addresses in a pair: %v", err)
	}
	// the trunk check follows a virtual local address to its link: a trunk behind the second link with no gateway of its family would be refused
	c = withHA()
	c.Interfaces = append(c.Interfaces, Interface{Name: "eno5", Kind: "ethernet", Role: RoleService, Addresses: []string{"198.51.100.10/24"}})
	c.HA.VIPs = []string{"192.0.2.20/24", "198.51.100.20/24"}
	c.Listen.Address = "192.0.2.20"
	c.Listen.Addresses = []string{"198.51.100.20"}
	c.RTPEngine.MediaAddresses = []string{"192.0.2.20", "198.51.100.20"}
	c.Trunks[0].LocalAddress = "198.51.100.20"
	c.Trunks[0].Host = "203.0.113.5"
	c.Trunks[1].Host = "203.0.113.9"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "nothing routes it") {
		t.Errorf("a trunk with no route from the virtual address' link: %v", err)
	}
}

// The shared part of a real pair: the node 2 has its own addresses on the service link, and the configuration of node 1 joined to node 2's own part is valid
// there, because the pair listens and relays on its virtual addresses.
func TestTheSharedPartOfOneNodeIsValidOnTheOther(t *testing.T) {
	s, _, err := Split(withHA())
	if err != nil {
		t.Fatal(err)
	}
	n2 := node2()
	for i := range n2.Interfaces {
		if n2.Interfaces[i].Role == RoleService {
			n2.Interfaces[i].Addresses = []string{"192.0.2.12/24", "192.0.2.13/24", "2001:db8::12/64"}
		}
	}
	_, l2, err := Split(n2)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := Join(s, l2)
	if err != nil {
		t.Fatal(err)
	}
	if err := joined.Validate(); err != nil {
		t.Fatalf("node 1's shared part on node 2: %v", err)
	}
	// the own addresses of a node in the shared part are refused, whatever way they got there
	for name, mut := range map[string]func(*Config){
		"trunk local address": func(c *Config) { c.Trunks[0].LocalAddress = "192.0.2.10" },
		"trunk media address": func(c *Config) { c.Trunks[0].MediaAddress = "192.0.2.11" },
	} {
		c := withHA()
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: a node's own address in a pair was accepted", name)
		}
	}
}

// Every field of the configuration is in the shared part or in the node's own, and in one of them only: a field added to Config or to HA must be put in a part,
// or it would never reach the standby (or be taken from the active node).
func TestEveryFieldIsInOnePartAndOnlyOne(t *testing.T) {
	tags := func(v any) map[string]bool {
		out := map[string]bool{}
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			if tag := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]; tag != "" && tag != "-" {
				out[tag] = true
			}
		}
		return out
	}
	union := func(a, b map[string]bool) (map[string]bool, []string) {
		out, both := map[string]bool{}, []string{}
		for k := range a {
			out[k] = true
		}
		for k := range b {
			if out[k] {
				both = append(both, k)
			}
			out[k] = true
		}
		return out, both
	}
	for name, c := range map[string]struct{ whole, a, b any }{
		"config": {Config{}, Shared{}, Local{}},
		"ha":     {HA{}, SharedHA{}, LocalHA{}},
	} {
		a, b := tags(c.a), tags(c.b)
		if name == "config" { // the section is in both, divided in itself (the "ha" case below)
			delete(a, "ha")
			delete(b, "ha")
		}
		u, both := union(a, b)
		if len(both) > 0 {
			t.Errorf("%s: %v are in both parts", name, both)
		}
		want := tags(c.whole)
		if name == "config" {
			delete(want, "ha")
		}
		if !reflect.DeepEqual(u, want) {
			t.Errorf("%s: the parts have %v, the whole has %v", name, u, want)
		}
	}
}

// The replication of the calls is told from the service's traffic by its port: a service on that port would be taken for it.
func TestAServicePortOfThePairsReplicationIsRefused(t *testing.T) {
	for name, set := range map[string]func(*Config){
		"udp": func(c *Config) { c.Listen.UDPPort = HADMQPort },
		"tcp": func(c *Config) { c.Listen.TCPPort = HADMQPort },
		"tls": func(c *Config) { c.Listen.TLSPort = HADMQPort },
	} {
		c := withHA()
		set(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "5090") {
			t.Errorf("%s: %v", name, err)
		}
	}
	c := valid()
	c.Listen.UDPPort = HADMQPort
	if err := c.Validate(); err != nil {
		t.Errorf("a single SBC may use the port: %v", err)
	}
}

func redfishFence() *HAFence {
	return &HAFence{Method: "redfish", Address: "10.0.0.60", Port: 8443, User: "fence", CredentialsFile: "/etc/osbc-ha/rf.cred", SystemID: "vm1", SystemUUID: "4c4c4544-0042-5710-8052-b4c04f4d3332", CAFile: "/etc/osbc-ha/rf-ca.pem"} //nolint:gosec // a test value
}

func TestARedfishFenceIsAccepted(t *testing.T) {
	c := withHA()
	c.HA.Fence = redfishFence()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.HA.Fence.Port, c.HA.Fence.CAFile = 0, ""
	if err := c.Validate(); err != nil {
		t.Fatalf("default port, system roots: %v", err)
	}
}

func TestARedfishFenceIsRefusedForTheRightReason(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(*HAFence)
		why  string
	}{
		{"no uuid", func(f *HAFence) { f.SystemUUID = "" }, "system_uuid"},
		{"uuid in capitals", func(f *HAFence) { f.SystemUUID = "4C4C4544-0042-5710-8052-B4C04F4D3332" }, "system_uuid"},
		{"uuid all zero", func(f *HAFence) { f.SystemUUID = "00000000-0000-0000-0000-000000000000" }, "system_uuid"},
		{"a guid of the ipmi kind", func(f *HAFence) { f.SystemGUID = "1111aaaa-bbbb-cccc-dddd-eeeeffff0000" }, "system_guid"},
		{"a cipher suite of the ipmi kind", func(f *HAFence) { f.CipherSuite = 3 }, "cipher_suite"},
		{"no system id", func(f *HAFence) { f.SystemID = "" }, "system_id"},
		{"system id with a slash", func(f *HAFence) { f.SystemID = "a/b" }, "system_id"},
		{"system id with dots", func(f *HAFence) { f.SystemID = ".." }, "system_id"},
		{"system id with a query", func(f *HAFence) { f.SystemID = "a?b" }, "system_id"},
		{"port too big", func(f *HAFence) { f.Port = 70000 }, "port"},
		{"port negative", func(f *HAFence) { f.Port = -1 }, "port"},
		{"ca outside the folder", func(f *HAFence) { f.CAFile = "/etc/ssl/ca.pem" }, "ca_file"},
		{"ca with dots", func(f *HAFence) { f.CAFile = "/etc/osbc-ha/../x" }, "ca_file"},
		{"user with a colon", func(f *HAFence) { f.User = "a:b" }, "user"},
		{"no user", func(f *HAFence) { f.User = "" }, "user"},
		{"credentials outside the folder", func(f *HAFence) { f.CredentialsFile = "/tmp/x" }, "credentials_file"},
		{"address on the service link", func(f *HAFence) { f.Address = "192.0.2.60" }, "management network"},
		{"address of this node", func(f *HAFence) { f.Address = "10.0.0.5" }, "not an address of this node"},
	} {
		cfg := withHAOwn()
		cfg.HA.Fence = redfishFence()
		c.mut(cfg.HA.Fence)
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestIPMIFenceRefusesTheRedfishFields(t *testing.T) {
	for name, mut := range map[string]func(*HAFence){
		"port":        func(f *HAFence) { f.Port = 443 },
		"system id":   func(f *HAFence) { f.SystemID = "vm1" },
		"system uuid": func(f *HAFence) { f.SystemUUID = "4c4c4544-0042-5710-8052-b4c04f4d3332" },
		"ca file":     func(f *HAFence) { f.CAFile = "/etc/osbc-ha/ca.pem" },
	} {
		cfg := withHAOwn()
		mut(cfg.HA.Fence)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: accepted with ipmi", name)
		}
	}
}

// The management virtual address (ha.management_vip): an address of the management link's network that the active node holds, so that one address always
// reaches the active node's GUI, API and SSH.
func TestAManagementVIPThatFollowsTheRulesIsAccepted(t *testing.T) {
	c := withHA()
	c.HA.ManagementVIP = "10.0.0.20/24"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.Interfaces[2].Role; got != RoleManagement {
		t.Fatalf("the fixture changed: %s", got)
	}
	// the link of the network holds it as a virtual address: the firewall and the routing of the link know it
	if v := c.VirtualAddresses(c.Interfaces[2]); len(v) != 1 || v[0] != "10.0.0.20" {
		t.Errorf("virtual addresses of the management link = %v", v)
	}
	if v := c.VirtualAddresses(c.Interfaces[4]); len(v) != 2 { // the service link is unchanged
		t.Errorf("virtual addresses of the service link = %v", v)
	}
	// none: as it was
	c.HA.ManagementVIP = ""
	if v := c.VirtualAddresses(c.Interfaces[2]); len(v) != 0 {
		t.Errorf("a pair without a management address has %v on the management link", v)
	}
}

func TestAManagementVIPIsRefusedForTheRightReason(t *testing.T) {
	for _, c := range []struct {
		name string
		vip  string
		mut  func(*Config)
		why  string
	}{
		{"not an address", "mgmt.example.com", nil, "ha.management_vip"},
		{"no prefix length", "10.0.0.20", nil, "ha.management_vip"},
		{"not canonical", "10.00.0.20/24", nil, "ha.management_vip"},
		{"in no management network", "10.9.0.20/24", nil, "management"},
		{"the prefix length of the link is not the link's", "10.0.0.20/16", nil, "management"},
		{"an address of the service network", "192.0.2.50/24", nil, "management"},
		{"this node's own management address", "10.0.0.5/24", nil, "of a link of this node"},
		{"the peer's management address", "10.0.0.6/24", nil, "the peer"},
		{"the network address", "10.0.0.0/24", nil, "network or the broadcast"},
		{"the broadcast address", "10.0.0.255/24", nil, "network or the broadcast"},
		{"the router", "10.0.0.1/24", nil, "router"},
		{"the same as a service vip", "192.0.2.20/24", nil, "service virtual address"},
		{"the peer's BMC", "10.0.0.60/24", nil, "BMC"},
		{"the address of the HA link", "172.16.0.1/30", nil, "of a link of this node"},
		{"loopback", "127.0.0.1/8", nil, "ha.management_vip"},
		{"the gateway of the pair", "10.0.0.20/24", func(c *Config) { c.HA.Gateway = "10.0.0.20" }, "ha.gateway"},
	} {
		cfg := withHA()
		cfg.HA.ManagementVIP = c.vip
		if c.mut != nil {
			c.mut(&cfg)
		}
		err := cfg.Validate()
		if err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v (want %q)", c.name, err, c.why)
		}
	}
}

func TestAManagementVIPIsSharedByTheTwoNodes(t *testing.T) {
	c := withHA()
	c.HA.ManagementVIP = "10.0.0.20/24"
	s, l, err := Split(c)
	if err != nil {
		t.Fatal(err)
	}
	if s.HA == nil || s.HA.ManagementVIP != "10.0.0.20/24" {
		t.Fatalf("the shared part lost the management address: %+v", s.HA)
	}
	j, err := Join(s, l)
	if err != nil {
		t.Fatal(err)
	}
	if j.HA.ManagementVIP != "10.0.0.20/24" {
		t.Errorf("the joined configuration has %q", j.HA.ManagementVIP)
	}
	// node 2 takes the same address (its own management address is another one)
	n2 := node2()
	_, l2, err := Split(n2)
	if err != nil {
		t.Fatal(err)
	}
	j2, err := Join(s, l2)
	if err != nil {
		t.Fatal(err)
	}
	for i := range j2.Interfaces {
		if j2.Interfaces[i].Role == RoleService {
			j2.Interfaces[i].Addresses = []string{"192.0.2.12/24", "192.0.2.13/24", "2001:db8::12/64"}
		}
	}
	if err := j2.Validate(); err != nil {
		t.Fatalf("node 1's shared part with a management address on node 2: %v", err)
	}
}

func proxmoxFence() *HAFence {
	return &HAFence{Method: "proxmox", Address: "10.0.0.60", Port: 8006, Node: "pve1", VMID: 101, User: "fence@pve!osbc", CredentialsFile: "/etc/osbc-ha/pve.cred", SystemUUID: "4c4c4544-0042-5710-8052-b4c04f4d3332", CAFile: "/etc/osbc-ha/pve-ca.pem"} //nolint:gosec // a test value
}

func TestAProxmoxFenceIsAccepted(t *testing.T) {
	c := withHA()
	c.HA.Fence = proxmoxFence()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.HA.Fence.Port, c.HA.Fence.CAFile = 0, ""
	if err := c.Validate(); err != nil {
		t.Fatalf("default port, system roots: %v", err)
	}
}

func TestAProxmoxFenceIsRefusedForTheRightReason(t *testing.T) {
	for _, c := range []struct {
		name string
		mut  func(*HAFence)
		why  string
	}{
		{"no uuid", func(f *HAFence) { f.SystemUUID = "" }, "system_uuid"},
		{"uuid in capitals", func(f *HAFence) { f.SystemUUID = "4C4C4544-0042-5710-8052-B4C04F4D3332" }, "system_uuid"},
		{"uuid all zero", func(f *HAFence) { f.SystemUUID = "00000000-0000-0000-0000-000000000000" }, "system_uuid"},
		{"a guid of the ipmi kind", func(f *HAFence) { f.SystemGUID = "1111aaaa-bbbb-cccc-dddd-eeeeffff0000" }, "system_guid"},
		{"a system id of the redfish kind", func(f *HAFence) { f.SystemID = "vm1" }, "system_id"},
		{"a cipher suite of the ipmi kind", func(f *HAFence) { f.CipherSuite = 17 }, "cipher_suite"},
		{"no node", func(f *HAFence) { f.Node = "" }, "node"},
		{"node with a slash", func(f *HAFence) { f.Node = "a/b" }, "node"},
		{"node with dots", func(f *HAFence) { f.Node = ".." }, "node"},
		{"node too long", func(f *HAFence) { f.Node = strings.Repeat("a", 64) }, "node"},
		{"no vmid", func(f *HAFence) { f.VMID = 0 }, "vmid"},
		{"vmid below 100", func(f *HAFence) { f.VMID = 99 }, "vmid"},
		{"vmid too big", func(f *HAFence) { f.VMID = 1000000000 }, "vmid"},
		{"port too big", func(f *HAFence) { f.Port = 70000 }, "port"},
		{"port negative", func(f *HAFence) { f.Port = -1 }, "port"},
		{"ca outside the folder", func(f *HAFence) { f.CAFile = "/etc/ssl/ca.pem" }, "ca_file"},
		{"user without a realm", func(f *HAFence) { f.User = "fence!osbc" }, "user"},
		{"user without a token name", func(f *HAFence) { f.User = "fence@pve" }, "user"},
		{"user with a space", func(f *HAFence) { f.User = "fence@pve!os bc" }, "user"},
		{"user with an equal sign", func(f *HAFence) { f.User = "fence@pve!os=bc" }, "user"},
		{"no user", func(f *HAFence) { f.User = "" }, "user"},
		{"credentials outside the folder", func(f *HAFence) { f.CredentialsFile = "/tmp/x" }, "credentials_file"},
		{"address on the service link", func(f *HAFence) { f.Address = "192.0.2.60" }, "management network"},
		{"address of this node", func(f *HAFence) { f.Address = "10.0.0.5" }, "not an address of this node"},
	} {
		cfg := withHAOwn()
		cfg.HA.Fence = proxmoxFence()
		c.mut(cfg.HA.Fence)
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestOtherMethodsRefuseTheProxmoxFields(t *testing.T) {
	for name, mut := range map[string]func(*HAFence){
		"node": func(f *HAFence) { f.Node = "pve1" },
		"vmid": func(f *HAFence) { f.VMID = 101 },
	} {
		cfg := withHAOwn()
		mut(cfg.HA.Fence)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: accepted with ipmi", name)
		}
		cfg = withHAOwn()
		cfg.HA.Fence = redfishFence()
		mut(cfg.HA.Fence)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: accepted with redfish", name)
		}
	}
}

func TestAnIPMIFenceTakesCipherSuite3Or17(t *testing.T) {
	for _, cs := range []int{0, 3, 17} {
		c := withHA()
		c.HA.Fence.CipherSuite = cs
		if err := c.Validate(); err != nil {
			t.Errorf("cipher suite %d: %v", cs, err)
		}
	}
}

func TestTheAddressesOfOneHeartbeatPathAreChangedAtATime(t *testing.T) {
	was := HA{Link: HAPath{Local: "172.16.0.1", Peer: "172.16.0.2"}, Second: HAPath{Local: "fd00::5", Peer: "fd00::6"}}
	for name, x := range map[string]struct {
		change       func(*HA)
		link, second bool
	}{
		"nothing":            {func(*HA) {}, false, false},
		"another spelling":   {func(h *HA) { h.Second.Peer = "FD00:0::6" }, false, false},
		"the link":           {func(h *HA) { h.Link.Local = "172.16.1.1" }, true, false},
		"the second":         {func(h *HA) { h.Second.Peer = "fd00::7" }, false, true},
		"one end of each":    {func(h *HA) { h.Link.Peer = "172.16.0.3"; h.Second.Local = "fd00::7" }, true, true},
		"something not here": {func(h *HA) { h.Gateway = "192.0.2.1" }, false, false},
	} {
		to := was
		x.change(&to)
		if l, s := was.PathsChanged(to); l != x.link || s != x.second {
			t.Errorf("%s: %v %v", name, l, s)
		}
		if err := was.PathStep(to); (err != nil) != (x.link && x.second) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A node whose HA service crashed is back within 800 ms: with a dead time that leaves less, the other node powers it off for that.
func TestADeadTimeThatACrashOutlastsIsAWarning(t *testing.T) {
	for _, c := range []struct {
		beat, dead int
		want       bool
		do         string // the least dead_ms that it asks for
	}{
		{0, 0, false, ""},
		{500, 3000, false, ""},
		{500, 2800, false, ""},
		{500, 2799, true, "3000"},
		{0, 2700, true, "3000"},  // the interval left out is 500
		{400, 0, false, ""},      // the dead time left out is six intervals: 2400
		{399, 0, true, "2596"},   // 798 is left
		{100, 0, true, "1400"},   // 600
		{100, 1400, false, ""},   // short intervals are no fault
		{5000, 25100, false, ""}, // the longest
	} {
		cfg := withHA()
		cfg.HA.HeartbeatMS, cfg.HA.DeadMS = c.beat, c.dead
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		w, ok := warned(cfg.Warnings(), WarnHACrash)
		if ok != c.want || ok && (w.Level != LevelWarning || !strings.Contains(w.Do, "ha.dead_ms to "+c.do+" ")) {
			t.Errorf("%d/%d: %v %+v", c.beat, c.dead, ok, w)
		}
		if ok && strings.Contains(w.Text, "left out") != (c.dead == 0) {
			t.Errorf("%d/%d: %s", c.beat, c.dead, w.Text)
		}
		cfg.Trunks = nil // it has nothing to do with the trunks
		if _, still := warned(cfg.Warnings(), WarnHACrash); still != c.want {
			t.Errorf("%d/%d with no trunk: %v", c.beat, c.dead, still)
		}
		cfg.HA = nil
		if _, ok := warned(cfg.Warnings(), WarnHACrash); ok {
			t.Error("a node of no pair")
		}
	}
}
