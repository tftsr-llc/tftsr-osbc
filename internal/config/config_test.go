// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func valid() Config {
	return Config{
		Listen: Listen{Address: "192.0.2.10", UDPPort: 5060, TCPPort: 5060, TLSPort: 5061, TLSContext: "carrier-ca"},
		RTPEngine: RTPEngine{
			Socket:         "udp:127.0.0.1:22222",
			MediaAddresses: []string{"192.0.2.11", "2001:db8::11"},
		},
		Trunks: []Trunk{
			{Name: "carrier-a", Host: "203.0.113.5", Port: 5060, Transport: "udp"},
			{Name: "pbx", Host: "pbx.example.com", Port: 5061, Transport: "tls", TLSContext: "carrier-ca"},
		},
		TLSContexts: []TLSContext{{Name: "carrier-ca", CAFile: "/etc/osbc/tls/carrier-ca.pem", CertificateFile: "/etc/osbc/tls/client.crt", PrivateKeyFile: "/etc/osbc/tls/client.key"}},
		Routes: []Route{
			{Name: "us", Prefix: "1", Trunk: "carrier-a"},
			{Name: "us-tollfree", Prefix: "1800", Trunk: "pbx"},
		},
	}
}

func TestValidConfigPasses(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := map[string]func(*Config){
		"empty trunk name":           func(c *Config) { c.Trunks[0].Name = "" },
		"uppercase trunk name":       func(c *Config) { c.Trunks[0].Name = "Carrier" },
		"trunk name injection":       func(c *Config) { c.Trunks[0].Name = `a"; exit; "` },
		"duplicate trunk name":       func(c *Config) { c.Trunks[1].Name = c.Trunks[0].Name },
		"host with space":            func(c *Config) { c.Trunks[0].Host = "a b" },
		"trunk host hex number":      func(c *Config) { c.Trunks[0].Host = "0x0a000001" },
		"host with quote":            func(c *Config) { c.Trunks[0].Host = `h"x` },
		"host with semicolon":        func(c *Config) { c.Trunks[0].Host = "h;transport=tcp" },
		"host with newline":          func(c *Config) { c.Trunks[0].Host = "h\nexit;" },
		"empty host":                 func(c *Config) { c.Trunks[0].Host = "" },
		"port zero":                  func(c *Config) { c.Trunks[0].Port = 0 },
		"port too big":               func(c *Config) { c.Trunks[0].Port = 70000 },
		"bad transport":              func(c *Config) { c.Trunks[0].Transport = "sctp" },
		"prefix empty":               func(c *Config) { c.Routes[0].Prefix = "" },
		"prefix regex meta":          func(c *Config) { c.Routes[0].Prefix = "1.*" },
		"prefix quote":               func(c *Config) { c.Routes[0].Prefix = `1"` },
		"prefix too long":            func(c *Config) { c.Routes[0].Prefix = strings.Repeat("1", 40) },
		"route unknown trunk":        func(c *Config) { c.Routes[0].Trunk = "nope" },
		"duplicate route name":       func(c *Config) { c.Routes[1].Name = c.Routes[0].Name },
		"duplicate route prefix":     func(c *Config) { c.Routes[1].Prefix = c.Routes[0].Prefix },
		"listen address junk":        func(c *Config) { c.Listen.Address = "1.2.3.4; drop" },
		"listen no port":             func(c *Config) { c.Listen.UDPPort, c.Listen.TCPPort, c.Listen.TLSPort = 0, 0, 0 },
		"rtpengine socket injection": func(c *Config) { c.RTPEngine.Socket = `udp:127.0.0.1:22222"; exit; "` },
		"rtpengine socket scheme":    func(c *Config) { c.RTPEngine.Socket = "http:127.0.0.1:22222" },
		"too many trunks":            func(c *Config) { c.Trunks = make([]Trunk, MaxTrunks+1) },
		"too many routes":            func(c *Config) { c.Routes = make([]Route, MaxRoutes+1) },
		"numeric last label":         func(c *Config) { c.Trunks[0].Host = "999.1.1.1" },
		"short dotted numeric":       func(c *Config) { c.Trunks[0].Host = "1.2.3" },
		"octal-looking":              func(c *Config) { c.Trunks[0].Host = "01.2.3.4" },
		"trunk unspecified":          func(c *Config) { c.Trunks[0].Host = "0.0.0.0" },
		"trunk unspecified v6":       func(c *Config) { c.Trunks[0].Host = "::" },
		"trunk multicast":            func(c *Config) { c.Trunks[0].Host = "224.0.0.1" },
		"trunk loopback":             func(c *Config) { c.Trunks[0].Host = "127.0.0.1" },
		"trunk localhost":            func(c *Config) { c.Trunks[0].Host = "localhost" },
		"trunk v4-mapped":            func(c *Config) { c.Trunks[0].Host = "::ffff:192.0.2.1" },
		"listen unspecified":         func(c *Config) { c.Listen.Address = "0.0.0.0" },
		"listen unspecified v6":      func(c *Config) { c.Listen.Address = "::" },
		"listen multicast":           func(c *Config) { c.Listen.Address = "224.0.0.1" },
		"listen v4-mapped":           func(c *Config) { c.Listen.Address = "::ffff:192.0.2.1" },
		"listen port out of range":   func(c *Config) { c.Listen.UDPPort = 70000 },
		"rtpengine tcp":              func(c *Config) { c.RTPEngine.Socket = "tcp:127.0.0.1:22222" },
		"rtpengine v6 bracket":       func(c *Config) { c.RTPEngine.Socket = "udp:[::1]:22222" },
		"rtpengine plus port":        func(c *Config) { c.RTPEngine.Socket = "udp:127.0.0.1:+22222" },
		"rtpengine leading zero":     func(c *Config) { c.RTPEngine.Socket = "udp:127.0.0.1:022222" },
		"rtpengine newline":          func(c *Config) { c.RTPEngine.Socket = "udp:127.0.0.1:22222\nexit;" },
		"rtpengine numeric host":     func(c *Config) { c.RTPEngine.Socket = "udp:1.2.3:22222" },
		"prefix unicode digits":      func(c *Config) { c.Routes[0].Prefix = "١٢٣" },
		"prefix newline":             func(c *Config) { c.Routes[0].Prefix = "1\n" },
		"route name newline":         func(c *Config) { c.Routes[0].Name = "a\nexit;" },
		"trunk name unicode":         func(c *Config) { c.Trunks[0].Name = "carrié" },
		"trunk name too long":        func(c *Config) { c.Trunks[0].Name = "a" + strings.Repeat("b", 32) },
		"host too long":              func(c *Config) { c.Trunks[0].Host = strings.Repeat("a", 250) + ".com" },
		"host label too long":        func(c *Config) { c.Trunks[0].Host = strings.Repeat("a", 64) + ".com" },
		"host trailing newline":      func(c *Config) { c.Trunks[0].Host = "pbx.example.com\n" },
		"host unicode":               func(c *Config) { c.Trunks[0].Host = "pbx.exämple.com" },
		"source not an ip":           func(c *Config) { c.Trunks[0].Sources = []string{"carrier.example.com"} },
		"source unspecified":         func(c *Config) { c.Trunks[0].Sources = []string{"0.0.0.0"} },
		"source loopback":            func(c *Config) { c.Trunks[0].Sources = []string{"127.0.0.1"} },
		"source v6 on v4 listener":   func(c *Config) { c.Trunks[0].Sources = []string{"2001:db8::1"} },
		"source duplicate":           func(c *Config) { c.Trunks[0].Sources = []string{"203.0.113.6", "203.0.113.6"} },
		"too many sources": func(c *Config) {
			c.Trunks[0].Sources = []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5", "203.0.113.6", "203.0.113.7", "203.0.113.8", "203.0.113.9"}
		},
		"source with newline":        func(c *Config) { c.Trunks[0].Sources = []string{"203.0.113.6\n"} },
		"ring too short":             func(c *Config) { c.Timers.RingSeconds = 29 },
		"ring too long":              func(c *Config) { c.Timers.RingSeconds = 3601 },
		"ring negative":              func(c *Config) { c.Timers.RingSeconds = -1 },
		"no progress negative":       func(c *Config) { c.Timers.NoProgressSeconds = -1 },
		"no progress too short":      func(c *Config) { c.Timers.NoProgressSeconds = 1 },
		"no progress too long":       func(c *Config) { c.Timers.NoProgressSeconds = 21 },
		"no progress not under ring": func(c *Config) { c.Timers.RingSeconds, c.Timers.NoProgressSeconds = 30, 30 },
		"max call too short":         func(c *Config) { c.Timers.MaxCallSeconds = 3599 },
		"max call too long":          func(c *Config) { c.Timers.MaxCallSeconds = 172801 },
		"retention negative":         func(c *Config) { c.Logging = &Logging{RetentionDays: -1} },
		"retention too short":        func(c *Config) { c.Logging = &Logging{RetentionDays: 6} },
		"retention too long":         func(c *Config) { c.Logging = &Logging{RetentionDays: 3651} },
		"v6 listen, v4 trunk":        func(c *Config) { c.Listen.Address = "2001:db8::10" },
		"v4 listen, v6 trunk":        func(c *Config) { c.Trunks[0].Host = "2001:db8::1" },
	}
	for name, mutate := range cases {
		c := valid()
		mutate(&c)
		err := c.Validate()
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func TestIPv6AndHostnames(t *testing.T) {
	for _, h := range []string{"203.0.113.5", "2001:db8::1", "sbc-1.example.com", "a.b", "carrier2.example.com", "x1.y2z"} {
		c := valid()
		c.Trunks[0].Host = h
		if strings.Contains(h, ":") {
			c.Listen.Address = "2001:db8::10" // IP literals must match the listener's family
		}
		if err := c.Validate(); err != nil {
			t.Errorf("host %q should be valid: %v", h, err)
		}
	}
}

func TestBoundaryValuesAccepted(t *testing.T) {
	c := valid()
	c.Trunks[0].Name = "a" + strings.Repeat("b", 31)
	c.Routes[0].Trunk = c.Trunks[0].Name
	c.Trunks[0].Host = strings.Repeat("a", 63) + ".example.com"
	c.Routes[0].Prefix = strings.Repeat("1", 32)
	c.Routes[1].Prefix = "2"
	c.Listen.Address = "2001:db8::10"
	c.RTPEngine.Socket = "udp:rtpengine.internal:65535"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

// MaxRoutes routes written with the longest names, prefixes and trunk names a route may have must still fit in a configuration document,
// with room left for everything else in it (the trunks, the security lists, the users).
func TestMaxRoutesFitInAConfigurationDocument(t *testing.T) {
	c := Config{}
	for i := 0; i < MaxRoutes; i++ {
		c.Routes = append(c.Routes, Route{Name: strings.Repeat("n", 32), Prefix: strings.Repeat("9", 32), Trunk: strings.Repeat("t", 32)})
	}
	raw, err := json.Marshal(c.Routes)
	if err != nil {
		t.Fatal(err)
	}
	if limit := MaxConfigBytes - 100<<10; len(raw) > limit {
		t.Fatalf("%d routes take %d bytes, more than %d: lower MaxRoutes or raise every limit on a document's size together", MaxRoutes, len(raw), limit)
	}
	if MaxRoutes < 5000 {
		t.Fatalf("MaxRoutes=%d: the route table was tried with thousands of routes", MaxRoutes)
	}
}

func TestFamilyMismatchOnlyAppliesToIPLiterals(t *testing.T) {
	c := valid()
	c.Listen.Address = "2001:db8::10"
	c.Trunks[0].Host = "2001:db8::5" // v6 literal on a v6 listener
	if err := c.Validate(); err != nil {
		t.Fatalf("v6 literal on v6 listener must pass: %v", err)
	}
	// hostnames can resolve to either family, so they are never rejected here
	if c.Trunks[1].Host != "pbx.example.com" {
		t.Fatal("fixture changed")
	}
}

func TestTimerDefaultsAndBounds(t *testing.T) {
	var z Timers
	if z.Ring() != 300 || z.MaxCall() != 43200 {
		t.Fatalf("defaults must be 300 s ring and 12 h call cap, got %d and %d", z.Ring(), z.MaxCall())
	}
	c := valid()
	c.Timers = Timers{RingSeconds: 30, MaxCallSeconds: 3600}
	if err := c.Validate(); err != nil {
		t.Fatalf("lower bounds must be accepted: %v", err)
	}
	c.Timers = Timers{RingSeconds: 3600, MaxCallSeconds: 172800}
	if err := c.Validate(); err != nil {
		t.Fatalf("upper bounds must be accepted: %v", err)
	}
	c.Timers = Timers{NoProgressSeconds: 2}
	if err := c.Validate(); err != nil {
		t.Fatalf("2 s without progress must be accepted: %v", err)
	}
	c.Timers = Timers{RingSeconds: 30, NoProgressSeconds: 20}
	if err := c.Validate(); err != nil {
		t.Fatalf("20 s without progress under a 30 s ring must be accepted: %v", err)
	}
	c.Timers = Timers{NoProgressSeconds: 20}
	if err := c.Validate(); err != nil {
		t.Fatalf("20 s without progress must be accepted: %v", err)
	}
	if (Timers{}).NoProgress() != 0 || (Timers{NoProgressSeconds: 8}).NoProgress() != 8 {
		t.Fatal("no progress timer is off unless set")
	}
	if (Timers{RingSeconds: 600, MaxCallSeconds: 86400}).Ring() != 600 {
		t.Fatal("explicit values must be kept")
	}
}

func TestSourcesAreAcceptedForIPAndHostnameTrunks(t *testing.T) {
	c := valid()
	c.Trunks[0].Sources = []string{"203.0.113.6", "203.0.113.7"}
	c.Trunks[1].Sources = []string{"198.51.100.9"} // hostname trunk answering from a known address
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestIPLiteralsAreCanonicalised(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.5":          "203.0.113.5",
		"FD00:77::30":          "fd00:77::30",
		"fd00:77:0:0:0:0:0:31": "fd00:77::31",
		"2001:DB8:0:0:0:0:0:1": "2001:db8::1",
		"sbc-1.example.com":    "sbc-1.example.com",
	} {
		if got := CanonicalHost(in); got != want {
			t.Errorf("CanonicalHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMediaAddressesAreRequiredAndValidated(t *testing.T) {
	cases := map[string][]string{
		"none":         nil,
		"empty string": {""},
		"unspecified6": {"::"},
		"multicast":    {"224.0.0.1"},
		"with space":   {"192.0.2.1 "},
		"duplicate":    {"192.0.2.1", "192.0.2.1"},
		"too many":     {"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8", "192.0.2.9"},
		"v4-mapped":    {"::ffff:192.0.2.1"},
		"zone id":      {"fe80::1%eth0"},
		"separator":    {"192.0.2.1;192.0.2.2"},
		"newline":      {"192.0.2.1\ninterface = 10.0.0.1"},
		"name syntax":  {"pub/192.0.2.1!198.51.100.1"},
	}
	for name, addrs := range cases {
		c := valid()
		c.RTPEngine.MediaAddresses = addrs
		if err := c.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
	c := valid()
	c.RTPEngine.MediaAddresses = []string{"127.0.0.1"}
	if err := c.Validate(); err != nil {
		t.Errorf("a loopback media address is allowed (single-host and test deployments): %v", err)
	}
}

// ---- source ACL and flood limits ---------------------------------------------------

func TestSecurityDefaults(t *testing.T) {
	var s Security
	l := s.Limits
	got := [...]int{l.UnknownInvite(), l.TrustedInvite(), l.GlobalInvite(), l.Ban(), l.TCPLimit(), l.SharedMemory()}
	want := [...]int{5, 50, 200, 60, 64, 256}
	if got != want {
		t.Fatalf("defaults %v, want %v", got, want)
	}
	if err := valid().Validate(); err != nil {
		t.Fatalf("a config with no security block must stay valid (ACL denies by default): %v", err)
	}
}

func TestSecurityAcceptsSources(t *testing.T) {
	for _, src := range []string{"198.51.100.7", "198.51.100.0/24", "10.0.0.0/8", "10.0.0.0/16", "0.0.0.0/0", "127.0.0.1", "psap.example.com", "localhost", "2001:db8:1::/48", "2001:db8::/32", "::/0", "fd00::/8", "2001:db8::7"} {
		c := valid()
		c.Listen.Address = "192.0.2.10"
		if strings.Contains(src, ":") {
			c.Listen.Address = "2001:db8::10"
			c.RTPEngine.MediaAddresses = []string{"2001:db8::11"}
			c.Trunks = []Trunk{{Name: "carrier-a", Host: "2001:db8::5", Port: 5060, Transport: "udp"}}
			c.Routes = []Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}}
		}
		c.Security.AllowedSources = []string{src}
		if err := c.Validate(); err != nil {
			t.Errorf("%q should be accepted: %v", src, err)
		}
	}
}

func TestSecurityRejects(t *testing.T) {
	cases := map[string]func(*Config){
		"ban over ten minutes":  func(c *Config) { c.Security.Limits.BanSeconds = 601 },
		"host bits set":         func(c *Config) { c.Security.AllowedSources = []string{"10.1.2.3/8"} },
		"hex number as a name":  func(c *Config) { c.Security.AllowedSources = []string{"0x7f000001"} },
		"hex last label":        func(c *Config) { c.Security.AllowedSources = []string{"psap.0x7f000001"} },
		"fqdn with underscore":  func(c *Config) { c.Security.AllowedSources = []string{"psap_1.example.com"} },
		"fqdn with space":       func(c *Config) { c.Security.AllowedSources = []string{"psap .example.com"} },
		"fqdn numeric label":    func(c *Config) { c.Security.AllowedSources = []string{"999.1.1.1"} },
		"unspecified address":   func(c *Config) { c.Security.AllowedSources = []string{"0.0.0.0"} },
		"unspecified with bits": func(c *Config) { c.Security.AllowedSources = []string{"0.0.0.0/8"} },
		"v6 family on v4 /0":    func(c *Config) { c.Security.AllowedSources = []string{"::/0"} },
		"fqdn listed twice":     func(c *Config) { c.Security.AllowedSources = []string{"psap.example.com", "PSAP.example.com"} },
		"bad prefix length":     func(c *Config) { c.Security.AllowedSources = []string{"10.0.0.0/33"} },
		"junk":                  func(c *Config) { c.Security.AllowedSources = []string{"10.0.0.0/8; exit"} },
		"empty entry":           func(c *Config) { c.Security.AllowedSources = []string{""} },
		"multicast":             func(c *Config) { c.Security.AllowedSources = []string{"224.0.0.1"} },
		"v4-mapped v6":          func(c *Config) { c.Security.AllowedSources = []string{"::ffff:10.0.0.1"} },
		"zone id":               func(c *Config) { c.Security.AllowedSources = []string{"fe80::1%eth0"} },
		"family differs":        func(c *Config) { c.Security.AllowedSources = []string{"2001:db8::/48"} },
		"duplicate":             func(c *Config) { c.Security.AllowedSources = []string{"10.0.0.0/8", "10.0.0.0/8"} },
		"too many":              func(c *Config) { c.Security.AllowedSources = make([]string, MaxAllowedSources+1) },
		"unknown rate negative": func(c *Config) { c.Security.Limits.UnknownInvitePerSec = -1 },
		"unknown rate too high": func(c *Config) { c.Security.Limits.UnknownInvitePerSec = 1001 },
		"trusted rate too high": func(c *Config) { c.Security.Limits.TrustedInvitePerSec = 10001 },
		"global rate too high":  func(c *Config) { c.Security.Limits.GlobalInvitePerSec = 100001 },
		"ban too short":         func(c *Config) { c.Security.Limits.BanSeconds = 5 },
		"tcp per source low":    func(c *Config) { c.Security.Limits.TCPPerSource = 1 },
		"tcp per source high":   func(c *Config) { c.Security.Limits.TCPPerSource = 5000 },
		"shared memory low":     func(c *Config) { c.Security.Limits.SharedMemoryMB = 16 },
		"shared memory high":    func(c *Config) { c.Security.Limits.SharedMemoryMB = 9000 },
		"trusted below unknown": func(c *Config) { c.Security.Limits.TrustedInvitePerSec, c.Security.Limits.UnknownInvitePerSec = 3, 10 },
		"global below trusted":  func(c *Config) { c.Security.Limits.GlobalInvitePerSec, c.Security.Limits.TrustedInvitePerSec = 20, 50 },
	}
	for name, mutate := range cases {
		c := valid()
		mutate(&c)
		if err := c.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
}

func TestSecurityBanBounds(t *testing.T) {
	for _, n := range []int{10, 60, 600} {
		c := valid()
		c.Security.Limits.BanSeconds = n
		if err := c.Validate(); err != nil {
			t.Errorf("ban %d s: %v", n, err)
		}
	}
}

func TestSecurityCanonicalSources(t *testing.T) {
	s := Security{AllowedSources: []string{"2001:DB8:0:0:0:0:0:7", "198.51.100.0/24", "198.51.100.9"}}
	got := s.Canonical()
	want := []string{"2001:db8::7/128", "198.51.100.0/24", "198.51.100.9/32"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d: got %q, want %q", i, got[i], want[i])
		}
	}
}

func TestSecurityLeavesTheWidthOfTheACLToTheOperator(t *testing.T) {
	for _, src := range []string{"2001:db8::/47", "2001:db8::/32", "2001::/48", "64:ff9b::/96", "::/0", "fc00::/7"} {
		c := valid()
		c.Listen.Address = "2001:db8::10"
		c.RTPEngine.MediaAddresses = []string{"2001:db8::11"}
		c.Trunks = []Trunk{{Name: "carrier-a", Host: "2001:db8::5", Port: 5060, Transport: "udp"}}
		c.Routes = []Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}}
		c.Security.AllowedSources = []string{src}
		if err := c.Validate(); err != nil {
			t.Errorf("%q is the operator's call and must be accepted: %v", src, err)
		}
	}
}

func TestSecurityHostsAreSeparatedAndLowerCased(t *testing.T) {
	s := Security{AllowedSources: []string{"PSAP.Example.com", "10.0.0.0/8", "198.51.100.9"}}
	if got := s.Hosts(); len(got) != 1 || got[0] != "psap.example.com" {
		t.Fatalf("hosts: %v", got)
	}
	if got := s.Canonical(); len(got) != 2 {
		t.Fatalf("networks: %v", got)
	}
}

func TestParseIsStrict(t *testing.T) {
	good := `{"listen":{"address":"192.0.2.10","udp_port":5060}}`
	if _, err := Parse(strings.NewReader(good)); err != nil {
		t.Fatalf("good document: %v", err)
	}
	for name, doc := range map[string]string{
		"unknown field":        `{"listen":{"address":"192.0.2.10"},"securty":{}}`,
		"unknown nested field": `{"security":{"allowd_sources":["10.0.0.0/8"]}}`,
		"trailing document":    good + good,
		"trailing garbage":     good + ` x`,
		"not an object":        `[1]`,
		"empty":                ``,
		"too large":            `{"listen":{"address":"` + strings.Repeat("a", MaxConfigBytes) + `"}}`,
	} {
		_, err := Parse(strings.NewReader(doc))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error does not wrap ErrInvalid: %v", name, err)
		}
	}
}

func TestParseRefusesDuplicateAndNullDocuments(t *testing.T) {
	for name, doc := range map[string]string{
		"duplicate key":                 `{"listen":{"address":"192.0.2.10"},"listen":{"address":"192.0.2.11"}}`,
		"duplicate nested key":          `{"security":{"allowed_sources":["10.0.0.0/8"],"allowed_sources":[]}}`,
		"duplicate key in another case": `{"security":{"allowed_sources":["10.0.0.0/8"],"Allowed_Sources":[]}}`,
		"duplicate in an array element": `{"trunks":[{"name":"a","name":"b"}]}`,
		"long s folds to s":             `{"security":{"allowed_sources":["10.0.0.0/8"],"allowed_ſources":[]}}`,
		"long s as an escape":           `{"security":{"allowed_sources":["10.0.0.0/8"],"allowed_\u017fources":[]}}`,
		"kelvin sign folds to k":        `{"trunks":[],"trun\u212as":[{"name":"a"}]}`,
		"null document":                 `null`,
		"null after whitespace":         "  null\n",
	} {
		if _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v does not wrap ErrInvalid", name, err)
		}
	}
	if _, err := Parse(strings.NewReader(`{"trunks":[{"name":"a"},{"name":"b"}],"routes":[{"name":"a"},{"name":"a"}]}`)); err != nil {
		t.Errorf("the same key in different objects must be accepted: %v", err)
	}
}

func TestParseRefusesAbsurdNesting(t *testing.T) {
	deep := `{"trunks":` + strings.Repeat("[", 100000) + strings.Repeat("]", 100000) + `}`
	if _, err := Parse(strings.NewReader(deep)); err == nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("deeply nested document: %v", err)
	}
}

func withEmergency(e *Emergency) Config {
	c := valid()
	c.Emergency = e
	return c
}

func TestEmergencySectionDefaults(t *testing.T) {
	e := &Emergency{}
	if e.Max() != 500 {
		t.Errorf("default cap = %d, want 500", e.Max())
	}
	if e.Mode() != EmergencyFromTrunks {
		t.Errorf("default mode = %q, want trunks only", e.Mode())
	}
	if err := withEmergency(e).Validate(); err != nil {
		t.Fatalf("an empty emergency section must be valid (the section being present turns the class on): %v", err)
	}
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestEmergencySectionValidation(t *testing.T) {
	many := make([]string, 17)
	for i := range many {
		many[i] = strings.Repeat("9", i+1)
	}
	for name, e := range map[string]*Emergency{
		"plus sign":            {Numbers: []string{"+911"}},
		"letters":              {Numbers: []string{"sos"}},
		"empty number":         {Numbers: []string{""}},
		"17 digits":            {Numbers: []string{strings.Repeat("1", 17)}},
		"duplicate":            {Numbers: []string{"911", "911"}},
		"17 numbers":           {Numbers: many},
		"space":                {Numbers: []string{"9 11"}},
		"cap negative":         {MaxInvitePerSec: -1},
		"cap too high":         {MaxInvitePerSec: 10001},
		"unknown trusted_from": {TrustedFrom: "everyone"},
	} {
		err := withEmergency(e).Validate()
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v does not wrap ErrInvalid", name, err)
		}
	}
	for name, e := range map[string]*Emergency{
		"numbers":       {Numbers: []string{"911", "933", "112"}},
		"cap bounds":    {MaxInvitePerSec: 1},
		"cap max":       {MaxInvitePerSec: 10000},
		"explicit mode": {TrustedFrom: EmergencyFromTrunks},
	} {
		if err := withEmergency(e).Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Only addresses written in the configuration may mark a call as an emergency, never an address a DNS name
// resolved to (a poisoned answer must not buy the exemption).
func TestEmergencyNeedsAnAddressThatIsWrittenInTheConfiguration(t *testing.T) {
	c := valid()
	c.Trunks = []Trunk{{Name: "pbx", Host: "pbx.example.com", Port: 5061, Transport: "tcp"}}
	c.Routes = []Route{{Name: "all", Prefix: "1", Trunk: "pbx"}}
	c.Emergency = &Emergency{}
	if err := c.Validate(); err == nil {
		t.Fatal("a host-name trunk with no sources cannot mark emergency calls: the section must be refused")
	}
	c.Trunks[0].Sources = []string{"203.0.113.9"}
	if err := c.Validate(); err != nil {
		t.Fatalf("a trunk with sources is eligible: %v", err)
	}
	c.Trunks[0].Sources = nil
	c.Security.AllowedSources = []string{"198.51.100.0/24"}
	if err := c.Validate(); err == nil {
		t.Fatal("allowed sources are not eligible unless trusted_from says so")
	}
	c.Emergency.TrustedFrom = EmergencyFromTrunksAndAllowed
	if err := c.Validate(); err != nil {
		t.Fatalf("an allowed CIDR is eligible with trunks_and_allowed: %v", err)
	}
	c.Security.AllowedSources = []string{"psap.example.org"}
	if err := c.Validate(); err == nil {
		t.Fatal("an allowed host name is never eligible")
	}
}

func TestEmergencySourcesAreTheStaticAddresses(t *testing.T) {
	c := valid() // carrier-a has a literal address; pbx is a host name
	c.Emergency = &Emergency{}
	c.Security.AllowedSources = []string{"198.51.100.0/24", "198.51.100.7", "psap.example.org"}
	got := c.EmergencySources()
	if len(got) != 1 || got[0] != "203.0.113.5" {
		t.Fatalf("trunks only: %v", got)
	}
	c.Emergency.TrustedFrom = EmergencyFromTrunksAndAllowed
	got = c.EmergencySources()
	want := map[string]bool{"203.0.113.5": true, "198.51.100.0/24": true, "198.51.100.7/32": true}
	if len(got) != len(want) {
		t.Fatalf("with allowed: %v", got)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected eligible source %q", g)
		}
	}
	c.Emergency = nil
	if len(c.EmergencySources()) != 0 {
		t.Error("no section, no eligible sources")
	}
}

func TestParseReadsTheEmergencySectionAndRefusesATypo(t *testing.T) {
	doc := `{"emergency":{"numbers":["911"],"max_invite_per_sec":100,"trusted_from":"trunks"}}`
	c, err := Parse(strings.NewReader(doc))
	if err != nil || c.Emergency == nil || c.Emergency.MaxInvitePerSec != 100 || len(c.Emergency.Numbers) != 1 {
		t.Fatalf("%+v %v", c.Emergency, err)
	}
	if _, err := Parse(strings.NewReader(`{"emergancy":{}}`)); err == nil {
		t.Error("a misspelled section was ignored")
	}
	if _, err := Parse(strings.NewReader(`{"emergency":{"max_invite_per_sec_":5}}`)); err == nil {
		t.Error("a misspelled field was ignored")
	}
}

// One eligible source must not be able to use up the emergency cap of every other trunk.
func TestEmergencyPerSourceLimit(t *testing.T) {
	e := &Emergency{}
	if e.PerSource() != 250 {
		t.Errorf("default per-source limit = %d, want half of the default cap (250)", e.PerSource())
	}
	e = &Emergency{MaxInvitePerSec: 100}
	if e.PerSource() != 50 {
		t.Errorf("per-source limit = %d, want half of the cap (50)", e.PerSource())
	}
	e = &Emergency{MaxInvitePerSec: 1}
	if e.PerSource() != 1 {
		t.Errorf("per-source limit with a cap of 1 = %d, want 1", e.PerSource())
	}
	e = &Emergency{MaxInvitePerSec: 100, MaxPerSourcePerSec: 30}
	if e.PerSource() != 30 {
		t.Errorf("explicit per-source limit = %d", e.PerSource())
	}
	for name, bad := range map[string]*Emergency{
		"negative":              {MaxPerSourcePerSec: -1},
		"above the cap":         {MaxInvitePerSec: 100, MaxPerSourcePerSec: 101},
		"above the default cap": {MaxPerSourcePerSec: 501},
		"above the maximum":     {MaxPerSourcePerSec: 10001},
	} {
		if err := withEmergency(bad).Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := withEmergency(&Emergency{MaxInvitePerSec: 100, MaxPerSourcePerSec: 100}).Validate(); err != nil {
		t.Errorf("a per-source limit equal to the cap is valid: %v", err)
	}
}

// With trusted_from=trunks_and_allowed every allowed range may mark calls, so a wide range would hand the
// exemption to anyone in it: refused.
func TestWideAllowedRangesCannotMarkEmergencyCalls(t *testing.T) {
	for _, wide := range []string{"0.0.0.0/0", "10.0.0.0/8", "198.51.100.0/23", "::/0", "2001:db8::/32", "2001:db8::/47"} {
		c := valid()
		c.Emergency = &Emergency{TrustedFrom: EmergencyFromTrunksAndAllowed}
		c.Security.AllowedSources = []string{wide}
		if strings.Contains(wide, ":") {
			c.Listen.Address = "2001:db8::10"
			c.RTPEngine.MediaAddresses = []string{"2001:db8::11"}
			c.Trunks = []Trunk{{Name: "carrier-a", Host: "2001:db8::5", Port: 5060, Transport: "udp"}}
			c.Routes = []Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}}
		}
		if err := c.Validate(); err == nil {
			t.Errorf("%s: a range this wide was accepted in trunks_and_allowed mode", wide)
		}
	}
	for _, ok := range []string{"198.51.100.0/24", "198.51.100.7", "198.51.100.8/29", "198.51.100.0/25"} {
		c := valid()
		c.Emergency = &Emergency{TrustedFrom: EmergencyFromTrunksAndAllowed}
		c.Security.AllowedSources = []string{ok}
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	// The wide range stays fine for ordinary ACL use, and in trunks-only mode it never marks anything.
	c := valid()
	c.Emergency = &Emergency{}
	c.Security.AllowedSources = []string{"10.0.0.0/8"}
	if err := c.Validate(); err != nil {
		t.Errorf("a wide allowed range is valid when it cannot mark emergency calls: %v", err)
	}
}

func TestAnIPv6RangeOfExactlyTheMinimumPrefixIsEligible(t *testing.T) {
	c := valid()
	c.Listen.Address = "2001:db8::10"
	c.RTPEngine.MediaAddresses = []string{"2001:db8::11"}
	c.Trunks = []Trunk{{Name: "carrier-a", Host: "2001:db8::5", Port: 5060, Transport: "udp"}}
	c.Routes = []Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}}
	c.Emergency = &Emergency{TrustedFrom: EmergencyFromTrunksAndAllowed}
	c.Security.AllowedSources = []string{"2001:db8:1::/48"}
	if err := c.Validate(); err != nil {
		t.Fatalf("a /48 is the narrowest allowed minimum: %v", err)
	}
	c.Security.AllowedSources = []string{"2001:db8:1::/47"}
	if err := c.Validate(); err == nil {
		t.Fatal("a /47 is too wide")
	}
}

func TestLogRetentionDefaultsAndBounds(t *testing.T) {
	var none *Logging
	if none.Retention() != 30 || (&Logging{}).Retention() != 30 || DefaultRetentionDays != 30 {
		t.Fatalf("the default must be 30 days, absent or empty: %d, %d", none.Retention(), (&Logging{}).Retention())
	}
	c := valid()
	for _, d := range []int{7, 30, 365, 3650} {
		c.Logging = &Logging{RetentionDays: d}
		if err := c.Validate(); err != nil {
			t.Errorf("%d days must be accepted: %v", d, err)
		}
		if c.Logging.Retention() != d {
			t.Errorf("explicit %d days not kept", d)
		}
	}
	for _, d := range []int{-1, 1, 6, 3651} {
		c.Logging = &Logging{RetentionDays: d}
		err := c.Validate()
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "retention_days must be 7-3650") {
			t.Errorf("%d days: %v", d, err)
		}
	}
}

func TestALoggingSectionIsOptionalAndStrict(t *testing.T) {
	c, err := Parse(strings.NewReader(`{"listen":{"address":"192.0.2.10","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.10"]},"logging":{"retention_days":90}}`))
	if err != nil || c.Logging == nil || c.Logging.Retention() != 90 {
		t.Fatalf("%v %+v", err, c.Logging)
	}
	if _, err := Parse(strings.NewReader(`{"listen":{"address":"192.0.2.10","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.10"]},"logging":{"retention":90}}`)); err == nil {
		t.Error("an unknown field of the logging section was accepted")
	}
}
