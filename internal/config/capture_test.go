// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// captureConfig is a valid configuration with one capture feed: HEP over TLS, headers only.
func captureConfig() Config {
	c := valid()
	c.Capture = &Capture{Feeds: []CaptureFeed{{Name: "ops", Type: CaptureTypeHEP, Address: "capture.example.com:9060", TLSContext: "carrier-ca", SIP: true}}}
	return c
}

func TestCaptureAccepted(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"as it is":      func(*Config) {},
		"explicit tls":  func(c *Config) { c.Capture.Feeds[0].Transport = CaptureTLS },
		"ipv4 address":  func(c *Config) { c.Capture.Feeds[0].Address = "198.51.100.20:9060" },
		"ipv6 address":  func(c *Config) { c.Capture.Feeds[0].Address = "[2001:db8::20]:9060" },
		"no port":       func(c *Config) { c.Capture.Feeds[0].Address = "capture.example.com" },
		"bodies on tls": func(c *Config) { c.Capture.Feeds[0].IncludeBodies = true },
		"udp, acknowledged": func(c *Config) {
			f := &c.Capture.Feeds[0]
			f.Transport, f.TLSContext, f.InsecurePlaintext = CaptureUDP, "", true
		},
		"tcp with rtcp, acknowledged": func(c *Config) {
			f := &c.Capture.Feeds[0]
			f.Transport, f.TLSContext, f.InsecurePlaintext, f.RTCP, f.CaptureID, f.Address = CaptureTCP, "", true, true, 2001, "203.0.113.20:9060"
		},
		"rtcp only": func(c *Config) {
			f := &c.Capture.Feeds[0]
			f.Transport, f.TLSContext, f.InsecurePlaintext, f.SIP, f.RTCP, f.Address = CaptureUDP, "", true, false, true, "203.0.113.20:9060"
		},
		"hep 2 over udp": func(c *Config) {
			f := &c.Capture.Feeds[0]
			f.Transport, f.TLSContext, f.InsecurePlaintext, f.HEPVersion = CaptureUDP, "", true, 2
		},
		"auth key": func(c *Config) { c.Capture.Feeds[0].AuthKeyFile = "/etc/osbc-capture/ops.secret" },
		"capture id bounds": func(c *Config) {
			c.Capture.Feeds[0].CaptureID = MaxCaptureID
		},
		"rate cap bounds": func(c *Config) { c.Capture.Feeds[0].MaxPPS = MaxCapturePPS },
		"local receiver":  func(c *Config) { c.Capture.Feeds[0].Address, c.Capture.Feeds[0].AllowLocal = "127.0.0.1:9060", true },
		"four feeds":      func(c *Config) { c.Capture.Feeds = captureFeeds(MaxCaptureFeeds) },
		"two feeds same id": func(c *Config) {
			c.Capture.Feeds = captureFeeds(2)
			c.Capture.Feeds[0].CaptureID, c.Capture.Feeds[1].CaptureID = 7, 7
		},
		"interface of a link": func(c *Config) { c.Capture.Feeds[0].Interface = "" },
	} {
		t.Run(name, func(t *testing.T) {
			c := captureConfig()
			mut(&c)
			if err := c.Validate(); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
}

func captureFeeds(n int) []CaptureFeed {
	var out []CaptureFeed
	for i := 0; i < n; i++ {
		out = append(out, CaptureFeed{Name: "feed" + string(rune('a'+i)), Type: CaptureTypeHEP, Address: "capture.example.com:906" + string(rune('0'+i)), TLSContext: "carrier-ca", SIP: true})
	}
	return out
}

func TestCaptureRefused(t *testing.T) {
	plain := func(c *Config) {
		f := &c.Capture.Feeds[0]
		f.Transport, f.TLSContext = CaptureUDP, ""
	}
	type tc struct {
		mut  func(*Config)
		want string
	}
	cases := map[string]tc{
		"no feeds":             {func(c *Config) { c.Capture.Feeds = nil }, "feeds"},
		"too many feeds":       {func(c *Config) { c.Capture.Feeds = captureFeeds(MaxCaptureFeeds + 1) }, "feeds"},
		"no name":              {func(c *Config) { c.Capture.Feeds[0].Name = "" }, "name"},
		"upper case name":      {func(c *Config) { c.Capture.Feeds[0].Name = "Ops" }, "name"},
		"name with quote":      {func(c *Config) { c.Capture.Feeds[0].Name = `a"b` }, "name"},
		"name with underscore": {func(c *Config) { c.Capture.Feeds[0].Name = "a_b" }, "name"},
		"name too long":        {func(c *Config) { c.Capture.Feeds[0].Name = strings.Repeat("a", 33) }, "name"},
		"duplicate name":       {func(c *Config) { c.Capture.Feeds = captureFeeds(2); c.Capture.Feeds[1].Name = c.Capture.Feeds[0].Name }, "twice"},
		"same destination twice": {func(c *Config) {
			c.Capture.Feeds = captureFeeds(2)
			c.Capture.Feeds[1].Address = c.Capture.Feeds[0].Address
		}, "twice"},
		"no type":                {func(c *Config) { c.Capture.Feeds[0].Type = "" }, "type"},
		"unknown type":           {func(c *Config) { c.Capture.Feeds[0].Type = "homer" }, "type"},
		"no address":             {func(c *Config) { c.Capture.Feeds[0].Address = "" }, "address"},
		"address with scheme":    {func(c *Config) { c.Capture.Feeds[0].Address = "tcp://capture.example.com:9060" }, "address"},
		"address with path":      {func(c *Config) { c.Capture.Feeds[0].Address = "capture.example.com:9060/x" }, "address"},
		"address with user":      {func(c *Config) { c.Capture.Feeds[0].Address = "u:p@capture.example.com:9060" }, "address"},
		"address with semicolon": {func(c *Config) { c.Capture.Feeds[0].Address = "capture.example.com;transport=udp:9060" }, "address"},
		"address with quote":     {func(c *Config) { c.Capture.Feeds[0].Address = `capture.example.com":9060` }, "address"},
		"address with newline":   {func(c *Config) { c.Capture.Feeds[0].Address = "capture.example.com:9060\nexit;" }, "address"},
		"port zero":              {func(c *Config) { c.Capture.Feeds[0].Address = "capture.example.com:0" }, "address"},
		"port too big":           {func(c *Config) { c.Capture.Feeds[0].Address = "capture.example.com:70000" }, "address"},
		"port with sign":         {func(c *Config) { c.Capture.Feeds[0].Address = "capture.example.com:+9060" }, "address"},
		"unspecified":            {func(c *Config) { c.Capture.Feeds[0].Address = "0.0.0.0:9060" }, "address"},
		"multicast":              {func(c *Config) { c.Capture.Feeds[0].Address = "224.0.0.1:9060" }, "address"},
		"loopback":               {func(c *Config) { c.Capture.Feeds[0].Address = "127.0.0.1:9060" }, "local"},
		"loopback v6":            {func(c *Config) { c.Capture.Feeds[0].Address = "[::1]:9060" }, "local"},
		"localhost":              {func(c *Config) { c.Capture.Feeds[0].Address = "localhost:9060" }, "local"},
		"link local":             {func(c *Config) { c.Capture.Feeds[0].Address = "169.254.1.1:9060" }, "local"},
		"link local v6":          {func(c *Config) { c.Capture.Feeds[0].Address = "[fe80::1]:9060" }, "local"},
		"cloud metadata":         {func(c *Config) { c.Capture.Feeds[0].Address = "169.254.169.254:9060" }, "local"},
		"cloud metadata name":    {func(c *Config) { c.Capture.Feeds[0].Address = "metadata.google.internal:9060" }, "local"},
		"alibaba metadata":       {func(c *Config) { c.Capture.Feeds[0].Address = "100.100.100.200:9060" }, "local"},
		"loopback even when allowed": {func(c *Config) {
			c.Capture.Feeds[0].Address, c.Capture.Feeds[0].AllowLocal = "169.254.169.254:9060", true
		}, "local"},
		"bad transport":         {func(c *Config) { c.Capture.Feeds[0].Transport = "sctp" }, "transport"},
		"udp without the ack":   {func(c *Config) { plain(c) }, "insecure_plaintext"},
		"tcp without the ack":   {func(c *Config) { plain(c); c.Capture.Feeds[0].Transport = CaptureTCP }, "insecure_plaintext"},
		"ack on tls":            {func(c *Config) { c.Capture.Feeds[0].InsecurePlaintext = true }, "insecure_plaintext"},
		"tls without a context": {func(c *Config) { c.Capture.Feeds[0].TLSContext = "" }, "tls_context"},
		"unknown context":       {func(c *Config) { c.Capture.Feeds[0].TLSContext = "nope" }, "tls_context"},
		"context without a ca":  {func(c *Config) { c.TLSContexts[0].CAFile = "" }, "ca_file"},
		"context on udp": {func(c *Config) {
			plain(c)
			c.Capture.Feeds[0].InsecurePlaintext, c.Capture.Feeds[0].TLSContext = true, "carrier-ca"
		}, "tls_context"},
		"tls without a tls listener": {func(c *Config) { c.Listen.TLSPort, c.Trunks[1].Transport, c.Trunks[1].TLSContext = 0, "udp", "" }, "tls"},
		"tcp without a tcp listener": {func(c *Config) {
			plain(c)
			f := &c.Capture.Feeds[0]
			f.Transport, f.InsecurePlaintext, c.Listen.TCPPort = CaptureTCP, true, 0
		}, "listener"},
		"nothing selected": {func(c *Config) { c.Capture.Feeds[0].SIP = false }, "sip or rtcp"},
		"bodies over udp": {func(c *Config) {
			plain(c)
			c.Capture.Feeds[0].InsecurePlaintext, c.Capture.Feeds[0].IncludeBodies = true, true
		}, "include_bodies"},
		"bodies over tcp": {func(c *Config) {
			plain(c)
			c.Capture.Feeds[0].Transport, c.Capture.Feeds[0].InsecurePlaintext, c.Capture.Feeds[0].IncludeBodies = CaptureTCP, true, true
		}, "include_bodies"},
		"rtcp over tls":            {func(c *Config) { c.Capture.Feeds[0].RTCP = true }, "rtcp"},
		"rtcp on two feeds":        {func(c *Config) { c.Capture.Feeds = twoRTCP() }, "rtcp"},
		"rtcp with a remote relay": {func(c *Config) { c.RTPEngine.Socket = "udp:192.0.2.50:22222"; c.Capture.Feeds = twoRTCP()[:1] }, "rtcp"},
		"rtcp with an auth key": {func(c *Config) {
			c.Capture.Feeds = twoRTCP()[:1]
			c.Capture.Feeds[0].AuthKeyFile = "/etc/osbc-capture/ops.secret"
		}, "auth_key"},
		"hep 2 with rtcp": {func(c *Config) { c.Capture.Feeds = twoRTCP()[:1]; c.Capture.Feeds[0].HEPVersion = 2 }, "hep_version"},
		"hep 2 beside another sip feed": {func(c *Config) {
			c.Capture.Feeds = captureFeeds(2)
			c.Capture.Feeds[0].HEPVersion, c.Capture.Feeds[1].HEPVersion = 2, 2
			for i := range c.Capture.Feeds {
				c.Capture.Feeds[i].Transport, c.Capture.Feeds[i].TLSContext, c.Capture.Feeds[i].InsecurePlaintext = CaptureUDP, "", true
			}
		}, "hep_version"},
		"hep 2 with a wide id": {func(c *Config) {
			f := &c.Capture.Feeds[0]
			f.Transport, f.TLSContext, f.InsecurePlaintext, f.HEPVersion, f.CaptureID = CaptureUDP, "", true, 2, 70000
		}, "capture_id"},
		"hep 4":               {func(c *Config) { c.Capture.Feeds[0].HEPVersion = 4 }, "hep_version"},
		"capture id negative": {func(c *Config) { c.Capture.Feeds[0].CaptureID = -1 }, "capture_id"},
		"capture id too big":  {func(c *Config) { c.Capture.Feeds[0].CaptureID = MaxCaptureID + 1 }, "capture_id"},
		"capture ids differ":  {func(c *Config) { c.Capture.Feeds = captureFeeds(2); c.Capture.Feeds[0].CaptureID = 5 }, "capture_id"},
		"auth keys differ": {func(c *Config) {
			c.Capture.Feeds = captureFeeds(2)
			c.Capture.Feeds[0].AuthKeyFile = "/etc/osbc-capture/a.secret"
		}, "auth_key"},
		"rtcp to a name": {func(c *Config) {
			f := &c.Capture.Feeds[0]
			f.Transport, f.TLSContext, f.InsecurePlaintext, f.SIP, f.RTCP, f.Address = CaptureUDP, "", true, false, true, "collector.example.net:9060"
		}, "IP address"},
		"auth key over udp": {func(c *Config) {
			f := &c.Capture.Feeds[0]
			f.Transport, f.TLSContext, f.InsecurePlaintext, f.AuthKeyFile = CaptureUDP, "", true, "/etc/osbc-capture/ops.secret"
		}, "password"},
		"auth key over tcp": {func(c *Config) {
			f := &c.Capture.Feeds[0]
			f.Transport, f.TLSContext, f.InsecurePlaintext, f.AuthKeyFile = CaptureTCP, "", true, "/etc/osbc-capture/ops.secret"
			c.Listen.TCPPort = 5060
		}, "password"},
		"auth key in the tls dir":   {func(c *Config) { c.Capture.Feeds[0].AuthKeyFile = "/etc/osbc/tls/ops.key" }, "auth_key"},
		"auth key traversal":        {func(c *Config) { c.Capture.Feeds[0].AuthKeyFile = "/etc/osbc-capture/../shadow.secret" }, "auth_key"},
		"auth key is key material":  {func(c *Config) { c.Capture.Feeds[0].AuthKeyFile = "hunter2" }, "auth_key"},
		"rate cap negative":         {func(c *Config) { c.Capture.Feeds[0].MaxPPS = -1 }, "max_pps"},
		"rate cap too high":         {func(c *Config) { c.Capture.Feeds[0].MaxPPS = MaxCapturePPS + 1 }, "max_pps"},
		"interface unknown":         {func(c *Config) { c.Interfaces = captureLinks(); c.Capture.Feeds[0].Interface = "nope" }, "interface"},
		"interface missing":         {func(c *Config) { c.Interfaces = captureLinks(); c.Capture.Feeds[0].Interface = "" }, "interface"},
		"interface of the ha role":  {func(c *Config) { c.Interfaces = captureLinks(); c.Capture.Feeds[0].Interface = "ha0" }, "interface"},
		"interface without links":   {func(c *Config) { c.Capture.Feeds[0].Interface = "svc0" }, "interface"},
		"interface that is no link": {func(c *Config) { c.Capture.Feeds[0].Interface = "a b" }, "interface"},
	}
	for name, k := range cases {
		t.Run(name, func(t *testing.T) {
			c := captureConfig()
			k.mut(&c)
			err := c.Validate()
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), k.want) {
				t.Errorf("the message does not say %q: %v", k.want, err)
			}
			for _, secret := range []string{"hunter2", "169.254.169.254", "capture.example.com\""} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the message repeats a refused value: %v", err)
				}
			}
		})
	}
}

func twoRTCP() []CaptureFeed {
	f := captureFeeds(2)
	for i := range f {
		f[i].Transport, f[i].TLSContext, f[i].InsecurePlaintext, f[i].RTCP, f[i].Address = CaptureUDP, "", true, true, "203.0.113.2"+string(rune('0'+i))+":9060"
	}
	return f
}

func captureLinks() []Interface {
	return []Interface{
		{Name: "mgmt0", Kind: KindEthernet, Role: RoleManagement, Addresses: []string{"203.0.113.5/24"}, AllowedSources: []string{"203.0.113.0/24"}},
		{Name: "svc0", Kind: KindEthernet, Role: RoleService, Addresses: []string{"192.0.2.10/24", "192.0.2.11/24", "2001:db8::10/64", "2001:db8::11/64"}, Gateway: "192.0.2.1", Gateway6: "2001:db8::1", DefaultRoute: true},
		{Name: "ha0", Kind: KindEthernet, Role: RoleHA, Addresses: []string{"198.51.100.1/30"}},
	}
}

func TestCaptureOnALinkOfTheManagementOrServiceRole(t *testing.T) {
	for _, name := range []string{"svc0", "mgmt0"} {
		c := captureConfig()
		c.Interfaces = captureLinks()
		c.Capture.Feeds[0].Interface = name
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Nothing of the secret's value is in the model: only the place of the file.
func TestCaptureHasNoFieldForTheKey(t *testing.T) {
	raw, _ := json.Marshal(captureConfig().Capture.Feeds[0])
	for _, w := range []string{"password", "secret", "key\""} {
		if strings.Contains(string(raw), w) {
			t.Errorf("%s in %s", w, raw)
		}
	}
}

func TestCaptureDefaults(t *testing.T) {
	f := CaptureFeed{}
	if f.EffectiveTransport() != CaptureTLS || f.Version() != 3 || f.RatePPS() != DefaultCapturePPS {
		t.Errorf("%q %d %d", f.EffectiveTransport(), f.Version(), f.RatePPS())
	}
	if f.IncludeBodies {
		t.Error("bodies are included by default")
	}
}

func TestCaptureHostAndPort(t *testing.T) {
	for in, want := range map[string]string{"capture.example.com:9060": "capture.example.com 9060", "capture.example.com": "capture.example.com 9060", "[2001:db8::20]:9061": "2001:db8::20 9061"} {
		h, p, ok := CaptureHostPort(in)
		if !ok || h+" "+strconv.Itoa(p) != want {
			t.Errorf("%s: %s %d %v", in, h, p, ok)
		}
	}
}
