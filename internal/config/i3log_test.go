// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"strings"
	"testing"
)

// i3Config is a valid configuration with i3 logging: the emergency class, two Logging Services over HTTPS and a TLS context that presents an identity.
func i3Config() Config {
	c := valid()
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	c.I3Logging = &I3Logging{ElementID: "sbc1.example.com", AgencyID: "psap-county.example.org",
		Servers:    []I3LogServer{{URL: "https://log1.example.com/i3", Name: "primary"}, {URL: "https://log2.example.com/i3"}},
		TLSContext: "carrier-ca"}
	return c
}

func TestI3LoggingAccepted(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"as it is":        func(*Config) {},
		"four servers":    func(c *Config) { c.I3Logging.Servers = i3Servers(MaxI3LogServers, "https://log%d.example.com/") },
		"server and port": func(c *Config) { c.I3Logging.Servers[0].URL = "https://192.0.2.60:8443/i3" },
		"one server, acknowledged": func(c *Config) {
			c.I3Logging.Servers, c.I3Logging.SingleServerOK = c.I3Logging.Servers[:1], true
		},
		"http, acknowledged": func(c *Config) {
			c.I3Logging.Servers = []I3LogServer{{URL: "http://198.51.100.60/i3"}, {URL: "http://198.51.100.61/i3"}}
			c.I3Logging.InsecureHTTP, c.I3Logging.TLSContext = true, ""
		},
		"lowest spool":  func(c *Config) { c.I3Logging.SpoolMaxMB = MinI3SpoolMB },
		"highest spool": func(c *Config) { c.I3Logging.SpoolMaxMB = MaxI3SpoolMB },
		"lowest age":    func(c *Config) { c.I3Logging.MaxAgeHours = 1 },
		"highest age":   func(c *Config) { c.I3Logging.MaxAgeHours = MaxI3AgeHours },
		"signing none":  func(c *Config) { c.I3Logging.Signing.Mode = I3SignNone },
		"signing prefer": func(c *Config) {
			c.I3Logging.Signing = I3Signing{Mode: I3SignPrefer, Key: "/etc/osbc/tls/i3.key", Cert: "/etc/osbc/tls/i3.pem"}
		},
		"signing require": func(c *Config) {
			c.I3Logging.Signing = I3Signing{Mode: I3SignRequire, Key: "/etc/osbc/tls/i3.key", Cert: "/etc/osbc/tls/i3.crt"}
		},
		"agency one character": func(c *Config) { c.I3Logging.AgencyID = "a" },
	} {
		t.Run(name, func(t *testing.T) {
			c := i3Config()
			mut(&c)
			if err := c.Validate(); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
}

func i3Servers(n int, format string) []I3LogServer {
	var out []I3LogServer
	for _, u := range many(n, format) {
		out = append(out, I3LogServer{URL: u})
	}
	return out
}

func TestI3LoggingRefused(t *testing.T) {
	server := func(s string) func(*Config) {
		return func(c *Config) { c.I3Logging.Servers[0].URL = s }
	}
	type tc struct {
		mut  func(*Config)
		want string
	}
	cases := map[string]tc{
		"no emergency class":           {func(c *Config) { c.Emergency = nil }, "emergency"},
		"no servers":                   {func(c *Config) { c.I3Logging.Servers = nil }, "servers"},
		"too many servers":             {func(c *Config) { c.I3Logging.Servers = i3Servers(MaxI3LogServers+1, "https://l%d.example.com/") }, "servers"},
		"one server, not acknowledged": {func(c *Config) { c.I3Logging.Servers = c.I3Logging.Servers[:1] }, "single_server_ok"},
		"server twice": {func(c *Config) {
			c.I3Logging.Servers[1].URL = "https://LOG1.example.com:443/i3/"
		}, "twice"},
		"name twice":        {func(c *Config) { c.I3Logging.Servers[1].Name = "primary" }, "name"},
		"bad name":          {func(c *Config) { c.I3Logging.Servers[0].Name = "a b" }, "name"},
		"long name":         {func(c *Config) { c.I3Logging.Servers[0].Name = strings.Repeat("a", MaxI3LogName+1) }, "name"},
		"http not asked":    {server("http://log1.example.com/i3"), "insecure_http"},
		"https, no context": {func(c *Config) { c.I3Logging.TLSContext = "" }, "tls_context"},
		"unknown context":   {func(c *Config) { c.I3Logging.TLSContext = "nope" }, "tls context"},
		"context without CA": {func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "bare", CertificateFile: "/etc/osbc/tls/b.crt", PrivateKeyFile: "/etc/osbc/tls/b.key"})
			c.I3Logging.TLSContext = "bare"
		}, "ca_file"},
		"context without identity (mutual TLS)": {func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "ca-only", CAFile: "/etc/osbc/tls/ca2.pem"})
			c.I3Logging.TLSContext = "ca-only"
		}, "certificate"},
		"context and only http": {func(c *Config) {
			c.I3Logging.InsecureHTTP, c.I3Logging.Servers = true, []I3LogServer{{URL: "http://a.example.com/"}, {URL: "http://b.example.com/"}}
		}, "tls_context"},
		"no element id":      {func(c *Config) { c.I3Logging.ElementID = "" }, "element_id"},
		"element no dot":     {func(c *Config) { c.I3Logging.ElementID = "sbc1" }, "element_id"},
		"element address":    {func(c *Config) { c.I3Logging.ElementID = "192.0.2.5" }, "element_id"},
		"element colon":      {func(c *Config) { c.I3Logging.ElementID = "sbc1.example.com:5060" }, "element_id"},
		"element space":      {func(c *Config) { c.I3Logging.ElementID = "sbc 1.example.com" }, "element_id"},
		"element underscore": {func(c *Config) { c.I3Logging.ElementID = "sbc_1.example.com" }, "element_id"},
		"element long":       {func(c *Config) { c.I3Logging.ElementID = strings.Repeat("a", 64) + ".example.com" }, "element_id"},
		"element urn char":   {func(c *Config) { c.I3Logging.ElementID = "sbc1.example.com/x" }, "element_id"},
		"no agency":          {func(c *Config) { c.I3Logging.AgencyID = "" }, "agency_id"},
		"agency space":       {func(c *Config) { c.I3Logging.AgencyID = "county psap" }, "agency_id"},
		"agency quote":       {func(c *Config) { c.I3Logging.AgencyID = `a"b` }, "agency_id"},
		"agency newline":     {func(c *Config) { c.I3Logging.AgencyID = "a\nb" }, "agency_id"},
		"agency leading dot": {func(c *Config) { c.I3Logging.AgencyID = ".a" }, "agency_id"},
		"agency long":        {func(c *Config) { c.I3Logging.AgencyID = strings.Repeat("a", MaxI3AgencyID+1) }, "agency_id"},
		"spool low":          {func(c *Config) { c.I3Logging.SpoolMaxMB = MinI3SpoolMB - 1 }, "spool_max_mb"},
		"spool high":         {func(c *Config) { c.I3Logging.SpoolMaxMB = MaxI3SpoolMB + 1 }, "spool_max_mb"},
		"spool negative":     {func(c *Config) { c.I3Logging.SpoolMaxMB = -1 }, "spool_max_mb"},
		"age high":           {func(c *Config) { c.I3Logging.MaxAgeHours = MaxI3AgeHours + 1 }, "max_age_hours"},
		"age negative":       {func(c *Config) { c.I3Logging.MaxAgeHours = -1 }, "max_age_hours"},
		"signing unknown":    {func(c *Config) { c.I3Logging.Signing.Mode = "always" }, "signing"},
		"require, no key":    {func(c *Config) { c.I3Logging.Signing = I3Signing{Mode: I3SignRequire} }, "signing"},
		"require, key only": {func(c *Config) {
			c.I3Logging.Signing = I3Signing{Mode: I3SignRequire, Key: "/etc/osbc/tls/i3.key"}
		}, "signing"},
		"prefer, cert only": {func(c *Config) {
			c.I3Logging.Signing = I3Signing{Mode: I3SignPrefer, Cert: "/etc/osbc/tls/i3.pem"}
		}, "signing"},
		"none with key": {func(c *Config) {
			c.I3Logging.Signing = I3Signing{Mode: I3SignNone, Key: "/etc/osbc/tls/i3.key", Cert: "/etc/osbc/tls/i3.pem"}
		}, "signing"},
		"key not a key file": {func(c *Config) {
			c.I3Logging.Signing = I3Signing{Mode: I3SignPrefer, Key: "/etc/osbc/tls/i3.pem", Cert: "/etc/osbc/tls/i3.crt"}
		}, "signing"},
		"cert is a key file": {func(c *Config) {
			c.I3Logging.Signing = I3Signing{Mode: I3SignPrefer, Key: "/etc/osbc/tls/i3.key", Cert: "/etc/osbc/tls/i3b.key"}
		}, "signing"},
		"key outside the directory": {func(c *Config) {
			c.I3Logging.Signing = I3Signing{Mode: I3SignPrefer, Key: "/etc/passwd.key", Cert: "/etc/osbc/tls/i3.pem"}
		}, "signing"},
		"key traversal": {func(c *Config) {
			c.I3Logging.Signing = I3Signing{Mode: I3SignPrefer, Key: "/etc/osbc/tls/../x.key", Cert: "/etc/osbc/tls/i3.pem"}
		}, "signing"},
		"key material": {func(c *Config) {
			c.I3Logging.Signing = I3Signing{Mode: I3SignPrefer, Key: "-----BEGIN PRIVATE KEY-----", Cert: "/etc/osbc/tls/i3.pem"}
		}, "signing"},
		"key and cert one file": {func(c *Config) {
			c.I3Logging.Signing = I3Signing{Mode: I3SignPrefer, Key: "/etc/osbc/tls/i3.key", Cert: "/etc/osbc/tls/i3.key"}
		}, "signing"},
	}
	for name, s := range map[string]string{ //nolint:gosec // refused values, credentials among them
		"empty": "", "no scheme": "log.example.com/i3", "other scheme": "ftp://log.example.com/", "upper-case scheme": "HTTPS://log.example.com/",
		"userinfo": "https://user:pw@log.example.com/", "empty userinfo": "https://@log.example.com/", "query": "https://log.example.com/i3?a=1",
		"empty query": "https://log.example.com/i3?", "fragment": "https://log.example.com/i3#x", "empty fragment": "https://log.example.com/i3#",
		"no host": "https:///i3", "empty port": "https://log.example.com:/i3", "port zero": "https://log.example.com:0/",
		"port too high": "https://log.example.com:65536/", "loopback": "https://127.0.0.1/", "loopback name": "https://localhost/",
		"unspecified": "https://0.0.0.0/", "multicast": "https://224.0.0.1/", "link local": "https://169.254.169.254/", "number host": "https://2130706433/",
		"IPv6 loopback": "https://[::1]/", "IPv6 link local": "https://[fe80::1]/", "space": "https://log.example.com/a b", "escape": "https://log.example.com/%41",
		"quote": `https://log.example.com/"`, "too long": "https://log.example.com/" + strings.Repeat("a", MaxLoSTServerURL),
		"dot segment": "https://log.example.com/x/../i3", "metadata over IPv6": "https://[fd00:ec2::254]/", "metadata Alibaba": "https://100.100.100.200/",
		"metadata Azure": "https://168.63.129.16/", "metadata name": "https://Metadata.Google.Internal/",
	} {
		cases["server "+name] = tc{server(s), "server"}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := i3Config()
			c.mut(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("%q does not mention %q", err, c.want)
			}
		})
	}
}

func TestI3LoggingErrorsDoNotRepeatCredentials(t *testing.T) {
	c := i3Config()
	c.I3Logging.Servers[0].URL = "https://user:hunter2@log.example.com/"
	if err := c.Validate(); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("got %v", err)
	}
	c = i3Config()
	c.I3Logging.Signing = I3Signing{Mode: I3SignPrefer, Key: "hunter2", Cert: "/etc/osbc/tls/i3.pem"}
	if err := c.Validate(); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("got %v", err)
	}
}

func TestI3LoggingDefaults(t *testing.T) {
	var l I3Logging
	if l.SpoolMB() != 2048 || l.MaxAge().Hours() != DefaultI3AgeHours || l.Signing.EffectiveMode() != I3SignPrefer {
		t.Fatalf("spool %d, age %v, mode %q", l.SpoolMB(), l.MaxAge(), l.Signing.EffectiveMode())
	}
	l.SpoolMaxMB, l.MaxAgeHours, l.Signing.Mode = 100, 5, I3SignNone
	if l.SpoolMB() != 100 || l.MaxAge().Hours() != 5 || l.Signing.EffectiveMode() != I3SignNone {
		t.Fatalf("spool %d, age %v, mode %q", l.SpoolMB(), l.MaxAge(), l.Signing.EffectiveMode())
	}
}

// The section is written only when it is set, read by the strict parser, and part of the pair's shared configuration.
func TestI3LoggingInTheDocument(t *testing.T) {
	b, err := json.Marshal(i3Config())
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(strings.NewReader(string(b)))
	if err != nil || c.I3Logging == nil || len(c.I3Logging.Servers) != 2 {
		t.Fatalf("%v %+v", err, c.I3Logging)
	}
	if _, err := Parse(strings.NewReader(`{"i3_logging":{"server":["x"]}}`)); err == nil {
		t.Error("an unknown field in i3_logging was accepted")
	}
	plain, err := json.Marshal(valid())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), "i3_logging") {
		t.Error("a configuration without i3 logging writes the section")
	}
}

func TestI3LoggingIsPartOfTheSharedConfiguration(t *testing.T) {
	c := withHA()
	c.I3Logging = i3Config().I3Logging
	s, l, err := Split(c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Join(s, l)
	if err != nil || got.I3Logging == nil || got.I3Logging.ElementID != "sbc1.example.com" {
		t.Fatalf("%v: the i3_logging section did not come back: %+v", err, got.I3Logging)
	}
}

// Location by reference needs a Logging Service (the dereference is logged); nothing configures it yet, so the hook is switched on here.
func TestADereferencingLoSTNeedsI3Logging(t *testing.T) {
	old := lostDereferences
	defer func() { lostDereferences = old }()
	lostDereferences = func(*LoST) bool { return true }
	c := lostConfig()
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "i3_logging") {
		t.Fatalf("a dereferencing lost section without i3_logging: %v", err)
	}
	c.I3Logging = i3Config().I3Logging
	if err := c.Validate(); err != nil {
		t.Fatalf("with i3_logging: %v", err)
	}
	lostDereferences = old
	if err := lostConfig().Validate(); err != nil {
		t.Fatalf("by value alone must stay valid: %v", err)
	}
}

// A server without a name is called server1, server2, ... by its place: a name set on another must not be that, or two servers would be one in the alarms and metrics.
func TestI3LoggingServerNamesAreDistinctWithTheDefaults(t *testing.T) {
	c := i3Config()
	c.I3Logging.Servers[0].Name = "server2"
	if err := c.Validate(); err == nil {
		t.Error("two servers named server2 accepted")
	}
	c.I3Logging.Servers[0].Name = "server1" // its own default
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}
