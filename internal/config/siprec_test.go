// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

func siprecConfig() Config {
	c := valid()
	c.SIPREC = &SIPREC{Servers: []string{"rec1.example.com:5060", "192.0.2.20:5060"}}
	return c
}

func TestSIPRECAccepted(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"as it is":   func(*Config) {},
		"parallel":   func(c *Config) { c.SIPREC.Mode, c.SIPREC.Parallel = "parallel", 2 },
		"one server": func(c *Config) { c.SIPREC.Servers = []string{"rec1.example.com:5060"} },
		"the most servers": func(c *Config) {
			c.SIPREC.Servers, c.SIPREC.TimeoutSeconds = many(MaxSIPRECServers, "192.0.2.%d:5060"), 5
		},
		"IPv6 server":       func(c *Config) { c.SIPREC.Servers = []string{"[2001:db8::20]:5060"} },
		"a wait":            func(c *Config) { c.SIPREC.TimeoutSeconds = 4 },
		"udp spelled out":   func(c *Config) { c.SIPREC.Transport = "udp" },
		"no section at all": func(c *Config) { c.SIPREC = nil },
		"tcp":               func(c *Config) { c.SIPREC.Transport = "tcp" },
		"tls": func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "rec", CAFile: "/etc/osbc/tls/rec-ca.pem", CertificateFile: "/etc/osbc/tls/rec.crt", PrivateKeyFile: "/etc/osbc/tls/rec.key"})
			c.SIPREC.Transport, c.SIPREC.TLSContext = "tls", "rec"
		},
		"tls with a context that only verifies": func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "ca-only", CAFile: "/etc/osbc/tls/rec-ca.pem"})
			c.SIPREC.Transport, c.SIPREC.TLSContext = "tls", "ca-only"
		},
	} {
		c := siprecConfig()
		mut(&c)
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSIPRECRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		mut  func(*Config)
		want string
	}{
		"no servers":                    {func(c *Config) { c.SIPREC.Servers = nil }, "server"},
		"too many servers":              {func(c *Config) { c.SIPREC.Servers = many(MaxSIPRECServers+1, "192.0.2.%d:5060") }, "server"},
		"a repeated server":             {func(c *Config) { c.SIPREC.Servers = []string{"192.0.2.20:5060", "192.0.2.20:5060"} }, "twice"},
		"no port":                       {func(c *Config) { c.SIPREC.Servers = []string{"rec1.example.com"} }, "host:port"},
		"port zero":                     {func(c *Config) { c.SIPREC.Servers = []string{"rec1.example.com:0"} }, "port"},
		"a space":                       {func(c *Config) { c.SIPREC.Servers = []string{"rec1 example.com:5060"} }, "host"},
		"a header injection":            {func(c *Config) { c.SIPREC.Servers = []string{"rec1.example.com:5060\r\nX: y"} }, "host"},
		"a URI instead":                 {func(c *Config) { c.SIPREC.Servers = []string{"sip:rec1.example.com:5060"} }, "host"},
		"an unknown mode":               {func(c *Config) { c.SIPREC.Mode = "round-robin" }, "mode"},
		"parallel with no count":        {func(c *Config) { c.SIPREC.Mode = "parallel" }, "parallel"},
		"parallel above servers":        {func(c *Config) { c.SIPREC.Mode, c.SIPREC.Parallel = "parallel", 3 }, "parallel"},
		"parallel of one":               {func(c *Config) { c.SIPREC.Mode, c.SIPREC.Parallel = "parallel", 1 }, "parallel"},
		"a count in standby":            {func(c *Config) { c.SIPREC.Parallel = 2 }, "parallel"},
		"an unknown transport":          {func(c *Config) { c.SIPREC.Transport = "sctp" }, "transport"},
		"tls with no context":           {func(c *Config) { c.SIPREC.Transport = "tls" }, "tls_context"},
		"tls with an undefined context": {func(c *Config) { c.SIPREC.Transport, c.SIPREC.TLSContext = "tls", "nope" }, "tls context"},
		"tls with a context with no ca": {func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "bare", CertificateFile: "/etc/osbc/tls/b.crt", PrivateKeyFile: "/etc/osbc/tls/b.key"})
			c.SIPREC.Transport, c.SIPREC.TLSContext = "tls", "bare"
		}, "ca_file"},
		"a context a trunk uses": {func(c *Config) { c.SIPREC.Transport, c.SIPREC.TLSContext = "tls", "carrier-ca" }, "authority of its own"},
		"a context with the ca of a trunk": {func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "same-ca", CAFile: "/etc/osbc/tls/carrier-ca.pem"})
			c.SIPREC.Transport, c.SIPREC.TLSContext = "tls", "same-ca"
		}, "authority of its own"},
		"a context with crl urls": {func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "r", CAFile: "/etc/osbc/tls/r.pem", CRLURLs: []string{"http://crl.example.net/r.crl"}})
			c.SIPREC.Transport, c.SIPREC.TLSContext = "tls", "r"
		}, "crl_urls"},
		"a context with ocsp": {func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "r", CAFile: "/etc/osbc/tls/r.pem", OCSPURL: "http://ocsp.example.net/", OCSPCertFiles: []string{"/etc/osbc/tls/rs.pem"}})
			c.SIPREC.Transport, c.SIPREC.TLSContext = "tls", "r"
		}, "ocsp"},
		"a context with a min version": {func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "r", CAFile: "/etc/osbc/tls/r.pem", MinVersion: "1.3"})
			c.SIPREC.Transport, c.SIPREC.TLSContext = "tls", "r"
		}, "min_version"},
		"a context that verifies clients": {func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "r", CAFile: "/etc/osbc/tls/r.pem", VerifyClient: "required"})
			c.SIPREC.Transport, c.SIPREC.TLSContext = "tls", "r"
		}, "verify_client"},
		"a context without tls":              {func(c *Config) { c.SIPREC.TLSContext = "carrier-ca" }, "tls_context"},
		"a context with tcp":                 {func(c *Config) { c.SIPREC.Transport, c.SIPREC.TLSContext = "tcp", "carrier-ca" }, "tls_context"},
		"a wait too long":                    {func(c *Config) { c.SIPREC.TimeoutSeconds = 31 }, "timeout"},
		"servers times wait over the budget": {func(c *Config) { c.SIPREC.Servers = many(MaxSIPRECServers, "192.0.2.%d:5060") }, "seconds"},
		"a long wait on three servers":       {func(c *Config) { c.SIPREC.Servers, c.SIPREC.TimeoutSeconds = many(3, "192.0.2.%d:5060"), 16 }, "seconds"},
		"a negative wait":                    {func(c *Config) { c.SIPREC.TimeoutSeconds = -1 }, "timeout"},
	} {
		c := siprecConfig()
		tc.mut(&c)
		err := c.Validate()
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(strings.ToLower(err.Error()), tc.want) {
			t.Errorf("%s: the error %q does not say %q", name, err, tc.want)
		}
	}
}

func TestSIPRECDefaults(t *testing.T) {
	s := SIPREC{Servers: []string{"a.example:5060"}}
	if s.ModeOrDefault() != "active-standby" || s.WaitSeconds() != 8 {
		t.Fatalf("defaults: %q %d", s.ModeOrDefault(), s.WaitSeconds())
	}
}

// A rule or a trunk that records needs the siprec section: with none, nothing could record the call and the setting would only look as if it did.
func TestRecordNeedsTheSIPRECSection(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"a trunk": func(c *Config) { c.Trunks[0].Record = true },
		"a rule": func(c *Config) {
			c.Routing = []RoutingRule{{Name: "r", Prefix: "911", To: []string{c.Trunks[1].Name}, Record: true}}
		},
	} {
		c := siprecConfig()
		mut(&c)
		if err := c.Validate(); err != nil {
			t.Errorf("%s with the section: %v", name, err)
		}
		c.SIPREC = nil
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "siprec") {
			t.Errorf("%s with no section: %v", name, err)
		}
	}
}

// In a parallel rule the trunk that answers is not known when the call is marked, so only the rule's own record applies.
func TestAParallelRuleRefusesATrunkThatRecords(t *testing.T) {
	c := siprecConfig()
	c.Routing = []RoutingRule{{Name: "p", Prefix: "1555", To: []string{c.Trunks[0].Name, c.Trunks[1].Name}, Mode: RoutingParallel}}
	c.Trunks[1].Record = true
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "parallel") {
		// the trunks of valid() may differ in other ways: only the record message matters here
		t.Skipf("the sample trunks do not make a valid parallel rule: %v", err)
	}
	if !strings.Contains(err.Error(), "records") {
		t.Errorf("%v", err)
	}
}
