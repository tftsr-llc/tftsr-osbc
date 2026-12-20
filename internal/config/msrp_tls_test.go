// SPDX-License-Identifier: AGPL-3.0-only

package config

import "testing"

// secureMSRPConfig is msrpConfig with MSRPS: a context of its own for the relay (its certificate, and the authority of the callers) and one for the trunk
// carrier-a (the authority of its certificate).
func secureMSRPConfig() Config {
	c := msrpConfig()
	c.TLSContexts = append(c.TLSContexts,
		TLSContext{Name: "msrp-relay", CertificateFile: "/etc/osbc/tls/msrp.crt", PrivateKeyFile: "/etc/osbc/tls/msrp.key", CAFile: "/etc/osbc/tls/msrp-callers.pem"},
		TLSContext{Name: "carrier-msrp", CAFile: "/etc/osbc/tls/carrier-msrp-ca.pem"})
	c.MSRP.TLSContext = "msrp-relay"
	c.Trunks[0].MSRPTLSContext = "carrier-msrp"
	return c
}

func TestMSRPSAccepted(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"as it is":                         func(*Config) {},
		"a port of its own":                func(c *Config) { c.MSRP.TLSPort = 2900 },
		"a relay for callers and no trunk": func(c *Config) { c.Trunks[0].MSRPTLSContext = "" },
		"TLS 1.3 only":                     func(c *Config) { c.TLSContexts[1].MinVersion = "1.3" },
		"revocation lists on both": func(c *Config) {
			c.TLSContexts[1].CRLURLs = []string{"http://crl.example.com/callers.crl"}
			c.TLSContexts[2].CRLURLs = []string{"http://crl.example.com/carrier.crl"}
		},
		"two trunks, a context each": func(c *Config) {
			c.Trunks[1].MSRP, c.Trunks[1].Sources = true, []string{"198.51.100.40"}
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "pbx-msrp", CAFile: "/etc/osbc/tls/pbx-msrp-ca.pem"})
			c.Trunks[1].MSRPTLSContext = "pbx-msrp"
		},
	} {
		c := secureMSRPConfig()
		mut(&c)
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMSRPSRefused(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"a port and no context":                      func(c *Config) { c.MSRP.TLSContext = ""; c.MSRP.TLSPort = 2900; c.Trunks[0].MSRPTLSContext = "" },
		"a context that is not defined":              func(c *Config) { c.MSRP.TLSContext = "nope" },
		"a relay context with no certificate":        func(c *Config) { c.TLSContexts[1].CertificateFile, c.TLSContexts[1].PrivateKeyFile = "", "" },
		"a relay context with no authority":          func(c *Config) { c.TLSContexts[1].CAFile = "" },
		"a relay context that the SIP listener uses": func(c *Config) { c.MSRP.TLSContext = "carrier-ca" },
		"a relay context that verifies clients":      func(c *Config) { c.TLSContexts[1].VerifyClient = "required" },
		"a relay context with ocsp": func(c *Config) {
			c.TLSContexts[1].OCSPURL, c.TLSContexts[1].OCSPCertFiles = "http://ocsp.example.com/", []string{"/etc/osbc/tls/callers-peer.pem"}
		},
		"a trunk context with ocsp": func(c *Config) {
			c.TLSContexts[2].OCSPURL, c.TLSContexts[2].OCSPCertFiles = "http://ocsp.example.com/", []string{"/etc/osbc/tls/carrier-peer.pem"}
		},
		"the port of the plain relay":             func(c *Config) { c.MSRP.TLSPort = 2855 },
		"a SIP port":                              func(c *Config) { c.MSRP.TLSPort = 5061 },
		"the control port":                        func(c *Config) { c.MSRP.TLSPort = 8097 },
		"a port in the ephemeral range":           func(c *Config) { c.MSRP.TLSPort = 12000 },
		"a port below 1024":                       func(c *Config) { c.MSRP.TLSPort = 443 },
		"a negative port":                         func(c *Config) { c.MSRP.TLSPort = -1 },
		"a trunk context on a trunk without msrp": func(c *Config) { c.Trunks[0].MSRP = false },
		"a trunk context with no secure side":     func(c *Config) { c.MSRP.TLSContext = "" },
		"a trunk context that is not defined":     func(c *Config) { c.Trunks[0].MSRPTLSContext = "nope" },
		"a trunk context with no authority":       func(c *Config) { c.TLSContexts[2].CAFile = "" },
		"a trunk context that is the relay's":     func(c *Config) { c.Trunks[0].MSRPTLSContext = "msrp-relay" },
		"a trunk context that the SIP trunk uses": func(c *Config) { c.Trunks[0].MSRPTLSContext = "carrier-ca" },
		"a trunk context that verifies clients":   func(c *Config) { c.TLSContexts[2].VerifyClient = "optional" },
		"the callers' authority as a trunk's": func(c *Config) {
			c.TLSContexts[2].CAFile = c.TLSContexts[1].CAFile
		},
		"one context for two trunks": func(c *Config) {
			c.Trunks[1].MSRP, c.Trunks[1].Sources = true, []string{"198.51.100.40"}
			c.Trunks[1].MSRPTLSContext = "carrier-msrp"
		},
		"two contexts of one authority for two trunks": func(c *Config) {
			c.Trunks[1].MSRP, c.Trunks[1].Sources = true, []string{"198.51.100.40"}
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "pbx-msrp", CAFile: c.TLSContexts[2].CAFile})
			c.Trunks[1].MSRPTLSContext = "pbx-msrp"
		},
		"a trunk context and no msrp section": func(c *Config) { c.MSRP = nil; c.Trunks[0].MSRP = false },
	} {
		c := secureMSRPConfig()
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMSRPSDefaultsAndSwitch(t *testing.T) {
	m := MSRP{}
	if m.SecurePort() != DefaultMSRPSPort || DefaultMSRPSPort != 2856 {
		t.Fatalf("port %d", m.SecurePort())
	}
	if m.Secure() {
		t.Fatal("secure with no context")
	}
	m.TLSContext = "x"
	if !m.Secure() {
		t.Fatal("not secure with a context")
	}
	m.TLSPort = 2900
	if m.SecurePort() != 2900 {
		t.Fatal(m.SecurePort())
	}
}

// The relay faces the internet: it is given no key that anything else of the SBC uses, and what vouches for a text session vouches for nothing else, however the
// contexts are named.
func TestMSRPSSharesNoFileWithAnotherUse(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"the relay's key is another context's":       func(c *Config) { c.TLSContexts[1].PrivateKeyFile = c.TLSContexts[0].PrivateKeyFile },
		"the relay's authority is another context's": func(c *Config) { c.TLSContexts[1].CAFile = c.TLSContexts[0].CAFile },
		"a trunk's authority is another context's":   func(c *Config) { c.TLSContexts[2].CAFile = c.TLSContexts[0].CAFile },
		"the relay's key signs the logged events": func(c *Config) {
			c.TLSContexts[1].PrivateKeyFile = "/etc/osbc/tls/i3.key"
			c.I3Logging = &I3Logging{ElementID: "sbc1.example.com", AgencyID: "county.example.org", InsecureHTTP: true, SingleServerOK: true,
				Servers: []I3LogServer{{URL: "http://198.51.100.61/i3"}}, Signing: I3Signing{Mode: I3SignRequire, Key: "/etc/osbc/tls/i3.key", Cert: "/etc/osbc/tls/i3.pem"}}
		},
		"a trunk context with a certificate": func(c *Config) {
			c.TLSContexts[2].CertificateFile, c.TLSContexts[2].PrivateKeyFile = "/etc/osbc/tls/x.crt", "/etc/osbc/tls/x.key"
		},
		"a trunk context with a version of its own": func(c *Config) { c.TLSContexts[2].MinVersion = "1.3" },
	} {
		c := secureMSRPConfig()
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
