// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// withTLS returns the standard fixture with a TLS listener and a TLS trunk that name valid contexts.
func withTLS() Config {
	c := valid()
	c.Listen.TLSPort = 5061
	c.Listen.TLSContext = "server"
	c.TLSContexts = []TLSContext{
		{
			Name:            "server",
			CertificateFile: "/etc/osbc/tls/server.crt",
			PrivateKeyFile:  "/etc/osbc/tls/server.key",
			CAFile:          "/etc/osbc/tls/clients-ca.pem",
			VerifyClient:    "required",
		},
		{Name: "carrier-ca", CAFile: "/etc/osbc/tls/carrier-ca.pem"},
	}
	// valid() already has the trunk "pbx" with transport tls
	c.Trunks[1].TLSContext = "carrier-ca"
	return c
}

func TestATLSConfigurationIsValid(t *testing.T) {
	if err := withTLS().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestTLSDefaults(t *testing.T) {
	c := TLSContext{Name: "x"}
	if c.MinTLSVersion() != "1.2" || c.ClientVerification() != "off" {
		t.Errorf("defaults: version %q, client verification %q", c.MinTLSVersion(), c.ClientVerification())
	}
	c.MinVersion, c.VerifyClient = "1.3", "optional"
	if c.MinTLSVersion() != "1.3" || c.ClientVerification() != "optional" {
		t.Errorf("explicit values are kept: %q %q", c.MinTLSVersion(), c.ClientVerification())
	}
}

func TestTLSValidateRejects(t *testing.T) {
	cases := map[string]func(*Config){
		// the listener and the trunks must name a context that exists and fits
		"tls port without a context":          func(c *Config) { c.Listen.TLSContext = "" },
		"tls context without a tls port":      func(c *Config) { c.Listen.TLSPort = 0 },
		"listener names a missing context":    func(c *Config) { c.Listen.TLSContext = "nope" },
		"listener context has no certificate": func(c *Config) { c.Listen.TLSContext = "carrier-ca" },
		"tls trunk without a context":         func(c *Config) { c.Trunks[1].TLSContext = "" },
		"tls trunk names a missing context":   func(c *Config) { c.Trunks[1].TLSContext = "nope" },
		"udp trunk with a tls context":        func(c *Config) { c.Trunks[0].TLSContext = "carrier-ca" },
		"udp trunk with a tls server name":    func(c *Config) { c.Trunks[0].TLSServerName = "carrier.example.net" },
		"tls server name with a space":        func(c *Config) { c.Trunks[1].TLSServerName = "a b" },
		"tls server name with a quote":        func(c *Config) { c.Trunks[1].TLSServerName = `h"x` },
		"tls server name with a newline":      func(c *Config) { c.Trunks[1].TLSServerName = "h\nexit;" },
		"tls server name that is a url":       func(c *Config) { c.Trunks[1].TLSServerName = "sips:host" },
		// contexts
		"context name empty":                    func(c *Config) { c.TLSContexts[0].Name = "" },
		"context name injection":                func(c *Config) { c.TLSContexts[0].Name = `a"]; x=1; [` },
		"duplicate context name":                func(c *Config) { c.TLSContexts[1].Name = c.TLSContexts[0].Name },
		"certificate without a key":             func(c *Config) { c.TLSContexts[0].PrivateKeyFile = "" },
		"key without a certificate":             func(c *Config) { c.TLSContexts[0].CertificateFile = "" },
		"certificate outside the tls directory": func(c *Config) { c.TLSContexts[0].CertificateFile = "/etc/passwd" },
		"relative certificate path":             func(c *Config) { c.TLSContexts[0].CertificateFile = "server.crt" },
		"path traversal":                        func(c *Config) { c.TLSContexts[0].CertificateFile = "/etc/osbc/tls/../shadow.crt" },
		"path with a subdirectory":              func(c *Config) { c.TLSContexts[0].CertificateFile = "/etc/osbc/tls/sub/server.crt" },
		"path with a newline":                   func(c *Config) { c.TLSContexts[0].PrivateKeyFile = "/etc/osbc/tls/a\nb.key" },
		"path with a space":                     func(c *Config) { c.TLSContexts[0].PrivateKeyFile = "/etc/osbc/tls/a b.key" },
		"path with a quote":                     func(c *Config) { c.TLSContexts[0].CAFile = `/etc/osbc/tls/a".pem` },
		"path with a hash (a comment)":          func(c *Config) { c.TLSContexts[0].CAFile = "/etc/osbc/tls/a#b.pem" },
		"path with a wrong extension":           func(c *Config) { c.TLSContexts[0].CertificateFile = "/etc/osbc/tls/server.sh" },
		"key file with a certificate extension": func(c *Config) { c.TLSContexts[0].PrivateKeyFile = "/etc/osbc/tls/server.pem2" },
		"certificate and key are the same file": func(c *Config) { c.TLSContexts[0].PrivateKeyFile = c.TLSContexts[0].CertificateFile },
		"unknown minimum version":               func(c *Config) { c.TLSContexts[0].MinVersion = "1.0" },
		"tls 1.1 is not offered":                func(c *Config) { c.TLSContexts[0].MinVersion = "1.1" },
		"version with a plus":                   func(c *Config) { c.TLSContexts[0].MinVersion = "1.2+" },
		"unknown client verification":           func(c *Config) { c.TLSContexts[0].VerifyClient = "maybe" },
		"opportunistic no-ca mode is refused":   func(c *Config) { c.TLSContexts[0].VerifyClient = "optional_no_ca" },
		"client verification without a ca":      func(c *Config) { c.TLSContexts[0].CAFile = "" },
		// roles: the private key is the only .key reference and nothing else may point at it
		"private key without the key extension": func(c *Config) { c.TLSContexts[0].PrivateKeyFile = "/etc/osbc/tls/server.pem" },
		"swapped certificate and key": func(c *Config) {
			c.TLSContexts[0].CertificateFile, c.TLSContexts[0].PrivateKeyFile = "/etc/osbc/tls/server.key", "/etc/osbc/tls/server.crt"
		},
		"ca file is the private key":       func(c *Config) { c.TLSContexts[0].CAFile = c.TLSContexts[0].PrivateKeyFile },
		"ca file is another context's key": func(c *Config) { c.TLSContexts[1].CAFile = "/etc/osbc/tls/server.key" },
		"upper-case extension":             func(c *Config) { c.TLSContexts[0].CAFile = "/etc/osbc/tls/ca.PEM" },
		"trailing newline in a path":       func(c *Config) { c.TLSContexts[0].CAFile = "/etc/osbc/tls/ca.pem\n" },
		// the server name is the identity of a remote peer: never loopback
		"tls server name localhost":       func(c *Config) { c.Trunks[1].TLSServerName = "localhost" },
		"tls server name under localhost": func(c *Config) { c.Trunks[1].TLSServerName = "x.localhost" },
		"tls server name loopback v4":     func(c *Config) { c.Trunks[1].TLSServerName = "127.0.0.1" },
		"tls server name trailing dot":    func(c *Config) { c.Trunks[1].TLSServerName = "host.example." },
		"tls server name loopback v6":     func(c *Config) { c.Trunks[1].TLSServerName = "::1" },
		// a trunk context must say whom to trust; the system bundle is not a default
		"trunk context without a ca file": func(c *Config) { c.TLSContexts[1].CAFile = "" },
		// Kamailio opens an outgoing TLS connection from its own TLS listening socket: without one the call fails
		"tls trunk without a tls listener": func(c *Config) {
			c.Listen.TLSPort, c.Listen.TLSContext = 0, ""
			c.TLSContexts[0].VerifyClient = "" // only the missing listener may be what refuses this
		},
		// Kamailio picks a trunk's client profile by the name it sends: the same name cannot lead to two contexts
		"two tls trunks, one name, two contexts": func(c *Config) {
			c.Trunks = append(c.Trunks, Trunk{Name: "pbx2", Host: "pbx.example.com", Port: 5072, Transport: "tls", TLSContext: "server"})
		},
		// the name is not checked yet, so the CA file is all that binds a trunk to its peer: two different peers may not share one
		"two tls trunks with different names, one CA file": func(c *Config) {
			c.Trunks = append(c.Trunks, Trunk{Name: "pbx2", Host: "other.example.com", Port: 5072, Transport: "tls", TLSContext: "carrier-ca"})
		},
		"two tls trunks at different addresses, one CA file": func(c *Config) {
			c.Trunks[1] = Trunk{Name: "pbx", Host: "203.0.113.9", Port: 5071, Transport: "tls", TLSContext: "carrier-ca"}
			c.Trunks = append(c.Trunks, Trunk{Name: "pbx2", Host: "203.0.113.10", Port: 5071, Transport: "tls", TLSContext: "carrier-ca"})
		},
		"two contexts that name the same CA file for two peers": func(c *Config) {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "again", CAFile: c.TLSContexts[1].CAFile})
			c.Trunks = append(c.Trunks, Trunk{Name: "pbx2", Host: "other.example.com", Port: 5072, Transport: "tls", TLSContext: "again"})
		},
		// a server name differing only in case is the same name to the resolver and to Kamailio's profile lookup
		"server names that differ only in case": func(c *Config) {
			c.Trunks[1].TLSServerName = "PBX.example.com"
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "other", CAFile: "/etc/osbc/tls/other-ca.pem"})
			c.Trunks = append(c.Trunks, Trunk{Name: "pbx2", Host: "pbx.example.com", Port: 5072, Transport: "tls", TLSContext: "other"})
		},
		// the renderer's label for a trunk with no name must not be sendable as one
		"server name in the label's zone": func(c *Config) { c.Trunks[1].TLSServerName = "a.trunk.invalid" },
		"trunk host in the label's zone":  func(c *Config) { c.Trunks[1].Host = "a.trunk.invalid" },
		"any .invalid server name":        func(c *Config) { c.Trunks[1].TLSServerName = "x.invalid" },
		// SRTP keys travel in the SDP (SDES): only over a signalling channel that is encrypted
		"srtp required on a udp trunk":     func(c *Config) { c.Trunks[0].MediaSecurity = "required" },
		"srtp required on a tcp trunk":     func(c *Config) { c.Trunks[0].Transport = "tcp"; c.Trunks[0].MediaSecurity = "required" },
		"unknown media security":           func(c *Config) { c.Trunks[1].MediaSecurity = "sometimes" },
		"media security with injection":    func(c *Config) { c.Trunks[1].MediaSecurity = `required"; exit; "` },
		"media security in the wrong case": func(c *Config) { c.Trunks[1].MediaSecurity = "Required" },
		// verify_client means nothing on a context the listener does not use
		"verify_client on a trunk-only context": func(c *Config) { c.TLSContexts[1].VerifyClient = "required" },
	}
	for name, mutate := range cases {
		c := withTLS()
		mutate(&c)
		err := c.Validate()
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
}

func TestTLSBoundsAreEnforced(t *testing.T) {
	build := func(n int) Config {
		c := withTLS() // two contexts already
		for i := len(c.TLSContexts); i < n; i++ {
			c.TLSContexts = append(c.TLSContexts, TLSContext{Name: fmt.Sprintf("ctx%d", i), CAFile: "/etc/osbc/tls/ca.pem"})
		}
		return c
	}
	if err := build(MaxTLSContexts).Validate(); err != nil {
		t.Fatalf("exactly %d contexts must be accepted: %v", MaxTLSContexts, err)
	}
	err := build(MaxTLSContexts + 1).Validate()
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("more than %d contexts: want the bound error, got %v", MaxTLSContexts, err)
	}
}

// A value pasted into the wrong field (a private key into a name) must not be repeated in an error that is logged or returned by the API.
func TestErrorsNeverEchoTheirInput(t *testing.T) {
	// Built at run time so the source holds no PEM header for a secret scanner to flag.
	secret := strings.Join([]string{"-----BEGIN", "PRIVATE KEY-----\nMIIEsecretsecret\n-----END", "PRIVATE KEY-----"}, " ")
	cases := map[string]func(*Config){
		"context name":     func(c *Config) { c.TLSContexts[0].Name = secret },
		"listener context": func(c *Config) { c.Listen.TLSContext = secret },
		"trunk context":    func(c *Config) { c.Trunks[1].TLSContext = secret },
		"tls server name":  func(c *Config) { c.Trunks[1].TLSServerName = secret },
		"certificate path": func(c *Config) { c.TLSContexts[0].CertificateFile = secret },
		"private key path": func(c *Config) { c.TLSContexts[0].PrivateKeyFile = secret },
		"ca path":          func(c *Config) { c.TLSContexts[0].CAFile = secret },
	}
	for name, mutate := range cases {
		c := withTLS()
		mutate(&c)
		err := c.Validate()
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "MIIEsecret") || strings.Contains(err.Error(), "BEGIN") {
			t.Errorf("%s: the error repeats the input: %v", name, err)
		}
	}
}

func TestATLSServerNameMayBeAHostnameOrAnIPAddress(t *testing.T) {
	for _, name := range []string{"carrier.example.net", "sbc-1.psap.example", "203.0.113.5", "2001:db8::5"} {
		c := withTLS()
		c.Trunks[1].TLSServerName = name
		if err := c.Validate(); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestAContextWithoutAnIdentityCanVerifyATrunk(t *testing.T) {
	c := withTLS()
	// carrier-ca has only a CA file: the SBC presents no certificate to that trunk, and verifies the trunk's
	if c.TLSContexts[1].CertificateFile != "" || c.Validate() != nil {
		t.Fatal("an outbound-only context (a CA file, no certificate) must be valid")
	}
}

// Private keys are paths, never content: a PEM block in a field is refused (it would end up in exports and logs).
func TestPEMContentIsRefusedWhereAPathIsExpected(t *testing.T) {
	c := withTLS()
	// Built at run time: a literal PEM header in the source is what secret scanners (and the mirror's gitleaks gate) look for.
	c.TLSContexts[0].PrivateKeyFile = strings.Join([]string{"-----BEGIN", "PRIVATE KEY-----\nMIIE...\n-----END", "PRIVATE KEY-----"}, " ")
	if err := c.Validate(); err == nil {
		t.Error("inline key material was accepted")
	}
}

func TestUnknownTLSFieldsAreRefusedWhenParsing(t *testing.T) {
	doc := `{"listen":{"address":"192.0.2.10","tls_port":5061,"tls_context":"s"},
	  "rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.11"]},
	  "tls_contexts":[{"name":"s","certificate_file":"/etc/osbc/tls/s.crt","private_key_file":"/etc/osbc/tls/s.key","private_key":"inline secret"}]}`
	if _, err := Parse(strings.NewReader(doc)); err == nil {
		t.Error("an unknown field in a TLS context (a private key written inline) was accepted")
	}
}

func TestTheServerNameATrunkSends(t *testing.T) {
	for _, tc := range []struct {
		trunk Trunk
		want  string
	}{
		{Trunk{Host: "pbx.example.com", Transport: "tls"}, "pbx.example.com"},
		{Trunk{Host: "pbx.example.com", Transport: "tls", TLSServerName: "sbc.carrier.example"}, "sbc.carrier.example"},
		{Trunk{Host: "203.0.113.9", Transport: "tls"}, ""},
		{Trunk{Host: "203.0.113.9", Transport: "tls", TLSServerName: "sbc.carrier.example"}, "sbc.carrier.example"},
		{Trunk{Host: "203.0.113.9", Transport: "tls", TLSServerName: "203.0.113.9"}, ""},
		{Trunk{Host: "pbx.example.com", Transport: "udp"}, ""},
		{Trunk{Host: "PBX.Example.COM", Transport: "tls"}, "pbx.example.com"},
		{Trunk{Host: "203.0.113.9", Transport: "tls", TLSServerName: "SBC.Carrier.Example"}, "sbc.carrier.example"},
	} {
		if got := tc.trunk.TLSName(); got != tc.want {
			t.Errorf("%+v: TLSName() = %q, want %q", tc.trunk, got, tc.want)
		}
	}
}

func TestTwoTLSTrunksMayShareANameWhenTheyShareAContext(t *testing.T) {
	c := withTLS()
	c.Trunks = append(c.Trunks, Trunk{Name: "pbx2", Host: "pbx.example.com", Port: 5072, Transport: "tls", TLSContext: "carrier-ca"})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestMediaSecurityValues(t *testing.T) {
	for _, v := range []string{"", "off", "optional", "required"} {
		c := withTLS()
		c.Trunks[1].MediaSecurity = v
		if err := c.Validate(); err != nil {
			t.Errorf("media_security %q: %v", v, err)
		}
	}
	c := withTLS()
	c.Trunks[0].MediaSecurity = "off" // plain RTP is allowed on any transport
	if err := c.Validate(); err != nil {
		t.Errorf("off on a udp trunk: %v", err)
	}
}

func TestCRLAddressesAreOnlyHTTPAddressesOfAContextWithACAFile(t *testing.T) {
	good := func() Config {
		c := withTLS()
		c.TLSContexts[1].CRLURLs = []string{"http://crl.example.net/ca.crl", "https://pki.example.net:8443/ca.crl"}
		return c
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"ftp":         func(c *Config) { c.TLSContexts[1].CRLURLs = []string{"ftp://x/ca.crl"} },
		"file":        func(c *Config) { c.TLSContexts[1].CRLURLs = []string{"file:///etc/passwd"} },
		"credentials": func(c *Config) { c.TLSContexts[1].CRLURLs = []string{"http://u:p@x/ca.crl"} },
		"no host":     func(c *Config) { c.TLSContexts[1].CRLURLs = []string{"http:///ca.crl"} },
		"a space":     func(c *Config) { c.TLSContexts[1].CRLURLs = []string{"http://x/a b.crl"} },
		"too long":    func(c *Config) { c.TLSContexts[1].CRLURLs = []string{"http://x/" + strings.Repeat("a", 600)} },
		"too many": func(c *Config) {
			c.TLSContexts[1].CRLURLs = make([]string, 17)
			for i := range c.TLSContexts[1].CRLURLs {
				c.TLSContexts[1].CRLURLs[i] = "http://x/" + strconv.Itoa(i)
			}
		},
		"a query":        func(c *Config) { c.TLSContexts[1].CRLURLs = []string{"http://x/ca.crl?token=abc"} },
		"twice":          func(c *Config) { c.TLSContexts[1].CRLURLs = []string{"http://x/a", "http://x/a"} },
		"without CAFile": func(c *Config) { c.TLSContexts[1].CAFile = ""; c.TLSContexts[1].CRLURLs = []string{"http://x/a"} },
	} {
		c := good()
		mod(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOptionalMediaSecurityNeedsATLSTrunkLikeRequired(t *testing.T) {
	c := withTLS()
	c.Trunks[0].MediaSecurity = "optional" // a udp trunk: the keys would travel in the clear
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "optional") {
		t.Fatalf("got %v", err)
	}
}

func TestOCSPNeedsAResponderAddressAndPinnedCertificatesOfAContextWithACAFile(t *testing.T) {
	good := func() Config {
		c := withTLS()
		c.TLSContexts[1].OCSPURL = "http://ocsp.example.net/"
		c.TLSContexts[1].OCSPCertFiles = []string{"/etc/osbc/tls/peer-a.pem", "/etc/osbc/tls/peer-b.crt"}
		return c
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"ftp":             func(c *Config) { c.TLSContexts[1].OCSPURL = "ftp://x/" },
		"credentials":     func(c *Config) { c.TLSContexts[1].OCSPURL = "http://u:p@x/" },
		"no host":         func(c *Config) { c.TLSContexts[1].OCSPURL = "http:///" },
		"a query":         func(c *Config) { c.TLSContexts[1].OCSPURL = "http://x/?t=1" },
		"too long":        func(c *Config) { c.TLSContexts[1].OCSPURL = "http://x/" + strings.Repeat("a", 600) },
		"no certificates": func(c *Config) { c.TLSContexts[1].OCSPCertFiles = nil },
		"no address":      func(c *Config) { c.TLSContexts[1].OCSPURL = "" },
		"without CAFile":  func(c *Config) { c.TLSContexts[1].CAFile = "" },
		"a key":           func(c *Config) { c.TLSContexts[1].OCSPCertFiles = []string{"/etc/osbc/tls/peer.key"} },
		"another folder":  func(c *Config) { c.TLSContexts[1].OCSPCertFiles = []string{"/etc/passwd"} },
		"a dot dot":       func(c *Config) { c.TLSContexts[1].OCSPCertFiles = []string{"/etc/osbc/tls/../x.pem"} },
		"twice": func(c *Config) {
			c.TLSContexts[1].OCSPCertFiles = []string{"/etc/osbc/tls/a.pem", "/etc/osbc/tls/a.pem"}
		},
		"the CA file": func(c *Config) { c.TLSContexts[1].OCSPCertFiles = []string{c.TLSContexts[1].CAFile} },
		"the own identity": func(c *Config) {
			c.TLSContexts[1].OCSPCertFiles = []string{"/etc/osbc/tls/own.pem"}
			c.TLSContexts[1].CertificateFile = "/etc/osbc/tls/own.pem"
			c.TLSContexts[1].PrivateKeyFile = "/etc/osbc/tls/own.key"
		},
		"too many": func(c *Config) {
			c.TLSContexts[1].OCSPCertFiles = make([]string, 17)
			for i := range c.TLSContexts[1].OCSPCertFiles {
				c.TLSContexts[1].OCSPCertFiles[i] = "/etc/osbc/tls/p" + strconv.Itoa(i) + ".pem"
			}
		},
	} {
		c := good()
		mod(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := good()
	c.TLSContexts[1].OCSPURL = ""
	c.TLSContexts[1].OCSPCertFiles = nil
	if err := c.Validate(); err != nil {
		t.Fatalf("a context with no OCSP is refused: %v", err)
	}
}

// OCSP is checked in the certificate gate of a TLS trunk only: a context that no TLS trunk uses would be told its peers are checked when nothing checks them.
func TestOCSPOnAContextNoTLSTrunkUsesIsRefused(t *testing.T) {
	c := withTLS()
	c.TLSContexts[0].OCSPURL = "http://ocsp.example.net/" // the listener's own context
	c.TLSContexts[0].OCSPCertFiles = []string{"/etc/osbc/tls/client-a.pem"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "ocsp") {
		t.Fatalf("got %v", err)
	}
	c = withTLS()
	c.TLSContexts = append(c.TLSContexts, TLSContext{Name: "unused", CAFile: "/etc/osbc/tls/u-ca.pem", OCSPURL: "http://ocsp.example.net/", OCSPCertFiles: []string{"/etc/osbc/tls/u.pem"}})
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "ocsp") {
		t.Fatalf("got %v", err)
	}
}
