// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"fmt"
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
