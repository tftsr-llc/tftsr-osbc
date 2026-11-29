// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// listenerConfig adds a TLS listener that demands a client certificate signed by the test root.
func listenerConfig(verify string) func(*config.Config) {
	return func(c *config.Config) {
		c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
		c.TLSContexts = []config.TLSContext{{
			Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key",
			CAFile: "/etc/osbc/tls/ca.pem", VerifyClient: verify,
		}}
	}
}

func TestTheTLSListenerEnforcesMutualTLSAndTheProtocolFloor(t *testing.T) {
	s := startSBCPrepared(t, listenerConfig("required"), nil, func(dir, ip string) { writeTestPKI(t, dir, ip) })
	got := s.probe("tls-listener")
	for _, want := range []string{"valid=accepted", "nocert=refused", "rogue=refused", "tls11=refused", "tls12only=accepted(v303)"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// With client verification off the same listener lets a client without a certificate in (and still refuses TLS 1.1):
// the strict result above comes from the policy, not from something else refusing everyone.
func TestTheTLSListenerWithoutClientVerificationAcceptsAClientWithoutACertificate(t *testing.T) {
	s := startSBCPrepared(t, listenerConfig("off"), nil, func(dir, ip string) { writeTestPKI(t, dir, ip) })
	got := s.probe("tls-listener")
	for _, want := range []string{"valid=accepted", "nocert=accepted", "tls11=refused"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// trunkConfig routes calls to a TLS trunk (the probe plays it), verified against the test root. A TLS trunk needs
// the TLS listener: Kamailio opens the outgoing connection from that socket.
func trunkConfig(serverName string) func(*config.Config) {
	return func(c *config.Config) {
		c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
		c.TLSContexts = []config.TLSContext{
			{Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key", CAFile: "/etc/osbc/tls/ca.pem", VerifyClient: "required"},
			{Name: "carrier", CAFile: "/etc/osbc/tls/ca.pem", CertificateFile: "/etc/osbc/tls/sbc-client.crt", PrivateKeyFile: "/etc/osbc/tls/sbc-client.key"},
		}
		c.Trunks = []config.Trunk{{Name: "pbx", Host: c.Listen.Address, Port: 5071, Transport: "tls", TLSContext: "carrier", TLSServerName: serverName}}
		c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "pbx"}}
	}
}

func prepPKI(t *testing.T) func(dir, ip string) {
	return func(dir, ip string) { writeTestPKI(t, dir, ip) }
}

func TestACallReachesATLSTrunkWithTheSBCsCertificateAndTheConfiguredName(t *testing.T) {
	s := startSBCPrepared(t, trunkConfig("pbx.test"), nil, prepPKI(t))
	got := s.probe("tls-trunk")
	for _, want := range []string{"connection=ok", "invite=true", "sni=pbx.test", "client_cn=osbc-sbc"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// An IP address is not a server name: with none configured for an IP trunk, no SNI is sent (the profile's label name
// must not leak out as one).
func TestNoSNIIsSentToATLSTrunkNamedByAnIPAddress(t *testing.T) {
	s := startSBCPrepared(t, trunkConfig(""), nil, prepPKI(t))
	got := s.probe("tls-trunk")
	if !strings.Contains(got, "invite=true") || !strings.Contains(got, "sni= ") {
		t.Errorf("want a connection with an empty SNI, got %q", got)
	}
}

func TestACallIsNotSentToATLSTrunkWhoseCertificateTheSBCDoesNotTrust(t *testing.T) {
	s := startSBCPrepared(t, trunkConfig("pbx.test"), nil, prepPKI(t))
	got := s.probe("tls-trunk-untrusted")
	if !strings.Contains(got, "connection=failed") && !strings.Contains(got, "connection=none") {
		t.Errorf("the SBC completed a TLS connection to a trunk with an untrusted certificate: %q", got)
	}
	if strings.Contains(got, "invite=true") || strings.Contains(got, "caller=SIP/2.0_200") {
		t.Errorf("a call went through to an untrusted trunk: %q", got)
	}
}

// The trunk's certificate (made for pbx.test) is accepted by the CA check but names someone else than the name the SBC
// is configured to expect: a certificate from the right authority for the wrong server must not be trusted.
//
// KNOWN GAP (docs/ROADMAP.md, "TLS trunks: the server certificate's name is not checked"): Kamailio 6.1.5 verifies the chain
// only, and its connection-out event route does not run on this path, so this test fails today (the call is sent). It is
// skipped, not deleted: it is the acceptance test for closing the gap.
func TestACallIsNotSentToATLSTrunkWhoseCertificateNamesAnotherServer(t *testing.T) {
	t.Skip("known gap: Kamailio does not compare the certificate's name with the trunk's; see docs/ROADMAP.md")
	s := startSBCPrepared(t, trunkConfig("other.test"), nil, prepPKI(t))
	got := s.probe("tls-trunk")
	if strings.Contains(got, "invite=true") {
		t.Errorf("a call went through to a trunk whose certificate is for another name: %q", got)
	}
}

// The floor comes from the configuration, not from the operating system's crypto policy (which already refuses
// TLS 1.1): with min_version 1.3 a client limited to TLS 1.2 is refused and a TLS 1.3 client is let in.
func TestTheMinimumVersionInTheConfigurationIsEnforced(t *testing.T) {
	cfg := func(c *config.Config) {
		listenerConfig("off")(c)
		c.TLSContexts[0].MinVersion = "1.3"
		c.TLSContexts[0].CAFile = ""
	}
	s := startSBCPrepared(t, cfg, nil, prepPKI(t))
	got := s.probe("tls-listener")
	for _, want := range []string{"valid=accepted(v304)", "tls12only=refused"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// A client that connects to the TLS listener and never handshakes is held by the per-source connection limit like any
// other TCP client: the handshake-only flood cannot fill the connection table from one address.
func TestAnIdleTLSClientIsLimitedPerSourceAddress(t *testing.T) {
	cfg := func(c *config.Config) {
		listenerConfig("required")(c)
		c.Security.Limits.TCPPerSource = 5
	}
	s := startSBCPrepared(t, cfg, nil, prepPKI(t))
	got := s.probe("tls-conn-limit")
	var attempted, open int
	if _, err := fmt.Sscanf(got, "attempted=%d open=%d", &attempted, &open); err != nil || attempted < 15 {
		t.Fatalf("probe did not run: %q", got)
	}
	if open > 6 {
		t.Errorf("%d of %d idle connections from one address are still held with a limit of 5: %q", open, attempted, got)
	}
	if open == 0 {
		t.Errorf("no connection was held at all, so the count proves nothing: %q", got)
	}
}

// Proves the test above can fail: with a limit far above the number of attempts every idle connection stays open.
func TestTheIdleConnectionProbeSeesAMissingLimit(t *testing.T) {
	cfg := func(c *config.Config) {
		listenerConfig("required")(c)
		c.Security.Limits.TCPPerSource = 1000
	}
	got := startSBCPrepared(t, cfg, nil, prepPKI(t)).probe("tls-conn-limit")
	var attempted, open int
	if _, err := fmt.Sscanf(got, "attempted=%d open=%d", &attempted, &open); err != nil || open < 15 {
		t.Fatalf("with no effective limit the probe should see nearly all connections open, got %q", got)
	}
}
