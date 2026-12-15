// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The probe's attacker is 127.0.0.1, which is no trunk: what happens to its INVITE is the classification rules' and the allowed list's doing.
func classified(rules func(listen string) []config.ClassificationRule, allowed ...string) func(*config.Config) {
	return func(c *config.Config) {
		c.Classification = rules(c.Listen.Address)
		c.Security.AllowedSources = allowed
	}
}

func rule(action, transport, local string) func(string) []config.ClassificationRule {
	return func(listen string) []config.ClassificationRule {
		r := config.ClassificationRule{Name: "probe", Action: action, Sources: []string{"127.0.0.1"}, Transport: transport}
		if local == "listen" {
			r.LocalAddress = listen
		}
		return []config.ClassificationRule{r}
	}
}

func TestClassificationRulesAdmitAndRefuseBySource(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg    func(*config.Config)
		routed bool
	}{
		"an allow rule admits":                          {classified(rule(config.ClassAllow, "", "")), true},
		"an allow rule on the arriving listener admits": {classified(rule(config.ClassAllow, "udp", "listen")), true},
		"an allow rule for another transport does not":  {classified(rule(config.ClassAllow, "tcp", "")), false},
		"a reject rule overrides the allowed list":      {classified(rule(config.ClassReject, "", ""), "127.0.0.1"), false},
		"a reject rule for another transport does not":  {classified(rule(config.ClassReject, "tcp", ""), "127.0.0.1"), true},
	} {
		t.Run(name, func(t *testing.T) {
			got := startSBCConfig(t, tc.cfg, nil).probe("acl-invite")
			if routed := strings.Contains(got, "trunk=INVITE"); routed != tc.routed || (!tc.routed && !strings.Contains(got, `resp="SIP/2.0 403`)) {
				t.Errorf("routed %v, want %v: %q", routed, tc.routed, got)
			}
		})
	}
}

// Mutation: with the rules taken out of the trust check the reject rule no longer refuses.
func TestTheClassificationProbeSeesAMissingRule(t *testing.T) {
	s := startSBCConfig(t, classified(rule(config.ClassReject, "", ""), "127.0.0.1"), func(f Files) {
		const from = `if (($si == "127.0.0.1")) {`
		if !strings.Contains(f["routes.cfg"], from) {
			t.Fatalf("%q not found in routes.cfg; update this test", from)
		}
		f["routes.cfg"] = strings.Replace(f["routes.cfg"], from, `if (false) {`, 1)
	})
	if got := s.probe("acl-invite"); !strings.Contains(got, "trunk=INVITE") {
		t.Errorf("probe failed to detect the removed rule: %q", got)
	}
}

// A caller admitted by the name in its client certificate, from an address that is nothing to the SBC otherwise.
func TestAPeerNameRuleAdmitsTheNamedCertificateOnly(t *testing.T) {
	cfg := func(c *config.Config) {
		listenerConfig("optional")(c)
		c.Classification = []config.ClassificationRule{{Name: "esrp", Action: config.ClassAllow, TLSPeerName: "esrp.test"}}
	}
	s := startSBCPrepared(t, cfg, nil, prepPKI(t))
	for cert, routed := range map[string]bool{"peer": true, "peer-cn": true, "peer-other": false, "client": false, "": false} {
		t.Run("cert "+cert, func(t *testing.T) {
			got := s.probe("tls-invite-" + cert)
			if strings.Contains(got, "trunk=INVITE") != routed || (!routed && !strings.Contains(got, "resp=SIP/2.0_403")) {
				t.Errorf("certificate %q: %q, want routed %v", cert, got, routed)
			}
		})
	}
}
