// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// A trunk with a backup address: the primary first; when it refuses a call with 503 the same call goes to the backup (and the
// hang-up follows it there); when the primary stops answering the SBC's OPTIONS pings it is not tried at all; and when it
// answers again it is the first choice again.
func TestACallFailsOverToTheBackupAddressOfATrunk(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		c.Trunks[0].Alternates = []config.Alternate{{Host: c.Listen.Address, Port: 5081}}
	}, nil)
	got := s.probeAsyncFor(200*time.Second, "failover")()
	for _, want := range []string{
		"c1=pri:200 caller=SIP/2.0_200_OK invite_has_record_route=true media_anchored=true bye_at_answering_address=ok",
		"c2=pri:503>sec:200 caller=SIP/2.0_200_OK invite_has_record_route=true media_anchored=true bye_at_answering_address=ok", // the INVITE of the second branch carries the SBC's changes
		"c3=sec:200 caller=SIP/2.0_200_OK",
		"c4=pri:200 caller=SIP/2.0_200_OK",
		"c5=pri:200 caller=SIP/2.0_200_OK", // its OPTIONS were answered with 404: still up
	} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
}

// Mutation: without the retry in the failure route the caller gets the first address's 503, so the scenario above proves the retry.
func TestTheFailoverProbeSeesAMissingRetry(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		c.Trunks[0].Alternates = []config.Alternate{{Host: c.Listen.Address, Port: 5081}}
	}, func(f Files) {
		f["kamailio.cfg"] = strings.ReplaceAll(f["kamailio.cfg"], "if (ds_next_dst()) {", "if (0) {")
	})
	got := s.probeAsyncFor(200*time.Second, "failover")()
	if !strings.Contains(got, "c2=pri:503 caller=SIP/2.0_500") {
		t.Errorf("without the retry the caller should be refused with the first address's refusal (a 503 reaches the caller as a 500, RFC 3261 16.7):\n%s", got)
	}
}

// The distribution of a trunk's calls over its addresses: failover keeps to the first, round robin alternates, weighted follows the weights
// (3 to 1, within what chance allows over 100 calls), random uses both. A 486 is a refusal by the trunk and does not
// hand the call to the other address.
func TestCallsAreSpreadOverTheAddressesOfATrunkAsConfigured(t *testing.T) {
	cases := map[string]struct {
		set  func(*config.Trunk)
		want func(pri, sec int) bool
	}{
		"failover":    {func(tr *config.Trunk) { tr.Distribution = "failover" }, func(p, s int) bool { return p == 100 && s == 0 }},
		"round_robin": {func(tr *config.Trunk) { tr.Distribution = "round_robin" }, func(p, s int) bool { return p == 50 && s == 50 }},
		"weighted": {func(tr *config.Trunk) {
			tr.Distribution = "weighted"
			tr.Weight = 3
			tr.Alternates[0].Weight = 1
		}, func(p, s int) bool { return p >= 60 && p <= 90 && p+s == 100 }},
		"random": {func(tr *config.Trunk) { tr.Distribution = "random" }, func(p, s int) bool { return p > 10 && s > 10 && p+s == 100 }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := startSBCConfig(t, func(cfg *config.Config) {
				cfg.Trunks[0].Alternates = []config.Alternate{{Host: cfg.Listen.Address, Port: 5081}}
				c.set(&cfg.Trunks[0])
			}, nil)
			got := s.probeAsyncFor(200*time.Second, "distribution")()
			var pri, sec, refused int
			if _, err := fmt.Sscanf(strings.TrimSpace(got), "pri=%d sec=%d refused=%d", &pri, &sec, &refused); err != nil {
				t.Fatalf("%v: %q", err, got)
			}
			if !c.want(pri, sec) || refused != 100 {
				t.Errorf("%s: pri=%d sec=%d refused=%d (%s)", name, pri, sec, refused, got)
			}
		})
	}
}

// An emergency call is not shared out: on a trunk that spreads its calls by weight (1 to 3) the 911 calls all go to the first address, and a
// mutation that drops the rule sends most of them to the second.
func TestAnEmergencyCallGoesToTheFirstAddressWhateverTheDistribution(t *testing.T) {
	cfg := func(c *config.Config) {
		c.Trunks[0].Alternates = []config.Alternate{{Host: c.Listen.Address, Port: 5081, Weight: 3}}
		c.Trunks[0].Distribution, c.Trunks[0].Weight = "weighted", 1
		c.Routes = append(c.Routes, config.Route{Name: "e911", Prefix: "911", Trunk: c.Trunks[0].Name})
		c.Emergency = &config.Emergency{Numbers: []string{"911"}, MaxInvitePerSec: 100, MaxPerSourcePerSec: 100, TrustedFrom: "trunks_and_allowed"}
		c.Security.Limits = config.Limits{UnknownInvitePerSec: 1, TrustedInvitePerSec: 100, GlobalInvitePerSec: 1000}
	}
	count := func(s *sbc) (pri, sec int) {
		got := s.probeAsyncFor(200*time.Second, "distribution-911")()
		var refused int
		if _, err := fmt.Sscanf(strings.TrimSpace(got), "pri=%d sec=%d refused=%d", &pri, &sec, &refused); err != nil {
			t.Fatalf("%v: %q", err, got)
		}
		return pri, sec
	}
	if pri, sec := count(startSBCConfig(t, cfg, nil)); pri != 60 || sec != 0 {
		t.Errorf("the 911 calls were shared out: pri=%d sec=%d", pri, sec)
	}
	weak := startSBCConfig(t, cfg, func(f Files) {
		const rule = "if (isflagset(2) || $var(retx) == 1) {"
		if !strings.Contains(f["routes.cfg"], rule) {
			t.Fatal("the emergency rule is not in the template; update this test")
		}
		f["routes.cfg"] = strings.Replace(f["routes.cfg"], rule, "if ($var(retx) == 1) {", 1)
	})
	if _, sec := count(weak); sec < 20 {
		t.Errorf("the probe cannot tell an emergency call that is shared out: sec=%d of 60", sec)
	}
}
