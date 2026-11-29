// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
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
