// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// A trunk's 302 is not relayed with the Contact the trunk chose: the caller gets a 502 (the default policy), and with `redirects: pass`
// the 302 reaches the caller as it is.
func TestARedirectFromATrunkIsBlockedByDefaultAndPassedOnRequest(t *testing.T) {
	skipWhenTopologyIsForced(t, "a trunk that passes redirects is refused with the topology hidden")
	blocked := startSBC(t, nil).probe("redirect")
	if !strings.Contains(blocked, "status=SIP/2.0_502") || !strings.Contains(blocked, "contact_leaked=false") {
		t.Errorf("a 302 was relayed to the caller: %q", blocked)
	}
	passed := startSBCConfig(t, func(c *config.Config) { c.Trunks[0].Redirects = "pass" }, nil).probe("redirect")
	if !strings.Contains(passed, "status=SIP/2.0_302") || !strings.Contains(passed, "contact_leaked=true") {
		t.Errorf("with redirects: pass the 302 should reach the caller: %q", passed)
	}
}

// The same for a 3xx answer to a later request of an established call.
func TestARedirectAnswerToAReInviteLosesItsContact(t *testing.T) {
	skipWhenTopologyIsForced(t, "a trunk that passes redirects is refused with the topology hidden")
	blocked := startSBC(t, nil).probe("redirect-reinvite")
	if !strings.Contains(blocked, "status=SIP/2.0_302") || !strings.Contains(blocked, "contact_leaked=false") {
		t.Errorf("the trunk's Contact reached the caller: %q", blocked)
	}
	passed := startSBCConfig(t, func(c *config.Config) { c.Trunks[0].Redirects = "pass" }, nil).probe("redirect-reinvite")
	if !strings.Contains(passed, "contact_leaked=true") {
		t.Errorf("with redirects: pass the Contact should reach the caller, so the probe proves nothing: %q", passed)
	}
}

// A call refused for its redirect gives its place under max_calls back.
func TestABlockedRedirectFreesTheCallsPlaceUnderTheCap(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) { c.Trunks[0].MaxCalls = 1 }, nil)
	if got := s.probe("redirect"); !strings.Contains(got, "status=SIP/2.0_502") {
		t.Fatalf("redirect: %q", got)
	}
	time.Sleep(2 * time.Second)
	if out := s.kamcmd("dlg.profile_get_size", "cap_1"); !strings.Contains(out, "0") || strings.Contains(out, "1") {
		t.Errorf("the profile still counts the refused call: %q", out)
	}
}
