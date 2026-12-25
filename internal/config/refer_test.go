// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

func TestReferPolicyDefaultsToRefuse(t *testing.T) {
	c := valid()
	if got := c.Trunks[0].ReferPolicy(); got != ReferRefuse {
		t.Errorf("default policy %q, want refuse", got)
	}
	for _, v := range []string{"", "refuse", "pass"} {
		c := valid()
		c.Trunks[0].Refer = v
		if err := c.Validate(); err != nil {
			t.Errorf("refer %q: %v", v, err)
		}
	}
	c.Trunks[0].Refer = "pass"
	if got := c.Trunks[0].ReferPolicy(); got != ReferPass {
		t.Errorf("policy %q, want pass", got)
	}
}

func TestAnUnknownReferPolicyIsRefused(t *testing.T) {
	for _, v := range []string{"allow", "Pass", "pass ", `pass"; exit; "`} {
		c := valid()
		c.Trunks[0].Refer = v
		if err := c.Validate(); err == nil {
			t.Errorf("refer %q was accepted", v)
		}
	}
}

func TestReferHandleIsNotYetAvailable(t *testing.T) {
	c := valid()
	c.Trunks[0].Refer = "handle"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Errorf("handle: %v", err)
	}
}
