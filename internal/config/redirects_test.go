// SPDX-License-Identifier: AGPL-3.0-only

package config

import "testing"

func TestRedirectPolicyDefaultsToBlockAndAcceptsPass(t *testing.T) {
	c := valid()
	if got := c.Trunks[0].RedirectPolicy(); got != RedirectsBlock {
		t.Errorf("default policy %q, want block", got)
	}
	for _, v := range []string{"", "block", "pass"} {
		c := valid()
		c.Trunks[0].Redirects = v
		if err := c.Validate(); err != nil {
			t.Errorf("redirects %q: %v", v, err)
		}
	}
	c.Trunks[0].Redirects = "pass"
	if got := c.Trunks[0].RedirectPolicy(); got != RedirectsPass {
		t.Errorf("policy %q, want pass", got)
	}
}

func TestAnUnknownRedirectPolicyIsRefused(t *testing.T) {
	for _, v := range []string{"follow", "Block", "pass ", "allow", `pass"; exit; "`} {
		c := valid()
		c.Trunks[0].Redirects = v
		if err := c.Validate(); err == nil {
			t.Errorf("redirects %q was accepted", v)
		}
	}
}
