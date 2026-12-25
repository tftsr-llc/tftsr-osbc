// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"slices"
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

// A trunk named by a host name with no sources cannot be told from a caller at its address: where one refuses transfers and another passes them, a person is told.
func TestAHostnameTrunkWithoutSourcesBesideATransferringTrunkIsWarnedAbout(t *testing.T) {
	has := func(c Config) bool {
		return slices.ContainsFunc(c.Warnings(), func(w Warning) bool { return w.Code == WarnReferUnknownSource })
	}
	c := valid()
	c.Trunks = []Trunk{{Name: "a", Host: "203.0.113.5", Port: 5060, Transport: "udp", Refer: ReferPass}, {Name: "named", Host: "pbx.example.com", Port: 5060, Transport: "udp"}}
	if !has(c) {
		t.Error("no warning")
	}
	c.Trunks[1].Sources = []string{"203.0.113.9"}
	if has(c) {
		t.Error("warned although the sources are listed")
	}
	c.Trunks[1].Sources, c.Trunks[0].Refer = nil, ""
	if has(c) {
		t.Error("warned although nothing passes transfers")
	}
}
