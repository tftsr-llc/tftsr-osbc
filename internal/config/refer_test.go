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

// A 911 centre is marked by the operator, is never the default, and means nothing without refer "pass".
func TestAPSAPTrunkNeedsPass(t *testing.T) {
	c := valid()
	c.Trunks[0].PSAP = true
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "psap") {
		t.Errorf("psap without refer pass: %v", err)
	}
	c.Trunks[0].Refer = ReferPass
	if err := c.Validate(); err != nil {
		t.Errorf("psap with pass: %v", err)
	}
}

// Where a REFER sent to a trunk points, and the codes a 911 center transfers to.
func TestReferToAndTransferCodes(t *testing.T) {
	c := valid()
	c.Trunks[0].Refer, c.Trunks[0].PSAP = ReferPass, true
	for _, v := range []string{"", ReferToSBC, ReferToPeer} {
		c.Trunks[0].ReferTo = v
		if err := c.Validate(); err != nil {
			t.Errorf("refer_to %q: %v", v, err)
		}
	}
	c.Trunks[0].ReferTo = "carrier"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "refer_to") {
		t.Errorf("refer_to carrier: %v", err)
	}
	c.Trunks[0].ReferTo = ""
	c.Trunks[0].TransferCodes = []string{"*9XXXXX", "#51", "XXXXX", "+1555.", "*.", "48201"}
	if err := c.Validate(); err != nil {
		t.Errorf("codes: %v", err)
	}
	for _, bad := range []string{"", ".", "X.", "XX.", "a1", "1 2", "1..", "5.1", strings.Repeat("1", 33)} {
		c.Trunks[0].TransferCodes = []string{bad}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "transfer_codes") {
			t.Errorf("code %q: %v", bad, err)
		}
	}
	c.Trunks[0].Refer, c.Trunks[0].PSAP, c.Trunks[0].ReferTo = ReferRefuse, false, ReferToPeer
	c.Trunks[0].TransferCodes = nil
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "refer_to") {
		t.Errorf("refer_to without pass: %v", err)
	}
	c.Trunks[0].Refer, c.Trunks[0].ReferTo, c.Trunks[0].TransferCodes = ReferPass, "", []string{"48201"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "psap") {
		t.Errorf("codes without psap: %v", err)
	}
}

func TestMaxRefersPerCallIsBounded(t *testing.T) {
	for v, ok := range map[int]bool{-1: false, 0: true, 1: true, 100: true, 101: false} {
		l := Limits{MaxRefersPerCall: v}
		err := l.validate()
		if (err == nil) != ok || (err != nil && !strings.Contains(err.Error(), "max_refers_per_call")) {
			t.Errorf("max_refers_per_call %d: %v", v, err)
		}
	}
	if got := (Limits{}).MaxRefers(); got != 10 {
		t.Errorf("default %d, want 10", got)
	}
	if got := (Limits{MaxRefersPerCall: 25}).MaxRefers(); got != 25 {
		t.Errorf("set 25, got %d", got)
	}
}
