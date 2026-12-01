// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

func TestATrunkMayLimitItsCallRateWithABurst(t *testing.T) {
	c := valid()
	c.Trunks[0].MaxCPS = 10
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.Trunks[0].Burst(); got != 10 {
		t.Errorf("the burst defaults to the rate: %d", got)
	}
	c.Trunks[0].CPSBurst = 30
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.Trunks[0].Burst(); got != 30 {
		t.Errorf("%d", got)
	}
}

func TestARateLimitIsRefusedWhenItMakesNoSense(t *testing.T) {
	cases := map[string]func(*Config){
		"negative rate":          func(c *Config) { c.Trunks[0].MaxCPS = -1 },
		"rate too large":         func(c *Config) { c.Trunks[0].MaxCPS = MaxCPSLimit + 1 },
		"a burst without a rate": func(c *Config) { c.Trunks[0].CPSBurst = 5 },
		"a negative burst":       func(c *Config) { c.Trunks[0].MaxCPS, c.Trunks[0].CPSBurst = 5, -1 },
		"a burst below the rate": func(c *Config) { c.Trunks[0].MaxCPS, c.Trunks[0].CPSBurst = 10, 9 },
		"a burst too large":      func(c *Config) { c.Trunks[0].MaxCPS, c.Trunks[0].CPSBurst = 5, MaxCPSBurstLimit+1 },
	}
	for name, mutate := range cases {
		c := valid()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestTheRateLimitIsReadFromTheDocumentByItsKeys(t *testing.T) {
	doc := `{"listen":{"address":"192.0.2.1","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.1"]},` +
		`"trunks":[{"name":"a","host":"203.0.113.5","port":5060,"transport":"udp","max_cps":5,"cps_burst":8}],"routes":[{"name":"r","prefix":"1","trunk":"a"}]}`
	c, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if c.Trunks[0].MaxCPS != 5 || c.Trunks[0].CPSBurst != 8 {
		t.Errorf("%+v", c.Trunks[0])
	}
	if _, err := Parse(strings.NewReader(strings.Replace(doc, `"max_cps":5`, `"max_cps":5,"max_cps":6`, 1))); err == nil {
		t.Error("a key given twice")
	}
}

// The script does its arithmetic in integers that may be 32 bits wide: the bounds keep the largest value it forms (the burst plus the rate times
// the burst, after the elapsed time is capped at the burst) below that.
func TestTheBoundsKeepTheScriptArithmeticInThirtyTwoBits(t *testing.T) {
	if worst := int64(MaxCPSBurstLimit) + int64(MaxCPSLimit)*int64(MaxCPSBurstLimit); worst >= 1<<31 {
		t.Errorf("%d", worst)
	}
}

func TestTheLargestRateAndBurstAreAccepted(t *testing.T) {
	c := valid()
	c.Trunks[0].MaxCPS, c.Trunks[0].CPSBurst = MaxCPSLimit, MaxCPSBurstLimit
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
