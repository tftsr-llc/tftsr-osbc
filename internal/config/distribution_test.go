// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

func TestADistributionAndWeightsAreAcceptedOnATrunkWithAlternates(t *testing.T) {
	for _, d := range []string{"", "failover", "round_robin", "random"} {
		c := withAlternates()
		c.Trunks[0].Distribution = d
		if err := c.Validate(); err != nil {
			t.Errorf("%q: %v", d, err)
		}
	}
	c := withAlternates()
	c.Trunks[0].Distribution = "weighted"
	c.Trunks[0].Weight = 3
	c.Trunks[0].Alternates[0].Weight = 100
	c.Trunks[0].Alternates[1].Weight = 6
	if err := c.Validate(); err != nil {
		t.Errorf("weighted: %v", err)
	}
	if (Trunk{}).DistributionMode() != "failover" || (Trunk{Distribution: "weighted"}).DistributionMode() != "weighted" {
		t.Error("the default is failover")
	}
	if WeightOf(0) != 1 || WeightOf(7) != 7 {
		t.Error("an unset weight is 1")
	}
}

func TestADistributionOrWeightThatCannotWorkIsRefused(t *testing.T) {
	cases := map[string]func(*Config){
		"an unknown distribution":           func(c *Config) { c.Trunks[0].Distribution = "hash" },
		"an upper-case distribution":        func(c *Config) { c.Trunks[0].Distribution = "Weighted" },
		"a negative weight":                 func(c *Config) { c.Trunks[0].Distribution = "weighted"; c.Trunks[0].Weight = -1 },
		"a weight that is not counted":      func(c *Config) { c.Trunks[0].Weight = 3 },
		"an alternate's weight not counted": func(c *Config) { c.Trunks[0].Distribution = "round_robin"; c.Trunks[0].Alternates[0].Weight = 3 },
		"a weight that gets no calls": func(c *Config) {
			c.Trunks[0].Distribution = "weighted"
			c.Trunks[0].Weight = 100
			c.Trunks[0].Alternates[0].Weight = 1
		},
		"the first address gets none": func(c *Config) {
			c.Trunks[0].Distribution = "weighted"
			c.Trunks[0].Weight = 1
			c.Trunks[0].Alternates[0].Weight = 100
		},
		"a weight over the bound": func(c *Config) { c.Trunks[0].Distribution = "weighted"; c.Trunks[0].Weight = MaxWeight + 1 },
		"an alternate's negative": func(c *Config) { c.Trunks[0].Distribution = "weighted"; c.Trunks[0].Alternates[0].Weight = -5 },
		"an alternate's weight too big": func(c *Config) {
			c.Trunks[0].Distribution = "weighted"
			c.Trunks[0].Alternates[1].Weight = MaxWeight + 1
		},
		"a distribution with no alternates": func(c *Config) {
			c.Trunks[0].Alternates = nil
			c.Trunks[0].Distribution = "round_robin"
		},
		"a weight with no alternates": func(c *Config) {
			c.Trunks[0].Alternates = nil
			c.Trunks[0].Weight = 4
		},
	}
	for name, mutate := range cases {
		c := withAlternates()
		mutate(&c)
		err := c.Validate()
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if !strings.Contains(err.Error(), "distribution") && !strings.Contains(err.Error(), "weight") {
			t.Errorf("%s: the error does not name the setting: %v", name, err)
		}
	}
}
