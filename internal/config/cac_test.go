// SPDX-License-Identifier: AGPL-3.0-only

package config

import "testing"

func TestATrunkMayCapItsConcurrentCalls(t *testing.T) {
	c := valid()
	c.Trunks[0].MaxCalls = 100
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestACapMayReserveRoomForEmergencyCallsOnlyWhenThereIsAnEmergencyClass(t *testing.T) {
	c := valid()
	c.Trunks[0].MaxCalls, c.Trunks[0].EmergencyReserved = 100, 20
	if err := c.Validate(); err == nil {
		t.Error("a reserve for emergency calls was accepted without the emergency class")
	}
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	if err := c.Validate(); err != nil {
		t.Errorf("with the emergency class: %v", err)
	}
	c.Trunks[0].EmergencyReserved = 100 // all of it: only emergency calls are admitted
	if err := c.Validate(); err != nil {
		t.Errorf("a reserve equal to the cap: %v", err)
	}
}

func TestACapIsRefusedWhenItMakesNoSense(t *testing.T) {
	cases := map[string]func(*Config){
		"negative cap":          func(c *Config) { c.Trunks[0].MaxCalls = -1 },
		"cap too large":         func(c *Config) { c.Trunks[0].MaxCalls = MaxCallsLimit + 1 },
		"negative reserve":      func(c *Config) { c.Trunks[0].MaxCalls, c.Trunks[0].EmergencyReserved = 10, -1 },
		"reserve above the cap": func(c *Config) { c.Trunks[0].MaxCalls, c.Trunks[0].EmergencyReserved = 10, 11 },
		"reserve without a cap": func(c *Config) { c.Trunks[0].EmergencyReserved = 5 },
	}
	for name, mutate := range cases {
		c := valid()
		c.Emergency = &Emergency{Numbers: []string{"911"}}
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
