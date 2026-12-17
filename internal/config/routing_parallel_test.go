// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// forking is failing() with the rule that has three destinations ringing them all at once.
func forking() Config {
	c := failing()
	c.Routing[1].Mode = RoutingParallel
	return c
}

func TestAParallelRulePasses(t *testing.T) {
	c := forking()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// limits on the trunks are allowed: only the winner of a fork is counted against them
	trunkNamed(&c, "first").MaxCalls = 10
	trunkNamed(&c, "second").MaxCPS = 5
	trunkNamed(&c, "second").CPSBurst = 5
	trunkNamed(&c, "third").MaxCalls = 4
	if err := c.Validate(); err != nil {
		t.Fatalf("limits on the trunks of a fork: %v", err)
	}
	// the wait for a first sign of life belongs to the destinations of a serial list: it does not stand in the way of a fork
	c.Timers.NoProgressSeconds = 5
	if err := c.Validate(); err != nil {
		t.Fatalf("a fork with timers.no_progress_seconds: %v", err)
	}
}

func TestTheModeWrittenAsSerialOrNothingIsTheSerialRule(t *testing.T) {
	for _, mode := range []string{"", RoutingSerial} {
		c := failing()
		c.Routing[1].Mode = mode
		if err := c.Validate(); err != nil {
			t.Errorf("mode %q: %v", mode, err)
		}
		if c.Routing[1].Parallel() {
			t.Errorf("mode %q is parallel", mode)
		}
	}
	if !forking().Routing[1].Parallel() {
		t.Error("a parallel rule says it is not")
	}
}

func TestAParallelRuleIsRefusedWhenItCannotWork(t *testing.T) {
	cases := map[string]struct {
		change func(*Config)
		want   string
	}{
		"unknown mode":           {func(c *Config) { c.Routing[1].Mode = "round-robin" }, "mode"},
		"mode in another case":   {func(c *Config) { c.Routing[1].Mode = "Parallel" }, "mode"},
		"one destination":        {func(c *Config) { c.Routing[1].To = []string{"first"} }, "parallel"},
		"failover_on":            {func(c *Config) { c.Routing[1].FailoverOn = []int{503} }, "failover_on"},
		"a trunk with alternate": {func(c *Config) { trunkNamed(c, "second").Alternates = []Alternate{{Host: "203.0.113.99", Port: 5060}} }, "alternates"},
		"an MSRP trunk":          {func(c *Config) { trunkNamed(c, "third").MSRP = true }, "msrp"},
		"another transport":      {func(c *Config) { trunkNamed(c, "second").Transport = "tcp" }, "transport"},
		"another local address":  {func(c *Config) { trunkNamed(c, "second").LocalAddress = "192.0.2.77" }, "local"},
		"another TLS context":    {func(c *Config) { trunkNamed(c, "second").TLSContext = "other" }, "tls"},
		"another TLS name":       {func(c *Config) { trunkNamed(c, "second").TLSServerName = "other.example.net" }, "tls"},
		"another replay limit":   {func(c *Config) { trunkNamed(c, "third").MaxReplayBody = 16384 }, "max_replay_body"},
		"another redirect rule":  {func(c *Config) { trunkNamed(c, "third").Redirects = RedirectsPass }, "redirects"},
		"an emergency number":    {func(c *Config) { c.Routing[1].Prefix = "911" }, "emergency"},
		"an emergency pattern":   {func(c *Config) { c.Routing[1].Pattern = "911*" }, "emergency"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := forking()
			tc.change(&c)
			err := c.Validate()
			if !errors.Is(err, ErrInvalid) || !strings.Contains(strings.ToLower(err.Error()), tc.want) {
				t.Errorf("Validate() = %v, want an invalid-configuration error naming %q", err, tc.want)
			}
		})
	}
}

// the same trunks in a serial rule are fine: the refusals belong to the fork
func TestTheSameTrunksInASerialRuleAreStillAccepted(t *testing.T) {
	c := failing()
	trunkNamed(&c, "second").Alternates = []Alternate{{Host: "203.0.113.99", Port: 5060}}
	trunkNamed(&c, "third").MaxReplayBody = 16384
	trunkNamed(&c, "third").Redirects = RedirectsPass
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestThePlanCarriesTheModeAndOwnsItsLists(t *testing.T) {
	c := forking()
	p := c.Plan()
	if !p.Rules[1].Parallel() {
		t.Error("the plan lost the mode")
	}
	p.Rules[1].To[0] = "changed"
	if !slices.Equal(c.Routing[1].To, []string{"first", "second", "third"}) {
		t.Error("the plan shares memory with the configuration")
	}
}
