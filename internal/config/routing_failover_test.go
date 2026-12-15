// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// failing is routed() with four more trunks alike and the second rule trying three of them in turn.
func failing() Config {
	c := routed()
	for i, name := range []string{"first", "second", "third", "fourth"} {
		c.Trunks = append(c.Trunks, Trunk{Name: name, Host: fmt.Sprintf("203.0.113.%d1", i+1), Port: 5060, Transport: "udp"})
	}
	c.Routing[1].To = []string{"first", "second", "third"}
	return c
}

// trunkNamed is the trunk of that name.
func trunkNamed(c *Config, name string) *Trunk {
	return &c.Trunks[slices.IndexFunc(c.Trunks, func(t Trunk) bool { return t.Name == name })]
}

func TestARuleWithSeveralDestinationsPasses(t *testing.T) {
	c := failing()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Routing[1].FailoverOn = []int{404, 408, 480, 500, 502, 503, 504, 580}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

// With nothing written a call moves on when a destination does not answer or says it cannot serve it.
func TestTheDefaultFailoverReplies(t *testing.T) {
	r := failing().Routing[1]
	if got := r.FailoverReplies(); !slices.Equal(got, []int{408, 503}) {
		t.Errorf("default %v", got)
	}
	r.FailoverOn = []int{503, 404}
	if got := r.FailoverReplies(); !slices.Equal(got, []int{404, 503}) {
		t.Errorf("written %v, want them in order", got)
	}
	r.FailoverOn = nil
	r.To = r.To[:1]
	if got := r.FailoverReplies(); got != nil {
		t.Errorf("one destination: %v", got)
	}
}

func TestSeveralDestinationsRejected(t *testing.T) {
	cases := map[string]struct {
		change func(*Config)
		want   string
	}{
		"five destinations":   {func(c *Config) { c.Routing[1].To = append(c.Routing[1].To, "fourth", c.Trunks[0].Name) }, "1 to 4 destinations"},
		"a destination twice": {func(c *Config) { c.Routing[1].To = []string{"first", "first"} }, "twice"},
		"unknown second":      {func(c *Config) { c.Routing[1].To[1] = "nowhere" }, "unknown trunk"},
		"failover_on with one destination": {func(c *Config) {
			c.Routing[0].FailoverOn = []int{503}
		}, "failover_on needs several destinations"},
		// a call moved on keeps its media session and its media settings
		"different media security": {func(c *Config) { trunkNamed(c, "second").MediaSecurity = "off" }, "media"},
		"different media address":  {func(c *Config) { trunkNamed(c, "third").MediaAddress = "192.0.2.99" }, "media"},
	}
	// authentication, the caller's own end of the call and busy are answers, not failures of the destination
	for _, code := range []int{0, 100, 200, 302, 399, 401, 407, 486, 487, 600, 603, 700} {
		cases[fmt.Sprintf("failover_on %d", code)] = struct {
			change func(*Config)
			want   string
		}{func(c *Config) { c.Routing[1].FailoverOn = []int{503, code} }, "failover_on"}
	}
	cases["failover_on twice"] = struct {
		change func(*Config)
		want   string
	}{func(c *Config) { c.Routing[1].FailoverOn = []int{503, 503} }, "twice"}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := failing()
			tc.change(&c)
			err := c.Validate()
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate() = %v, want an invalid-configuration error naming %q", err, tc.want)
			}
		})
	}
}

func TestThePlanOwnsTheFailoverList(t *testing.T) {
	c := failing()
	c.Routing[1].FailoverOn = []int{503}
	p := c.Plan()
	p.Rules[1].FailoverOn[0] = 500
	if c.Routing[1].FailoverOn[0] != 503 {
		t.Error("the plan shares memory with the configuration")
	}
}
