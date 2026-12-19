// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTopologyHidingIsOffUnlessTheSectionIsThere(t *testing.T) {
	c := valid()
	if c.TopologyHiding != nil {
		t.Fatal("topology hiding must be off by default")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestTopologyHidingAcceptsTheSectionAloneAndAnAddressTheSBCListensOn(t *testing.T) {
	c := valid()
	c.TopologyHiding = &TopologyHiding{}
	if err := c.Validate(); err != nil {
		t.Fatalf("the empty section: %v", err)
	}
	if got := c.TopologyHiding.Address(c.Listen); got != "192.0.2.10" {
		t.Errorf("the default mask address is the first listen address, got %q", got)
	}
	c.Listen.Addresses = []string{"192.0.2.12"}
	c.Trunks[1].Host = "198.51.100.7" // with several listen addresses a trunk is an address
	c.TopologyHiding = &TopologyHiding{MaskAddress: "192.0.2.12"}
	if err := c.Validate(); err != nil {
		t.Fatalf("a second listen address: %v", err)
	}
	if got := c.TopologyHiding.Address(c.Listen); got != "192.0.2.12" {
		t.Errorf("the chosen mask address, got %q", got)
	}
}

func TestTopologyHidingRefusesAMaskAddressTheSBCDoesNotListenOn(t *testing.T) {
	for name, addr := range map[string]string{
		"an address of someone else": "192.0.2.99",
		"not an address":             "pbx.example.com",
		"with a port":                "192.0.2.10:5060",
		"a quote":                    `192.0.2.10"`,
		"a newline":                  "192.0.2.10\nexit;",
		"a space":                    "192.0.2.10 ",
	} {
		c := valid()
		c.TopologyHiding = &TopologyHiding{MaskAddress: addr}
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "topology_hiding") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTopologyHidingTakesAnIPv6ListenAddressInItsCanonicalForm(t *testing.T) {
	c := valid()
	c.Listen.Addresses = []string{"2001:db8::10"}
	c.Trunks[1].Host = "198.51.100.7" // with both families a trunk is an address
	c.TopologyHiding = &TopologyHiding{MaskAddress: "2001:0db8:0:0:0:0:0:10"}
	if err := c.Validate(); err != nil {
		t.Fatalf("an address written long: %v", err)
	}
	if got := c.TopologyHiding.Address(c.Listen); got != "2001:db8::10" {
		t.Errorf("the address is kept in the canonical form, got %q", got)
	}
}

func TestTopologyHidingRefusesUnknownFields(t *testing.T) {
	var c Config
	dec := json.NewDecoder(strings.NewReader(`{"topology_hiding":{"mask_address":"192.0.2.10","hide_everything":true}}`))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err == nil {
		t.Fatal("an unknown field of the section must be refused")
	}
}

// A redirect handed on to the caller names a Contact that the masking has rewritten, and a new call to it is not a request of a dialog: nothing unmasks it.
func TestTopologyHidingRefusesATrunkThatPassesRedirectsOn(t *testing.T) {
	c := valid()
	c.TopologyHiding = &TopologyHiding{}
	c.Trunks[0].Redirects = RedirectsPass
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "redirects") || !strings.Contains(err.Error(), "topology_hiding") {
		t.Fatalf("%v", err)
	}
	c.Trunks[0].Redirects = RedirectsBlock
	if err := c.Validate(); err != nil {
		t.Errorf("blocked redirects: %v", err)
	}
	c.TopologyHiding = nil
	c.Trunks[0].Redirects = RedirectsPass
	if err := c.Validate(); err != nil {
		t.Errorf("without the section, redirects pass as ever: %v", err)
	}
}
