// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"strings"
	"testing"
)

func goodDoc() ServiceConfig {
	return ServiceConfig{
		Servers: []string{"rec1.example.com:5060", "192.0.2.20:5060"}, Mode: ModeActiveStandby, TimeoutSeconds: 8,
		Control: "127.0.0.1:8098", NG: "127.0.0.1:22222", Lookup: "/run/osbc-dialog/lookup.sock",
		Local: "192.0.2.10:0", FromURI: "sip:siprec@192.0.2.10", Status: "/run/osbc-siprec/status.json",
	}
}

func TestTheServiceConfigRoundTripsAndIsChecked(t *testing.T) {
	doc, err := goodDoc().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseServiceConfig(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("%v\n%s", err, doc)
	}
	if c.Servers[1] != "192.0.2.20:5060" || c.NG != "127.0.0.1:22222" {
		t.Fatalf("%+v", c)
	}
}

func TestTheServiceConfigRefusesWhatItShouldNot(t *testing.T) {
	for name, mut := range map[string]func(*ServiceConfig){
		"no servers":                  func(c *ServiceConfig) { c.Servers = nil },
		"a control port off loopback": func(c *ServiceConfig) { c.Control = "0.0.0.0:8098" },
		"a relay off loopback":        func(c *ServiceConfig) { c.NG = "192.0.2.5:22222" },
		"a relative socket":           func(c *ServiceConfig) { c.Lookup = "lookup.sock" },
		"an unknown mode":             func(c *ServiceConfig) { c.Mode = "x" },
		"parallel one":                func(c *ServiceConfig) { c.Mode, c.Parallel = ModeParallel, 1 },
		"a unsafe from URI":           func(c *ServiceConfig) { c.FromURI = "sip:a b@c" },
		"a bad local":                 func(c *ServiceConfig) { c.Local = "nope" },
		"an out of range wait":        func(c *ServiceConfig) { c.TimeoutSeconds = 99 },
	} {
		c := goodDoc()
		mut(&c)
		doc, err := c.Marshal()
		if err == nil {
			if _, err = ParseServiceConfig(strings.NewReader(doc)); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	}
	for name, doc := range map[string]string{
		"unknown field": `{"servers":["a.example:5060"],"bogus":1}`,
		"trailing data": mustMarshal(t, goodDoc()) + "{}",
		"key twice":     strings.Replace(mustMarshal(t, goodDoc()), `"mode"`, `"mode":"active-standby","mode"`, 1),
	} {
		if _, err := ParseServiceConfig(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func mustMarshal(t *testing.T, c ServiceConfig) string {
	t.Helper()
	d, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return d
}
