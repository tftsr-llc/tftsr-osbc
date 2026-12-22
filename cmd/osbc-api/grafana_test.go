// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The page's frame permission and the dashboards route both come from the running configuration, at each call: nothing committed, no section or no address is none.
func TestTheGrafanaOfTheRunningConfiguration(t *testing.T) {
	var cur config.Config
	have := false
	running := func() (config.Config, bool) { return cur, have }
	base, origin := grafanaBaseOf(running), grafanaOriginOf(running)
	if base() != "" || origin() != "" {
		t.Error("a Grafana before any configuration was committed")
	}
	have = true
	if base() != "" || origin() != "" {
		t.Error("a Grafana in a configuration without the section")
	}
	cur.Monitoring = &config.Monitoring{GrafanaURL: "https://Grafana.example.com:3000/g/"}
	if base() != "https://grafana.example.com:3000/g" || origin() != "https://grafana.example.com:3000" {
		t.Errorf("%q %q", base(), origin())
	}
	cur.Monitoring = &config.Monitoring{GrafanaURL: "http://grafana.example.com"} // cannot be in a stored configuration; if it were, it is not used
	if base() != "" || origin() != "" {
		t.Errorf("%q %q", base(), origin())
	}
}

// The demo history is asked for by the running configuration at each sample: nothing committed, no section or the switch off is no.
func TestTheDemoHistoryOfTheRunningConfiguration(t *testing.T) {
	var cur config.Config
	have := false
	demo := demoHistoryOf(func() (config.Config, bool) { return cur, have })
	if demo() {
		t.Error("demo history before any configuration was committed")
	}
	have = true
	if demo() {
		t.Error("demo history in a configuration without the section")
	}
	cur.Monitoring = &config.Monitoring{GrafanaURL: "https://grafana.example.com"}
	if demo() {
		t.Error("demo history with the switch off")
	}
	cur.Monitoring.DemoHistory = true
	if !demo() {
		t.Error("the switch is on and the history is not")
	}
}
