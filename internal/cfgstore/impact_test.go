// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostnet"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// impactHost is an applier that notes which services it touches.
func impactHost(t *testing.T) (*SystemApplier, *[]string) {
	t.Helper()
	ran := &[]string{}
	note := func(what string) func(context.Context) error {
		return func(context.Context) error { *ran = append(*ran, what); return nil }
	}
	return &SystemApplier{Root: t.TempDir(), Entitlements: func() license.Entitlements {
		e := license.Free()
		e.Features = append(e.Features, license.FeatureNENA, license.FeatureLoST, license.FeatureSIPREC, license.FeatureHA)
		return e
	}, Check: note("check"), Restart: note("kamailio"), RestartMedia: note("relay"), FirewallLoad: note("firewall"), FirewallUnload: note("firewall"),
		LoSTSetup: note("lost"), MSRPSetup: note("msrp"), I3Setup: note("i3"), SIPRECSetup: note("siprec"), SNMPSetup: note("snmp"), RestartJournal: note("journal")}, ran
}

func impactCfg() config.Config {
	c := cfg(5060)
	c.Trunks = append(c.Trunks, config.Trunk{Name: "psap", Host: "203.0.113.9", Port: 5060, Transport: "udp", MSRP: true})
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.Routes = append(c.Routes, config.Route{Name: "e", Prefix: "911", Trunk: "psap"})
	c.MSRP = &config.MSRP{}
	c.SIPREC = &config.SIPREC{Servers: []string{"203.0.113.40:5060"}}
	c.CDR = &config.CDR{}
	return c
}

// What a change is said to do is what the applier then does: this is the evidence for what a person is told before a commit, for each kind of change.
func TestTheImpactOfAChange(t *testing.T) {
	restart := Impact{Signalling: true}
	for name, tc := range map[string]struct {
		change func(*config.Config)
		want   Impact
	}{
		"nothing":                {func(*config.Config) {}, Impact{}},
		"the log retention":      {func(c *config.Config) { c.Logging = &config.Logging{RetentionDays: 30} }, Impact{}},
		"the dashboards":         {func(c *config.Config) { c.Monitoring = &config.Monitoring{DemoHistory: true} }, Impact{}},
		"the CDR retention":      {func(c *config.Config) { c.CDR = &config.CDR{RetentionDays: 30} }, Impact{}},
		"no CDR any more":        {func(c *config.Config) { off := false; c.CDR = &config.CDR{Enabled: &off} }, restart},
		"the limit of texts":     {func(c *config.Config) { c.MSRP = &config.MSRP{MaxSessions: 100} }, Impact{Text: true}},
		"a recording server":     {func(c *config.Config) { c.SIPREC.Servers[0] = "203.0.113.41:5060" }, Impact{Recordings: true}},
		"the address of a trunk": {func(c *config.Config) { c.Trunks[0].Host = "203.0.113.77" }, restart},
		"the limit of a trunk":   {func(c *config.Config) { c.Trunks[0].MaxCalls = 5 }, restart},
		"a route":                {func(c *config.Config) { c.Routes[0].Prefix = "12" }, restart},
		"one more route": {func(c *config.Config) {
			c.Routes = append(c.Routes, config.Route{Name: "x", Prefix: "44", Trunk: "carrier-a"})
		}, restart},
		"a timer":            {func(c *config.Config) { c.Timers.RingSeconds = 90 }, Impact{Signalling: true, Media: true}},
		"a flood limit":      {func(c *config.Config) { c.Security.Limits.UnknownInvitePerSec = 7 }, restart},
		"an emergency limit": {func(c *config.Config) { c.Emergency.MaxInvitePerSec = 33 }, restart},
		"another port":       {func(c *config.Config) { c.Listen.UDPPort = 5070 }, Impact{Signalling: true, Listener: true}},
		"one more address":   {func(c *config.Config) { c.Listen.Addresses = []string{"192.0.2.11"} }, Impact{Signalling: true, Text: true}},
		"the media address":  {func(c *config.Config) { c.RTPEngine.MediaAddresses = []string{"192.0.2.77"} }, Impact{Signalling: true, Media: true}},
	} {
		t.Run(name, func(t *testing.T) {
			from, to := impactCfg(), impactCfg()
			tc.change(&to)
			got, err := ImpactOf(from, to)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("said %+v, want %+v", got, tc.want)
			}
			a, ran := impactHost(t)
			if err := a.Apply(from); err != nil {
				t.Fatal(err)
			}
			*ran = nil
			if err := a.Apply(to); err != nil {
				t.Fatal(err)
			}
			for service, said := range map[string]bool{"kamailio": got.Signalling, "relay": got.Media, "msrp": got.Text, "siprec": got.Recordings} {
				if did := slices.Contains(*ran, service); did != said {
					t.Errorf("%s: said %v, did %v (%v)", service, said, did, *ran)
				}
			}
		})
	}
}

// The way back does the same to calls as the way in.
func TestTheImpactOfTheWayBack(t *testing.T) {
	from, to := impactCfg(), impactCfg()
	to.Trunks[0].Host = "203.0.113.77"
	back, err := ImpactOf(to, from)
	if err != nil || !back.Signalling || back.EndsCalls() {
		t.Fatalf("%+v %v", back, err)
	}
}

func TestTheImpactOfAddressesAndTheRole(t *testing.T) {
	from := impactCfg()
	from.Interfaces = []config.Interface{{Name: "eth0", Kind: "ethernet", Role: "management", Addresses: []string{"192.0.2.10/24"}}}
	to := from
	to.Interfaces = []config.Interface{{Name: "eth0", Kind: "ethernet", Role: "management", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24"}}}
	if got := addressImpact(from, to); !got.Address || got.Role {
		t.Errorf("another address: %+v", got)
	}
	if got := addressImpact(from, from); got.Any() {
		t.Errorf("no change: %+v", got)
	}
	pair := func(dead int) config.Config {
		c := pairNode()
		c.HA.DeadMS = dead
		return c
	}
	if got := addressImpact(pair(3000), pair(2000)); !got.Role {
		t.Errorf("the timing of a pair: %+v", got)
	}
	if got := addressImpact(pair(3000), cfg(5060)); !got.Role {
		t.Errorf("no pair any more: %+v", got)
	}
}

func TestReasonsArePlain(t *testing.T) {
	if r := (Impact{}).Reasons(); len(r) != 0 {
		t.Errorf("%v", r)
	}
	if r := strings.Join((Impact{Signalling: true, Media: true, Text: true, Recordings: true, Listener: true, Address: true, Role: true}).Reasons(), "; "); strings.Count(r, ";") != 6 {
		t.Errorf("%v", r)
	}
	if (Impact{Text: true}).EndsCalls() || !(Impact{Text: true}).Any() || !(Impact{Media: true}).EndsCalls() {
		t.Error("a text session is not the call")
	}
}

func TestApplyIdleWaitsForTheCalls(t *testing.T) {
	a, ran := impactHost(t)
	if err := a.Apply(impactCfg()); err != nil {
		t.Fatal(err)
	}
	calls, asked := 1, 0
	var cerr error
	a.CallsUp = func(context.Context) (int, error) { asked++; return calls, cerr }
	to := impactCfg()
	to.Trunks[0].Host = "203.0.113.77"
	before := installedRoutes(t, a.Root)

	refused := func(what string, want int) {
		t.Helper()
		*ran = nil
		err := a.ApplyIdle(to)
		var up *CallsUpError
		if !errors.As(err, &up) || up.Calls != want {
			t.Fatalf("%s: %v", what, err)
		}
		if slices.Contains(*ran, "kamailio") || slices.Contains(*ran, "relay") || slices.Contains(*ran, "msrp") {
			t.Errorf("%s: a service was touched: %v", what, *ran)
		}
		if installedRoutes(t, a.Root) != before {
			t.Errorf("%s: the new files stayed", what)
		}
	}
	refused("a call is up", 1)
	calls, cerr = 0, errors.New("no answer")
	refused("the number is not known", -1)
	cerr = nil
	// a call that comes while the configuration is checked
	a.CallsUp = func(context.Context) (int, error) {
		asked++
		if slices.Contains(*ran, "check") {
			return 2, nil
		}
		return 0, nil
	}
	refused("a call during the check", 2)

	a.CallsUp = nil
	refused("nobody to ask", -1)

	a.CallsUp = func(context.Context) (int, error) { return 0, nil }
	if err := a.ApplyIdle(to); err != nil || !slices.Contains(*ran, "kamailio") {
		t.Fatalf("no call is up: %v %v", err, *ran)
	}

	// what touches no call does not ask
	a.CallsUp = func(context.Context) (int, error) { t.Error("asked"); return 9, nil }
	to.Logging = &config.Logging{RetentionDays: 30}
	if err := a.ApplyIdle(to); err != nil {
		t.Fatal(err)
	}
	// a person's commit is as before
	a.CallsUp = func(context.Context) (int, error) { t.Error("asked"); return 9, nil }
	if err := a.Apply(impactCfg()); err != nil {
		t.Fatal(err)
	}
}

func TestApplyIdleAndASidecarOfCalls(t *testing.T) {
	a, ran := impactHost(t)
	if err := a.Apply(impactCfg()); err != nil {
		t.Fatal(err)
	}
	a.CallsUp = func(context.Context) (int, error) { return 1, nil }
	to := impactCfg()
	to.MSRP = &config.MSRP{MaxSessions: 100}
	*ran = nil
	var up *CallsUpError
	if err := a.ApplyIdle(to); !errors.As(err, &up) || slices.Contains(*ran, "msrp") {
		t.Fatalf("%v %v", err, *ran)
	}
	if err := a.Apply(to); err != nil || !slices.Contains(*ran, "msrp") {
		t.Fatalf("the old file was not put back, or a person's commit did not go: %v %v", err, *ran)
	}
}

type countingNetwork struct {
	would   bool
	err     error
	applied int
}

func (n *countingNetwork) Apply(context.Context, []config.Interface, string) (hostnet.Pending, error) {
	n.applied++
	return hostnet.Pending{}, nil
}
func (n *countingNetwork) Confirm(context.Context, string) error { return nil }
func (n *countingNetwork) Revert(context.Context) error          { return nil }
func (n *countingNetwork) WouldChange([]config.Interface) (bool, error) {
	return n.would, n.err
}

func TestApplyIdleAndTheNetwork(t *testing.T) {
	a, _ := impactHost(t)
	n := &countingNetwork{would: true}
	a.Network = n
	a.CallsUp = func(context.Context) (int, error) { return 1, nil }
	var up *CallsUpError
	if err := a.ApplyIdle(impactCfg()); !errors.As(err, &up) || n.applied != 0 {
		t.Fatalf("the network was changed under a call: %v (%d)", err, n.applied)
	}
	n.would, n.err = false, errors.New("the record cannot be read")
	if err := a.ApplyIdle(impactCfg()); err == nil || n.applied != 0 {
		t.Fatalf("%v (%d)", err, n.applied)
	}
}
