// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// netCfg is cfg() on a management link and a service link.
func netCfg(port int) config.Config {
	c := cfg(port)
	c.RTPEngine.MediaAddresses = []string{"192.0.2.11"}
	c.Interfaces = []config.Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24"}},
	}
	return c
}

// fw records the firewall commands and the Kamailio ones in the order they ran.
type fw struct {
	log                         []string
	loadErr, unloadErr, hostErr error
	loaded                      []string // the content of the file at each load
	root                        string
}

func (f *fw) note(s string) { f.log = append(f.log, s) }

func (f *fw) wire(a *SystemApplier, st *steps) {
	a.FirewallHostCheck = func(config.Config) error { f.note("host-check"); return f.hostErr }
	a.FirewallLoad = func(context.Context) error {
		f.note("nft-load")
		b, _ := os.ReadFile(filepath.Join(f.root, "etc/osbc-firewall/osbc.nft")) //nolint:gosec // test path
		f.loaded = append(f.loaded, string(b))
		return f.loadErr
	}
	a.FirewallUnload = func(context.Context) error { f.note("nft-unload"); return f.unloadErr }
	a.Check = func(ctx context.Context) error { f.note("kamailio-check"); return st.check(ctx) }
	a.Restart = func(ctx context.Context) error { f.note("restart"); return st.restart(ctx) }
}

func newFirewallApplier(t *testing.T) (*SystemApplier, *steps, *fw) {
	t.Helper()
	a, st, root := newApplier(t)
	f := &fw{root: root}
	f.wire(a, st)
	return a, st, f
}

func TestTheHostIsCheckedFirstAndTheRulesAreLoadedBeforeTheServicesRestart(t *testing.T) {
	a, _, f := newFirewallApplier(t)
	if err := a.Apply(netCfg(5060)); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(f.log, ","), "host-check,kamailio-check,nft-load,restart"; got != want {
		t.Fatalf("order %s, want %s", got, want)
	}
	if len(f.loaded) != 1 || !strings.Contains(f.loaded[0], "table inet osbc") {
		t.Fatalf("the file that was loaded: %q", f.loaded)
	}
}

func TestAModelTheHostCannotTakeIsRefusedWithNothingInstalled(t *testing.T) {
	a, st, f := newFirewallApplier(t)
	f.hostErr = errors.New(`the link "eno2" is not on this host`)
	err := a.Apply(netCfg(5060))
	if err == nil || !strings.Contains(err.Error(), "eno2") {
		t.Fatalf("got %v", err)
	}
	if strings.Join(f.log, ",") != "host-check" || st.restarts != 0 || st.checks != 0 {
		t.Errorf("went on: %v, %d checks, %d restarts", f.log, st.checks, st.restarts)
	}
	if _, err := os.Stat(filepath.Join(f.root, "etc/osbc-firewall/osbc.nft")); err == nil {
		t.Error("the rules of a model the host cannot take were installed: the boot unit would load them")
	}
	// without interfaces the host is not asked
	f.log = nil
	if err := a.Apply(cfg(5060)); err != nil || len(f.log) != 0 && f.log[0] == "host-check" {
		t.Errorf("a configuration without interfaces: %v %v", f.log, err)
	}
}

func TestRulesThatFailToLoadTakeTheFilesBackOutAndNothingRestarts(t *testing.T) {
	a, st, f := newFirewallApplier(t)
	f.loadErr = errors.New("nft: no such interface")
	if err := a.Apply(netCfg(5060)); err == nil {
		t.Fatal("a failed load was taken for success")
	}
	if st.restarts != 0 {
		t.Errorf("%d restarts", st.restarts)
	}
	if _, err := os.Stat(filepath.Join(f.root, "etc/osbc-firewall/osbc.nft")); err == nil {
		t.Error("the rules that did not load stay installed")
	}
}

func TestAFailedRestartPutsTheOldRulesBack(t *testing.T) {
	a, st, f := newFirewallApplier(t)
	if err := a.Apply(netCfg(5060)); err != nil {
		t.Fatal(err)
	}
	old := f.loaded[0]
	c := netCfg(5061)                                                       // a change of the signalling too, so that the services restart
	c.Interfaces[0].AllowedSources = []string{"10.0.0.0/24", "10.9.0.0/24"} // another rule set
	st.restartErrs = []error{errors.New("kamailio did not start")}
	f.log, f.loaded = nil, nil
	if err := a.Apply(c); err == nil {
		t.Fatal("a failed restart was taken for success")
	}
	if len(f.loaded) != 2 || f.loaded[0] == old || f.loaded[1] != old {
		t.Fatalf("the new rules were loaded and then the old ones put back: %q", f.loaded)
	}
}

func TestAFailedFirstRestartRemovesTheRulesItLoaded(t *testing.T) {
	a, st, f := newFirewallApplier(t)
	st.restartErrs = []error{errors.New("kamailio did not start")}
	if err := a.Apply(netCfg(5060)); err == nil {
		t.Fatal("a failed restart was taken for success")
	}
	if got := strings.Join(f.log, ","); !strings.Contains(got, "nft-unload") {
		t.Fatalf("the rules the failed change loaded are still in force: %s", got)
	}
}

func TestLeavingTheInterfacesOutUnloadsOurTableAndAnUnchangedApplyTouchesNothing(t *testing.T) {
	a, _, f := newFirewallApplier(t)
	if err := a.Apply(netCfg(5060)); err != nil {
		t.Fatal(err)
	}
	f.log = nil
	// an identical apply restarts nothing, but loads the rules again: nft loads a file atomically, so it is harmless when they are in force, and it
	// puts them back after a flush of the ruleset, or after a crash between installing the file and loading it
	if err := a.Apply(netCfg(5060)); err != nil || strings.Join(f.log, ",") != "nft-load" {
		t.Fatalf("an identical apply ran %v (%v)", f.log, err)
	}
	f.log = nil
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.log, ","), "nft-unload") {
		t.Fatalf("the rules of a configuration that no longer has interfaces stay in force: %v", f.log)
	}
	if _, err := os.Stat(filepath.Join(f.root, "etc/osbc-firewall/osbc.nft")); err == nil {
		t.Error("the file stays and would be loaded at boot")
	}
}

func TestAConfigurationWithoutInterfacesNeverTouchesTheHostsFirewall(t *testing.T) {
	a, _, f := newFirewallApplier(t)
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	for _, s := range f.log {
		if strings.HasPrefix(s, "nft") {
			t.Fatalf("ran %s", s)
		}
	}
}

func TestTheDefaultFirewallCommandsAreFixedArgumentLists(t *testing.T) {
	a := NewSystemApplier("/srv/root")
	if a.FirewallHostCheck == nil || a.FirewallLoad == nil || a.FirewallUnload == nil {
		t.Fatal("no firewall commands")
	}
	// the helper holds no capability: the unit that owns the rules checks them (ExecReload) and loads them, and removes the table when it stops
	if got := strings.Join(firewallLoadCommand, " "); got != "/usr/bin/systemctl reload-or-restart osbc-firewall.service" {
		t.Errorf("%q", got)
	}
	if got := strings.Join(firewallUnloadCommand, " "); got != "/usr/bin/systemctl stop osbc-firewall.service" {
		t.Errorf("%q", got)
	}
}

func TestAChangeOfTheRulesAloneDoesNotRestartTheServices(t *testing.T) {
	a, st, f := newFirewallApplier(t)
	if err := a.Apply(netCfg(5060)); err != nil {
		t.Fatal(err)
	}
	c := netCfg(5060)
	c.Interfaces[0].AllowedSources = []string{"10.0.0.0/24", "10.9.0.0/24"}
	f.log = nil
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	if st.restarts != 1 || strings.Contains(strings.Join(f.log, ","), "restart") {
		t.Fatalf("a change of who may reach the management link restarted the signalling (and dropped its calls): %v, %d restarts", f.log, st.restarts)
	}
	if !strings.Contains(strings.Join(f.log, ","), "nft-load") || len(f.loaded) != 2 {
		t.Fatalf("the new rules were not loaded: %v", f.log)
	}
}

func TestAFailedLoadOfARulesOnlyChangeTakesTheFileBack(t *testing.T) {
	a, _, f := newFirewallApplier(t)
	if err := a.Apply(netCfg(5060)); err != nil {
		t.Fatal(err)
	}
	old := f.loaded[0]
	c := netCfg(5060)
	c.Interfaces[0].AllowedSources = []string{"10.0.0.0/24", "10.9.0.0/24"}
	f.loadErr = errors.New("nft: no such interface")
	if err := a.Apply(c); err == nil {
		t.Fatal("a failed load was taken for success")
	}
	b, _ := os.ReadFile(filepath.Join(f.root, "etc/osbc-firewall/osbc.nft")) //nolint:gosec // test path
	if string(b) != old {
		t.Error("the installed rules are not the ones in force: the next boot would load others")
	}
}

func TestTheHostIsOnlyAskedWhenTheRulesChange(t *testing.T) {
	a, _, f := newFirewallApplier(t)
	if err := a.Apply(netCfg(5060)); err != nil {
		t.Fatal(err)
	}
	// the host changed since (a NIC was replaced): re-applying the same configuration, or going back to a previous one with the same rules, is not
	// refused for it, or an unconfirmed change that cut the operator off could never be reverted
	f.hostErr = errors.New("the link eno2 is gone")
	f.log = nil
	if err := a.Apply(netCfg(5061)); err != nil {
		t.Fatalf("a change that leaves the rules as they are was refused for the host: %v", err)
	}
	if strings.Contains(strings.Join(f.log, ","), "host-check") {
		t.Errorf("the host was asked: %v", f.log)
	}
}
