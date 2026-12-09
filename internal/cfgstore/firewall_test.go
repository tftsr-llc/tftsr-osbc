// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostnet"
)

// netCfg is cfg() on a management link and a service link.
func netCfg(port int) config.Config {
	c := cfg(port)
	c.RTPEngine.MediaAddresses = []string{"192.0.2.11"}
	c.Interfaces = []config.Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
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

// fakeNet records what the applier asks of the host network.
type fakeNet struct {
	f                   *fw
	applyErr, revertErr error
	pendingTag          string
	onApply             func([]config.Interface)
	confirmed           []string
	reverts             int
}

func (n *fakeNet) Apply(_ context.Context, links []config.Interface, tag string) (hostnet.Pending, error) {
	n.f.note("net-apply")
	if n.onApply != nil {
		n.onApply(links)
	}
	if len(links) == 0 {
		return hostnet.Pending{}, nil
	}
	if n.applyErr != nil {
		return hostnet.Pending{}, n.applyErr
	}
	n.pendingTag = tag
	return hostnet.Pending{Tag: tag}, nil
}

func (n *fakeNet) Confirm(_ context.Context, tag string) error {
	n.confirmed = append(n.confirmed, tag)
	return nil
}

func (n *fakeNet) Revert(context.Context) error {
	n.f.note("net-revert")
	n.reverts++
	return n.revertErr
}

func TestTheHostNetworkIsMadeBeforeTheRulesAreChecked(t *testing.T) {
	a, _, f := newFirewallApplier(t)
	n := &fakeNet{f: f}
	a.Network = n
	if err := a.Apply(netCfg(5060)); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(f.log, ","), "net-apply,host-check,kamailio-check,nft-load,restart"; got != want {
		t.Fatalf("order %s, want %s", got, want)
	}
	if n.pendingTag != Digest(netCfg(5060)) {
		t.Errorf("the change is not tagged with the digest of its configuration: %q", n.pendingTag)
	}
}

func TestAHostNetworkThatCannotBeMadeStopsTheApplyBeforeAnythingIsInstalled(t *testing.T) {
	a, st, f := newFirewallApplier(t)
	f.hostErr = nil
	a.Network = &fakeNet{f: f, applyErr: errors.New("nmcli: no such device")}
	if err := a.Apply(netCfg(5060)); err == nil || !strings.Contains(err.Error(), "no such device") {
		t.Fatalf("got %v", err)
	}
	if strings.Join(f.log, ",") != "net-apply" || st.checks != 0 {
		t.Errorf("went on: %v", f.log)
	}
	if _, err := os.Stat(filepath.Join(f.root, "etc/kamailio/kamailio.cfg")); err == nil {
		t.Error("files were installed")
	}
}

func TestAFailureAfterTheNetworkWasMadeUndoesTheNetworkToo(t *testing.T) {
	for name, set := range map[string]func(*fw, *steps){
		"the rules do not load":      func(f *fw, _ *steps) { f.loadErr = errors.New("nft refused") },
		"the services do not start":  func(_ *fw, st *steps) { st.restartErrs = []error{errors.New("kamailio did not start")} },
		"kamailio refuses the files": func(_ *fw, st *steps) { st.checkErr = errors.New("kamailio -c: syntax error") },
	} {
		a, st, f := newFirewallApplier(t)
		n := &fakeNet{f: f}
		a.Network = n
		set(f, st)
		if err := a.Apply(netCfg(5060)); err == nil {
			t.Fatalf("%s: taken for success", name)
		}
		if n.reverts != 1 {
			t.Errorf("%s: the host network was not put back (%d reverts): %v", name, n.reverts, f.log)
		}
	}
	// a host check that refuses the model undoes it too: the rules cannot be written for links the network step did not make
	a, _, f := newFirewallApplier(t)
	n := &fakeNet{f: f}
	a.Network = n
	f.hostErr = errors.New("the link eno2 is not on this host")
	if err := a.Apply(netCfg(5060)); err == nil || n.reverts != 1 {
		t.Errorf("%v, %d reverts", err, n.reverts)
	}
}

func TestAConfigurationWithoutInterfacesIsStillGivenToTheHostNetworkSoAWaitingChangeIsUndone(t *testing.T) {
	a, _, f := newFirewallApplier(t)
	n := &fakeNet{f: f, onApply: func(links []config.Interface) {
		if len(links) != 0 {
			t.Errorf("links of a configuration that has none: %v", links)
		}
	}}
	a.Network = n
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.log, ",") != "net-apply,kamailio-check,restart" {
		t.Errorf("%v", f.log)
	}
	if n.reverts != 0 {
		t.Errorf("%d reverts", n.reverts)
	}
}

func TestTheConfirmationOfTheNetworkGoesToTheManager(t *testing.T) {
	a, _, f := newFirewallApplier(t)
	n := &fakeNet{f: f}
	a.Network = n
	if err := a.ConfirmNetwork("abc"); err != nil || len(n.confirmed) != 1 || n.confirmed[0] != "abc" {
		t.Fatalf("%v %v", err, n.confirmed)
	}
	b := &SystemApplier{}
	if err := b.ConfirmNetwork("abc"); err != nil {
		t.Errorf("an applier with no host network has nothing to confirm: %v", err)
	}
}

// The retention of the journal: journald does not read its configuration again on SIGHUP, so it is restarted (its files and the streams of the
// services are kept). A change of it alone does not touch the signalling.
func TestAChangeOfTheLogRetentionRestartsJournaldAndNothingElse(t *testing.T) {
	a, st, root := newApplier(t)
	var journal int
	a.RestartJournal = func(context.Context) error { journal++; return nil }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if journal != 0 {
		t.Fatal("journald was restarted for a configuration without a logging section")
	}
	c := cfg(5060)
	c.Logging = &config.Logging{RetentionDays: 90}
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	if journal != 1 || st.restarts != 1 || st.checks != 1 {
		t.Fatalf("journald restarts %d, signalling restarts %d, checks %d: only journald is to be restarted", journal, st.restarts, st.checks)
	}
	b, _ := os.ReadFile(filepath.Join(root, "etc/osbc-journal/retention_days")) //nolint:gosec // test path
	if string(b) != "90\n" {
		t.Errorf("drop-in: %q", b)
	}
	// the unit is a no-op when the drop-in holds the value, so it is started at every apply that has a retention: a start that failed is tried again
	if err := a.Apply(c); err != nil || journal != 2 {
		t.Errorf("an apply that has a retention must start the unit (%d): %v", journal, err)
	}
	if err := a.Apply(cfg(5060)); err != nil || journal != 3 {
		t.Errorf("removing the section must start the unit to go back to the default (%d): %v", journal, err)
	}
	if err := a.Apply(cfg(5060)); err != nil || journal != 3 {
		t.Errorf("an apply that never had a retention started the unit (%d): %v", journal, err)
	}
}

// A drop-in that is still there when the section is gone (the removal did not happen) is removed by the next apply, whatever it changes.
func TestADropInThatIsStillThereIsHandledByTheNextApply(t *testing.T) {
	a, _, root := newApplier(t)
	var journal int
	a.RestartJournal = func(context.Context) error { journal++; return nil }
	dropIn := filepath.Join(root, "etc/systemd/journald.conf.d/61-osbc-retention.conf")
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("[Journal]\nMaxRetentionSec=7day\n"), 0o644); err != nil { //nolint:gosec // test file
		t.Fatal(err)
	}
	if err := a.Apply(cfg(5060)); err != nil || journal != 1 {
		t.Errorf("the drop-in of an earlier retention was left (%d): %v", journal, err)
	}
}

func TestAJournaldThatDoesNotRestartDoesNotFailTheApply(t *testing.T) {
	a, _, _ := newApplier(t)
	a.RestartJournal = func(context.Context) error { return errors.New("systemctl: timed out") }
	c := cfg(5060)
	c.Logging = &config.Logging{RetentionDays: 7}
	if err := a.Apply(c); err != nil {
		t.Fatalf("the signalling is what makes a configuration live: %v", err)
	}
}

func TestTheJournaldRestartIsAFixedCommandAndRunsAfterTheServicesCameUp(t *testing.T) {
	if strings.Join(restartJournalCommand, " ") != "/usr/bin/systemctl start osbc-journal-retention.service" {
		t.Errorf("%v", restartJournalCommand)
	}
	a, st, _ := newApplier(t)
	var order []string
	a.Restart = func(ctx context.Context) error { order = append(order, "kamailio"); return st.restart(ctx) }
	a.RestartJournal = func(context.Context) error { order = append(order, "journald"); return nil }
	c := cfg(5060)
	c.Logging = &config.Logging{RetentionDays: 7}
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "kamailio,journald" {
		t.Errorf("order %v", order)
	}
	st.restartErrs = []error{errors.New("boom")}
	order = nil
	c.Logging.RetentionDays = 8
	c.Trunks[0].Port = 5070
	if err := a.Apply(c); err == nil {
		t.Fatal("a failed restart was taken for success")
	}
	if slices.Contains(order, "journald") {
		t.Errorf("journald was restarted for a change that was put back: %v", order)
	}
}

func TestAJournaldThatDoesNotRestartIsToldToTheCaller(t *testing.T) {
	a, _, _ := newApplier(t)
	a.RestartJournal = func(context.Context) error { return errors.New("Unit osbc-journal-retention.service not found") }
	c := cfg(5060)
	c.Logging = &config.Logging{RetentionDays: 7}
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	if !a.TakeJournalRestartFailed() || a.TakeJournalRestartFailed() {
		t.Error("the failure must be reported once")
	}
	c.Logging.RetentionDays = 8
	a.RestartJournal = func(context.Context) error { return nil }
	if err := a.Apply(c); err != nil || a.TakeJournalRestartFailed() {
		t.Errorf("%v", err)
	}
}
