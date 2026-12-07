// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// pairNode is a configuration of node 1 of a pair, with the links the section needs.
func pairNode() config.Config {
	c := cfg(5060)
	c.Listen.Address = "192.0.2.20" // a pair listens on its virtual addresses
	c.RTPEngine.MediaAddresses = []string{"192.0.2.20"}
	c.Interfaces = []config.Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
		{Name: "eno3", Kind: "ethernet", Role: "ha", Addresses: []string{"172.16.0.1/30"}},
	}
	c.HA = &config.HA{
		NodeID: 1, Link: config.HAPath{Local: "172.16.0.1", Peer: "172.16.0.2"}, Second: config.HAPath{Local: "10.0.0.5", Peer: "10.0.0.6"},
		VIPs: []string{"192.0.2.20/24"}, Gateway: "192.0.2.1", OnFenceFailure: "hold",
	}
	return c
}

type haCalls struct {
	actions []string
	err     error
	failing map[string]error // an action that fails whatever err says
}

func (h *haCalls) do(_ context.Context, action string) error {
	h.actions = append(h.actions, action)
	if e, ok := h.failing[action]; ok {
		return e
	}
	return h.err
}

func haApplier(t *testing.T) (*SystemApplier, *haCalls, string) {
	t.Helper()
	a, _, root := newApplier(t)
	a.Entitlements = func() license.Entitlements {
		e := license.Free()
		e.Features = append(e.Features, license.FeatureHA)
		return e
	}
	a.Runtime = func(config.Config) render.Runtime { return render.Runtime{SessionPassword: strings.Repeat("ab", 32)} }
	calls := &haCalls{}
	a.HAService = calls.do
	if err := os.MkdirAll(filepath.Join(root, "etc/osbc-ha-runtime"), 0o700); err != nil {
		t.Fatal(err)
	}
	return a, calls, root
}

func runtimeFile(root string) string { return filepath.Join(root, "etc/osbc-ha-runtime/runtime.json") }

// A pair's configuration makes the file the HA program reads and starts the service; the same again does nothing; a change restarts it; the end of the pair
// stops it and takes the file away.
func TestThePairsRuntimeFileIsWrittenAndTheServiceFollowsIt(t *testing.T) {
	a, calls, root := haApplier(t)
	c := pairNode()
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	want, err := ha.RuntimeFrom(c)
	if err != nil {
		t.Fatal(err)
	}
	wb, _ := want.Marshal()
	got, err := os.ReadFile(runtimeFile(root))
	if err != nil || string(got) != string(wb) {
		t.Fatalf("%v\n%s\n%s", err, got, wb)
	}
	if fi, _ := os.Stat(runtimeFile(root)); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %o: the service's user must read it and nobody else write it", fi.Mode().Perm())
	}
	if strings.Join(calls.actions, ",") != "enable,database-enable" {
		t.Fatalf("%v", calls.actions)
	}
	// the same configuration again: the service is made sure of (enable is idempotent), and not restarted
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls.actions, ",") != "enable,database-enable,enable,database-enable" {
		t.Errorf("%v", calls.actions)
	}
	// a change of the section restarts the service
	c2 := pairNode()
	c2.HA.HeartbeatMS = 400
	c2.HA.DeadMS = 2400
	if err := a.Apply(c2); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls.actions, ",") != "enable,database-enable,enable,database-enable,enable,restart,database-enable" {
		t.Errorf("%v", calls.actions)
	}
	// a change that is not in the HA section does not restart it
	c3 := pairNode()
	c3.HA.HeartbeatMS = 400
	c3.HA.DeadMS = 2400
	c3.Trunks[0].Port = 5070
	if err := a.Apply(c3); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls.actions, ",") != "enable,database-enable,enable,database-enable,enable,restart,database-enable,enable,database-enable" {
		t.Errorf("%v", calls.actions)
	}
	// no section: the file goes and the service stops (a planned stop: the active node hands over)
	c4 := cfg(5070)
	if err := a.Apply(c4); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(runtimeFile(root)); !os.IsNotExist(err) {
		t.Errorf("the file is still there: %v", err)
	}
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable,enable,database-enable,enable,restart,database-enable,enable,database-enable,disable,database-disable" {
		t.Errorf("%v", calls.actions)
	}
	// and with no file and no section nothing is called again
	n := len(calls.actions)
	if err := a.Apply(cfg(5071)); err != nil {
		t.Fatal(err)
	}
	if len(calls.actions) != n {
		t.Errorf("%v", calls.actions)
	}
}

// The service is not part of what makes a configuration live: the signalling is. A service that does not start is the alarm (ha.status.unknown), not a reason to
// take the new configuration back.
func TestAServiceThatDoesNotStartDoesNotFailTheApply(t *testing.T) {
	a, calls, root := haApplier(t)
	calls.err = errors.New("unit failed")
	if err := a.Apply(pairNode()); err != nil {
		t.Fatalf("the apply failed: %v", err)
	}
	if _, err := os.Stat(runtimeFile(root)); err != nil {
		t.Errorf("no file: %v", err)
	}
}

func TestWithoutTheFolderOfTheServiceNothingIsWrittenAndNothingFails(t *testing.T) {
	a, _, root := newApplier(t)
	a.Entitlements = func() license.Entitlements {
		e := license.Free()
		e.Features = append(e.Features, license.FeatureHA)
		return e
	}
	a.Runtime = func(config.Config) render.Runtime { return render.Runtime{SessionPassword: strings.Repeat("ab", 32)} }
	calls := &haCalls{}
	a.HAService = calls.do
	if err := a.Apply(pairNode()); err != nil {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(runtimeFile(root)); err == nil || len(calls.actions) != 0 {
		t.Errorf("a file or a call without the service's folder: %v", calls.actions)
	}
}

// A link where the folder is, or the file, must not be followed: root writes there.
func TestAFolderOrAFileThatIsALinkIsNotFollowed(t *testing.T) {
	a, calls, root := haApplier(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, runtimeFile(root)); err != nil {
		t.Fatal(err)
	}
	_ = a.Apply(pairNode())
	b, _ := os.ReadFile(target) //nolint:gosec // a test file
	if string(b) != "keep" {
		t.Errorf("a file behind a link was written: %q", b)
	}
	if len(calls.actions) != 0 {
		t.Errorf("%v", calls.actions)
	}
}

// An enable that failed is tried again by the next apply of the same configuration, and a disable that failed keeps the file, so that the next one tries again.
func TestAnEnableOrADisableThatFailedIsTriedAgain(t *testing.T) {
	a, calls, root := haApplier(t)
	calls.err = errors.New("timeout")
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	calls.err = nil
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls.actions, ",") != "enable,enable,database-enable" {
		t.Fatalf("an enable that failed was not tried again: %v", calls.actions)
	}
	// the end of the pair with a disable that fails: the file stays (so the service is not left running with no file to say so), and the next apply tries again
	calls.err = errors.New("timeout")
	if err := a.Apply(cfg(5070)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(runtimeFile(root)); err != nil {
		t.Fatalf("the file went although the service was not stopped: %v", err)
	}
	calls.err = nil
	if err := a.Apply(cfg(5071)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls.actions, ","); got != "enable,enable,database-enable,disable,disable,database-disable" {
		t.Errorf("%v", calls.actions)
	}
	if _, err := os.Stat(runtimeFile(root)); !os.IsNotExist(err) {
		t.Errorf("the file is still there: %v", err)
	}
}

// The service is stopped before its file goes: the hand-over of a planned stop runs on the file it has, and a restart loop does not find it gone.
func TestTheServiceIsStoppedBeforeItsFileGoes(t *testing.T) {
	a, _, root := haApplier(t)
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	present := true
	a.HAService = func(_ context.Context, action string) error {
		if action == "disable,database-disable" {
			_, err := os.Stat(runtimeFile(root))
			present = err == nil
		}
		return nil
	}
	if err := a.Apply(cfg(5070)); err != nil {
		t.Fatal(err)
	}
	if !present {
		t.Error("the file was gone when the service was stopped")
	}
}

// A FIFO, a directory or a link in the folder does not hang or fool the applier.
func TestAFifoOrADirectoryWhereTheFileIsDoesNotHangTheApplier(t *testing.T) {
	for name, plant := range map[string]func(p string) error{
		"fifo":      func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"directory": func(p string) error { return os.Mkdir(p, 0o700) },
	} {
		a, calls, root := haApplier(t)
		if err := plant(runtimeFile(root)); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- a.Apply(pairNode()) }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the applier hangs", name)
		}
		if len(calls.actions) != 0 {
			t.Errorf("%s: %v", name, calls.actions)
		}
	}
}

// The unit can write the folder (ProtectSystem=strict); the folder itself is made with the service's group, in the change of the service's image.
func TestTheUnitOfTheApplierCanWriteTheFolderOfTheFile(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/osbc-apply.service") //nolint:gosec // fixed path of the repository
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "/etc/osbc-ha-runtime") {
		t.Error("osbc-apply.service cannot write /etc/osbc-ha-runtime")
	}
}

// The session database of the relay listens on this node's address on the HA link, and a restart of it throws the sessions the peer wrote away: it is restarted
// when that address changes and not for any other change of the section.
func TestTheSessionDatabaseIsRestartedWhenTheNodesLinkAddressChangesOnly(t *testing.T) {
	a, calls, _ := haApplier(t)
	c := pairNode()
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	c2 := pairNode()
	c2.HA.HeartbeatMS, c2.HA.DeadMS = 400, 2400
	if err := a.Apply(c2); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable,enable,restart,database-enable" {
		t.Fatalf("a change of the heartbeat touched the database: %s", got)
	}
	c3 := pairNode()
	c3.HA.HeartbeatMS, c3.HA.DeadMS = 400, 2400
	c3.HA.Link = config.HAPath{Local: "172.16.0.5", Peer: "172.16.0.6"}
	c3.Interfaces[2].Addresses = []string{"172.16.0.5/30"}
	if err := a.Apply(c3); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable,enable,restart,database-enable,enable,restart,database-enable,database-restart" {
		t.Fatalf("%s", got)
	}
}

// A database that will not start (the address of the link is not up yet is the usual reason) does not keep the HA service from the change that was written for it:
// the file is already the new one, and the next apply would find nothing to restart.
func TestADatabaseThatWillNotStartDoesNotKeepTheHAServiceFromItsRestart(t *testing.T) {
	a, calls, _ := haApplier(t)
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	calls.failing = map[string]error{"database-enable": errors.New("start failed")}
	c2 := pairNode()
	c2.HA.HeartbeatMS, c2.HA.DeadMS = 400, 2400
	calls.actions = nil
	if err := a.Apply(c2); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls.actions, ","); got != "enable,restart,database-enable" {
		t.Fatalf("%s", got)
	}
}

// The end of a pair: a database that will not stop is told and does not keep the file, or every apply would stop the HA service again.
func TestADatabaseThatWillNotStopDoesNotKeepTheRuntimeFile(t *testing.T) {
	a, calls, root := haApplier(t)
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	calls.failing = map[string]error{"database-disable": errors.New("stop failed")}
	if err := a.Apply(cfg(5070)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(runtimeFile(root)); !os.IsNotExist(err) {
		t.Errorf("the file is still there: %v", err)
	}
}

// The applier's unit can write where the database's file goes, and the folder is the installer's (the deploy refuses one it does not own).
func TestTheApplierCanWriteTheDatabasesFolderAndTheImageMakesItTheInstallers(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/osbc-apply.service") //nolint:gosec // fixed path of the repository
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "-/etc/valkey") {
		t.Error("osbc-apply.service cannot write /etc/valkey")
	}
	c, err := os.ReadFile("../../packaging/sbc/Containerfile") //nolint:gosec // fixed path of the repository
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"chown root:valkey /etc/valkey", "chmod 0750 /etc/valkey", "valkey-tmpfiles.conf /etc/tmpfiles.d/valkey.conf"} {
		if !strings.Contains(string(c), want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
}

// The package's tmpfiles line gives /etc/valkey to the service at every boot, which undoes the image and makes the deploy refuse the folder: the replacement keeps
// it the installer's.
func TestTheTmpfilesOfTheDatabaseKeepItsFolderTheInstallers(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/valkey-tmpfiles.conf") //nolint:gosec // fixed path of the repository
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 5 && f[1] == "/etc/valkey" {
			found = true
			// lower case: the folder only. A recursive line (Z) would change the mode of the file the deploy wrote (0644), the deploy would find it drifted at the
			// first apply after a boot and rewrite it, and a changed file restarts the signalling service.
			if f[0] != "z" || f[3] != "root" || f[4] != "valkey" || f[2] != "0750" {
				t.Errorf("%q", l)
			}
		}
	}
	if !found {
		t.Error("no line for /etc/valkey")
	}
}
