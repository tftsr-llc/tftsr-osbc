// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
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

// A pair's configuration makes the file the HA program reads and starts the service; the same again does nothing; a change is only written (the service
// watches its file and starts again when that cannot lose the role too early: internal/ha/settings.go); the end of the pair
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
	// a change of the section is written and the service is not restarted from here: on the active node that would hand the role to a standby that
	// does not have this configuration yet, and it would send the old one back
	c2 := pairNode()
	c2.HA.HeartbeatMS = 400
	c2.HA.DeadMS = 2400
	if err := a.Apply(c2); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls.actions, ",") != "enable,database-enable,enable,database-enable,enable,database-enable" {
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
	if strings.Join(calls.actions, ",") != "enable,database-enable,enable,database-enable,enable,database-enable,enable,database-enable" {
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
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable,enable,database-enable,enable,database-enable,enable,database-enable,disable,database-disable" {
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
	// the database was never started on its file by the apply that failed (nothing is noted), so the next one starts it and restarts it once, which empties nothing
	if strings.Join(calls.actions, ",") != "enable,enable,database-enable,database-restart" {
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
	if got := strings.Join(calls.actions, ","); got != "enable,enable,database-enable,database-restart,disable,disable,database-disable" {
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
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable,enable,database-enable" {
		t.Fatalf("a change of the heartbeat touched the database: %s", got)
	}
	c3 := pairNode()
	c3.HA.HeartbeatMS, c3.HA.DeadMS = 400, 2400
	c3.HA.Link = config.HAPath{Local: "172.16.0.5", Peer: "172.16.0.6"}
	c3.Interfaces[2].Addresses = []string{"172.16.0.5/30"}
	if err := a.Apply(c3); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable,enable,database-enable,enable,database-enable,database-restart" {
		t.Fatalf("%s", got)
	}
}

// A database that will not start (the address of the link is not up yet is the usual reason) does not keep the HA service from the change that was written for it:
// the file is already the new one, and the next apply would find nothing to restart.
func TestADatabaseThatWillNotStartDoesNotKeepTheHAServiceFromItsChange(t *testing.T) {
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
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable" {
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
	c, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nown /etc/valkey valkey 0750 valkey 0644\n", "valkey-tmpfiles.conf /etc/tmpfiles.d/valkey.conf"} {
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

// The database reads its file when it starts: a file that changed (the password, the address it listens on) is not in effect until it is restarted, and a file that did
// not change is no reason to cut the sessions of the peer's relay.
func TestTheSessionDatabaseIsRestartedWhenItsFileChangesAndNotOtherwise(t *testing.T) {
	a, calls, root := haApplier(t)
	pw := strings.Repeat("ab", 32)
	a.Runtime = func(config.Config) render.Runtime { return render.Runtime{SessionPassword: pw} }
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(pairNode()); err != nil { // the same again
		t.Fatal(err)
	}
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable,enable,database-enable" {
		t.Fatalf("an apply that changed nothing: %s", got)
	}
	beforeB, _ := os.ReadFile(filepath.Join(root, "etc/valkey/valkey.conf")) //nolint:gosec // test path
	before := string(beforeB)
	pw = strings.Repeat("cd", 32) // another key: another password
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	afterB, _ := os.ReadFile(filepath.Join(root, "etc/valkey/valkey.conf")) //nolint:gosec // test path
	if string(afterB) == before {
		t.Fatal("the file did not change with the password")
	}
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable,enable,database-enable,enable,database-enable,database-restart" {
		t.Fatalf("a changed file of the database: %s", got)
	}
}

// A change of the file whose restart could not be done in the apply that made it (the HA service would not enable) is done by the next apply, which finds the file
// is not the one the database started on.
func TestARestartOfTheDatabaseThatCouldNotBeDoneIsDoneByTheNextApply(t *testing.T) {
	a, calls, _ := haApplier(t)
	pw := strings.Repeat("ab", 32)
	a.Runtime = func(config.Config) render.Runtime { return render.Runtime{SessionPassword: pw} }
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	pw = strings.Repeat("cd", 32)
	calls.failing = map[string]error{"enable": errors.New("timeout")}
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	calls.failing = nil
	calls.actions = nil
	if err := a.Apply(pairNode()); err != nil { // the file is already the new one
		t.Fatal(err)
	}
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable,database-restart" {
		t.Fatalf("the restart was lost: %s", got)
	}
	calls.actions = nil
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable" {
		t.Fatalf("a restart again: %s", got)
	}
	// a restart that fails is not noted, so the next apply tries again
	pw = strings.Repeat("ef", 32)
	calls.failing = map[string]error{"database-restart": errors.New("stop failed")}
	calls.actions = nil
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	calls.failing, calls.actions = nil, nil
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls.actions, ","); got != "enable,database-enable,database-restart" {
		t.Fatalf("a failed restart was taken for done: %s", got)
	}
}

// A pair that is taken away and comes back: a database that was stopped starts on the new file as it is; one whose stop failed may still run on the old file, and
// is restarted. A node set up before the marker existed (a runtime file, no marker) and a marker that is garbage are restarted once.
func TestTheDatabaseOfAPairThatIsRemovedAndComesBackIsOnTheNewFile(t *testing.T) {
	for _, tc := range []struct {
		name         string
		failDisable  bool
		wantRestarts int
	}{{"stopped", false, 0}, {"its stop failed", true, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			a, calls, root := haApplier(t)
			pw := strings.Repeat("ab", 32)
			a.Runtime = func(config.Config) render.Runtime { return render.Runtime{SessionPassword: pw} }
			if err := a.Apply(pairNode()); err != nil {
				t.Fatal(err)
			}
			if tc.failDisable {
				calls.failing = map[string]error{"database-disable": errors.New("stop failed")}
			}
			if err := a.Apply(cfg(5070)); err != nil { // the pair ends
				t.Fatal(err)
			}
			calls.failing, calls.actions = nil, nil
			pw = strings.Repeat("cd", 32)
			if err := a.Apply(pairNode()); err != nil {
				t.Fatal(err)
			}
			n := strings.Count(strings.Join(calls.actions, ","), "database-restart")
			if n != tc.wantRestarts {
				t.Fatalf("%d restarts: %v", n, calls.actions)
			}
			if _, err := os.Stat(filepath.Join(root, databaseMarker)); err != nil {
				t.Errorf("the file the database started on is not noted: %v", err)
			}
		})
	}
}

func TestANodeWithoutAMarkerOrWithAGarbageOneIsRestartedOnceAndNotedAfterwards(t *testing.T) {
	a, calls, root := haApplier(t)
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, databaseMarker)
	for name, prep := range map[string]func(){
		"no marker":  func() { _ = os.Remove(marker) },
		"a garbage":  func() { _ = os.WriteFile(marker, []byte("not a hash"), 0o600) },
		"an empty":   func() { _ = os.WriteFile(marker, nil, 0o600) },
		"a longer":   func() { _ = os.WriteFile(marker, []byte(strings.Repeat("a", 5000)), 0o600) },
		"a link one": func() { _ = os.Remove(marker); _ = os.Symlink("/nonexistent", marker) },
	} {
		prep()
		calls.actions = nil
		if err := a.Apply(pairNode()); err != nil {
			t.Fatal(name, err)
		}
		if n := strings.Count(strings.Join(calls.actions, ","), "database-restart"); n != 1 {
			t.Errorf("%s: %d restarts: %v", name, n, calls.actions)
		}
		calls.actions = nil
		if err := a.Apply(pairNode()); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(calls.actions, ","), "database-restart") {
			t.Errorf("%s: restarted again: %v", name, calls.actions)
		}
	}
}

// A marker that cannot be kept must not make every apply restart the database (each restart empties the sessions the peer's relay keeps there).
func TestADatabaseWhoseMarkerCannotBeKeptIsNotRestartedByEveryApply(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	a, calls, root := haApplier(t)
	if err := a.Apply(pairNode()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, filepath.Dir(databaseMarker))
	if err := os.Remove(filepath.Join(root, databaseMarker)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // a test: a folder that cannot be written
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // the test's own folder
	for i := 0; i < 3; i++ {
		calls.actions = nil
		if err := a.Apply(pairNode()); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(calls.actions, ","), "database-restart") {
			t.Fatalf("apply %d restarted the database: %v", i, calls.actions)
		}
	}
}

// What an upgrade needs of a new release: every file of the running configuration, made with what the host knows (its license, the runtime), on a node that is
// quiesced, and no service of the calls touched (the upgrade restarts them itself, once the files passed the check).
func TestInstallFilesWritesWhatAnApplyWritesAndRestartsNothing(t *testing.T) {
	root := t.TempDir()
	c := pairNode()
	touched, after, ha := []string{}, 0, []string{}
	note := func(what string) func(context.Context) error {
		return func(context.Context) error { touched = append(touched, what); return nil }
	}
	a := &SystemApplier{Root: root, Entitlements: func() license.Entitlements {
		return license.Entitlements{MaxSessions: 100, Features: []license.Feature{license.FeatureCore, license.FeatureHA}}
	},
		Runtime:    func(config.Config) render.Runtime { return render.Runtime{SessionPassword: strings.Repeat("ab", 32)} },
		AfterApply: func(config.Config, render.Runtime) { after++ },
		HAService:  func(_ context.Context, what string) error { ha = append(ha, what); return nil },
		Check:      note("check"), Restart: note("restart"), Reload: note("reload"), RestartMedia: note("media"), FirewallLoad: note("firewall"), RestartJournal: note("journal"),
		LoSTSetup: note("lost"), MSRPSetup: note("msrp"), I3Setup: note("i3"), SIPRECSetup: note("siprec")}
	if err := os.MkdirAll(filepath.Join(root, haFolder), 0o755); err != nil { //nolint:gosec // like the image's
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/kamailio/dbtext"), 0o755); err != nil { //nolint:gosec // like the image's
		t.Fatal(err)
	}
	if err := deploy.SetMaintenance(root, 503); err != nil {
		t.Fatal(err)
	}
	if err := a.InstallFiles(c); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"etc/kamailio/kamailio.cfg", "etc/rtpengine/rtpengine.conf", "etc/osbc-ha-runtime/runtime.json"} {
		if !fileExists(filepath.Join(root, f)) {
			t.Errorf("%s is not there", f)
		}
	}
	if len(touched) != 0 || after != 1 || len(ha) == 0 {
		t.Errorf("touched %v, after %d, ha %v", touched, after, ha)
	}
	if code, err := deploy.ReadMaintenance(root); err != nil || code != 503 {
		t.Errorf("the quiesce of the upgrade was lifted: %d %v", code, err)
	}
	// a restart of the session database empties it: the calls that are up now would lose their media at a switchover, and whoever upgrades has to know
	a.HAService = func(_ context.Context, what string) error { ha = append(ha, what); return nil }
	if err := os.MkdirAll(filepath.Join(root, "etc/valkey"), 0o755); err != nil { //nolint:gosec // like the image's
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, databaseMarker)); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	said := captureStderr(t, func() {
		if err := a.InstallFiles(c); err != nil {
			t.Fatal(err)
		}
	})
	if !slices.Contains(ha, "database-restart") || !strings.Contains(said, "before a switchover") {
		t.Errorf("%v %q", ha, said)
	}
	a.Entitlements = nil
	if err := a.InstallFiles(c); !errors.Is(err, render.ErrNotLicensed) {
		t.Errorf("without a license: %v", err)
	}
}

func captureStderr(t *testing.T, do func()) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = f
	defer func() { os.Stderr = old }()
	do()
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A fence that names this machine would power off the node that fences: it is refused before anything is installed.
func TestAFenceOfTheNodesOwnMachineIsRefused(t *testing.T) {
	const own, peer = "4c4c4544-0042-3510-8052-b9c04f4d3033", "4c4c4544-0042-3510-8052-b9c04f4d3044"
	pve := func(uuid string) *config.HAFence {
		return &config.HAFence{Method: config.FenceProxmox, Address: "10.0.0.9", Node: "pve", VMID: 102, User: "fence@pve!osbc", CredentialsFile: "/etc/osbc-ha/fence.cred", SystemUUID: uuid} //nolint:gosec // the path of a file, no credential
	}
	ipmi := func(guid string) *config.HAFence {
		return &config.HAFence{Method: config.FenceIPMI, Address: "10.0.0.9", User: "fence", CredentialsFile: "/etc/osbc-ha/fence.cred", SystemGUID: guid} //nolint:gosec // the path of a file, no credential
	}
	for _, c := range []struct {
		name   string
		dmi    string // what the machine says of itself ("": nothing)
		fence  *config.HAFence
		refuse bool
	}{
		{"this VM", strings.ToUpper(own) + "\n", pve(own), true},
		{"this server, by its BMC", own + "\n", ipmi(own), true},
		{"this server, by a BMC that turns the first fields round", own + "\n", ipmi("44454c4c-4200-1035-8052-b9c04f4d3033"), true},
		{"the other node", own + "\n", pve(peer), false},
		{"no fence", own + "\n", nil, false},
		{"a machine that does not say what it is", "", pve(own), false},
		{"a firmware with no identity", "00000000-0000-0000-0000-000000000000\n", pve(own), false},
		{"rubbish", "x\n", pve(own), false},
	} {
		a, _, root := haApplier(t)
		if c.dmi != "" {
			d := filepath.Join(root, "sys/class/dmi/id")
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "product_uuid"), []byte(c.dmi), 0o400); err != nil {
				t.Fatal(err)
			}
		}
		cc := pairNode()
		cc.HA.Fence = c.fence
		err := a.Apply(cc)
		if got := err != nil && strings.Contains(err.Error(), "this node itself"); got != c.refuse || !c.refuse && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if _, serr := os.Stat(filepath.Join(root, haFolder, haRuntimeName)); (serr == nil) == c.refuse {
			t.Errorf("%s: the file of the service: %v", c.name, serr)
		}
		if c.refuse { // what runs already is made live again, whatever it says (a new revocation list)
			if err := a.Reapply(cc); err != nil {
				t.Errorf("%s: reapply: %v", c.name, err)
			}
		}
	}
}
