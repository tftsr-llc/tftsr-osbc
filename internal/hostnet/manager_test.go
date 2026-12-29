// SPDX-License-Identifier: AGPL-3.0-only

package hostnet

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

type lab struct {
	t       *testing.T
	m       *Manager
	dir, st string
	cmds    []string
	failOn  string // a command (as text) that fails
	onCmd   func(string)
	n       int
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{t: t, dir: filepath.Join(t.TempDir(), "system-connections"), st: filepath.Join(t.TempDir(), "state")}
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l.m = &Manager{Dir: l.dir, StateDir: l.st, Window: 90 * time.Second, RevertCommand: []string{"/usr/sbin/osbc-apply", "hostnet-revert"},
		Run: func(_ context.Context, argv []string) error {
			c := strings.Join(argv, " ")
			l.cmds = append(l.cmds, c)
			if l.onCmd != nil {
				l.onCmd(c)
			}
			if l.failOn != "" && strings.Contains(c, l.failOn) {
				return errors.New("failed: " + c)
			}
			return nil
		}}
	return l
}

func (l *lab) file(n string) string {
	b, err := os.ReadFile(filepath.Join(l.dir, FileName(n))) //nolint:gosec // test path
	if err != nil {
		return ""
	}
	return string(b)
}

func twoLinks() []config.Interface {
	return []config.Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, Gateway: "10.0.0.1", AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24"}, DefaultRoute: true, Gateway: "192.0.2.1"},
	}
}

func (l *lab) apply(links []config.Interface) Pending {
	l.t.Helper()
	l.n++
	p, err := l.m.Apply(context.Background(), links, fmt.Sprintf("tag-%d", l.n))
	if err != nil {
		l.t.Fatal(err)
	}
	return p
}

func TestAnApplyArmsTheTimerBeforeItChangesAnything(t *testing.T) {
	l := newLab(t)
	l.onCmd = func(c string) {
		if strings.Contains(c, "nmcli") && !strings.Contains(strings.Join(l.cmds, "\n"), "systemd-run") {
			t.Errorf("%s ran before the timer was armed", c)
		}
		if strings.Contains(c, "systemd-run") {
			if l.file("eno1") != "" {
				t.Error("a keyfile was written before the timer was armed")
			}
			if _, err := os.Stat(filepath.Join(l.st, "pending.json")); err != nil {
				t.Errorf("the pending marker is not there when the timer is armed: %v", err)
			}
		}
	}
	p := l.apply(twoLinks())
	if p.Tag != "tag-1" {
		t.Fatalf("tag %q", p.Tag)
	}
	joined := strings.Join(l.cmds, "\n")
	for _, want := range []string{"systemd-run --on-active=90s --unit=osbc-hostnet-revert --collect", "/usr/sbin/osbc-apply hostnet-revert", "nmcli connection reload"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %q in\n%s", want, joined)
		}
	}
	if !strings.Contains(l.file("eno1"), "address1=10.0.0.5/24,10.0.0.1") {
		t.Errorf("keyfile:\n%s", l.file("eno1"))
	}
	fi, err := os.Stat(filepath.Join(l.dir, FileName("eno1")))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode: %v %v", fi, err)
	}
}

func TestConfirmingTheRightGenerationDisarmsTheTimerAndAWrongOneDoesNot(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	if err := l.m.Confirm(context.Background(), "tag-other"); err == nil {
		t.Fatal("a confirmation of another generation was accepted (a replayed or stale one)")
	}
	if _, ok, _ := l.m.Pending(); !ok {
		t.Fatal("the marker went away")
	}
	l.cmds = nil
	if err := l.m.Confirm(context.Background(), p.Tag); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := l.m.Pending(); ok {
		t.Error("the marker stays after the confirmation: the next boot would revert it")
	}
	if !strings.Contains(strings.Join(l.cmds, "\n"), "systemctl stop osbc-hostnet-revert.timer") {
		t.Errorf("the timer was not stopped: %v", l.cmds)
	}
	if err := l.m.Confirm(context.Background(), p.Tag); err != nil {
		t.Errorf("a repeated confirmation with nothing waiting does nothing: %v", err)
	}
}

func TestRevertingPutsBackTheFilesAndRemovesTheNewOnes(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	if err := l.m.Confirm(context.Background(), p.Tag); err != nil {
		t.Fatal(err)
	}
	before1 := l.file("eno1")
	// a second model: eno1 changes, eno2 goes away, eno3 is new
	next := []config.Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.6/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno3", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24"}},
	}
	l.apply(next)
	if l.file("eno2") != "" || l.file("eno3") == "" || l.file("eno1") == before1 {
		t.Fatal("the second apply did not do what it should")
	}
	l.cmds = nil
	if err := l.m.Revert(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.file("eno1") != before1 || l.file("eno2") == "" || l.file("eno3") != "" {
		t.Errorf("not back: eno1 same=%v eno2 present=%v eno3 present=%v", l.file("eno1") == before1, l.file("eno2") != "", l.file("eno3") != "")
	}
	if _, ok, _ := l.m.Pending(); ok {
		t.Error("the marker stays after the revert")
	}
	if err := l.m.Revert(context.Background()); err != nil {
		t.Errorf("a revert with nothing pending must do nothing: %v", err)
	}
	// the connections of the model are reloaded, the new one deleted by its UUID
	joined := strings.Join(l.cmds, "\n")
	if !strings.Contains(joined, "nmcli connection delete uuid "+UUID("eno3")) || !strings.Contains(joined, "nmcli connection reload") {
		t.Errorf("%s", joined)
	}
}

func TestACommandThatFailsRevertsAtOnceAndReportsIt(t *testing.T) {
	l := newLab(t)
	l.failOn = "nmcli connection up"
	if _, err := l.m.Apply(context.Background(), twoLinks(), "t"); err == nil {
		t.Fatal("a failed activation was taken for success")
	}
	if l.file("eno1") != "" || l.file("eno2") != "" {
		t.Error("the keyfiles of the failed change stay")
	}
	if _, ok, _ := l.m.Pending(); ok {
		t.Error("a marker stays for a change that was undone")
	}
}

func TestAConnectionOfTheAdministratorIsNeverTakenForOurs(t *testing.T) {
	l := newLab(t)
	mine := filepath.Join(l.dir, FileName("eno1"))
	if err := os.WriteFile(mine, []byte("[connection]\nid=osbc-eno1\nuuid=11111111-1111-1111-1111-111111111111\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.m.Apply(context.Background(), twoLinks(), "t"); err == nil {
		t.Fatal("a keyfile the SBC did not make was overwritten")
	}
	b, _ := os.ReadFile(mine) //nolint:gosec // test path
	if !strings.Contains(string(b), "1111-1111") {
		t.Error("the administrator's keyfile was changed")
	}
	// and when it is not in the model any more it is left alone too
	l2 := newLab(t)
	p := l2.apply(twoLinks())
	_ = l2.m.Confirm(context.Background(), p.Tag)
	other := filepath.Join(l2.dir, "osbc-handmade.nmconnection")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	l2.apply([]config.Interface{twoLinks()[1]})
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a file with our prefix that is not ours was removed: %v", err)
	}
}

func TestADamagedRecordStopsEveryChangeUntilTheOperatorAdopts(t *testing.T) {
	l := newLab(t)
	l.apply(twoLinks())
	if err := l.m.Confirm(context.Background(), "tag-1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.st, "record.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.m.Apply(context.Background(), twoLinks(), "t"); err == nil || !strings.Contains(err.Error(), "record") {
		t.Fatalf("an apply went on with a record it cannot read: %v", err)
	}
	if err := os.Remove(filepath.Join(l.st, "record.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.m.Apply(context.Background(), twoLinks(), "t"); err == nil {
		t.Fatal("a lost record was rebuilt by matching names")
	}
}

func TestAnEmptyModelLeavesTheHostAlone(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	l.cmds = nil
	if _, err := l.m.Apply(context.Background(), nil, "t"); err != nil {
		t.Fatal(err)
	}
	if l.file("eno1") == "" || len(l.cmds) != 0 {
		t.Errorf("an empty model deleted what the SBC made: %v", l.cmds)
	}
}

func TestAnApplyWhileOneWaitsUndoesItFirstAndGoesOnFromWhatWasConfirmed(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	confirmed := l.file("eno1")
	bad := []config.Interface{{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.99/24"}, AllowedSources: []string{"10.0.0.0/24"}}}
	l.apply(bad) // waits for its confirmation
	// the revert of a commit nobody confirmed applies the previous configuration: the model the host had
	q, err := l.m.Apply(context.Background(), twoLinks(), "tag-back")
	if err != nil {
		t.Fatal(err)
	}
	if q.Tag != "" {
		t.Errorf("going back to the confirmed model needs no new confirmation: %+v", q)
	}
	if l.file("eno1") != confirmed || l.file("eno2") == "" {
		t.Error("not back on the confirmed model")
	}
	if _, ok, _ := l.m.Pending(); ok {
		t.Error("a marker stays")
	}
}

func TestAnUnchangedModelChangesNothing(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	l.cmds = nil
	q, err := l.m.Apply(context.Background(), twoLinks(), "t")
	if err != nil || len(l.cmds) != 0 || q.Tag != "" {
		t.Fatalf("an identical model: %v %v %+v", l.cmds, err, q)
	}
}

func TestARevertBeforeNetworkManagerRunsOnlyPutsTheFilesBack(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	next := []config.Interface{{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.6/24"}, AllowedSources: []string{"10.0.0.0/24"}}}
	before := l.file("eno1")
	l.apply(next)
	l.cmds = nil
	l.m.FilesOnly = true // the unit that runs at boot, before NetworkManager: it reads the files when it starts
	if err := l.m.Revert(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(l.cmds) != 0 {
		t.Errorf("commands ran with no NetworkManager to talk to: %v", l.cmds)
	}
	if l.file("eno1") != before || l.file("eno2") == "" {
		t.Error("the files are not back")
	}
	if _, ok, _ := l.m.Pending(); ok {
		t.Error("the marker stays")
	}
}

func TestAConnectionNetworkManagerNoLongerHasIsAlreadyGone(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	l.failOn = "connection delete" // the reload that follows the removal of a keyfile already dropped the profile
	l.m.Run = func(ctx context.Context, argv []string) error {
		if strings.Contains(strings.Join(argv, " "), "connection delete") {
			return errors.New("Error: unknown connection 'x'")
		}
		return nil
	}
	if _, err := l.m.Apply(context.Background(), []config.Interface{twoLinks()[1]}, "tag-2"); err != nil {
		t.Fatalf("a profile that is already gone failed the change: %v", err)
	}
}

// ---- the findings of the security review of slice 3 ----

func TestAnEmptyModelStillRevertsAChangeThatWaits(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	l.apply([]config.Interface{{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.9/24"}, AllowedSources: []string{"10.0.0.0/24"}}}) // waits
	// the revert of a commit that was made on a configuration with no interfaces applies that configuration: no interfaces
	if _, err := l.m.Apply(context.Background(), nil, "tag-empty"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := l.m.Pending(); ok {
		t.Error("the change that waited is still pending: the host stays on the network of a commit that was reverted")
	}
	if !strings.Contains(l.file("eno1"), "10.0.0.5/24") {
		t.Errorf("the confirmed network is not back:\n%s", l.file("eno1"))
	}
}

func TestFilesMadeByAChangeThatFailedBetweenTheKeyfilesAndTheRecordAreRemoved(t *testing.T) {
	l := newLab(t)
	l.onCmd = func(c string) {
		if strings.HasPrefix(c, "systemd-run") {
			// the record cannot be written: something that is not a file is where it goes (the timer is armed before anything is written)
			_ = os.MkdirAll(filepath.Join(l.st, "record.json", "x"), 0o700)
		}
	}
	if _, err := l.m.Apply(context.Background(), twoLinks(), "t1"); err == nil {
		t.Fatal("a change whose record could not be kept was taken for success")
	}
	_ = os.RemoveAll(filepath.Join(l.st, "record.json"))
	if l.file("eno1") != "" || l.file("eno2") != "" {
		t.Errorf("keyfiles made by a failed change stay: NetworkManager activates them and every later change is refused")
	}
}

func TestARevertThatCreatedFilesRemovesThemWhateverTheRecordSays(t *testing.T) {
	l := newLab(t)
	l.apply(twoLinks()) // pending; the record already lists both
	_ = os.Remove(filepath.Join(l.st, "record.json"))
	if err := l.m.Revert(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.file("eno1") != "" || l.file("eno2") != "" {
		t.Error("the files of the change stay because the record was lost")
	}
}

func TestAConfirmationOfAChangeTheHostAlreadyRevertedIsRefused(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	q := l.apply([]config.Interface{{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.9/24"}, AllowedSources: []string{"10.0.0.0/24"}}})
	if err := l.m.Revert(context.Background()); err != nil { // the timer, or the boot unit, before the operator confirmed
		t.Fatal(err)
	}
	if err := l.m.Confirm(context.Background(), q.Tag); err == nil {
		t.Fatal("the operator's confirmation of a change that was reverted was taken for success")
	}
	// a confirmation of what stands is harmless, and so is one of a change that needed no change of the network
	if err := l.m.Confirm(context.Background(), p.Tag); err != nil {
		t.Errorf("the confirmed one: %v", err)
	}
	r, err := l.m.Apply(context.Background(), twoLinks(), "tag-same")
	if err != nil || r.Tag != "" {
		t.Fatalf("%v %+v", err, r)
	}
	if err := l.m.Confirm(context.Background(), "tag-same"); err != nil {
		t.Errorf("a configuration that left the network as it was: %v", err)
	}
}

func TestTwoProcessesNeverRunAChangeAndARevertAtTheSameTime(t *testing.T) {
	l := newLab(t)
	l.apply(twoLinks())
	other := &Manager{Dir: l.m.Dir, StateDir: l.m.StateDir, Window: l.m.Window, RevertCommand: l.m.RevertCommand, Run: l.m.Run}
	entered := make(chan struct{})
	release := make(chan struct{})
	l.onCmd = func(c string) {
		if strings.Contains(c, "nmcli connection reload") {
			select {
			case entered <- struct{}{}:
				<-release
			default:
			}
		}
	}
	done := make(chan error, 1)
	go func() { done <- l.m.Revert(context.Background()) }() // the timer's revert, in the middle of its work
	<-entered
	got := make(chan error, 1)
	go func() { got <- other.Confirm(context.Background(), "tag-1") }() // another process's confirmation
	select {
	case err := <-got:
		t.Fatalf("a confirmation ran while a revert was half done: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-got; err == nil {
		t.Error("the confirmation of the change that was reverted was accepted")
	}
}

func TestAnExpiredContextDoesNotStopTheRevertOfAFailedChange(t *testing.T) {
	l := newLab(t)
	ctx, cancel := context.WithCancel(context.Background())
	l.m.Run = func(c context.Context, argv []string) error {
		cmd := strings.Join(argv, " ")
		if strings.Contains(cmd, "connection up") {
			cancel() // the deadline of the apply passes during an activation
			return errors.New("timed out")
		}
		if c.Err() != nil && strings.HasPrefix(cmd, "nmcli") {
			return errors.New("the revert ran with the context of the apply that had expired")
		}
		return nil
	}
	_, err := l.m.Apply(ctx, twoLinks(), "t")
	if err == nil || strings.Contains(err.Error(), "could not be undone") {
		t.Fatalf("%v", err)
	}
	if l.file("eno1") != "" {
		t.Error("the files stay")
	}
}

func TestARevertBringsTheLinksUpInTheOrderTheyDependOnEachOther(t *testing.T) {
	l := newLab(t)
	model := []config.Interface{
		{Name: "eno1", Kind: "ethernet"},
		{Name: "bond0", Kind: "bond", Members: []string{"eno1"}, Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno3", Kind: "ethernet"},
		{Name: "eno3.100", Kind: "vlan", Parent: "eno3", VLANID: 100, Role: "service", Addresses: []string{"192.0.2.10/24"}},
	}
	p := l.apply(model)
	_ = l.m.Confirm(context.Background(), p.Tag)
	l.apply([]config.Interface{{Name: "eno3", Kind: "ethernet"}, {Name: "eno3.100", Kind: "vlan", Parent: "eno3", VLANID: 100, Role: "service", Addresses: []string{"192.0.2.99/24"}}})
	l.cmds = nil
	if err := l.m.Revert(context.Background()); err != nil {
		t.Fatal(err)
	}
	var ups []string
	for _, c := range l.cmds {
		if strings.Contains(c, "connection up") {
			ups = append(ups, c)
		}
	}
	idx := func(name string) int {
		for i, c := range ups {
			if strings.HasSuffix(c, UUID(name)) {
				return i
			}
		}
		return -1
	}
	if idx("bond0") < 0 || idx("eno3.100") < 0 || idx("bond0") > idx("eno1") || idx("eno3") > idx("eno3.100") {
		t.Errorf("order %v", ups)
	}
}

func TestALinkThatCannotComeUpDoesNotStopTheChangeUnlessItCarriesAddresses(t *testing.T) {
	l := newLab(t)
	model := []config.Interface{
		{Name: "eno1", Kind: "ethernet"}, // a bond member with no carrier
		{Name: "bond0", Kind: "bond", Members: []string{"eno1"}, Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
	}
	l.m.Run = func(_ context.Context, argv []string) error {
		if strings.Contains(strings.Join(argv, " "), "connection up uuid "+UUID("eno1")) {
			return errors.New("Error: Connection activation failed: No suitable device found for this connection (device eno1 not available because the device has no carrier)")
		}
		return nil
	}
	if _, err := l.m.Apply(context.Background(), model, "t"); err != nil {
		t.Fatalf("a member without carrier failed the whole change: %v", err)
	}
	l2 := newLab(t)
	l2.failOn = "connection up uuid " + UUID("bond0")
	if _, err := l2.m.Apply(context.Background(), model, "t"); err == nil {
		t.Fatal("a link with an address that cannot come up was taken for success")
	}
}

func TestAMissingConnectionIsRecognisedByNmclisExitStatusNotItsWording(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	l.m.Run = func(_ context.Context, argv []string) error {
		if strings.Contains(strings.Join(argv, " "), "connection delete") {
			return exitErr(10) // "Error: the connection does not exist", in the language of the host
		}
		return nil
	}
	if _, err := l.m.Apply(context.Background(), []config.Interface{twoLinks()[1]}, "t2"); err != nil {
		t.Fatalf("%v", err)
	}
}

type exitErr int

func (e exitErr) Error() string { return "nmcli: exit status " + strconv.Itoa(int(e)) }
func (e exitErr) ExitCode() int { return int(e) }

func TestADamagedMarkerIsMovedAsideSoTheNextChangeIsNotBlockedForGood(t *testing.T) {
	l := newLab(t)
	if err := os.MkdirAll(l.st, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.st, "pending.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.m.Revert(context.Background()); err == nil {
		t.Fatal("a damaged marker was taken for no marker")
	}
	if _, err := l.m.Apply(context.Background(), twoLinks(), "t"); err != nil {
		t.Fatalf("the damaged marker blocks every change: %v", err)
	}
	if m, _ := filepath.Glob(filepath.Join(l.st, "pending.json.damaged-*")); len(m) != 1 {
		t.Errorf("the damaged marker is not kept for the operator: %v", m)
	}
}

func TestAMarkerThatNamesFilesOrRecordsThatAreNotOursIsRefused(t *testing.T) {
	for name, mk := range map[string]string{
		"a file that is not a keyfile of ours": `{"tag":"x","previous_files":{"osbc-../../etc/passwd":"x"},"previous_record":{"links":{}}}`,
		"a file of a link not in the record":   `{"tag":"x","previous_files":{"osbc-zzz.nmconnection":"x"},"previous_record":{"links":{}}}`,
		"a record entry that is not ours":      `{"tag":"x","previous_files":{},"previous_record":{"links":{"eno1":{"file":"other","uuid":"u"}}}}`,
	} {
		l := newLab(t)
		_ = os.MkdirAll(l.st, 0o700)
		_ = os.WriteFile(filepath.Join(l.st, "pending.json"), []byte(mk), 0o600)
		if err := l.m.Revert(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(filepath.Join(l.dir, "osbc-zzz.nmconnection")); err == nil {
			t.Errorf("%s: written", name)
		}
	}
}

func TestTheTimerIsStoppedBeforeItIsArmedAndRunsSandboxed(t *testing.T) {
	l := newLab(t)
	l.apply(twoLinks())
	var stop, arm = -1, -1
	for i, c := range l.cmds {
		if strings.Contains(c, "systemctl stop osbc-hostnet-revert.timer") && stop < 0 {
			stop = i
		}
		if strings.HasPrefix(c, "systemd-run") {
			arm = i
			for _, want := range []string{"-p ProtectSystem=strict", "-p NoNewPrivileges=yes", "-p ReadWritePaths=" + l.dir + " " + l.st} {
				if !strings.Contains(c, want) {
					t.Errorf("the revert unit lacks %q: %s", want, c)
				}
			}
		}
	}
	if stop < 0 || arm < 0 || stop > arm {
		t.Errorf("a timer that elapsed and stays loaded would stop the next change: %v", l.cmds)
	}
}

func TestAFailedTimerRevertIsTriedAgainSoonOnAnotherUnit(t *testing.T) {
	l := newLab(t)
	if err := l.m.ArmRetry(context.Background(), time.Minute, "tag-1"); err != nil {
		t.Fatal(err)
	}
	if got := l.cmds[len(l.cmds)-1]; !strings.Contains(got, "--on-active=60s") || !strings.Contains(got, "--unit=osbc-hostnet-revert-retry") {
		t.Errorf("%s", got)
	}
}

func TestAGatewayWithAZoneOrNewlineIsNotWritten(t *testing.T) {
	m := model()
	m[4].Gateway6 = "fe80::1%x\n[ipv6]\nmethod=auto"
	if _, err := Keyfiles(m); err == nil {
		t.Fatal("a zone with a newline went into a keyfile")
	}
	m = model()
	m[2].Members = []string{"eno1\n[x]", "eno2"}
	if _, err := Keyfiles(m); err == nil {
		t.Fatal("a member name with a newline went into a keyfile")
	}
}

func TestANICTheHostDoesNotHaveOrWithAnotherAddressIsRefusedWithNothingChanged(t *testing.T) {
	l := newLab(t)
	nics := map[string]string{"eno1": "ac:1f:6b:00:00:01", "eno2": "ac:1f:6b:00:00:02"}
	l.m.Lookup = func(n string) (string, error) {
		if mac, ok := nics[n]; ok {
			return mac, nil
		}
		return "", errors.New("no such network interface")
	}
	if _, err := l.m.Apply(context.Background(), twoLinks(), "t"); err != nil {
		t.Fatal(err)
	}
	l2 := newLab(t)
	l2.m.Lookup = l.m.Lookup
	m := twoLinks()
	m[1].Name = "eno9"
	if _, err := l2.m.Apply(context.Background(), m, "t"); err == nil || !strings.Contains(err.Error(), "eno9") {
		t.Fatalf("a NIC the host does not have: %v", err)
	}
	if len(l2.cmds) != 0 || l2.file("eno1") != "" {
		t.Errorf("something was done for a model the host cannot take: %v", l2.cmds)
	}
	l3 := newLab(t)
	l3.m.Lookup = l.m.Lookup
	m = twoLinks()
	m[0].MAC = "ac:1f:6b:00:00:99"
	if _, err := l3.m.Apply(context.Background(), m, "t"); err == nil {
		t.Fatal("a NIC with another hardware address than the pinned one")
	}
}

// ---- the second review of slice 3 ----

func TestTheCheckOfAPinnedMACReadsThePermanentAddressOfABondMember(t *testing.T) {
	sys := t.TempDir()
	// eno2 is a member of a bond: the kernel gave it the bond's address, and its own is in bonding_slave
	if err := os.MkdirAll(filepath.Join(sys, "eno2", "bonding_slave"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sys, "eno2", "bonding_slave", "perm_hwaddr"), []byte("ac:1f:6b:00:00:02\n"), 0o644); err != nil { //nolint:gosec // a test file
		t.Fatal(err)
	}
	if got := permanentMAC(sys, "eno2", "ac:1f:6b:00:00:01"); got != "ac:1f:6b:00:00:02" {
		t.Errorf("a member with the bond's address: %q", got)
	}
	if got := permanentMAC(sys, "eno7", "ac:1f:6b:00:00:07"); got != "ac:1f:6b:00:00:07" {
		t.Errorf("a NIC that is no member: %q", got)
	}
}

func TestTheNICsAreCheckedOnlyForLinksThatChange(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	// the host lost a NIC since: going back to a model that is already there (what a revert does) must not be refused for it
	l.m.Lookup = func(string) (string, error) { return "", errors.New("no such network interface") }
	if _, err := l.m.Apply(context.Background(), twoLinks(), "t2"); err != nil {
		t.Fatalf("a model with no change was refused for a NIC: %v", err)
	}
}

func TestARevertWhoseActivationFailsStillEndsAndDoesNotBlockTheNextChange(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	l.apply([]config.Interface{{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.9/24"}, AllowedSources: []string{"10.0.0.0/24"}}})
	l.failOn = "connection up" // the previous network's link cannot be activated any more
	if err := l.m.Revert(context.Background()); err != nil {
		t.Fatalf("the files are back and the profiles are loaded: the marker goes, and the activation is a warning: %v", err)
	}
	if _, ok, _ := l.m.Pending(); ok {
		t.Fatal("the marker stays after the files were put back: every later change would start by trying the same revert again")
	}
}

func TestARevertRemovesWhatTheChangeCreatedEvenIfTheRecordHadTheLink(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	if err := os.Remove(filepath.Join(l.dir, FileName("eno1"))); err != nil { // the administrator deleted the profile; the record still names it
		t.Fatal(err)
	}
	q := l.apply([]config.Interface{twoLinks()[0], twoLinks()[1]})
	if q.Tag == "" || l.file("eno1") == "" {
		t.Fatal("the change did not make the file")
	}
	if err := l.m.Revert(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.file("eno1") != "" {
		t.Error("the file the unconfirmed change made stays and comes up at boot")
	}
}

func TestATimerRevertOnlyRevertsTheChangeItWasArmedFor(t *testing.T) {
	l := newLab(t)
	l.apply(twoLinks()) // tag-1
	if err := l.m.RevertIf(context.Background(), "tag-other"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := l.m.Pending(); !ok {
		t.Fatal("a stale timer reverted a later change")
	}
	if err := l.m.RevertIf(context.Background(), "tag-1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := l.m.Pending(); ok {
		t.Error("the change the timer was armed for was not reverted")
	}
	// the timer is armed with the tag
	l2 := newLab(t)
	l2.apply(twoLinks())
	var arm string
	for _, c := range l2.cmds {
		if strings.HasPrefix(c, "systemd-run") {
			arm = c
		}
	}
	if !strings.Contains(arm, "hostnet-revert -tag tag-1") {
		t.Errorf("%s", arm)
	}
}

func TestEveryChangeAndConfirmationStopsTheRetryTimerToo(t *testing.T) {
	l := newLab(t)
	p := l.apply(twoLinks())
	_ = l.m.Confirm(context.Background(), p.Tag)
	joined := strings.Join(l.cmds, "\n")
	if strings.Count(joined, "systemctl stop osbc-hostnet-revert-retry*.timer") < 2 {
		t.Errorf("a retry armed for an earlier change could revert this one:\n%s", joined)
	}
}

func TestAnErrorThatIsNotAMissingDeviceFailsTheChangeEvenOnALinkWithNoAddress(t *testing.T) {
	l := newLab(t)
	model := []config.Interface{
		{Name: "eno1", Kind: "ethernet"},
		{Name: "bond0", Kind: "bond", Members: []string{"eno1"}, Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
	}
	l.m.Run = func(_ context.Context, argv []string) error {
		if strings.Contains(strings.Join(argv, " "), "connection up uuid "+UUID("eno1")) {
			return errors.New("Error: Connection activation failed: Timeout expired (90 seconds)")
		}
		return nil
	}
	if _, err := l.m.Apply(context.Background(), model, "t"); err == nil {
		t.Fatal("a timeout on a member was taken for a member with no carrier")
	}
}

func TestTheTimersUnitHasNoCapabilityAndTheDirectoriesOfTheManager(t *testing.T) {
	l := newLab(t)
	l.apply(twoLinks())
	var arm string
	for _, c := range l.cmds {
		if strings.HasPrefix(c, "systemd-run") {
			arm = c
		}
	}
	for _, want := range []string{"-p CapabilityBoundingSet=", "-p RestrictAddressFamilies=AF_UNIX"} {
		if !strings.Contains(arm, want) {
			t.Errorf("the revert unit lacks %q: %s", want, arm)
		}
	}
	m := NewManager("/srv/x", "/srv/state")
	if got := strings.Join(m.RevertCommand, " "); got != "/usr/sbin/osbc-apply hostnet-revert -root /srv/x -state-dir /srv/state" {
		t.Errorf("a timer that reverts the default directories instead of the manager's: %q", got)
	}
}

// What WouldChange says is what Apply then does, and asking changes nothing.
func TestWouldChange(t *testing.T) {
	l := newLab(t)
	ask := func(links []config.Interface) bool {
		t.Helper()
		before := len(l.cmds)
		would, err := l.m.WouldChange(links)
		if err != nil {
			t.Fatal(err)
		}
		if len(l.cmds) != before {
			t.Error("asking ran a command")
		}
		return would
	}
	if ask(nil) {
		t.Error("no model leaves the host alone")
	}
	if !ask(twoLinks()) || l.file("eno1") != "" {
		t.Error("the first model is a change, and asking writes nothing")
	}
	p := l.apply(twoLinks())
	if !ask(twoLinks()) {
		t.Error("a change that waits for its confirmation is undone by the next apply")
	}
	if err := l.m.Confirm(context.Background(), p.Tag); err != nil {
		t.Fatal(err)
	}
	if ask(twoLinks()) {
		t.Error("the host has this network")
	}
	other := twoLinks()
	other[1].Addresses = []string{"192.0.2.11/24"}
	if !ask(other) || !ask(twoLinks()[:1]) {
		t.Error("another address, or a link less, is a change")
	}
}
