// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSetMaintenanceWritesTheStateWholeAndReadsItBack(t *testing.T) {
	root := t.TempDir()
	if code, err := ReadMaintenance(root); err != nil || code != 0 {
		t.Fatalf("no state is not quiesced: %d %v", code, err)
	}
	if err := SetMaintenance(root, 486); err != nil {
		t.Fatal(err)
	}
	if got := readMaint(t, root); got != table(t, 486) {
		t.Errorf("%q", got)
	}
	if code, err := ReadMaintenance(root); err != nil || code != 486 {
		t.Errorf("%d %v", code, err)
	}
	fi, err := os.Lstat(filepath.Join(root, maintPath))
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("the signalling service reads it: %v %v", fi, err)
	}
	if err := SetMaintenance(root, 0); err != nil {
		t.Fatal(err)
	}
	if got := readMaint(t, root); got != notQuiesced(t) {
		t.Errorf("%q", got)
	}
}

func TestSetMaintenanceRefusesACodeThatIsNotARefusal(t *testing.T) {
	root := t.TempDir()
	if err := SetMaintenance(root, 503); err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{200, 603, -1, 404} {
		if err := SetMaintenance(root, code); err == nil {
			t.Errorf("%d: accepted", code)
		}
	}
	if got := readMaint(t, root); got != quiescedTable(t) {
		t.Errorf("a refused code changed the state: %q", got)
	}
}

func TestSetMaintenanceReplacesALinkAndNeverWritesThroughIt(t *testing.T) {
	root := t.TempDir()
	if err := SetMaintenance(root, 0); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, maintPath)
	if err := os.Remove(dest); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, dest); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMaintenance(root); err == nil {
		t.Error("a link was read as the state")
	}
	if err := SetMaintenance(root, 503); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(other); string(b) != "untouched" { //nolint:gosec // the test's own file
		t.Errorf("written through the link: %q", b)
	}
	if got := readMaint(t, root); got != quiescedTable(t) {
		t.Errorf("%q", got)
	}
}

// A damaged state is not read as "not quiesced": whoever asks whether the SBC may join a pair must not get a no from a file it cannot read.
func TestReadMaintenanceDoesNotGuessAboutADamagedState(t *testing.T) {
	root := t.TempDir()
	if err := SetMaintenance(root, 503); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, maintPath), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := ReadMaintenance(root); err == nil {
		t.Errorf("read as %d", code)
	}
}

// The repair before a start of the signalling service and the writer of the state take turns.
func TestTheRepairWaitsForTheWriterOfTheState(t *testing.T) {
	root := t.TempDir()
	if err := SetMaintenance(root, 0); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockFile(root, stateLock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { _, err := RepairState(root); done <- err }()
	go func() { done <- SetMaintenance(root, 503) }()
	select {
	case err := <-done:
		t.Fatalf("did not wait for the lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestThePairLockIsHeldByOneAtATime(t *testing.T) {
	root := t.TempDir()
	unlock, err := LockPair(root, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockPair(root, 200*time.Millisecond); err == nil {
		t.Fatal("two held it")
	}
	// the state can still be written while the pair lock is held: an apply holds it and installs
	if err := SetMaintenance(root, 0); err != nil {
		t.Fatal(err)
	}
	unlock()
	again, err := LockPair(root, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	again()
}
