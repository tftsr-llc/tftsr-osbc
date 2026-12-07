// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func table(t *testing.T, code int) string {
	t.Helper()
	s, err := render.MaintenanceTable(code)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func notQuiesced(t *testing.T) string   { return table(t, 0) }
func quiescedTable(t *testing.T) string { return table(t, 503) }

const maintPath = "etc/kamailio/dbtext/osbc_maint"

func readMaint(t *testing.T, root string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, maintPath)) //nolint:gosec // a path under the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The table of the quiesce state belongs to the operator once it exists: an apply or its rollback must not end a quiesce.
func TestTheMaintenanceStateOutlivesAnApplyAndARollback(t *testing.T) {
	root := t.TempDir()
	set := files()
	set["maint.dbtext"] = notQuiesced(t)
	if _, err := Install(root, set); err != nil {
		t.Fatal(err)
	}
	if got := readMaint(t, root); got != notQuiesced(t) {
		t.Fatalf("a missing table is created: %q", got)
	}
	snap, err := Snapshot(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap["maint.dbtext"]; ok {
		t.Error("a snapshot must not hold the quiesce state")
	}
	if err := os.WriteFile(filepath.Join(root, maintPath), []byte(quiescedTable(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(root, set); err != nil {
		t.Fatal(err)
	}
	if got := readMaint(t, root); got != quiescedTable(t) {
		t.Errorf("an apply overwrote the state: %q", got)
	}
	delete(set, "maint.dbtext")
	if _, err := Install(root, set); err != nil {
		t.Fatal(err)
	}
	if err := Restore(root, snap); err != nil {
		t.Fatal(err)
	}
	if got := readMaint(t, root); got != quiescedTable(t) {
		t.Errorf("a rollback or an older file set changed the state: %q", got)
	}
}

// A table the signalling service cannot read stops it from starting, so a damaged one is replaced by one that takes calls.
func TestADamagedStateFileIsReplacedByOneThatTakesCalls(t *testing.T) {
	for name, damaged := range map[string]string{
		"empty": "", "truncated": quiescedTable(t)[:len(quiescedTable(t))-6], "crlf": "id(int,auto)\r\n", "other code": quiescedTable(t) + "x",
	} {
		root := t.TempDir()
		set := files()
		set["maint.dbtext"] = notQuiesced(t)
		if _, err := Install(root, set); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, maintPath), []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		replaced, err := RepairState(root)
		if err != nil || !replaced || readMaint(t, root) != notQuiesced(t) {
			t.Errorf("%s: replaced=%v err=%v %q", name, replaced, err, readMaint(t, root))
		}
		if err := os.WriteFile(filepath.Join(root, maintPath), []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Install(root, set); err != nil || readMaint(t, root) != notQuiesced(t) {
			t.Errorf("%s: an apply did not repair it: %v %q", name, err, readMaint(t, root))
		}
	}
}

func TestRepairKeepsAGoodStateAndSetsItsMode(t *testing.T) {
	root := t.TempDir()
	set := files()
	set["maint.dbtext"] = notQuiesced(t)
	if _, err := Install(root, set); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, maintPath)
	if err := os.WriteFile(p, []byte(quiescedTable(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o666); err != nil { //nolint:gosec // the wrong mode is the point
		t.Fatal(err)
	}
	replaced, err := RepairState(root)
	fi, serr := os.Lstat(p)
	if err != nil || serr != nil || replaced || readMaint(t, root) != quiescedTable(t) || fi.Mode().Perm() != fileMode {
		t.Errorf("replaced=%v err=%v %v %q %v", replaced, err, serr, readMaint(t, root), fi.Mode())
	}
}

// A link is replaced, never followed, and does not stop later applies.
func TestAStateThatIsALinkIsReplaced(t *testing.T) {
	root := t.TempDir()
	set := files()
	set["maint.dbtext"] = notQuiesced(t)
	if _, err := Install(root, set); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, maintPath)
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, p); err != nil {
		t.Fatal(err)
	}
	if _, err := Snapshot(root); err != nil {
		t.Fatalf("a snapshot refused for a file it does not hold: %v", err)
	}
	if _, err := Install(root, set); err != nil || readMaint(t, root) != notQuiesced(t) {
		t.Fatalf("%v", err)
	}
	if b, _ := os.ReadFile(other); string(b) != "untouched" { //nolint:gosec // a path of this test
		t.Error("the link was written through")
	}
}

// The running service has its state in memory, so writing the file is no reason to restart it (a restart drops calls).
func TestTheStateFileIsNotReportedAsAChange(t *testing.T) {
	root := t.TempDir()
	set := files()
	set["maint.dbtext"] = notQuiesced(t)
	if _, err := Install(root, set); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, maintPath)); err != nil {
		t.Fatal(err)
	}
	changed, err := Install(root, set)
	if err != nil || slices.Contains(changed, "maint.dbtext") || len(changed) != 0 {
		t.Errorf("changed=%v err=%v", changed, err)
	}
}

// A good state is not written again: a write of what was read a moment ago could undo a quiesce or a resume made in between.
func TestRepairDoesNotRewriteAGoodState(t *testing.T) {
	root := t.TempDir()
	set := files()
	set["maint.dbtext"] = notQuiesced(t)
	if _, err := Install(root, set); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, maintPath)
	if err := os.Chmod(p, 0o666); err != nil { //nolint:gosec // the wrong mode is the point
		t.Fatal(err)
	}
	before, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RepairState(root); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(p)
	if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != fileMode {
		t.Errorf("rewritten or the mode left: %v %v", err, after.Mode())
	}
}

func TestAStateThatIsADirectoryIsMovedAside(t *testing.T) {
	root := t.TempDir()
	set := files()
	set["maint.dbtext"] = notQuiesced(t)
	if _, err := Install(root, set); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, maintPath)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	replaced, err := RepairState(root)
	if err != nil || !replaced || readMaint(t, root) != notQuiesced(t) {
		t.Errorf("replaced=%v err=%v", replaced, err)
	}
}
