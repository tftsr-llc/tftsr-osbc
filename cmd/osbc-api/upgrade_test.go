// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpgradeRoutesExistOnlyWhereTheHelperHasASpool(t *testing.T) {
	if upgradeStagerOf("") != nil {
		t.Error("no spool named")
	}
	if upgradeStagerOf(filepath.Join(t.TempDir(), "absent")) != nil {
		t.Error("a spool that does not exist: the host has no upgrade helper")
	}
	d := t.TempDir()
	if s := upgradeStagerOf(d); s == nil || s.Dir != d {
		t.Errorf("%v", s)
	}
	f := filepath.Join(d, "file")
	if err := writeEmpty(f); err != nil {
		t.Fatal(err)
	}
	if upgradeStagerOf(f) != nil {
		t.Error("a file is not a spool")
	}
}

func writeEmpty(p string) error { return os.WriteFile(p, nil, 0o600) }
