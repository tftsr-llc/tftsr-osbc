// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMaintenanceIsOfferedWhereTheHelpersSpoolIs(t *testing.T) {
	var log strings.Builder
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := maintenanceOf(dir, filepath.Join(t.TempDir(), "state.json"), &log)
	if m == nil || m.Helper == nil {
		t.Fatal(log.String())
	}
	if rec, err := m.Record(); err != nil || rec.Code != 0 {
		t.Errorf("%+v %v", rec, err)
	}
	if m := maintenanceOf("", "x", &log); m != nil {
		t.Error("offered without a spool")
	}
	// without a usable spool nothing can be asked, and the state is still watched: an SBC left quiesced must go on alarming
	if m := maintenanceOf(filepath.Join(dir, "missing"), "x", &log); m == nil || m.Helper != nil || m.Record == nil || !strings.Contains(log.String(), "cannot be asked") {
		t.Errorf("%v %q", m, log.String())
	}
}

func TestTheServiceCanReachTheMaintenanceSpool(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "sbc", "osbc-api.service"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), " -/var/spool/osbc-maint ") {
		t.Error("the spool of the maintenance helper is not writable")
	}
}
