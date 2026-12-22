// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

func TestCDRDefaults(t *testing.T) {
	var c *CDR
	if !c.On() || c.Retention() != 90 || c.TotalMB() != 512 || c.FileSizeMB() != 16 || c.FsyncMode() != "batch" {
		t.Fatalf("defaults: %v %d %d %d %s", c.On(), c.Retention(), c.TotalMB(), c.FileSizeMB(), c.FsyncMode())
	}
	off := false
	if (&CDR{Enabled: &off}).On() {
		t.Fatal("enabled false is off")
	}
}

func TestCDRValidation(t *testing.T) {
	base := valid()
	for name, c := range map[string]CDR{
		"retention low":   {RetentionDays: -1},
		"retention high":  {RetentionDays: 3651},
		"total low":       {MaxTotalMB: 15},
		"total high":      {MaxTotalMB: 65537},
		"file low":        {FileMB: -1},
		"file high":       {FileMB: 257},
		"file over total": {FileMB: 64, MaxTotalMB: 32},
		"fsync":           {Fsync: "sometimes"},
	} {
		cfg := base
		cfg.CDR = &c
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "cdr") {
			t.Errorf("%s: the error does not name the section: %v", name, err)
		}
	}
	cfg := base
	cfg.CDR = &CDR{RetentionDays: 30, MaxTotalMB: 256, FileMB: 8, Fsync: "always"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}
