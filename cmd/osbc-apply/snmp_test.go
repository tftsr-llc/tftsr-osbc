// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func TestSNMPPasswordsAreReadAndLeftOutWhenTheyCannotBe(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, config.SNMPKeyDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.secret"), []byte("pass word one\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "a.secret"), filepath.Join(dir, "link.secret")); err != nil {
		t.Fatal(err)
	}
	c := config.Config{SNMP: &config.SNMP{Users: []config.SNMPUser{{Name: "nms", AuthPasswordFile: config.SNMPKeyDir + "a.secret", PrivPasswordFile: config.SNMPKeyDir + "missing.secret"}, {Name: "b", AuthPasswordFile: config.SNMPKeyDir + "link.secret", PrivPasswordFile: config.SNMPKeyDir + "missing.secret"}}}}
	var log bytes.Buffer
	got := snmpPasswords(root, c, &log)
	if len(got) != 1 || got[config.SNMPKeyDir+"a.secret"] != "pass word one" {
		t.Errorf("%d passwords", len(got))
	}
	if strings.Contains(log.String(), "pass word") || strings.Count(log.String(), "cannot be read") != 3 {
		t.Errorf("the log: %s", log.String())
	}
	if snmpPasswords(root, config.Config{}, &log) != nil {
		t.Error("no section, no passwords")
	}
}
