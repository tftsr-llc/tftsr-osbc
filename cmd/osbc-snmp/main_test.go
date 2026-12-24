// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/mib"
	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpagent"
)

func TestTheModulesAreWritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mibs")
	var out, errs bytes.Buffer
	if code := run(t.Context(), []string{"mibs", "-dir", dir}, &out, &errs); code != 0 {
		t.Fatalf("%d %s", code, errs.String())
	}
	for _, m := range mib.Modules() {
		b, err := os.ReadFile(filepath.Join(dir, m.File())) //nolint:gosec // the test's own folder
		want, _ := mib.Text(m.Name, "")
		if err != nil || string(b) != want {
			t.Errorf("%s: %v", m.File(), err)
		}
	}
}

func TestAReleaseIsRefusedWithTheDocumentationNumber(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mibs")
	var out, errs bytes.Buffer
	if code := mibs([]string{"-dir", dir, "-release"}, pen.Documentation, &out, &errs); code != 1 || !strings.Contains(errs.String(), "RFC 5612") {
		t.Errorf("%d %s", code, errs.String())
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("something was written")
	}
	if code := mibs([]string{"-dir", dir, "-release"}, "99999", &out, &errs); code != 0 {
		t.Errorf("a number of its own: %d %s", code, errs.String())
	}
}

func TestUsage(t *testing.T) {
	var out, errs bytes.Buffer
	for _, a := range [][]string{nil, {"x"}, {"mibs"}, {"mibs", "-dir", "x", "y"}, {"check", "x"}, {"check", "-config", "/nonexistent"}} {
		if code := run(t.Context(), a, &out, &errs); code != 2 {
			t.Errorf("%v: %d", a, code)
		}
	}
}

func TestTheConfigurationIsChecked(t *testing.T) {
	file := filepath.Join(t.TempDir(), "osbc.json")
	text, err := snmpagent.Config{Listen: []string{"192.0.2.1"}, Port: 161, Sources: []string{"192.0.2.0/24"}, Users: []snmpagent.User{{Name: "nms", Auth: "sha256", AuthPassword: "auth password", PrivPassword: "priv password"}}}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := run(t.Context(), []string{"check", "-config", file}, &out, &errs); code != 0 {
		t.Errorf("%d %s", code, errs.String())
	}
}
