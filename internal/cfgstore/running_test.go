// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheRunningDocumentIsFoundFromTheStateFile(t *testing.T) {
	d := t.TempDir()
	digest := strings.Repeat("ab", 32)
	if err := os.WriteFile(filepath.Join(d, stateFile), []byte(`{"format":1,"running":"`+digest+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, cfgPrefix+digest+".json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := RunningDocument(d)
	if err != nil || p != filepath.Join(d, cfgPrefix+digest+".json") {
		t.Fatalf("%q %v", p, err)
	}
	for name, state := range map[string]string{
		"no running":       `{"format":1}`,
		"a path as digest": `{"format":1,"running":"../../etc/passwd"}`,
		"not json":         `nope`,
		"a missing doc":    `{"format":1,"running":"` + strings.Repeat("cd", 32) + `"}`,
	} {
		if err := os.WriteFile(filepath.Join(d, stateFile), []byte(state), 0o600); err != nil {
			t.Fatal(err)
		}
		if p, err := RunningDocument(d); err == nil {
			t.Errorf("%s: %q was taken", name, p)
		}
	}
	if _, err := RunningDocument(filepath.Join(d, "none")); err == nil {
		t.Error("a folder that is not there")
	}
}
