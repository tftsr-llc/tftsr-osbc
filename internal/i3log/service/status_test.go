// SPDX-License-Identifier: AGPL-3.0-only

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What reads the status (the alarms) takes only a current one.
func TestReadStatusTakesOnlyACurrentStatus(t *testing.T) {
	now := time.Now()
	p := filepath.Join(t.TempDir(), "status.json")
	if _, err := ReadStatus(p, now); err == nil {
		t.Error("a missing status")
	}
	if err := writeStatus(p, Status{Updated: now, Lost: 3}); err != nil {
		t.Fatal(err)
	}
	s, err := ReadStatus(p, now.Add(10*time.Second))
	if err != nil || s.Lost != 3 {
		t.Errorf("%+v %v", s, err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o644 { // counts and names only: the API's user reads it
		t.Errorf("mode %v %v", fi.Mode(), err)
	}
	for _, at := range []time.Time{now.Add(time.Minute), now.Add(-time.Minute)} {
		if _, err := ReadStatus(p, at); err == nil {
			t.Errorf("a status of %v read at %v", now, at)
		}
	}
	for name, text := range map[string]string{"not JSON": "x", "too large": `{"x":"` + strings.Repeat("a", 1<<20) + `"}`} {
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadStatus(p, now); err == nil {
			t.Error(name)
		}
	}
}
