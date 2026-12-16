// SPDX-License-Identifier: AGPL-3.0-only

package service

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

// The status is in a directory of the service that talks to the network: a pipe, a link or a file others can write there is not read, and holds nothing up.
func TestAStatusThatIsNotAPlainFileOfItsWriterIsNotRead(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	good, fifo, link, loose := filepath.Join(dir, "good"), filepath.Join(dir, "fifo"), filepath.Join(dir, "link"), filepath.Join(dir, "loose")
	for _, p := range []string{good, loose} {
		if err := writeStatus(p, Status{Updated: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o666); err != nil { //nolint:gosec // the case under test
		t.Fatal(err)
	}
	for _, p := range []string{fifo, link, loose, dir} {
		done := make(chan error, 1)
		go func() { _, err := ReadStatus(p, now); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s was read", filepath.Base(p))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("reading %s hangs", filepath.Base(p))
		}
	}
}
