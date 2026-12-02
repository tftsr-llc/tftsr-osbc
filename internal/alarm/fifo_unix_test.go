// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package alarm

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A path that is a pipe must be refused at once, not wait for a writer for ever: the service would never start.
func TestAPipeWhereAFileShouldBeIsRefusedAtOnce(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip("no pipes here")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := readFile(p, false); err == nil {
			t.Error("a pipe was read as a certificate")
		}
		if _, err := LoadChannels(p, "h", "v", t.TempDir()); err == nil {
			t.Error("a pipe was read as the channels file")
		}
		if _, err := New(p, time.Now); err == nil {
			t.Error("a pipe was read as the state file")
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("opening a pipe held the caller")
	}
}
