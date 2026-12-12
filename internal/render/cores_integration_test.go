// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A crash of the signalling service in a test must leave something to read: its core, in the work directory, which a failing test keeps.
func TestACrashOfTheSignallingServiceLeavesItsCore(t *testing.T) {
	s := startSBC(t, nil)
	// a host that pipes cores to a program or writes them elsewhere leaves none in the work directory: say so, rather than wait for a file that cannot come
	if out, err := s.exec("cat", "/proc/sys/kernel/core_pattern"); err != nil || strings.HasPrefix(out, "|") || strings.HasPrefix(out, "/") {
		t.Fatalf("the Docker host's kernel.core_pattern is %q (%v): set it to \"core\"", strings.TrimSpace(out), err)
	}
	// one of the service's processes, not the first: the abort of a child is what was seen
	if out, err := s.exec("sh", "-c", `for d in /proc/[0-9]*; do grep -q '^kamailio' "$d/comm" 2>/dev/null && p="${d#/proc/}"; done; kill -ABRT "$p"`); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var cores []string
	wait(t, 20*time.Second, "a core file", func() bool {
		cores, _ = filepath.Glob(filepath.Join(s.dir, "core*"))
		return len(cores) > 0
	})
	dest := t.TempDir()
	kept := s.keepCores(dest)
	if len(kept) != len(cores) {
		t.Fatalf("kept %v of %v", kept, cores)
	}
	if fi, err := os.Stat(kept[0]); err != nil || fi.Size() == 0 {
		t.Errorf("an empty copy: %v", err)
	}
}

// keepCores makes the cores of the container readable (the kernel writes them as the container's root, mode 0600, and on a Linux host the user of the test is not
// that root; on Docker Desktop the share maps the owner) and copies them to dest.
func (s *sbc) keepCores(dest string) []string {
	return keepCores(s.dir, dest, func() { _, _ = s.exec("sh", "-c", "chmod a+r /work/core* 2>/dev/null; true") })
}

// keepCores copies the core files of a work directory to dest and returns the copies.
func keepCores(dir, dest string, ready func()) []string {
	cores, _ := filepath.Glob(filepath.Join(dir, "core*"))
	var kept []string
	for _, core := range cores {
		if err := os.MkdirAll(dest, 0o700); err != nil {
			return kept
		}
		waitUntilWritten(core, 30*time.Second)
		ready() // after the wait: a core that is written late is made readable too
		to := filepath.Join(dest, filepath.Base(core))
		if err := copyFile(core, to); err == nil {
			kept = append(kept, to)
		}
	}
	return kept
}

// waitUntilWritten waits for a core to stop growing: the file is there before the kernel has written it.
func waitUntilWritten(path string, limit time.Duration) {
	last, same := int64(-1), 0
	for end := time.Now().Add(limit); time.Now().Before(end) && same < 5; time.Sleep(200 * time.Millisecond) {
		fi, err := os.Stat(path)
		if err != nil {
			return
		}
		if fi.Size() > 0 && fi.Size() == last {
			same++
		} else {
			same = 0
		}
		last = fi.Size()
	}
}

func copyFile(from, to string) error {
	in, err := os.Open(from) //nolint:gosec // a file of this test's work directory
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // under the repository's untracked log directory
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
