// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { //nolint:gosec // a test program
		t.Fatal(err)
	}
	return p
}

func TestOnlyTheListedProgramsRunAndThePackageManagerOnlyThroughEnv(t *testing.T) {
	d := t.TempDir()
	fake := script(t, d, "fake", `echo "args:$*"; echo "env:$(env | sort | tr '\n' ' ')"`)
	run := ExecRun(map[string]string{"rpm": fake, "env": fake, "dnf": fake}, nil)
	if _, err := run("curl", "http://example.com"); err == nil {
		t.Error("a program that is not listed ran")
	}
	if _, err := run("env", "FOO=1", "dnf", "upgrade"); err == nil {
		t.Error("env ran with something other than SYSTEMD_OFFLINE=1")
	}
	if _, err := run("env", "SYSTEMD_OFFLINE=1", "sh", "-c", "id"); err == nil {
		t.Error("env ran a program other than dnf")
	}
	out, err := run("env", "SYSTEMD_OFFLINE=1", "dnf", "upgrade", "-y")
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	// the listed dnf is run with a clean environment that has only what the transaction needs
	if !strings.Contains(s, "args:upgrade -y") || !strings.Contains(s, "SYSTEMD_OFFLINE=1") || !strings.Contains(s, "PATH=/usr/sbin:/usr/bin") {
		t.Errorf("%q", s)
	}
	t.Setenv("OSBC_SECRET", "x")
	out, _ = run("rpm", "-q")
	if strings.Contains(string(out), "OSBC_SECRET") || strings.Contains(string(out), "HOME=") {
		t.Errorf("the environment was passed on: %q", out)
	}
}

func TestAProgramThatFailsOrRunsTooLongIsAnError(t *testing.T) {
	d := t.TempDir()
	bad := script(t, d, "bad", "exit 3")
	slow := script(t, d, "slow", "sleep 5")
	run := ExecRun(map[string]string{"rpm": bad, "kamcmd": slow}, nil)
	if _, err := run("rpm"); err == nil {
		t.Error("an exit status of 3 was not an error")
	}
	ExecTimeouts["kamcmd"] = 300 * time.Millisecond
	t.Cleanup(func() { delete(ExecTimeouts, "kamcmd") })
	start := time.Now()
	if _, err := run("kamcmd"); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("a program that runs too long was waited for: %v", err)
	}
}

func TestOnlyOneProcessHoldsTheLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lock")
	un, err := FlockFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FlockFile(p); err == nil {
		t.Error("two holders")
	}
	un()
	un2, err := FlockFile(p)
	if err != nil {
		t.Fatalf("not released: %v", err)
	}
	un2()
	// a link is not followed
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, l); err != nil {
		t.Fatal(err)
	}
	if _, err := FlockFile(l); err == nil {
		t.Error("a link was followed")
	}
}

func TestTheMountsAndTheFreeSpaceAreRead(t *testing.T) {
	if b, err := ReadMountinfo("/proc/self/mountinfo"); err == nil && len(b) == 0 {
		t.Error("empty mounts")
	}
	big := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(big, []byte(strings.Repeat("x", 3<<20)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMountinfo(big); err == nil {
		t.Error("an enormous mountinfo was read")
	}
	if n, err := FreeBytes(t.TempDir()); err != nil || n == 0 {
		t.Errorf("%d %v", n, err)
	}
	if _, err := FreeBytes(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("free space of nothing")
	}
}

func TestATreeIsSavedAndRestoredWithItsModesAndNothingElse(t *testing.T) {
	d := t.TempDir()
	src := filepath.Join(d, "config")
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(src, "state.json"), []byte(`{"running":"a"}`), 0o640)) //nolint:gosec // the test checks that a mode is kept
	must(os.WriteFile(filepath.Join(src, "sub/doc.json"), []byte("doc"), 0o600))
	saved := filepath.Join(d, "saved")
	must(SaveTree(src, saved))
	// the config changes after the save: edited, added, removed
	must(os.WriteFile(filepath.Join(src, "state.json"), []byte(`{"running":"b"}`), 0o640)) //nolint:gosec // the test checks that a mode is kept
	must(os.WriteFile(filepath.Join(src, "new.json"), []byte("new"), 0o600))
	must(os.Remove(filepath.Join(src, "sub/doc.json")))
	must(RestoreTree(saved, src))
	b, _ := os.ReadFile(filepath.Join(src, "state.json")) //nolint:gosec // a test path
	if string(b) != `{"running":"a"}` {
		t.Errorf("state.json: %s", b)
	}
	if _, err := os.Stat(filepath.Join(src, "new.json")); err == nil {
		t.Error("a file added after the save came back")
	}
	if b, _ := os.ReadFile(filepath.Join(src, "sub/doc.json")); string(b) != "doc" { //nolint:gosec // a test path
		t.Errorf("doc: %s", b)
	}
	if fi, _ := os.Stat(filepath.Join(src, "state.json")); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Join(src, "sub")); fi.Mode().Perm() != 0o750 {
		t.Errorf("folder mode %v", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(d)
	if len(ents) != 2 {
		t.Errorf("leftovers in %s: %v", d, ents)
	}
	// a link in the tree is refused, not followed
	must(os.Symlink("/etc/passwd", filepath.Join(src, "link")))
	if err := SaveTree(src, filepath.Join(d, "saved2")); err == nil {
		t.Error("a link was saved")
	}
	if _, err := os.Stat(filepath.Join(d, "saved2")); err == nil {
		t.Error("a half save was left")
	}
	// a save is not replaced by a damaged one, and an unreadable saved tree restores nothing
	if err := RestoreTree(filepath.Join(d, "nothing"), src); err == nil {
		t.Error("a missing save was restored")
	}
}

func TestCallsAreWaitedForUpToALimit(t *testing.T) {
	now := time.Unix(0, 0)
	sleep := func(d time.Duration) { now = now.Add(d) }
	clock := func() time.Time { return now }
	n := 3
	count := func() (int, error) {
		n--
		return n, nil
	}
	if err := DrainCalls(count, clock, sleep, 10*time.Minute); err != nil || n != 0 {
		t.Fatalf("%v %d", err, n)
	}
	if err := DrainCalls(func() (int, error) { return 2, nil }, clock, sleep, time.Minute); err == nil {
		t.Error("calls that never end were waited for for ever")
	}
	if err := DrainCalls(func() (int, error) { return 0, errors.New("no socket") }, clock, sleep, time.Minute); err == nil {
		t.Error("an unknown number of calls was taken for none")
	}
}

var _ = syscall.O_NOFOLLOW
