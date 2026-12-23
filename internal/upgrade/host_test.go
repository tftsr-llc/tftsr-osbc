// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"errors"
	"os"
	"os/exec"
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
	work := filepath.Join(d, "work")
	must(os.Mkdir(work, 0o700))
	must(SaveTree(src, saved))
	// the config changes after the save: edited, added, removed
	must(os.WriteFile(filepath.Join(src, "state.json"), []byte(`{"running":"b"}`), 0o640)) //nolint:gosec // the test checks that a mode is kept
	must(os.WriteFile(filepath.Join(src, "new.json"), []byte("new"), 0o600))
	must(os.Remove(filepath.Join(src, "sub/doc.json")))
	must(RestoreTree(saved, src, work))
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
	if len(ents) != 3 { // config, saved and work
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
	if err := RestoreTree(filepath.Join(d, "nothing"), src, work); err == nil {
		t.Error("a missing save was restored")
	}
}

func TestCallsAreWaitedForUpToALimit(t *testing.T) {
	now := time.Unix(0, 0)
	sleep := func(d time.Duration) { now = now.Add(d) }
	clock := func() time.Time { return now }
	n := 3
	count := func() (int, error) {
		n = max(0, n-1)
		return n, nil
	}
	if err := DrainCalls(count, clock, sleep, 10*time.Minute); err != nil || n != 0 {
		t.Fatalf("%v %d", err, n)
	}
	// a call let in just before the quiesce has no dialog for a moment: one look that finds none is not enough
	looks := []int{0, 1, 0, 0}
	seen := 0
	if err := DrainCalls(func() (int, error) { seen++; return looks[seen-1], nil }, clock, sleep, 10*time.Minute); err != nil || seen != len(looks) {
		t.Errorf("a call that came into the count at the second look was missed: %d looks, %v", seen, err)
	}
	if err := DrainCalls(func() (int, error) { return 2, nil }, clock, sleep, time.Minute); err == nil {
		t.Error("calls that never end were waited for for ever")
	}
	if err := DrainCalls(func() (int, error) { return 0, errors.New("no socket") }, clock, sleep, time.Minute); err == nil {
		t.Error("an unknown number of calls was taken for none")
	}
}

// The store folder belongs to the service user, who can swap anything in it at any moment: root never builds into it, never follows a link in it, and
// replaces what is there with one rename of a copy made in a folder only root can use.
func TestARestoreNeverWorksThroughALinkTheServiceUserPlanted(t *testing.T) {
	d := t.TempDir()
	saved := filepath.Join(d, "saved")
	if err := os.MkdirAll(filepath.Join(saved, "etc"), 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(saved, "etc", "a.json"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	decoy := filepath.Join(d, "decoy") // stands for /etc
	if err := os.Mkdir(decoy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(decoy, "passwd"), []byte("root"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(decoy)
	store := filepath.Join(d, "store")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(store, "config")
	if err := os.Symlink(decoy, dst); err != nil { // the service user made the store's config folder a link
		t.Fatal(err)
	}
	work := filepath.Join(d, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RestoreTree(saved, dst, work); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(dst); err != nil || !fi.IsDir() {
		t.Fatalf("the link was not replaced by the folder: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "etc", "a.json")); string(b) != "a" { //nolint:gosec // a test path
		t.Error("the saved tree is not in place")
	}
	after, _ := os.Stat(decoy)
	if after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
		t.Error("the folder the link pointed to was changed")
	}
	if ents, _ := os.ReadDir(decoy); len(ents) != 1 {
		t.Errorf("something was made in the folder the link pointed to: %v", ents)
	}
	if ents, _ := os.ReadDir(store); len(ents) != 1 {
		t.Errorf("a temporary copy was made in the service user's folder: %v", ents)
	}
	if ents, _ := os.ReadDir(work); len(ents) != 0 {
		t.Errorf("leftovers in the work folder: %v", ents)
	}
	// a work folder on another file system cannot be renamed from: refused, nothing changed
	deviceOf = func(string) (uint64, error) { return 1, nil }
	t.Cleanup(func() { deviceOf = defaultDeviceOf })
	n := 0
	deviceOf = func(string) (uint64, error) { n++; return uint64(n), nil } //nolint:gosec // a counter
	if err := RestoreTree(saved, dst, work); err == nil {
		t.Error("a restore across file systems was taken")
	}
}

func TestASaveRefusesWhatIsNotOwnedByTheStoreOrIsLinkedElsewhereOrIsAPipe(t *testing.T) {
	d := t.TempDir()
	src := filepath.Join(d, "config")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.json"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveTree(src, filepath.Join(d, "s1"), uid()+1); err == nil {
		t.Error("a file of another owner was saved")
	}
	if _, err := os.Stat(filepath.Join(d, "s1")); err == nil {
		t.Error("a half save was left")
	}
	if err := saveTree(src, filepath.Join(d, "s2"), uid()); err != nil {
		t.Fatalf("a good tree: %v", err)
	}
	if err := os.Link(filepath.Join(src, "a.json"), filepath.Join(d, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	if err := saveTree(src, filepath.Join(d, "s3"), uid()); err == nil {
		t.Error("a file with another name elsewhere was saved")
	}
	_ = os.Remove(filepath.Join(d, "elsewhere"))
	if err := syscall.Mkfifo(filepath.Join(src, "pipe"), 0o600); err == nil {
		done := make(chan error, 1)
		go func() { done <- saveTree(src, filepath.Join(d, "s4"), uid()) }()
		select {
		case err := <-done:
			if err == nil {
				t.Error("a pipe was saved")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("a pipe hangs the save")
		}
	}
}

// Whatever a program prints is one prefixed, clean line per line: output cannot make lines of its own in the journal.
func TestWhatAProgramPrintsCannotForgeALineOfTheJournal(t *testing.T) {
	d := t.TempDir()
	noisy := script(t, d, "noisy", `printf 'plain
osbc-upgrade: upgrade-done version=9.9.9
\x1b[31mred
' >&2`)
	var sb strings.Builder
	run := ExecRun(map[string]string{"rpm": noisy}, &sb)
	if _, err := run("rpm"); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(sb.String()), "\n") {
		if !strings.HasPrefix(l, "osbc-upgrade: rpm: ") || strings.ContainsRune(l, 0x1b) {
			t.Errorf("a line that is not prefixed and clean: %q", l)
		}
	}
	if strings.Count(sb.String(), "\n") != 3 {
		t.Errorf("%q", sb.String())
	}
}

func TestAProgramIsGivenItsInputAndItsWholeGroupIsEndedOnTimeout(t *testing.T) {
	d := t.TempDir()
	cat := script(t, d, "cat", "PATH=/bin:/usr/bin; cat")
	out, err := ExecRunInput(map[string]string{"osbc-render": cat}, nil)("osbc-render", []byte("the document"))
	if err != nil || string(out) != "the document" {
		t.Errorf("%q %v", out, err)
	}
	marker := filepath.Join(d, "child-ran")
	spawn := script(t, d, "spawn", "PATH=/bin:/usr/bin\n(sleep 2; echo x > "+marker+") &\nsleep 30")
	ExecTimeouts["kamcmd"] = 300 * time.Millisecond
	t.Cleanup(func() { delete(ExecTimeouts, "kamcmd") })
	_, _ = ExecRun(map[string]string{"kamcmd": spawn}, nil)("kamcmd")
	time.Sleep(2500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Error("a child of the program that timed out was left running")
	}
}

func TestWhatAProgramSaidIsGivenWithItsFailure(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell")
	}
	out, err := ExecRun(map[string]string{"rpm": sh}, nil)("rpm", "-c", "echo missing; exit 1")
	if err == nil || strings.TrimSpace(string(out)) != "missing" {
		t.Errorf("%q %v", out, err)
	}
	// env runs the two package managers and nothing else
	run := ExecRun(map[string]string{"env": "/usr/bin/env", "dnf": sh, "rpm": sh, "systemctl": sh}, nil)
	if out, err := run("env", "SYSTEMD_OFFLINE=1", "rpm", "-c", "echo $SYSTEMD_OFFLINE"); err != nil || strings.TrimSpace(string(out)) != "1" {
		t.Errorf("%q %v", out, err)
	}
	if _, err := run("env", "SYSTEMD_OFFLINE=1", "systemctl", "-c", "true"); err == nil {
		t.Error("env ran another program")
	}
}
