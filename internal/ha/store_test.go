// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAGeneratedKeyIsLoadedBackAndNeverOverwritten(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ha.key")
	k, err := GenerateKey(p)
	if err != nil || len(k) != KeySize {
		t.Fatalf("%v %d", err, len(k))
	}
	got, err := LoadKey(p)
	if err != nil || !bytes.Equal(got, k) {
		t.Fatalf("loaded %v, want the generated key (%v)", got, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if _, err := GenerateKey(p); err == nil {
		t.Error("a key was overwritten")
	}
	if again, _ := LoadKey(p); !bytes.Equal(again, k) {
		t.Error("the key changed")
	}
	if bytes.Equal(k, make([]byte, KeySize)) {
		t.Error("an all-zero key")
	}
}

func TestAKeyFileThatIsNotSafeIsRefused(t *testing.T) {
	dir := t.TempDir()
	good, _ := GenerateKey(filepath.Join(dir, "good"))
	write := func(name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, mode)
		return p
	}
	cases := map[string]string{
		"group readable": write("g", good, 0o640),
		"world readable": write("w", good, 0o644),
		"too short":      write("s", good[:16], 0o600),
		"too long":       write("l", append(append([]byte{}, good...), 1), 0o600),
		"empty":          write("e", nil, 0o600),
		"missing":        filepath.Join(dir, "nope"),
		"a directory":    dir,
	}
	if err := os.Symlink(filepath.Join(dir, "good"), filepath.Join(dir, "link")); err == nil {
		cases["a symlink"] = filepath.Join(dir, "link")
	}
	for name, p := range cases {
		if k, err := LoadKey(p); err == nil {
			t.Errorf("%s: accepted (%d bytes)", name, len(k))
		}
	}
}

func TestEachStartTakesAHigherEpochThatIsOnDiskBeforeItIsUsed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "epoch")
	t0 := time.Unix(1_800_000_000, 0)
	e1, err := NextStoredEpoch(p, t0)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); len(b) == 0 { //nolint:gosec // a test path
		t.Error("the epoch was not stored before it was returned")
	}
	e2, _ := NextStoredEpoch(p, t0) // the clock has not moved: still higher
	e3, _ := NextStoredEpoch(p, t0.Add(-time.Hour))
	if e1 >= e2 || e2 >= e3 {
		t.Errorf("not increasing: %d %d %d", e1, e2, e3)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
}

func TestAMissingEpochFileStartsFromTheClockAndAnUnsafeOneIsAnError(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "epoch")
	if e, err := NextStoredEpoch(p, time.Unix(1_800_000_000, 0)); err != nil || e == 0 {
		t.Errorf("a missing file: %d %v", e, err)
	}
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(dir, "link")); err == nil {
		if _, err := NextStoredEpoch(filepath.Join(dir, "link"), time.Now()); err == nil {
			t.Error("a symlink was followed")
		}
	}
	if _, err := NextStoredEpoch(filepath.Join(dir, "no", "such", "dir", "epoch"), time.Now()); err == nil {
		t.Error("an unwritable place was accepted")
	}
}

func TestATamperedEpochThatCannotGrowIsAnErrorNotAReuse(t *testing.T) {
	for _, v := range []string{"18446744073709551615", "9223372036854775808", "9223372036854775807", "99999999999999999999", "-1", "not a number", "", strings.Repeat(" ", 64) + "5000000000000000000"} {
		p := filepath.Join(t.TempDir(), "epoch")
		if err := os.WriteFile(p, []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if e, err := NextStoredEpoch(p, time.Unix(1_800_000_000, 0)); err == nil {
			t.Errorf("%s: an epoch of %d was returned", v, e)
		}
	}
}

func TestADirectoryOthersCanWriteIsRefusedForTheKeyAndTheEpoch(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // the test
		t.Fatal(err)
	}
	if _, err := GenerateKey(filepath.Join(dir, "k")); err == nil {
		t.Error("a key was made in a directory others can write")
	}
	if _, err := NextStoredEpoch(filepath.Join(dir, "e"), time.Now()); err == nil {
		t.Error("an epoch was stored in a directory others can write")
	}
	good := t.TempDir()
	k, _ := GenerateKey(filepath.Join(good, "k"))
	_ = os.Chmod(good, 0o770) //nolint:gosec // the test
	if _, err := LoadKey(filepath.Join(good, "k")); err == nil {
		t.Errorf("a key (%d bytes) was loaded from a group-writable directory", len(k))
	}
}

func TestAnEpochFileThatCannotBeReadIsAnErrorNotAnEarlierEpoch(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	p := filepath.Join(t.TempDir(), "epoch")
	if err := os.WriteFile(p, []byte("5\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	if e, err := NextStoredEpoch(p, time.Unix(1_800_000_000, 0)); err == nil {
		t.Errorf("an unreadable file gave %d", e)
	}
}

func TestAHugeEpochFileIsAnError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "epoch")
	if err := os.WriteFile(p, bytes.Repeat([]byte("1"), 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if e, err := NextStoredEpoch(p, time.Unix(1_800_000_000, 0)); err == nil {
		t.Errorf("%d", e)
	}
}

// The directory is checked and used as one inode: a directory swapped for another after the open changes nothing, and an epoch file that others can write is refused.
func TestAnEpochFileOthersCanWriteIsRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "epoch")
	if err := os.WriteFile(p, []byte("5\n"), 0o666); err != nil { //nolint:gosec // the test
		t.Fatal(err)
	}
	_ = os.Chmod(p, 0o666) //nolint:gosec // the test
	if e, err := NextStoredEpoch(p, time.Unix(1_800_000_000, 0)); err == nil {
		t.Errorf("%d", e)
	}
}

func TestAKeyThatIsAFileOfAnotherLinkTargetIsRefused(t *testing.T) {
	dir := t.TempDir()
	if _, err := GenerateKey(filepath.Join(dir, "real")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(dir, "link")); err != nil {
		t.Skip(err)
	}
	if _, err := LoadKey(filepath.Join(dir, "link")); err == nil {
		t.Error("a symlink to a good key was followed")
	}
}

// A name that is a link (dangling or not), a directory or a FIFO is never followed, replaced silently or waited on.
func TestLinksDirectoriesAndFIFOsNamedLikeTheFilesAreRefused(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "k-link")); err != nil {
		t.Skip(err)
	}
	if _, err := GenerateKey(filepath.Join(dir, "k-link")); err == nil {
		t.Error("a key was made over a link")
	}
	if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "k-dangling")); err == nil {
		if _, err := GenerateKey(filepath.Join(dir, "k-dangling")); err == nil {
			t.Error("a key was made through a dangling link")
		}
		if _, err := os.Lstat(filepath.Join(dir, "nowhere")); err == nil {
			t.Error("the target of a dangling link was created")
		}
	}
	if err := os.Symlink(outside, filepath.Join(dir, "e-link")); err == nil {
		if _, err := NextStoredEpoch(filepath.Join(dir, "e-link"), time.Now()); err == nil {
			t.Error("an epoch file that is a link was used")
		}
	}
	if b, _ := os.ReadFile(outside); string(b) != "orig" { //nolint:gosec // a test path
		t.Errorf("the target of a link was changed: %q", b)
	}
	if err := os.Mkdir(filepath.Join(dir, "e-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := NextStoredEpoch(filepath.Join(dir, "e-dir"), time.Now()); err == nil {
		t.Error("an epoch file that is a directory was used")
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "e-fifo"), 0o600); err == nil {
		if _, err := NextStoredEpoch(filepath.Join(dir, "e-fifo"), time.Now()); err == nil {
			t.Error("an epoch file that is a FIFO was used")
		}
		if _, err := LoadKey(filepath.Join(dir, "e-fifo")); err == nil {
			t.Error("a key that is a FIFO was used")
		}
	}
}
