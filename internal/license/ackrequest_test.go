// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAnAckRequestIsWrittenByTheServiceAndTakenOnceByTheHelper(t *testing.T) {
	dir := t.TempDir()
	if by, ok, err := TakeAckRequest(dir, t0, os.Geteuid()); ok || err != nil || by != "" {
		t.Fatalf("nothing there: %q %v %v", by, ok, err)
	}
	if err := WriteAckRequest(dir, "alice", t0); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, AckRequestFile))
	if err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("%v %v", fi, err)
	}
	by, ok, err := TakeAckRequest(dir, t0.Add(time.Minute), os.Geteuid())
	if !ok || err != nil || by != "alice" {
		t.Fatalf("%q %v %v", by, ok, err)
	}
	if _, ok, _ := TakeAckRequest(dir, t0.Add(time.Minute), os.Geteuid()); ok {
		t.Error("a request was taken twice")
	}
}

func TestAnAckRequestNamesAShortPrintableUserAndNothingElse(t *testing.T) {
	dir := t.TempDir()
	if err := WriteAckRequest(dir, "", t0); err == nil {
		t.Error("a request with no name")
	}
	if err := WriteAckRequest(dir, "\x1b\n\t\x00", t0); err == nil {
		t.Error("a request whose name is nothing printable")
	}
	if err := WriteAckRequest(dir, "al\x1b[2Jice"+strings.Repeat("x", 100), t0); err != nil {
		t.Fatal(err)
	}
	by, ok, err := TakeAckRequest(dir, t0, os.Geteuid())
	if !ok || err != nil || strings.ContainsAny(by, "\x1b\n") || len(by) > 64 {
		t.Errorf("%q %v %v", by, ok, err)
	}
}

func TestAnAckRequestThatIsNotOurOwnIsRefusedAndRemoved(t *testing.T) {
	for name, set := range map[string]func(t *testing.T, p, dir string){
		"a link": func(t *testing.T, p, dir string) {
			other := filepath.Join(t.TempDir(), "o")
			if err := os.WriteFile(other, []byte(`{"by":"x","at":"`+t0.Format(time.RFC3339)+`"}`), 0o660); err != nil { //nolint:gosec // test
				t.Fatal(err)
			}
			if err := os.Symlink(other, p); err != nil {
				t.Fatal(err)
			}
		},
		"a directory": func(t *testing.T, p, dir string) { _ = os.Mkdir(p, 0o750) },
		"too large": func(t *testing.T, p, dir string) {
			writeReq(t, p, `{"by":"x","at":"`+t0.Format(time.RFC3339)+`","pad":"`+strings.Repeat("a", 600)+`"}`, 0o660)
		},
		"an unknown key": func(t *testing.T, p, dir string) {
			writeReq(t, p, `{"by":"x","at":"`+t0.Format(time.RFC3339)+`","root":true}`, 0o660)
		},
		"not json": func(t *testing.T, p, dir string) { writeReq(t, p, `ack`, 0o660) },
		"two documents": func(t *testing.T, p, dir string) {
			writeReq(t, p, `{"by":"x","at":"`+t0.Format(time.RFC3339)+`"}{}`, 0o660)
		},
		"world writable": func(t *testing.T, p, dir string) {
			writeReq(t, p, `{"by":"x","at":"`+t0.Format(time.RFC3339)+`"}`, 0o666)
		},
		"a stale one": func(t *testing.T, p, dir string) {
			writeReq(t, p, `{"by":"x","at":"`+t0.Add(-time.Hour).Format(time.RFC3339)+`"}`, 0o660)
		},
		"from the future": func(t *testing.T, p, dir string) {
			writeReq(t, p, `{"by":"x","at":"`+t0.Add(time.Hour).Format(time.RFC3339)+`"}`, 0o660)
		},
		"no name": func(t *testing.T, p, dir string) {
			writeReq(t, p, `{"by":"","at":"`+t0.Format(time.RFC3339)+`"}`, 0o660)
		},
		"an escape name": func(t *testing.T, p, dir string) {
			writeReq(t, p, `{"by":"\u001b[2J","at":"`+t0.Format(time.RFC3339)+`"}`, 0o660)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, AckRequestFile)
			set(t, p, dir)
			if by, ok, _ := TakeAckRequest(dir, t0, os.Geteuid()); ok {
				t.Errorf("taken: %q", by)
			}
			if _, err := os.Lstat(p); err == nil {
				t.Error("the bad request is still there")
			}
		})
	}
}

func TestAnAckRequestOfAnotherUserIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root owns everything")
	}
	dir := t.TempDir()
	if err := WriteAckRequest(dir, "alice", t0); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := TakeAckRequest(dir, t0, os.Geteuid()+1); ok {
		t.Error("a file of a user that is not the service's was taken")
	}
}

func writeReq(t *testing.T, p, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func TestARequestSwappedBetweenTheLookAndTheOpenIsNotFollowedOrWaitedFor(t *testing.T) {
	for name, swap := range map[string]func(t *testing.T, p string){
		"a link": func(t *testing.T, p string) {
			other := filepath.Join(t.TempDir(), "o")
			writeReq(t, other, `{"by":"x","at":"`+t0.Format(time.RFC3339)+`"}`, 0o660)
			_ = os.Remove(p)
			if err := os.Symlink(other, p); err != nil {
				t.Fatal(err)
			}
		},
		"a fifo": func(t *testing.T, p string) {
			_ = os.Remove(p)
			if err := syscall.Mkfifo(p, 0o660); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := WriteAckRequest(dir, "alice", t0); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, AckRequestFile)
			_ = p
			ackAfterLstat = func(taken string) { swap(t, taken) }
			t.Cleanup(func() { ackAfterLstat = nil })
			done := make(chan bool, 1)
			go func() { _, ok, _ := TakeAckRequest(dir, t0, os.Geteuid()); done <- ok }()
			select {
			case ok := <-done:
				if ok {
					t.Error("a swapped request was taken")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the helper waits on what was put in the place of the request")
			}
		})
	}
}

func TestARequestPaddedPastTheSizeLimitIsRefusedWhateverItSays(t *testing.T) {
	dir := t.TempDir()
	body := `{"by":"x","at":"` + t0.Format(time.RFC3339) + `"}` + strings.Repeat(" ", 600)
	writeReq(t, filepath.Join(dir, AckRequestFile), body, 0o660)
	if by, ok, err := TakeAckRequest(dir, t0, os.Geteuid()); ok || err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("%q %v %v", by, ok, err)
	}
}

func TestARequestThatIsAnotherNameForAFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "other")
	writeReq(t, other, `{"by":"x","at":"`+t0.Format(time.RFC3339)+`"}`, 0o660)
	if err := os.Link(other, filepath.Join(dir, AckRequestFile)); err != nil {
		t.Fatal(err)
	}
	if by, ok, _ := TakeAckRequest(dir, t0, os.Geteuid()); ok {
		t.Errorf("a hard link was taken: %q", by)
	}
}

// A request that arrives while another is being taken is not removed unread: it stays for the next run.
func TestARequestThatArrivesWhileAnotherIsBeingTakenIsKeptForTheNextRun(t *testing.T) {
	dir := t.TempDir()
	if err := WriteAckRequest(dir, "alice", t0); err != nil {
		t.Fatal(err)
	}
	ackAfterLstat = func(string) {
		if err := WriteAckRequest(dir, "bob", t0); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { ackAfterLstat = nil })
	if by, ok, err := TakeAckRequest(dir, t0, os.Geteuid()); !ok || err != nil || by != "alice" {
		t.Fatalf("%q %v %v", by, ok, err)
	}
	ackAfterLstat = nil
	if by, ok, err := TakeAckRequest(dir, t0, os.Geteuid()); !ok || err != nil || by != "bob" {
		t.Errorf("the second request was lost: %q %v %v", by, ok, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("what is left in the spool: %v", ents)
	}
}

func TestOldTemporaryNamesLeftByACrashAreSweptAndFreshOnesAreKept(t *testing.T) {
	dir := t.TempDir()
	old, fresh := filepath.Join(dir, ".taking-1"), filepath.Join(dir, ".ack-fresh")
	oldAck := filepath.Join(dir, ".ack-old")
	for _, p := range []string{old, fresh, oldAck} {
		if err := os.WriteFile(p, []byte("x"), 0o660); err != nil { //nolint:gosec // test
			t.Fatal(err)
		}
	}
	past := t0.Add(-time.Hour)
	for _, p := range []string{old, oldAck} {
		if err := os.Chtimes(p, past, past); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(fresh, t0, t0); err != nil {
		t.Fatal(err)
	}
	// a directory with such a name is not touched (nothing here removes a tree)
	if err := os.MkdirAll(filepath.Join(dir, ".taking-2", "deep"), 0o750); err != nil {
		t.Fatal(err)
	}
	_, ok, _ := TakeAckRequest(dir, t0, os.Geteuid())
	_ = ok
	for _, p := range []string{old, oldAck} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s was not swept", p)
		}
	}
	for _, p := range []string{fresh, filepath.Join(dir, ".taking-2", "deep")} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s was removed: %v", p, err)
		}
	}
}

func TestARequestThatIsADirectoryTreeIsRefusedWithoutWalkingIt(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, AckRequestFile, "a", "b"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := TakeAckRequest(dir, t0, os.Geteuid()); ok {
		t.Error("a directory was taken")
	}
	if _, err := os.Lstat(filepath.Join(dir, AckRequestFile)); err == nil {
		t.Error("the directory is still the request: it would be tried again")
	}
}

// The private name is not one a member of the spool's group can predict and block: a directory with the name of the process does not stop the request
// from being taken, and a request that cannot be moved is removed so that it cannot start the helper again and again.
func TestAPlantedNameDoesNotBlockTheTakingOfARequest(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".taking-"+strconv.Itoa(os.Getpid()), "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := WriteAckRequest(dir, "alice", t0); err != nil {
		t.Fatal(err)
	}
	if by, ok, err := TakeAckRequest(dir, t0, os.Geteuid()); !ok || err != nil || by != "alice" {
		t.Errorf("%q %v %v", by, ok, err)
	}
}

func TestARequestThatCannotBeMovedIsRemovedSoItDoesNotRestartTheHelper(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can move anything")
	}
	dir := t.TempDir()
	if err := WriteAckRequest(dir, "alice", t0); err != nil {
		t.Fatal(err)
	}
	ackRename = func(_, _ string) error { return syscall.EACCES }
	t.Cleanup(func() { ackRename = os.Rename })
	if _, ok, err := TakeAckRequest(dir, t0, os.Geteuid()); ok || err == nil {
		t.Errorf("%v %v", ok, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, AckRequestFile)); err == nil {
		t.Error("the request is still there: it would start the helper again")
	}
}
