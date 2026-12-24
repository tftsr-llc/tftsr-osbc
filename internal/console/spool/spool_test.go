// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
)

func event(action string) audit.Event {
	return audit.Event{Actor: "vera", Role: "admin", Source: "192.0.2.7", Action: action, Result: audit.ResultOK, Detail: map[string]string{"at": "2026-12-23T10:00:00Z"}}
}

func TestRecordsReachTheAuditLogOnceAndInOrder(t *testing.T) {
	dir := t.TempDir()
	at := time.Unix(1700000000, 0)
	for i, a := range []string{"console.login", "console.show.status", "console.restart"} {
		if err := Write(dir, at.Add(time.Duration(i)), event(a)); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	full := errors.New("the disk is full")
	n, bad, err := new(Collector).Collect(dir, os.Getuid(), func(e audit.Event) error {
		if len(got) == 1 {
			return full
		}
		got = append(got, e.Action)
		return nil
	})
	if n != 1 || len(bad) != 0 || !errors.Is(err, full) {
		t.Fatal(n, bad, err)
	}
	n, bad, err = new(Collector).Collect(dir, os.Getuid(), func(e audit.Event) error { got = append(got, e.Action); return nil })
	if n != 2 || len(bad) != 0 || err != nil || got[1] != "console.show.status" || got[2] != "console.restart" {
		t.Fatal(n, bad, err, got)
	}
	if n, _, err := new(Collector).Collect(dir, os.Getuid(), nil); n != 0 || err != nil {
		t.Fatal("a record came twice")
	}
	if n, _, err := new(Collector).Collect(filepath.Join(dir, "none"), 0, nil); n != 0 || err != nil {
		t.Fatal(err)
	}
}

// The helper runs with a umask that leaves its files to root alone. The management service, which takes the records, is only in the group of the folder.
func TestARecordCanBeReadByTheGroupWhateverTheUmaskIs(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077))
	dir := t.TempDir()
	if err := Write(dir, time.Unix(1700000000, 0), event("console.login")); err != nil {
		t.Fatal(err)
	}
	f, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(f) != 1 {
		t.Fatal(f, err)
	}
	if fi, err := os.Stat(f[0]); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatal(fi.Mode(), err)
	}
}

// Records that an earlier build left readable by root alone are opened to the group when the console writes the next one. Nothing else in the folder is touched.
func TestAnOldRecordIsOpenedToTheGroup(t *testing.T) {
	dir := t.TempDir()
	if err := Write(dir, time.Unix(1700000000, 0), event("console.login")); err != nil {
		t.Fatal(err)
	}
	old, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	other := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{os.Chmod(old[0], 0o600), os.Symlink(other, filepath.Join(dir, "1.json")), os.Link(other, filepath.Join(dir, "2.json")),
		os.WriteFile(filepath.Join(dir, "3"), nil, 0o600), Write(dir, time.Unix(1700000001, 0), event("console.login"))} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for p, want := range map[string]os.FileMode{old[0]: 0o640, other: 0o600, filepath.Join(dir, "3"): 0o600} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v", p, fi.Mode(), err)
		}
	}
}

// Records that an earlier build left can be all that the folder takes.
func TestAFullFolderOfOldRecordsIsOpenedAndSaysSo(t *testing.T) {
	old := maxRoutine
	maxRoutine = 1
	defer func() { maxRoutine = old }()
	dir := t.TempDir()
	if err := Write(dir, time.Unix(1700000000, 0), event("console.login")); err != nil {
		t.Fatal(err)
	}
	f, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if err := os.Chmod(f[0], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(dir, time.Unix(1700000001, 0), event("console.login")); !errors.Is(err, ErrFull) {
		t.Error(err)
	}
	if fi, err := os.Stat(f[0]); err != nil || fi.Mode().Perm() != 0o640 {
		t.Error("it stays full for ever:", fi.Mode(), err)
	}
}

// A record that cannot be read is not a forged one: it stays, it is said, and it does not hold up the others.
func TestARecordThatCannotBeReadIsNotThrownAway(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads every file")
	}
	dir := t.TempDir()
	for i := range 3 {
		if err := Write(dir, time.Unix(1700000000, int64(i)), event("console.login")); err != nil {
			t.Fatal(err)
		}
	}
	f, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if err := os.Chmod(f[1], 0); err != nil {
		t.Fatal(err)
	}
	ok := func(audit.Event) error { return nil }
	n, bad, err := new(Collector).Collect(dir, os.Getuid(), ok)
	if n != 2 || len(bad) != 0 || !errors.Is(err, os.ErrPermission) {
		t.Fatal(n, bad, err)
	}
	if err := os.Chmod(f[1], 0o640); err != nil { //nolint:gosec // the mode of a record
		t.Fatal(err)
	}
	if n, bad, err := new(Collector).Collect(dir, os.Getuid(), ok); n != 1 || len(bad) != 0 || err != nil {
		t.Fatal(n, bad, err)
	}
	// of another user it is no record, readable or not
	if err := Write(dir, time.Unix(1700000001, 0), event("console.login")); err != nil {
		t.Fatal(err)
	}
	f, _ = filepath.Glob(filepath.Join(dir, "*.json"))
	if err := os.Chmod(f[0], 0); err != nil {
		t.Fatal(err)
	}
	if n, bad, err := new(Collector).Collect(dir, os.Getuid()+1, ok); n != 0 || len(bad) != 1 || err != nil {
		t.Fatal(n, bad, err)
	}
}

// A record that cannot be removed goes to the audit log once, and those behind it go too.
func TestARecordThatCannotBeRemovedIsTakenOnce(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root removes every file")
	}
	dir := t.TempDir()
	for i, a := range []string{"console.login", "console.restart"} {
		if err := Write(dir, time.Unix(1700000000, int64(i)), event(a)); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	c := new(Collector)
	round := func() (int, []string, error) {
		return c.Collect(dir, os.Getuid(), func(e audit.Event) error { got = append(got, e.Action); return nil })
	}
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // a folder that takes no change
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // for the end of the test
	for range 3 {
		if _, bad, err := round(); len(bad) != 0 || !errors.Is(err, os.ErrPermission) {
			t.Error(bad, err)
		}
	}
	if strings.Join(got, " ") != "console.login console.restart" {
		t.Error(got)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // as before
		t.Fatal(err)
	}
	if n, _, err := round(); n != 0 || err != nil || len(got) != 2 {
		t.Error(n, err, got)
	}
	if f, _ := filepath.Glob(filepath.Join(dir, "*")); len(f) != 0 || len(c.recorded) != 0 {
		t.Error("left:", f, c.recorded)
	}
}

func TestAForgedRecordIsNotTaken(t *testing.T) {
	dir := t.TempDir()
	put := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const good = `{"actor":"vera","source":"console","action":"console.login","result":"ok"}`
	put("1.json", good)
	take := func(audit.Event) error { t.Error("it was taken"); return nil }
	if _, bad, err := new(Collector).Collect(dir, os.Getuid()+1, take); len(bad) != 1 || err != nil {
		t.Fatal("a file of another user:", bad, err)
	}
	put("1.json", `{"actor":"vera","source":"console","action":"users.create","result":"ok"}`)
	put("2.json", good[:20])
	put("3.json", string(make([]byte, maxRecord+1)))
	put("4.json", `{"actor":"vera","source":"console","action":"console.login","result":"ok","seq":1}`)
	put(".5.json", good)
	put("6", good)
	secret := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(secret, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "7.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "8.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, bad, err := new(Collector).Collect(dir, os.Getuid(), take); len(bad) != 6 || err != nil {
		t.Fatal(bad, err)
	}
	if _, err := os.Stat(secret); err != nil {
		t.Error("the target of a link is gone")
	}
}

func TestTheFolderHasALimit(t *testing.T) {
	old := maxRoutine
	maxRoutine = 3
	defer func() { maxRoutine = old }()
	dir := t.TempDir()
	at := time.Unix(1700000000, 0)
	for i := range 5 {
		if err := Write(dir, at.Add(time.Duration(i)), event("console.refused")); (err == nil) != (i < 3) {
			t.Errorf("%d: %v", i, err)
		}
	}
	change := event("console.restart")
	change.Detail["stage"] = "begin"
	if err := Write(dir, at.Add(time.Hour), change); err != nil {
		t.Error("a change cannot be recorded because somebody typed nonsense:", err)
	}
	if n, bad, err := new(Collector).Collect(dir, os.Getuid(), func(audit.Event) error { return nil }); n != 4 || len(bad) != 0 || err != nil {
		t.Error(n, bad, err)
	}
}

func TestWhatTheWebInterfaceSaysOfAChangeThatWaits(t *testing.T) {
	p := filepath.Join(t.TempDir(), "waits.json")
	if s := Waits(p); s != "" {
		t.Error("there is none:", s)
	}
	for doc, want := range map[string]string{
		`{"format":2,"conf":"x","made":8,"deadline":"2026-12-23T10:09:00Z"}`:             "until 10:09 UTC",
		`{"format":2,"conf":"x","made":8,"undo":true,"deadline":"2026-12-23T10:09:00Z"}`: "being taken back",
		`{"format":2,"conf":"x"}`: "not finished",
		`{`:                       "not finished",
		``:                        "not finished",
		`{"format":3,"conf":"x","made":8,"deadline":"2026-12-23T10:09:00Z"}`: "not finished",
		`{"format":2,"made":8,"deadline":"2026-12-23T10:09:00Z"}`:            "not finished",
	} {
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if s := Waits(p); !strings.Contains(s, want) {
			t.Errorf("%s: %s", doc, s)
		}
	}
}

func TestWhatTheWebInterfaceMayDoWhileAChangeIsNotFinished(t *testing.T) {
	no, yes := func() bool { return false }, func() bool { return true }
	p := filepath.Join(t.TempDir(), "waits.json")
	if s := TakingBack(p) + BeforeUpgrade(p, no); s != "" {
		t.Error("there is none:", s)
	}
	for _, c := range []struct {
		doc              string
		confirm, upgrade bool
		damaged          bool
	}{
		{`{"format":2,"conf":"x","made":8,"deadline":"2026-12-23T10:09:00Z"}`, true, false, false},
		{`{"format":2,"conf":"x"}`, false, false, false}, // it was cut off, and goes back
		{`{"format":2,"conf":"x","made":8,"undo":true,"deadline":"2026-12-23T10:09:00Z"}`, false, false, false},
		{`{"format":2,"conf":"x","made":8,"undo":true,"gave_up":true,"deadline":"2026-12-23T10:09:00Z"}`, false, true, false},
		{`{"format":2,"conf":"x","undo":true,"gave_up":true}`, false, true, false},
		{`{"format":3,"conf":"x","made":8,"gave_up":true,"deadline":"2026-12-23T10:09:00Z"}`, false, false, true},
		{`{"format":2,"made":8,"gave_up":true,"deadline":"2026-12-23T10:09:00Z"}`, false, false, true},
		{`{`, false, false, true},
		{``, false, false, true},
	} {
		if err := os.WriteFile(p, []byte(c.doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if s := TakingBack(p); (s == "") != c.confirm {
			t.Errorf("confirm, %s: %q", c.doc, s)
		}
		if s := BeforeUpgrade(p, no); (s == "") != c.upgrade {
			t.Errorf("upgrade, %s: %q", c.doc, s)
		}
		// with a configuration at rest only a journal that can be read holds it up
		if s := BeforeUpgrade(p, yes); (s == "") != (c.upgrade || c.damaged) {
			t.Errorf("upgrade at rest, %s: %q", c.doc, s)
		} else if c.damaged && !strings.Contains(BeforeUpgrade(p, no), "network revert") {
			t.Errorf("%s: nobody is told what to do", c.doc)
		}
	}
	if err := errors.Join(os.Remove(p), os.Mkdir(p, 0o700)); err != nil {
		t.Fatal(err)
	}
	if TakingBack(p) == "" || BeforeUpgrade(p, no) == "" {
		t.Error("what cannot be read is no change that only waits")
	}
}
