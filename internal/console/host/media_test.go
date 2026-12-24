// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

// medium answers lsblk with a stick, and calls at before each mount with its number, from 1 on, and whether it is for reading only.
func (m *machine) medium(at func(n int, readOnly bool) error) {
	n := 0
	m.say = func(p Proc) (string, error) {
		switch p.Prog {
		case "lsblk":
			return lsblkOf(stick), nil
		case "mount":
			n++
			return "", at(n, strings.HasPrefix(p.Args[3], "ro,"))
		}
		return "", nil
	}
}

func (m *machine) onMedium(t *testing.T) []string {
	t.Helper()
	l, err := os.ReadDir(m.path(mediumDir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	out := []string{}
	for _, e := range l {
		out = append(out, e.Name())
	}
	return out
}

func (m *machine) copyOut(ctx context.Context, name string, r io.Reader, size int64, sum string) (string, error) {
	var out bytes.Buffer
	j := &job{Env: m.Env, out: &out}
	err := j.toUSB(ctx, name, r, size, sum)
	return out.String(), err
}

func sumText(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// What was written stays in memory for as long as the medium is mounted. So it is compared after another mount, and has its name only then.
func TestACopyIsReadFromTheMediumBeforeItGetsItsName(t *testing.T) {
	const name, body = "osbc-config-a.json", "the configuration"
	m := newMachine(t)
	var seen []string
	m.medium(func(_ int, ro bool) error {
		seen = append(seen, map[bool]string{true: "read", false: "write"}[ro]+" "+strings.Join(m.onMedium(t), " "))
		return nil
	})
	out, err := m.copyOut(t.Context(), name, strings.NewReader(body), int64(len(body)), sumText(body))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"write ", "read " + name + partExt, "write " + name + partExt}; !slices.Equal(seen, want) {
		t.Errorf("%q, want %q", seen, want)
	}
	if got := m.get(t, filepath.Join(mediumDir, name)); got != body || !slices.Equal(m.onMedium(t), []string{name}) {
		t.Errorf("%q %q", got, m.onMedium(t))
	}
	if n := len(m.ran("umount")); n != 3 {
		t.Errorf("%d unmounts", n)
	}
	if !strings.Contains(out, sumText(body)) || strings.Count(out, "can be removed") != 1 || !strings.HasSuffix(strings.TrimSpace(out), "can be removed.") {
		t.Errorf("%s", out)
	}
}

func TestACopyThatIsNotAsItWasWrittenIsNoCopy(t *testing.T) {
	const name, body = "osbc-config-a.json", "the configuration"
	part := name + partExt
	for what, x := range map[string]struct {
		sum string
		at  func(m *machine, n int) error
		say string
		mid bool // the medium is there to the end, so nothing of it may stay
	}{
		"other bytes on the medium": {"", func(m *machine, n int) error {
			if n == 2 {
				return os.WriteFile(m.path(filepath.Join(mediumDir, part)), []byte("the c0nfiguration"), 0o600)
			}
			return nil
		}, "another medium", true},
		"cut short": {"", func(m *machine, n int) error {
			if n == 2 {
				return os.Truncate(m.path(filepath.Join(mediumDir, part)), 3)
			}
			return nil
		}, "another medium", true},
		"gone": {"", func(m *machine, n int) error {
			if n == 2 {
				return os.Remove(m.path(filepath.Join(mediumDir, part)))
			}
			return nil
		}, "could not be checked", true},
		"pulled out": {"", func(_ *machine, n int) error {
			if n >= 2 {
				return errors.New("no such device")
			}
			return nil
		}, "could not be checked", false},
		"not what the bundle was": {sumText("another"), func(*machine, int) error { return nil }, "changed", true},
	} {
		m := newMachine(t)
		m.medium(func(n int, _ bool) error { return x.at(m, n) })
		out, err := m.copyOut(t.Context(), name, strings.NewReader(body), int64(len(body)), x.sum)
		if err == nil || !strings.Contains(err.Error(), x.say) || strings.Contains(out, "can be removed") {
			t.Errorf("%s: %v %s", what, err, out)
		}
		if l := m.onMedium(t); slices.Contains(l, name) || x.mid && len(l) != 0 {
			t.Errorf("%s: %q is on the medium", what, l)
		}
	}
}

type endless struct{ read func() }

func (e endless) Read(p []byte) (int, error) { e.read(); return len(p), nil }

// A signal and the limit end the context.
func TestACopyThatIsEndedLeavesNothing(t *testing.T) {
	m := newMachine(t)
	m.medium(func(int, bool) error { return nil })
	ctx, end := context.WithCancel(t.Context())
	n := 0
	_, err := m.copyOut(ctx, "osbc-config-a.json", endless{func() {
		if n++; n == 3 {
			end()
		}
	}}, 1<<40, "")
	if err == nil || len(m.onMedium(t)) != 0 || n > 1000 {
		t.Errorf("%v %q after %d", err, m.onMedium(t), n)
	}
	if len(m.ran("mount")) != len(m.ran("umount")) {
		t.Error("it stays mounted")
	}
}

func TestTheNextCopyRemovesWhatOneLeft(t *testing.T) {
	m := newMachine(t)
	m.medium(func(int, bool) error { return nil })
	for _, n := range []string{"osbc-support-1.osbcsup" + partExt, "notes" + partExt, "osbc-old.json"} {
		m.put(t, filepath.Join(mediumDir, n), "x")
	}
	if err := os.Mkdir(m.path(filepath.Join(mediumDir, "osbc-folder"+partExt)), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := m.copyOut(t.Context(), "osbc-new.json", strings.NewReader("y"), 1, ""); err != nil {
		t.Fatal(err)
	}
	if got, want := m.onMedium(t), []string{"notes" + partExt, "osbc-folder" + partExt, "osbc-new.json", "osbc-old.json"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q: only what the SBC left goes", got, want)
	}
	if _, err := m.copyOut(t.Context(), "osbc-old.json", strings.NewReader("y"), 1, ""); err == nil || m.get(t, filepath.Join(mediumDir, "osbc-old.json")) != "x" {
		t.Errorf("a file was written over: %v", err)
	}
}

func TestTheTimeOfACopyGoesWithItsSize(t *testing.T) {
	if small, big := copyLimit(1), copyLimit(support.MaxBundle); small > 10*time.Minute || big < 15*time.Minute || big > time.Hour {
		t.Errorf("%v %v", small, big)
	}
}

// bundle puts a finished bundle into its folder.
func (m *machine) bundle(t *testing.T, st support.Status, body string) support.Status {
	t.Helper()
	st.State, st.Name, st.Size, st.SHA256, st.Expires = support.StateDone, "osbc-support-20261223-100000-0a1b2c3d.osbcsup", int64(len(body)), sumText(body), m.Now().Add(time.Hour)
	st.End()
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	m.put(t, filepath.Join(support.DefaultState, support.StatusFile), string(b))
	m.put(t, filepath.Join(support.DefaultState, support.BundleFile), body)
	return st
}

// The record at the end says which bundle left the SBC, or was made: the page of support has the same id and sum.
func TestTheRecordsOfABundleNameIt(t *testing.T) {
	m := newMachine(t)
	const id, other = "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d", "ffffffffffffffffffffffffffffffff"
	m.medium(func(int, bool) error { return nil })
	st := m.bundle(t, support.Status{ID: id, By: AdminUser}, "sealed")
	out, code := m.line(t, "support export")
	if code != 0 || m.get(t, filepath.Join(mediumDir, st.Name)) != "sealed" || !strings.Contains(out, st.SHA256) {
		t.Fatalf("%d %s", code, out)
	}
	last := func() map[string]string { return m.events[len(m.events)-1].Detail }
	if d := last(); d["stage"] != "end" || d["bundle"] != id || d["sha256"] != st.SHA256 {
		t.Errorf("export: %v", d)
	}
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-support" {
			mine := support.Status{ID: id, By: AdminUser, Ended: m.Now().Add(time.Second)}
			mine.State, mine.SHA256 = support.StateDone, sumText("mine")
			mine.End()
			m.bundle(t, support.Status{ID: other, By: "alice", Ended: m.Now().Add(2 * time.Second), Ends: mine.Ends}, "of alice") // another one followed at once
		}
		return "", nil
	}
	if out, code := m.line(t, "support make"); code != 0 {
		t.Fatal(out)
	}
	if d := last(); d["stage"] != "end" || d["bundle"] != id || d["sha256"] != sumText("mine") {
		t.Errorf("make: %v", d)
	}
	// Ctrl-C and a lost login end the waiting: the bundle is made all the same, and the record says which one
	m.put(t, filepath.Join(support.DefaultRun, "x"), "")
	for by, want := range map[string]string{AdminUser: other, "alice": ""} {
		m.say = func(p Proc) (string, error) {
			b, err := json.Marshal(support.Status{State: support.StateRunning, ID: other, By: by, Started: m.Now()})
			if err != nil {
				t.Error(err)
			}
			m.put(t, filepath.Join(support.DefaultState, support.StatusFile), string(b))
			return "", context.Canceled
		}
		if out, code := m.line(t, "support make"); code != 0 {
			t.Fatal(out)
		}
		if d := last(); d["stage"] != "end" || d["bundle"] != want || d["sha256"] != "" || (d["left"] != "") != (want != "") {
			t.Errorf("ended by %s: %v", by, d)
		}
	}
	m.bundle(t, st, "sealed")
	if err := os.WriteFile(m.path(filepath.Join(support.DefaultState, support.BundleFile)), []byte("SEALED!!"), 0o600); err != nil { // not the one of the status
		t.Fatal(err)
	}
	m.medium(func(int, bool) error { return nil })
	if out, code := m.line(t, "support export"); code != exitFailed || len(m.onMedium(t)) != 1 {
		t.Errorf("%d %s", code, out)
	}
	if err := os.RemoveAll(m.path(support.DefaultState)); err != nil {
		t.Fatal(err)
	}
	if out, code := m.line(t, "support export"); code != exitFailed || !strings.Contains(out, "no bundle") {
		t.Errorf("%d %s", code, out)
	}
}
