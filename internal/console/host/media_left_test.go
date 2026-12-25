// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

func (m *machine) last() map[string]string { return m.events[len(m.events)-1].Detail }

// stickThat answers mount and umount: each has its number, from 1 on.
func (m *machine) stickThat(mount, umount func(n int) error) {
	mounts, umounts := 0, 0
	m.say = func(p Proc) (string, error) {
		switch p.Prog {
		case "lsblk":
			return lsblkOf(stick), nil
		case "mount":
			mounts++
			return "", mount(mounts)
		case "umount":
			umounts++
			return "", umount(umounts)
		}
		return "", nil
	}
}

func fine(int) error { return nil }

func from(first int) func(int) error {
	return func(n int) error {
		if n >= first {
			return errors.New("no such device")
		}
		return nil
	}
}

func only(which int) func(int) error {
	return func(n int) error {
		if n == which {
			return errors.New("busy")
		}
		return nil
	}
}

// What cannot be removed stays on a medium that somebody carries away: the person and the audit log know of it.
func TestAPartThatStaysOnTheMediumIsNamed(t *testing.T) {
	const capture, id = "osbc-capture-sbc-20261224-100000.pcap", "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d"
	noSync := func(what ...string) func(string, string) error {
		return func(op, path string) error {
			if op == "sync" && slices.ContainsFunc(what, func(w string) bool { return strings.HasSuffix(path, w) }) {
				return syscall.ENOSPC
			}
			return nil
		}
	}
	tries := 0
	atFirst := func(op, path string) error { // the folder is taken at the second try
		if op == "sync" && strings.HasSuffix(path, "/medium") {
			if tries++; tries > 1 {
				return nil
			}
		}
		return noSync(partExt, "/medium")(op, path)
	}
	for what, x := range map[string]struct {
		line          string
		mount, umount func(int) error
		power         func(op, path string) error
		stays, plain  bool
	}{
		"a bundle, pulled out before it is checked":          {"support export", from(2), fine, nil, true, false},
		"a capture, pulled out before it is checked":         {"net capture-export " + capture, from(2), fine, nil, true, true},
		"the configuration, pulled out before it is checked": {"config export usb", from(2), fine, nil, true, true},
		"pulled out before it gets its name":                 {"support export", from(3), fine, nil, true, false},
		"pulled out while it is written":                     {"config export usb", from(2), fine, noSync(partExt, "/medium"), true, true},
		"full, and it could be removed":                      {"config export usb", fine, fine, noSync(partExt), false, true},
		"full, and nothing says that it is gone":             {"config export usb", fine, fine, noSync(partExt, "/medium"), true, true},
		"full, and it is gone at the second try":             {"config export usb", fine, fine, atFirst, false, true},
		"not unmounted after it was written, removed then":   {"config export usb", fine, only(1), nil, false, true},
		"never there": {"config export usb", from(1), fine, nil, false, true},
	} {
		m := newMachine(t)
		m.bundle(t, support.Status{ID: id, By: AdminUser}, "sealed")
		m.put(t, filepath.Join(captureDir, capture), "packets")
		m.stickThat(x.mount, x.umount)
		if x.power != nil {
			m.powerAt = x.power
		}
		out, code := m.line(t, x.line)
		if code != exitFailed || strings.Contains(out, "can be removed") {
			t.Errorf("%s: %d %s", what, code, out)
			continue
		}
		left := m.last()["left"]
		if says := strings.Contains(out, partExt+" can still be on the medium: delete it"); says != x.stays || (left != "") != x.stays {
			t.Errorf("%s: %q in the record, and to the person: %s", what, left, out)
		}
		if x.stays && (strings.Contains(out, "not encrypted") != x.plain || strings.Contains(left, "not encrypted") != x.plain || !strings.Contains(left, partExt+" can still be")) {
			t.Errorf("%s: whether it is encrypted: %q %s", what, left, out)
		}
		if l := m.onMedium(t); !x.stays && len(l) != 0 {
			t.Errorf("%s: %q is on the medium, and nobody is told", what, l)
		}
	}
}

// A file of the same name that the SBC did not write is not the SBC's to remove, and is not written over or through.
func TestAPartOfSomebodyElseIsLeftAlone(t *testing.T) {
	const name = "link.lic"
	for what, put := range map[string]func(m *machine, p string) error{
		"a file":               func(m *machine, p string) error { return os.WriteFile(m.path(p), []byte("theirs"), 0o600) },
		"a link":               func(m *machine, p string) error { return os.Symlink(m.path("/root/secret"), m.path(p)) },
		"a link to no file":    func(m *machine, p string) error { return os.Symlink(m.path("/root/new"), m.path(p)) },
		"a folder":             func(m *machine, p string) error { return os.Mkdir(m.path(p), 0o700) },
		"a link in the folder": func(m *machine, p string) error { return os.Symlink(name, m.path(p)) },
	} {
		m := newMachine(t)
		m.stickThat(fine, fine)
		m.put(t, "/root/secret", "theirs")
		m.put(t, filepath.Join(mediumDir, "other"), "")
		p := filepath.Join(mediumDir, name+partExt)
		if err := put(m, p); err != nil {
			t.Fatal(err)
		}
		if _, err := m.copyOut(t.Context(), name, strings.NewReader("ours"), 4, ""); err == nil || !strings.Contains(err.Error(), "cannot be written") {
			t.Errorf("%s: %v", what, err)
		}
		if _, err := os.Lstat(m.path(p)); err != nil {
			t.Errorf("%s was removed", what)
		}
		if m.exists("/root/new") || m.get(t, "/root/secret") != "theirs" || what == "a file" && m.get(t, p) != "theirs" {
			t.Errorf("%s was written through", what)
		}
	}
	// and what is compared is the file, not one that a link names
	m := newMachine(t)
	m.put(t, "/root/secret", "ours")
	m.medium(func(n int, _ bool) error {
		if n != 2 {
			return nil
		}
		p := m.path(filepath.Join(mediumDir, name+partExt))
		return errors.Join(os.Remove(p), os.Symlink(m.path("/root/secret"), p))
	})
	if _, err := m.copyOut(t.Context(), name, strings.NewReader("ours"), 4, ""); err == nil || slices.Contains(m.onMedium(t), name) {
		t.Errorf("a link was taken for the copy: %v", err)
	}
}

// The file is whole once it was compared. What goes wrong behind that is told, and the record has the SHA-256 all the same.
func TestTheRecordHasTheSumOnceTheFileWasChecked(t *testing.T) {
	const onIt = "the file is on the medium, but it could not be unmounted"
	for what, x := range map[string]struct {
		mount, umount func(int) error
		dirSync       error
		sum, on, part bool
	}{
		"the check fails":                  {from(2), fine, nil, false, false, true},
		"pulled out before the name":       {from(3), fine, nil, true, false, true},
		"not unmounted at the end":         {fine, only(3), nil, true, true, false},
		"the name may not be on it":        {fine, fine, syscall.EIO, true, true, true},
		"neither the name nor the unmount": {fine, only(3), syscall.EIO, true, true, true},
	} {
		m := newMachine(t)
		st := m.bundle(t, support.Status{ID: "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d", By: AdminUser}, "sealed")
		m.stickThat(x.mount, x.umount)
		m.powerAt = func(op, path string) error {
			if op == "sync" && strings.HasSuffix(path, "/medium") {
				return x.dirSync
			}
			return nil
		}
		out, code := m.line(t, "support export")
		d := m.last()
		if code != exitFailed || strings.Contains(out, "can be removed") || (d["sha256"] == st.SHA256) != x.sum || strings.Contains(out, onIt) != x.on || strings.Contains(d["reason"], onIt) != x.on {
			t.Errorf("%s: %d %v %s", what, code, d, out)
		}
		if strings.Contains(out, st.Name+partExt) != x.part || (d["left"] != "") != x.part {
			t.Errorf("%s: the other name: %v %s", what, d, out)
		}
		if x.on && !slices.Equal(m.onMedium(t), []string{st.Name}) {
			t.Errorf("%s: %q", what, m.onMedium(t))
		}
	}
}

func TestACopyHasTheTimeOfItsSize(t *testing.T) {
	const size = 1 << 30
	m := newMachine(t)
	m.stickThat(fine, fine)
	run, seen := m.Run, 0
	m.Run = func(ctx context.Context, p Proc) error {
		if p.Prog == "mount" && seen < 2 { // the last one is for the name alone, and has no end but its own
			seen++
			at, ok := ctx.Deadline()
			if left := time.Until(at); !ok || left > copyLimit(size) || left < copyLimit(size)-time.Minute {
				t.Errorf("mount %d has %v, want %v", seen, left, copyLimit(size))
			}
		}
		return run(ctx, p)
	}
	if _, err := m.copyOut(t.Context(), "osbc-a.json", strings.NewReader("x"), size, ""); err != nil || seen != 2 {
		t.Errorf("%v, %d mounts", err, seen)
	}
}

func TestACopyWhoseCheckIsEndedIsRemoved(t *testing.T) {
	m := newMachine(t)
	ctx, end := context.WithCancel(t.Context())
	m.stickThat(func(n int) error {
		if n == 2 {
			end()
		}
		return nil
	}, fine)
	if _, err := m.copyOut(ctx, "osbc-a.json", strings.NewReader("x"), 1, ""); err == nil || strings.Contains(err.Error(), "can still be") || len(m.onMedium(t)) != 0 {
		t.Errorf("%v %q", err, m.onMedium(t))
	}
}

func TestACheckedCopyGetsItsNameAlsoWhenTheLoginEnds(t *testing.T) {
	m := newMachine(t)
	ctx, end := context.WithCancel(t.Context())
	m.stickThat(fine, func(n int) error {
		if n == 2 {
			end()
		}
		return nil
	})
	if _, err := m.copyOut(ctx, "osbc-a.json", strings.NewReader("x"), 1, ""); err != nil || !slices.Equal(m.onMedium(t), []string{"osbc-a.json"}) {
		t.Errorf("%v %q", err, m.onMedium(t))
	}
}

// asks leaves a request in the spool, as osbc-support does.
func (m *machine) asks(t *testing.T, r support.Request, at time.Time) {
	t.Helper()
	r.From, r.To = m.Now().Add(-time.Hour), m.Now()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(support.DefaultSpool, support.RequestFile)
	m.put(t, p, string(b))
	if err := os.Chtimes(m.path(p), at, at); err != nil {
		t.Fatal(err)
	}
}

func (m *machine) status(t *testing.T, st support.Status) {
	t.Helper()
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	m.put(t, filepath.Join(support.DefaultState, support.StatusFile), string(b))
}

// Ctrl-C and a lost login end the waiting at any moment. The record says what became of what this person asked for just now, and nothing of anything else.
func TestTheRecordOfSupportMakeThatWasEndedEarly(t *testing.T) {
	const id, other = "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d", "ffffffffffffffffffffffffffffffff"
	const waits, runs = "it was asked for and had not begun", "it was still being made"
	mk := func(by string) support.Request { return support.Request{ID: id, Action: support.ActionMake, By: by} }
	done := func(by string, at time.Time) support.Status {
		return support.Status{State: support.StateDone, ID: id, By: by, Expires: at.Add(time.Hour), Ends: []support.End{{ID: id, By: by, State: support.StateDone, SHA256: sumText("mine"), At: at}}}
	}
	for what, x := range map[string]struct {
		at                func(m *machine, now time.Time)
		bundle, left, sum string
	}{
		"it waits":               {func(m *machine, now time.Time) { m.asks(t, mk(AdminUser), now) }, id, waits, ""},
		"another person's waits": {func(m *machine, now time.Time) { m.asks(t, mk("alice"), now) }, "", "", ""},
		"an older one waits":     {func(m *machine, now time.Time) { m.asks(t, mk(AdminUser), now.Add(-time.Minute)) }, "", "", ""},
		"a request to delete waits": {func(m *machine, now time.Time) {
			m.asks(t, support.Request{ID: id, Action: support.ActionDelete, By: AdminUser}, now)
		}, "", "", ""},
		"it is being made": {func(m *machine, now time.Time) {
			m.status(t, support.Status{State: support.StateRunning, ID: id, By: AdminUser, Started: now})
		}, id, runs, ""},
		"an older one is being made": {func(m *machine, now time.Time) {
			m.status(t, support.Status{State: support.StateRunning, ID: id, By: AdminUser, Started: now.Add(-time.Minute)})
		}, "", "", ""},
		"it is done":               {func(m *machine, now time.Time) { m.status(t, done(AdminUser, now)) }, id, "", sumText("mine")},
		"another person's is done": {func(m *machine, now time.Time) { m.status(t, done("alice", now)) }, "", "", ""},
		"an older one is done":     {func(m *machine, now time.Time) { m.status(t, done(AdminUser, now.Add(-time.Minute))) }, "", "", ""},
		"nothing was asked for":    {func(*machine, time.Time) {}, "", "", ""},
		"it is done, and another one runs": {func(m *machine, now time.Time) {
			st := done(AdminUser, now)
			st.State, st.ID, st.By, st.Started = support.StateRunning, other, "alice", now
			m.status(t, st)
		}, id, "", sumText("mine")},
	} {
		m := newMachine(t)
		m.put(t, filepath.Join(support.DefaultRun, "x"), "")
		m.say = func(p Proc) (string, error) {
			if p.Prog == "osbc-support" {
				x.at(m, m.Now())
				return "", context.Canceled
			}
			return "", nil
		}
		if out, code := m.line(t, "support make"); code != 0 {
			t.Errorf("%s: %s", what, out)
		}
		if d := m.last(); d["stage"] != "end" || d["bundle"] != x.bundle || d["left"] != x.left || d["sha256"] != x.sum {
			t.Errorf("%s: %v", what, d)
		}
	}
	// it ran to its end, and there is only the one of before
	m := newMachine(t)
	m.status(t, done(AdminUser, m.Now().Add(-time.Minute)))
	if _, code := m.line(t, "support make"); code != 0 || m.last()["bundle"] != "" {
		t.Errorf("an older bundle was named: %v", m.last())
	}
}

func TestSupportExportSaysWhyThereIsNoBundleYet(t *testing.T) {
	for want, at := range map[string]func(m *machine){
		"is being made": func(m *machine) { m.status(t, support.Status{State: support.StateRunning, ID: "x", Started: m.Now()}) },
		"has not begun": func(m *machine) {
			m.asks(t, support.Request{ID: "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d", Action: support.ActionMake, By: "alice"}, m.Now())
		},
		"is being deleted": func(m *machine) {
			m.asks(t, support.Request{ID: "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d", Action: support.ActionDelete, By: "alice"}, m.Now())
		},
		"make one with support make": func(*machine) {},
	} {
		m := newMachine(t)
		m.put(t, filepath.Join(support.DefaultRun, "x"), "")
		at(m)
		if out, code := m.line(t, "support export"); code != exitFailed || !strings.Contains(out, want) || strings.Contains(out, "make one") != strings.HasPrefix(want, "make one") {
			t.Errorf("%s: %d %s", want, code, out)
		}
	}
}
