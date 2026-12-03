// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

func TestTheUseOfAFilesystemIsWorkedOutInBlocksAsDfDoes(t *testing.T) {
	for name, c := range map[string]struct {
		blocks, bfree, bavail uint64
		pct                   int
		ok                    bool
	}{
		"half":                 {1000, 500, 500, 50, true},
		"rounded up as df":     {1000, 158, 158, 85, true}, // 84.2% used
		"reserved blocks":      {1000, 100, 50, 95, true},  // 900 used of 950 a user may use
		"full":                 {1000, 0, 0, 100, true},
		"empty":                {1000, 1000, 1000, 0, true},
		"free above the total": {1000, 1001, 1001, 0, true}, // some FUSE and btrfs states: used is nothing, not 2^64
		"no blocks at all":     {0, 0, 0, 0, false},
		"nothing a user may":   {1000, 0, 0, 100, true},
		"enormous":             {1 << 60, 1 << 59, 1 << 59, 50, true},
	} {
		pct, ok := usagePercent(c.blocks, c.bfree, c.bavail)
		if ok != c.ok || (ok && pct != c.pct) {
			t.Errorf("%s: %d %v, want %d %v", name, pct, ok, c.pct, c.ok)
		}
	}
}

type fakeDisks struct {
	use  map[string]int
	fail map[string]bool
	size uint64
}

func (f *fakeDisks) statfs(p string) (diskUse, error) {
	if f.fail[p] {
		return diskUse{}, errors.New("no such file")
	}
	return diskUse{Percent: f.use[p], Bytes: f.size}, nil
}

func newDisks(t *testing.T) (*diskTracker, *fakeDisks) {
	t.Helper()
	f := &fakeDisks{use: map[string]int{"/s": 10, "/l": 10}, fail: map[string]bool{}, size: 100 << 30}
	return &diskTracker{paths: []DiskPath{{Name: "state", Path: "/s"}, {Name: "log", Path: "/l"}}, statfs: f.statfs}, f
}

func diskIDsOf(d *diskTracker) string {
	c, _ := d.conditions()
	var out []string
	for _, x := range c {
		out = append(out, x.ID+"/"+x.Key)
	}
	return strings.Join(out, ",")
}

func TestADiskThatFillsRaisesAlarmsAtEightyFiveAndNinetyFivePercentAndEndsBelowEightyAndNinety(t *testing.T) {
	d, f := newDisks(t)
	for _, s := range []struct {
		p    int
		want string
	}{{50, ""}, {84, ""}, {85, "disk.high/state"}, {80, "disk.high/state"}, {79, ""}, {95, "disk.critical/state,disk.high/state"}, {90, "disk.critical/state,disk.high/state"}, {89, "disk.high/state"}, {80, "disk.high/state"}, {79, ""}} {
		f.use["/s"] = s.p
		if got := diskIDsOf(d); got != s.want {
			t.Errorf("%d%%: %q, want %q", s.p, got, s.want)
		}
	}
	// two filesystems are two alarms
	f.use["/s"], f.use["/l"] = 90, 97
	if got := diskIDsOf(d); got != "disk.critical/log,disk.high/log,disk.high/state" {
		t.Errorf("%q", got)
	}
}

func TestTheDetailOfADiskAlarmDoesNotChangeWhileTheLevelDoesNotAndNamesTheSizeInUnits(t *testing.T) {
	d, f := newDisks(t)
	f.use["/s"] = 96
	a, _ := d.conditions()
	f.use["/s"] = 99
	b, _ := d.conditions()
	if len(a) != 2 || a[0].Detail != b[0].Detail || a[1].Detail != b[1].Detail {
		t.Errorf("a detail that changes is written to a disk that is nearly full: %+v %+v", a, b)
	}
	f.size = 300 << 20
	c, _ := d.conditions()
	if !strings.Contains(c[0].Detail, "300 MiB") || !strings.Contains(c[0].Detail, "/s") {
		t.Errorf("%q", c[0].Detail)
	}
}

func TestAFilesystemThatCannotBeReadIsToldAboutAndKeepsItsLevelForAWhileOnly(t *testing.T) {
	d, f := newDisks(t)
	f.use["/l"] = 97
	diskIDsOf(d)
	f.fail["/l"] = true
	c, errs := d.conditions()
	if len(c) != 2 || len(errs) != 1 || !strings.Contains(errs[0], "log") {
		t.Fatalf("%+v %v", c, errs)
	}
	// told once, not every half minute
	if _, errs := d.conditions(); len(errs) != 0 {
		t.Errorf("%v", errs)
	}
	for i := 0; i < diskUnreadableLimit; i++ {
		d.conditions()
	}
	if got := diskIDsOf(d); got != "" {
		t.Errorf("an alarm kept for ever on a filesystem nobody can read: %q", got)
	}
	// readable again: told too
	delete(f.fail, "/l")
	f.use["/l"] = 10
	if _, errs := d.conditions(); len(errs) != 1 || !strings.Contains(errs[0], "readable") {
		t.Errorf("%v", errs)
	}
}

func TestADiskAlarmThatWasRaisedBeforeARestartKeepsItsHysteresis(t *testing.T) {
	d, f := newDisks(t)
	d.seed([]alarm.Alarm{{ID: "disk.high", Key: "state", Detail: "state (/s, 100 GiB): 85% or more is used"}})
	f.use["/s"] = 82 // between 80 and 85: the alarm that was raised stays
	if got := diskIDsOf(d); got != "disk.high/state" {
		t.Errorf("%q", got)
	}
	// a first reading that fails keeps what the alarm said
	d2, f2 := newDisks(t)
	f2.fail["/s"] = true
	d2.seed([]alarm.Alarm{{ID: "disk.critical", Key: "state", Detail: "said so"}, {ID: "disk.high", Key: "state", Detail: "said so"}})
	c, _ := d2.conditions()
	if len(c) != 2 || c[0].Detail != "said so" {
		t.Errorf("%+v", c)
	}
}

func TestTheDiskAlarmsAreAcceptedByTheEngineAndTheRealFilesystemIsRead(t *testing.T) {
	u, err := realStatfs(t.TempDir())
	if err != nil || u.Bytes == 0 || u.Percent < 0 || u.Percent > 100 {
		t.Fatalf("%+v %v", u, err)
	}
	d := &diskTracker{paths: []DiskPath{{Name: "tmp", Path: "/x"}}, statfs: func(string) (diskUse, error) { return diskUse{Percent: 99, Bytes: 1 << 30}, nil }}
	e := alarmEngine(t)
	c, _ := d.conditions()
	if err := e.Sync(diskIDs, c); err != nil || len(e.Active()) != 2 {
		t.Fatalf("the engine refuses a condition: %v %d", err, len(e.Active()))
	}
	d.statfs = func(string) (diskUse, error) { return diskUse{Percent: 10, Bytes: 1 << 30}, nil }
	c, _ = d.conditions()
	if err := e.Sync(diskIDs, c); err != nil || len(e.Active()) != 0 {
		t.Errorf("%v %d", err, len(e.Active()))
	}
}

func TestTheServerWatchesTheFilesystemsItIsGivenAndRefusesAKeyTheEngineWouldRefuse(t *testing.T) {
	f := &fakeDisks{use: map[string]int{"/s": 97}, size: 10 << 30}
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms, d.DiskPaths, d.diskStatfs = e, []DiskPath{{Name: "state", Path: "/s"}}, f.statfs
	})
	if err := h.srv.SyncAlarms(); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range e.Active() {
		if strings.HasPrefix(a.ID, "disk.") {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d disk alarms through SyncAlarms", n)
	}
	f.use["/s"] = 20
	if err := h.srv.SyncAlarms(); err != nil || len(e.Active()) != 0 {
		t.Errorf("%v %+v", err, e.Active())
	}
	for _, bad := range []string{"has space", "a/b", strings.Repeat("x", 65), ""} {
		if err := validateDiskPaths([]DiskPath{{Name: bad, Path: "/x"}}); err == nil {
			t.Errorf("name %q", bad)
		}
	}
	if err := validateDiskPaths([]DiskPath{{Name: "state", Path: "/x"}, {Name: "state", Path: "/y"}}); err == nil {
		t.Error("a name twice")
	}
}
