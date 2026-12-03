// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"sync"
	"syscall"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

// The use of a filesystem from which the alarms are raised, as a percentage as df shows it (rounded up). An alarm ends 5 points below its limit, so a use that hovers
// at a limit does not raise and clear an alarm every half minute. The state directory holds the audit log, the alarms, the users and the configuration: when it is
// full the audit log cannot be written and the service stops changing anything. NOTE: the alarm engine saves its state in that directory: an alarm that is raised
// when the filesystem is already full cannot be saved, and is not delivered (the service logs that it could not be kept): the high alarm is the one that is meant to
// be seen, and the details do not change with the use for that reason.
const (
	diskHigh     = 85
	diskCritical = 95
	diskGap      = 5
	// diskUnreadableLimit is how many readings in a row may fail before an alarm that was raised on a filesystem that cannot be read any more is ended (half an hour):
	// an alarm about a use nobody can see is not one that can be believed or acted on.
	diskUnreadableLimit = 60
)

// diskIDs are the alarms about the filesystems the service writes to.
var diskIDs = []string{"disk.high", "disk.critical"}

// DiskPath is a directory whose filesystem is watched, under a short name (the alarm key).
type DiskPath struct {
	Name string
	Path string
}

// validateDiskPaths refuses a name the alarm engine would refuse as a key (every raise would fail, silently, every half minute), and a name twice.
func validateDiskPaths(ps []DiskPath) error {
	seen := map[string]bool{}
	for _, p := range ps {
		if p.Name == "" || !alarm.ValidKey(p.Name) || seen[p.Name] || p.Path == "" {
			return fmt.Errorf("api: the watched filesystem %q is not usable (a name of up to 64 plain characters, once, and a path)", p.Name)
		}
		seen[p.Name] = true
	}
	return nil
}

// diskUse is what is read of a filesystem: how full it is, and its size in bytes (for the alarm's text).
type diskUse struct {
	Percent int
	Bytes   uint64
}

// diskTracker holds the level of each watched filesystem: 0 none, 1 high, 2 critical (and high).
type diskTracker struct {
	mu      sync.Mutex
	paths   []DiskPath
	statfs  func(path string) (diskUse, error)
	logf    func(string, ...any)
	level   map[string]int
	detail  map[string]string
	failing map[string]int // consecutive readings that failed
	seeded  bool
}

// usagePercent is the use of a filesystem as df works it out, in blocks (a block count times 100 does not overflow where a byte count does): what is used
// against what is used and what a user may still use (the blocks reserved for root are not the user's). ok is false for a filesystem with no blocks to speak of.
// A free count above the total (some FUSE and btrfs states) is no use, not a number that wraps.
func usagePercent(blocks, bfree, bavail uint64) (int, bool) {
	if blocks == 0 {
		return 0, false
	}
	used := blocks - min(bfree, blocks)
	total := used + bavail
	if total < used || total == 0 { // wrapped, or nothing a user may use and nothing used
		return 100, used > 0
	}
	hi, lo := bits.Mul64(used, 100)
	if hi >= total {
		return 100, true
	}
	q, r := bits.Div64(hi, lo, total)
	if r > 0 {
		q++
	}
	return int(min(q, 100)), true //nolint:gosec // at most 100
}

// realStatfs reads the filesystem of a path.
func realStatfs(path string) (diskUse, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return diskUse{}, err
	}
	pct, ok := usagePercent(uint64(s.Blocks), uint64(s.Bfree), uint64(s.Bavail)) //nolint:unconvert // the field types differ between systems
	if !ok {
		return diskUse{}, errors.New("the filesystem has no blocks to count")
	}
	return diskUse{Percent: pct, Bytes: uint64(s.Blocks) * uint64(s.Bsize)}, nil //nolint:gosec,unconvert // a block size is not negative
}

// size says a size in bytes in units.
func size(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%d GiB", b>>30)
	case b >= 1<<20:
		return fmt.Sprintf("%d MiB", b>>20)
	}
	return fmt.Sprintf("%d KiB", b>>10)
}

func (d *diskTracker) init() {
	if d.level == nil {
		d.level, d.detail, d.failing = map[string]int{}, map[string]string{}, map[string]int{}
	}
}

// seed gives the levels back after a restart: an alarm that was raised ends below its own limit, not the first one.
func (d *diskTracker) seed(active []alarm.Alarm) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seeded {
		return
	}
	d.seeded = true
	d.init()
	for _, a := range active {
		switch a.ID {
		case "disk.high":
			d.level[a.Key] = max(d.level[a.Key], 1)
		case "disk.critical":
			d.level[a.Key] = 2
		default:
			continue
		}
		d.detail[a.Key+"/"+a.ID] = a.Detail
	}
}

// conditions reads the filesystems and gives the alarms that are true, and what is to be told about filesystems that cannot be read (once, when it starts and when
// it ends). A filesystem that cannot be read keeps its level for diskUnreadableLimit readings.
func (d *diskTracker) conditions() (out []alarm.Condition, told []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	for _, p := range d.paths {
		u, err := d.statfs(p.Path)
		switch {
		case err != nil:
			d.failing[p.Name]++
			if d.failing[p.Name] == 1 {
				told = append(told, fmt.Sprintf("%s (%s) cannot be read: %v", p.Name, p.Path, err))
			}
			if d.failing[p.Name] > diskUnreadableLimit {
				d.level[p.Name] = 0
			}
		default:
			if d.failing[p.Name] > 0 {
				told = append(told, fmt.Sprintf("%s (%s) is readable again", p.Name, p.Path))
			}
			d.failing[p.Name] = 0
			pct := u.Percent
			switch lv := d.level[p.Name]; {
			case pct >= diskCritical || (lv == 2 && pct >= diskCritical-diskGap):
				d.level[p.Name] = 2
			case pct >= diskHigh || (lv >= 1 && pct >= diskHigh-diskGap):
				d.level[p.Name] = 1
			default:
				d.level[p.Name] = 0
			}
			// the text names the limit that was passed, not the use: a detail that changes is written to the disk each time, and this one is nearly full
			d.detail[p.Name+"/disk.high"] = fmt.Sprintf("%s (%s, %s): %d%% or more is used", p.Name, p.Path, size(u.Bytes), diskHigh)
			d.detail[p.Name+"/disk.critical"] = fmt.Sprintf("%s (%s, %s): %d%% or more is used", p.Name, p.Path, size(u.Bytes), diskCritical)
		}
		if lv := d.level[p.Name]; lv >= 1 {
			out = append(out, alarm.Condition{ID: "disk.high", Key: p.Name, Detail: d.detail[p.Name+"/disk.high"]})
			if lv == 2 {
				out = append(out, alarm.Condition{ID: "disk.critical", Key: p.Name, Detail: d.detail[p.Name+"/disk.critical"]})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Key < out[j].Key
	})
	return out, told
}
