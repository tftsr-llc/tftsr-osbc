// SPDX-License-Identifier: AGPL-3.0-only

// Package spool brings the records of the console (docs/CONSOLE.md) from its root helper into the audit log, which the management service holds.
package spool

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
)

// Dir is where the records of the console wait for the management service, which holds the audit log: it takes them within seconds, or when it runs again. Each record is
// also a line of the journal, written by root.
const Dir = "/var/spool/osbc-console"

const (
	maxRecord  = 16 << 10
	maxWaiting = 20000
)

// maxRoutine is how many records may wait before those of logins, of refused lines and of commands that only look are left out (the journal has them): somebody who may only
// look cannot fill the folder, and what is left is for the commands that change the SBC, which do not run without their record. A test makes it small.
var maxRoutine = 10000

// ErrFull says that the management service has not taken the records for long.
var ErrFull = errors.New("too many records wait for the management service")

// Write leaves a record in dir, whole or not at all.
func Write(dir string, now time.Time, ev audit.Event) error {
	if err := audit.Check(ev); err != nil {
		return err
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	limit := maxWaiting
	if ev.Detail["stage"] == "" {
		limit = maxRoutine
	}
	mend(r)
	if full, err := holds(r, limit); err != nil {
		return err
	} else if full {
		return ErrFull
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	name := fmt.Sprintf("%020d-%s", now.UnixNano(), hex.EncodeToString(id))
	f, err := r.OpenFile("."+name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	if err = f.Chmod(0o640); err == nil { // the umask of the helper would keep the management service out
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.Rename("."+name, name+".json")
	}
	if err != nil {
		_ = r.Remove("." + name)
		return err
	}
	if d, err := r.Open("."); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// mend gives the records of this user that the group of the folder cannot read (an earlier build left them so) the mode and the group of a new one, so that the management service can take them. What is not a plain file of this user
// with one name stays as it is.
func mend(r *os.Root) {
	d, err := r.Open(".")
	if err != nil {
		return
	}
	di, err := d.Stat()
	names, _ := d.Readdirnames(maxWaiting)
	_ = d.Close()
	if err != nil {
		return
	}
	ds, ok := di.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	good := func(fi os.FileInfo, st *syscall.Stat_t) bool { return fi.Mode().Perm() == 0o640 && st.Gid == ds.Gid }
	for _, n := range names {
		if !strings.HasSuffix(n, ".json") || strings.HasPrefix(n, ".") {
			continue
		}
		if fi, err := r.Lstat(n); err != nil || !fi.Mode().IsRegular() {
			continue
		} else if st, ok := fi.Sys().(*syscall.Stat_t); !ok || good(fi, st) {
			continue
		}
		f, err := r.OpenFile(n, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) == os.Geteuid() && st.Nlink == 1 {
				_ = f.Chown(-1, int(ds.Gid))
				_ = f.Chmod(0o640)
			}
		}
		_ = f.Close()
	}
}

// holds says whether the folder has at least n files.
func holds(r *os.Root, n int) (bool, error) {
	d, err := r.Open(".")
	if err != nil {
		return false, err
	}
	defer func() { _ = d.Close() }()
	names, err := d.Readdirnames(n)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return len(names) >= n, err
}

// Collector takes the records. It remembers which ones the audit log has although they could not be removed: none goes there twice.
type Collector struct {
	recorded map[string]bool
}

// Collect gives the waiting records to the audit log, oldest first, and removes each one that it took. owner is the user whose files are believed (root). A file that is not a
// record is removed, so that it cannot hold up the others, and is in refused with its name and the reason. One of the owner that cannot be read stays, and so does one that
// cannot be removed: err says so when the others are taken.
func (c *Collector) Collect(dir string, owner int, record func(audit.Event) error) (taken int, refused []string, err error) {
	r, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = r.Close() }()
	d, err := r.Open(".")
	if err != nil {
		return 0, nil, err
	}
	names, err := d.Readdirnames(maxWaiting)
	_ = d.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, nil, err
	}
	sort.Strings(names)
	var stays error
	remove := func(n string) error {
		err := r.Remove(n)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			stays = err
			return err
		}
		return nil
	}
	before := c.recorded
	c.recorded = map[string]bool{} // what is not in the folder any more is forgotten
	for _, n := range names {
		if before[n] {
			c.recorded[n] = true
		}
	}
	for _, n := range names {
		if !strings.HasSuffix(n, ".json") || strings.HasPrefix(n, ".") {
			continue
		}
		if c.recorded[n] {
			if remove(n) == nil {
				delete(c.recorded, n)
			}
			continue
		}
		ev, rerr := readRecord(r, n, owner)
		if errors.Is(rerr, os.ErrPermission) && ofOwner(r, n, owner) {
			stays = rerr
			continue
		}
		if rerr != nil {
			if remove(n) != nil {
				continue
			}
			refused = append(refused, fmt.Sprintf("%.60q: %v", n, rerr))
			continue
		}
		if err := record(ev); err != nil {
			return taken, refused, err // it stays, and is tried again
		}
		taken++
		if remove(n) != nil {
			c.recorded[n] = true
		}
	}
	return taken, refused, stays
}

func ofOwner(r *os.Root, name string, owner int) bool {
	fi, err := r.Lstat(name)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && fi.Mode().IsRegular() && int(st.Uid) == owner
}

func readRecord(r *os.Root, name string, owner int) (audit.Event, error) {
	f, err := r.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return audit.Event{}, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return audit.Event{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !ok || !fi.Mode().IsRegular():
		return audit.Event{}, errors.New("not a plain file")
	case int(st.Uid) != owner:
		return audit.Event{}, fmt.Errorf("written by the user %d", st.Uid)
	case fi.Size() > maxRecord:
		return audit.Event{}, errors.New("too large")
	}
	var ev audit.Event
	dec := json.NewDecoder(io.LimitReader(f, maxRecord))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil || !strings.HasPrefix(ev.Action, "console.") || audit.Check(ev) != nil {
		return audit.Event{}, errors.New("not a record of the console")
	}
	return ev, nil
}

// What the lockdown of the system tells the management service. BootOpenFile is there when the boot menu can be edited, and TroubleFile when a system that is closed could not be
// checked, or closed again, as a whole: a line for each reason.
const (
	BootOpenFile = "/var/lib/osbc-console/boot-open"
	TroubleFile  = "/var/lib/osbc-console/not-checked"
	// StuckFile is there while a change of the console could not be taken back: what is as before, what is not, and what to do.
	StuckFile = "/var/lib/osbc-console/not-taken-back"

	// What a support bundle says of the system besides: ClosedFile is there once the system was closed, RestartFile while programs of before can still run with their rights,
	// LockdownFailedFile says why the last lockdown stopped, LeftPairFile that ha leave was given, and TestImageFile that this is a test image.
	ClosedFile         = "/var/lib/osbc-console/closed"
	RestartFile        = "/run/osbc-console/until-restart"
	LockdownFailedFile = "/run/osbc-console/lockdown-failed"
	LeftPairFile       = "/etc/osbc-console/ha-left"
	TestImageFile      = "/etc/osbc/TEST-IMAGE"
)

// WaitFile is the journal of a change of the console that has not come to its end. The console writes it and is the only one that reads all of it.
const WaitFile = "/var/lib/osbc-console/waits.json"

// WaitFormat is the number of its format. Another one is not guessed at.
const WaitFormat = 2

type waiting struct {
	Format   int       `json:"format"`
	Conf     string    `json:"conf"`
	Made     int       `json:"made"`
	Undo     bool      `json:"undo"`
	GaveUp   bool      `json:"gave_up"`
	Deadline time.Time `json:"deadline"`
}

// readWaiting reads the journal: there says that there is one, and good that it can be read.
func readWaiting(path string) (w waiting, there, good bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the path of the file of the console
	if errors.Is(err, os.ErrNotExist) {
		return w, false, false
	}
	if err != nil {
		return w, true, false
	}
	defer func() { _ = f.Close() }()
	err = json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&w)
	return w, true, err == nil && w.Format == WaitFormat && w.Conf != ""
}

const (
	notFinished = "a change made in the console of the SBC is not finished, or is being taken back: show status in the console says how far it is"
	waitsUntil  = "a change made in the console of the SBC waits for config confirm there until %s, and is taken back without it"
)

// Waits says for the web interface what a change of the console is waiting for ("": there is none). What cannot be read is a change that has not come to its end.
func Waits(path string) string {
	w, there, good := readWaiting(path)
	switch {
	case !there:
		return ""
	case !good || w.Made == 0 || w.Undo || w.Deadline.IsZero():
		return notFinished
	}
	return fmt.Sprintf(waitsUntil, w.Deadline.UTC().Format("15:04 UTC"))
}

// TakingBack says that the configuration of a change of the console goes back whatever happens ("": there is no such change, or it only waits): it is not confirmed any more.
func TakingBack(path string) string {
	if w, there, good := readWaiting(path); there && (!good || w.Undo || w.Made == 0) {
		return notFinished
	}
	return ""
}

// BeforeUpgrade says which change of the console has to end before the SBC is upgraded ("": none). One that could not be taken back does not hold an upgrade up: the files are
// those of the configuration in force then, and the other release may be what it needs. A damaged journal does not either while the configuration is settled: nothing of it waits
// for a confirmation or is unfinished.
func BeforeUpgrade(path string, settled func() bool) string {
	w, there, good := readWaiting(path)
	switch {
	case there && good && w.GaveUp, there && !good && settled():
		return ""
	case there && !good:
		return "the journal of a change made in the console of the SBC is damaged, and a configuration waits for its confirmation or is not finished: use network revert in the console first"
	}
	return Waits(path)
}

// ReadTrouble reads the reasons. A file that is there and says nothing is one too.
func ReadTrouble(path string) []string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the path of the file of the helper
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	unknown := []string{"the reason cannot be read"}
	if err != nil {
		return unknown
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 8<<10))
	if err != nil || strings.TrimSpace(string(b)) == "" {
		return unknown
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// LastUseFile says when each key was last used and from where. Root writes it; the management service reads it.
const LastUseFile = "/var/lib/osbc-console/last-use.json"

// Use is the last use of a key.
type Use struct {
	At   time.Time `json:"at"`
	From string    `json:"from"`
}

// ReadLastUse reads the file; without a good one nothing is known.
func ReadLastUse(path string) map[string]Use {
	uses := map[string]Use{}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the path of the file of the helper
	if err != nil {
		return uses
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil || json.Unmarshal(b, &uses) != nil || uses == nil {
		return map[string]Use{}
	}
	return uses
}
