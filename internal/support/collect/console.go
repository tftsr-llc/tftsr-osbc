// SPDX-License-Identifier: AGPL-3.0-only

package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

// The console of the SBC (docs/CONSOLE.md). Each file here is written field by field: what the console keeps besides (the settings of the web interface before a change, the
// comment of a key, the captures and backups themselves, what was there before the first lockdown) is never in a bundle.

// maxWaiting is how many records of the console are taken that the audit log does not have yet: the newest.
const maxWaiting = 5000

// consoleState is what the console and the lockdown say of this SBC.
type consoleState struct {
	Closed         bool     `json:"closed"`
	TestImage      bool     `json:"test_image"`
	BootMenuOpen   bool     `json:"boot_menu_open"`
	RestartNeeded  bool     `json:"restart_needed"` // a program of before the lockdown can still have its rights
	LeftPair       bool     `json:"left_pair"`
	NotChecked     []string `json:"not_checked,omitempty"`
	NotTakenBack   []string `json:"not_taken_back,omitempty"`
	LockdownFailed []string `json:"lockdown_failed,omitempty"`
}

// consoleChange is the journal of a change that has not come to its end, without the settings in it.
type consoleChange struct {
	Format   int       `json:"format"`
	Version  int       `json:"version,omitempty"`
	Made     int       `json:"made,omitempty"`
	Deadline time.Time `json:"deadline,omitzero"`
	Boot     string    `json:"boot,omitempty"`
	Files    []struct {
		Path string `json:"path"`
		New  bool   `json:"new,omitempty"`
	} `json:"files,omitempty"`
	Loaded bool           `json:"loaded,omitempty"`
	Tries  int            `json:"tries,omitempty"`
	Undo   bool           `json:"undo,omitempty"`
	Again  time.Time      `json:"again,omitzero"`
	GaveUp bool           `json:"gave_up,omitempty"`
	Back   bool           `json:"back,omitempty"`
	Prior  *consoleChange `json:"prior,omitempty"`
}

type consoleFile struct {
	Name string    `json:"name"`
	Size int64     `json:"size"`
	Made time.Time `json:"made"`
}

type keyUse struct {
	Fingerprint string `json:"fingerprint"`
	spool.Use
}

func (r *run) console() {
	there := func(p string) bool {
		_, err := os.Lstat(r.path(p))
		return err == nil
	}
	reasons := func(p string) []string {
		b, err := r.read(p, 64<<10)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			r.note("%s cannot be read: %v", path.Base(p), err)
			return []string{"the reason cannot be read"}
		}
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	r.value("state.json", consoleState{Closed: there(spool.ClosedFile), TestImage: there(spool.TestImageFile), BootMenuOpen: there(spool.BootOpenFile), RestartNeeded: there(spool.RestartFile), LeftPair: there(spool.LeftPairFile),
		NotChecked: reasons(spool.TroubleFile), NotTakenBack: reasons(spool.StuckFile), LockdownFailed: reasons(spool.LockdownFailedFile)})

	var w consoleChange
	if r.fields(spool.WaitFile, 1<<20, &w) {
		r.value("change.json", w)
	}
	var k spool.AdminKeys
	if r.fields(spool.AdminKeysFile, 64<<10, &k) {
		for i := range k.Keys {
			k.Keys[i].Comment = "" // the free text of a person
		}
		r.value("keys.json", k)
	}
	uses := map[string]spool.Use{}
	if r.fields(spool.LastUseFile, 1<<20, &uses) {
		l := []keyUse{} // the fingerprint as a value: letters in it that look like the name of a secret would have the use of the key removed
		for _, f := range slices.Sorted(maps.Keys(uses)) {
			l = append(l, keyUse{f, uses[f]})
		}
		r.value("last-use.json", l)
	}
	files := []consoleFile{}
	for _, d := range []string{spool.CaptureDir, spool.BackupDir} {
		ents, err := os.ReadDir(r.path(d))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.note("%s cannot be read", d)
		}
		for _, e := range ents[:min(len(ents), 100)] {
			if fi, err := e.Info(); err == nil {
				files = append(files, consoleFile{path.Base(d) + "/" + e.Name(), fi.Size(), fi.ModTime().UTC()})
			}
		}
	}
	if len(files) > 0 {
		r.value("files.json", files)
	}
	r.waitingRecords()
}

// fields reads a JSON file into v, which has the fields that a bundle may hold and no other.
func (r *run) fields(p string, max int64, v any) bool {
	b, err := r.read(p, max)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err == nil && json.Unmarshal(b, v) != nil {
		err = errors.New("it is damaged")
	}
	if err != nil {
		r.note("%s cannot be read: %v", path.Base(p), err)
		return false
	}
	return true
}

var recordName = regexp.MustCompile(`^([0-9]{20})-[0-9a-f]{16}\.json$`)

// waitingRecords are the records of the console that the management service has not taken into the audit log: there are some only when it does not run, or cannot write.
func (r *run) waitingRecords() {
	ents, err := os.ReadDir(r.path(spool.Dir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.note("the records that wait for the audit log cannot be read")
		return
	}
	names := []string{}
	for _, e := range ents { // in the order of time
		if recordName.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return
	}
	if n := len(names) - maxWaiting; n > 0 {
		r.note("%d older records that wait for the audit log are left out", n)
		names = slices.Delete(names, 0, n)
	}
	bad := 0
	r.file("waiting-records.jsonl", noLimit, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		for _, n := range names {
			b, err := r.read(path.Join(spool.Dir, n), 16<<10)
			if errors.Is(err, fs.ErrNotExist) { // it was taken meanwhile
				continue
			}
			rec := struct {
				Written time.Time `json:"written"`
				audit.Event
			}{}
			d := json.NewDecoder(bytes.NewReader(b))
			d.DisallowUnknownFields()
			if err != nil || d.Decode(&rec.Event) != nil {
				bad++
				continue
			}
			ns, _ := strconv.ParseInt(recordName.FindStringSubmatch(n)[1], 10, 64)
			rec.Written = time.Unix(0, ns).UTC()
			if err := enc.Encode(rec); err != nil {
				return err
			}
		}
		return nil
	})
	if bad > 0 {
		r.note("%d files among the records that wait are no records", bad)
	}
}
