// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// Table is the signalling service's table of finished calls: the script writes a record under its identifier when a call ends or is refused, and this service
// takes it out once it is on disk. A record that is not taken within the table's lifetime is gone (docs/CDR.md, "Capture").
const Table = "cdrq"

// MaxDrain bounds what one step takes: the rest comes at the next one.
const MaxDrain = 2000

// maxQueueBytes bounds what a step reads: the signalling service builds the whole reply in memory.
const maxQueueBytes = 8 << 20

// queueName is what an entry of the queue is called: the script names it by an identifier of 24 hexadecimal characters; whatever else is in the table has a plain name.
var queueName = regexp.MustCompile(`^[0-9A-Za-z_-]{1,64}$`)

// ErrNotAllowed is the refusal of a command the service has no need of.
var ErrNotAllowed = errors.New("cdr: that command of the control socket is not one the service makes")

// Restrict gives an RPC that runs two commands of the control socket and no other: the dump of the queue (htable.dump cdrq) and the removal of one of its entries
// by an identifier (htable.delete cdrq <a name of at most 64 letters, digits, _ and ->). The socket can do much more (the group that opens it is the signalling service's), so what
// this service may ask is cut here, whatever a fault in it would ask.
func Restrict(rpc binrpc.RPC) binrpc.RPC {
	return func(method string, args ...any) ([]any, error) {
		switch method {
		case "htable.dump":
			if len(args) == 1 && args[0] == any(Table) {
				return rpc(method, args...)
			}
		case "htable.delete":
			if len(args) == 2 && args[0] == any(Table) {
				if id, ok := args[1].(string); ok && queueName.MatchString(id) {
					return rpc(method, args...)
				}
			}
		}
		return nil, ErrNotAllowed
	}
}

// Drainer moves finished calls from the signalling service's table into the store.
type Drainer struct {
	RPC   binrpc.RPC
	Store *Store
}

// StepResult says what one step did.
type StepResult struct {
	Written, Bad, Seen int
	StoreFailed        bool
}

// Step reads the table, writes what it is, and only then removes the entries. A store that fails leaves every entry where it is (the table keeps them for its
// lifetime), so nothing is lost to a full disk that is made room for in time. An entry that is not a record is removed and counted: it would be read for ever.
func (d *Drainer) Step() (StepResult, error) {
	var res StepResult
	values, err := d.RPC("htable.dump", Table)
	if err != nil {
		return res, fmt.Errorf("cdr: the queue was not read: %w", err)
	}
	type entry struct{ name, value string }
	var entries []entry
	size := 0
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 8 || len(entries) >= MaxDrain || size > maxQueueBytes {
			return
		}
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e, depth+1)
			}
		case binrpc.Struct:
			name, val, ok := entryOf(x)
			if ok {
				entries = append(entries, entry{name, val})
				size += len(name) + len(val)
				return
			}
			for _, m := range x {
				walk(m.Value, depth+1)
			}
		}
	}
	for _, v := range values {
		walk(v, 0)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	res.Seen = len(entries)
	var recs []Record
	var good, bad []string
	for _, e := range entries {
		r, perr := ParseQueueValue(e.value)
		if perr != nil || r.ID != e.name {
			bad = append(bad, e.name)
			continue
		}
		recs = append(recs, r)
		good = append(good, e.name)
	}
	if len(recs) > 0 {
		if _, err := d.Store.Append(recs); err != nil {
			res.StoreFailed = true
			return res, fmt.Errorf("cdr: the records were not written: %w", err)
		}
	}
	var first error
	remove := func(names []string) int {
		n := 0
		for _, name := range names {
			if _, err := d.RPC("htable.delete", Table, name); err != nil {
				if first == nil {
					first = fmt.Errorf("cdr: an entry was not removed from the queue: %w", err)
				}
				continue
			}
			n++
		}
		return n
	}
	res.Written = remove(good)
	res.Bad = remove(bad)
	return res, first
}

func entryOf(s binrpc.Struct) (name, value string, ok bool) {
	hasName, hasVal := false, false
	for _, m := range s {
		switch m.Name {
		case "name":
			name, hasName = m.Value.(string)
		case "value":
			value, hasVal = m.Value.(string)
		}
	}
	return name, value, hasName && hasVal
}

// Status is what the service publishes for the management service (the alarms are decided there).
type Status struct {
	Version      int       `json:"version"`
	Time         time.Time `json:"time"`
	Written      uint64    `json:"written"` // records written since the service started
	Bad          uint64    `json:"bad"`     // queue entries that were not records
	Failing      bool      `json:"failing"` // the store cannot be written
	FailingSince time.Time `json:"failing_since,omitempty"`
	Error        string    `json:"error,omitempty"`
	QueueDown    bool      `json:"queue_down"` // the signalling service's table cannot be read
	DiskBytes    int64     `json:"disk_bytes"`
	Retention    int       `json:"retention_days"`
}

// StatusFile is where the service publishes.
const StatusFile = "/var/lib/osbc-cdr/status.json"

// StatusMaxAge is how old a published status may be and still be taken for the state of the service (it publishes every few seconds).
const StatusMaxAge = 2 * time.Minute

// ErrStaleStatus says the published status is older than StatusMaxAge.
var ErrStaleStatus = errors.New("cdr: the published status is stale")

// WriteStatus publishes the status: a file made beside the target and renamed over it, so a reader sees all of one status or all of another.
func WriteStatus(path string, st Status, now time.Time) error {
	st.Version, st.Time = 1, now.UTC()
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".status-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer func() { _ = os.Remove(name) }()
	if err := f.Chmod(0o640); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// ReadStatus reads the published status; a file that is older than StatusMaxAge is ErrStaleStatus.
func ReadStatus(path string, now time.Time) (Status, error) {
	b, err := readSmall(path, 64<<10)
	if err != nil {
		return Status{}, err
	}
	var st Status
	if err := json.Unmarshal(b, &st); err != nil || st.Version != 1 {
		return Status{}, errors.New("cdr: the published status is not readable")
	}
	if st.Time.After(now.Add(time.Minute)) || now.Sub(st.Time) > StatusMaxAge {
		return st, ErrStaleStatus
	}
	return st, nil
}

func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the path is the status file, a flag of this program
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, max+1)
	n, _ := f.Read(b)
	if int64(n) > max {
		return nil, errors.New("cdr: the file is larger than a status")
	}
	return b[:n], nil
}
