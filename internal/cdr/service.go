// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// Limits are what the CDR service is told in /etc/osbc-cdr/osbc.json (rendered from the cdr section). A file that is absent means the defaults; one that is
// not good is refused whole, and the defaults hold (a mistake never stops the records, and never keeps more than the defaults).
type Limits struct {
	Enabled       bool   `json:"enabled"`
	RetentionDays int    `json:"retention_days"`
	MaxTotalMB    int    `json:"max_total_mb"`
	FileMB        int    `json:"file_mb"`
	Fsync         string `json:"fsync"`
}

// DefaultLimits are the limits without a file.
func DefaultLimits() Limits {
	return Limits{Enabled: true, RetentionDays: DefaultRetentionDays, MaxTotalMB: DefaultTotalBytes >> 20, FileMB: DefaultFileBytes >> 20, Fsync: FsyncBatch}
}

// LoadLimits reads the limits. Whatever is wrong with the file, the defaults come back with the error.
func LoadLimits(path string) (Limits, error) {
	def := DefaultLimits()
	b, err := readSmall(path, 4<<10)
	if errors.Is(err, os.ErrNotExist) {
		return def, nil
	}
	if err != nil {
		return def, fmt.Errorf("cdr: the limits were not read: %w", err)
	}
	l := def
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return def, fmt.Errorf("cdr: the limits file is not good: %w", err)
	}
	switch {
	case l.RetentionDays < 1 || l.RetentionDays > 3650,
		l.MaxTotalMB < 16 || l.MaxTotalMB > 65536,
		l.FileMB < 1 || l.FileMB > 256 || l.FileMB*2 > l.MaxTotalMB,
		l.Fsync != FsyncBatch && l.Fsync != FsyncAlways && l.Fsync != FsyncNone:
		return def, errors.New("cdr: the limits file has a value out of range")
	}
	return l, nil
}

func (l Limits) options(dir string) Options {
	return Options{Dir: dir, MaxFileBytes: int64(l.FileMB) << 20, MaxTotalBytes: int64(l.MaxTotalMB) << 20, RetentionDays: l.RetentionDays, Fsync: l.Fsync}
}

// ServiceOptions is what Run is given.
type ServiceOptions struct {
	StateDir    string // the store
	StatusFile  string // default StateDir/status.json
	ConfigPath  string // the limits
	RPC         binrpc.RPC
	Interval    time.Duration // between two readings of the queue (default 1 s)
	StatusEvery time.Duration // between two statuses (default 5 s)
	ConfigEvery time.Duration // between two readings of the limits, and two prunings (default 30 s)
	Log         io.Writer
	Now         func() time.Time
}

// Run is the CDR service: it moves the records from the signalling service's queue to the store until ctx ends. A store that cannot be written is never a reason
// to stop or to empty the queue: it is said in the status (and so in an alarm), and tried again on the next step.
func Run(ctx context.Context, o ServiceOptions) error {
	if o.Interval <= 0 {
		o.Interval = time.Second
	}
	if o.StatusEvery <= 0 {
		o.StatusEvery = 5 * time.Second
	}
	if o.ConfigEvery <= 0 {
		o.ConfigEvery = 30 * time.Second
	}
	if o.StatusFile == "" {
		o.StatusFile = filepath.Join(o.StateDir, "status.json")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	o.RPC = Restrict(o.RPC)
	if o.Log == nil {
		o.Log = io.Discard
	}
	logf := func(f string, a ...any) { _, _ = fmt.Fprintf(o.Log, "osbc-cdr: "+f+"\n", a...) }

	var (
		store    *Store
		limits   = DefaultLimits()
		st       Status
		lastCfg  time.Time
		lastStat time.Time
		lastErr  string
		rot      int // the table of the queue the next step starts at
	)
	defer func() {
		if store != nil {
			store.Close()
		}
	}()
	loadLimits := func() {
		l, err := LoadLimits(o.ConfigPath)
		if err != nil && err.Error() != lastErr {
			logf("%v", err)
		}
		lastErr = ""
		if err != nil {
			lastErr = err.Error()
		}
		if l != limits && store != nil {
			store.Close()
			store = nil
		}
		limits = l
		st.Retention = l.RetentionDays
	}
	fail := func(err error) {
		if !st.Failing {
			st.FailingSince = o.Now().UTC()
			logf("%v", err)
		}
		st.Failing, st.Error = true, "the store cannot be written"
	}
	t := time.NewTicker(o.Interval)
	defer t.Stop()
	for {
		now := o.Now()
		if lastCfg.IsZero() || now.Sub(lastCfg) >= o.ConfigEvery {
			loadLimits()
			lastCfg = now
			if store != nil {
				if err := store.Prune(); err != nil {
					logf("%v", err)
				}
			}
		}
		if store == nil {
			s, err := Open(limits.options(o.StateDir))
			if err != nil {
				fail(err)
			} else {
				store = s
			}
		}
		if store != nil && limits.Enabled {
			d := &Drainer{RPC: o.RPC, Store: store, next: rot}
			res, err := d.Step()
			rot = d.next
			st.Written += uint64(max(res.Written, 0))
			st.Bad += uint64(max(res.Bad, 0))
			switch {
			case res.StoreFailed:
				fail(err)
			case err != nil:
				if !st.QueueDown {
					logf("%v", err)
				}
				st.QueueDown = true
			default:
				st.QueueDown = false
			}
			if !res.StoreFailed {
				st.Failing, st.Error, st.FailingSince = false, "", time.Time{}
			}
		}
		if store != nil {
			st.DiskBytes = store.DiskBytes()
		}
		if lastStat.IsZero() || now.Sub(lastStat) >= o.StatusEvery {
			if err := WriteStatus(o.StatusFile, st, now); err != nil {
				logf("the status was not published: %v", err)
			}
			lastStat = now
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
