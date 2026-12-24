// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

// run puts what was done on the console of the SBC into the audit log (docs/CONSOLE.md): its root helper leaves the records in a folder, also while this service does
// not run. owner is the user whose files are taken: root.
func (c *consoleTrouble) run(ctx context.Context, dir string, owner int, every time.Duration, record func(audit.Event) error, stderr io.Writer) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		c.collect(dir, owner, record, stderr)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

const (
	maxRefusedLines = 10 // for one round
	waitsLong       = 10 * time.Minute
	refusedStays    = 24 * time.Hour // the alarm, behind the last refused file
)

// consoleTrouble is what keeps records of the console out of the audit log, for the alarm.
type consoleTrouble struct {
	now       func() time.Time
	collector spool.Collector

	mu      sync.Mutex
	refused int
	last    time.Time
	waits   string
	since   time.Time // of waits, whatever its reason
}

func (c *consoleTrouble) collect(dir string, owner int, record func(audit.Event) error, stderr io.Writer) {
	_, refused, err := c.collector.Collect(dir, owner, record)
	for i, l := range refused {
		if i == maxRefusedLines {
			_, _ = fmt.Fprintf(stderr, "osbc-api: %d more files among the records of the console were refused and removed\n", len(refused)-i)
			break
		}
		_, _ = fmt.Fprintln(stderr, "osbc-api: a file among the records of the console was refused and removed:", l)
	}
	if n := len(refused); n > 0 {
		if rerr := record(audit.Event{Actor: "system", Action: "audit.console.refused", Result: audit.ResultDenied,
			Detail: map[string]string{"files": strconv.Itoa(n), "first": audit.SafeText(refused[0], 200)}}); rerr != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-api: the audit log does not have the refused files:", rerr)
		}
	}
	waits := ""
	if err != nil {
		waits = err.Error()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(refused) > 0 {
		c.refused += len(refused)
		c.last = c.now()
	}
	if waits != "" && waits != c.waits {
		_, _ = fmt.Fprintln(stderr, "osbc-api: the records of the console wait:", waits)
	}
	if waits != "" && c.waits == "" {
		c.since = c.now()
	}
	c.waits = waits
}

// lines are the reasons for the alarm audit.console.records.
func (c *consoleTrouble) lines() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var l []string
	if c.waits != "" && c.now().Sub(c.since) >= waitsLong {
		l = append(l, "The records wait: "+c.waits+".")
	}
	if c.refused > 0 && c.now().Sub(c.last) < refusedStays {
		l = append(l, fmt.Sprintf("%d files among the records were refused, the last one at %s.", c.refused, c.last.UTC().Format("2006-01-02 15:04 UTC")))
	}
	return l
}

// sshKeyUse is when each SSH key was last used to open the console of this node.
func sshKeyUse() map[string]time.Time {
	out := map[string]time.Time{}
	for fp, u := range spool.ReadLastUse(spool.LastUseFile) {
		out[fp] = u.At
	}
	return out
}

// bootOpen says that the lockdown of the system left the boot menu as it found it.
func bootOpen() bool {
	_, err := os.Lstat(spool.BootOpenFile)
	return err == nil
}
