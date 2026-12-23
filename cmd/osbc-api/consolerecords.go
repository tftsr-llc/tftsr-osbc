// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

// consoleRecords puts what was done on the console of the SBC into the audit log (docs/CONSOLE.md): its root helper leaves the records in a folder, also while this service does
// not run. owner is the user whose files are taken: root.
func consoleRecords(ctx context.Context, dir string, owner int, every time.Duration, record func(audit.Event) error, stderr io.Writer) {
	t := time.NewTicker(every)
	defer t.Stop()
	said := ""
	for {
		_, bad, err := spool.Collect(dir, owner, record)
		now := ""
		switch {
		case err != nil:
			now = fmt.Sprint("the records of the console wait: ", err)
		case bad > 0:
			now = fmt.Sprint(bad, " files among the records of the console were none and are removed")
		}
		if now != said && now != "" {
			_, _ = fmt.Fprintln(stderr, "osbc-api:", now)
		}
		said = now
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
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
