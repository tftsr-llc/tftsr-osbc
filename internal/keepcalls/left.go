// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// StaleFile is there while the services of the calls may not run the installed files: a restart failed and was not taken back. It is under /run, so a start of the
// machine, which starts every service on the installed files, clears it. Root writes it, the management service reads it (the alarm config.services.stale).
// Nothing restarts a service because of it by itself: a person's commit or rollback does.
const StaleFile = "run/osbc-apply/services-stale"

// pending starts the note of a restart that is under way: it has not failed.
const pending = "pending "

// longestApply is how long the root helper is given (TimeoutStartSec of osbc-apply.service). A restart that is noted as under way for longer never ended.
const longestApply = 1800 * time.Second

// Alarm says whether services were left on other files (not while a restart is under way), and whether the media relay is, or may be, one of them.
func Alarm(root string, now time.Time) (alarm, relayToo bool) {
	path := filepath.Join(root, StaleFile)
	b, err := os.ReadFile(path) //nolint:gosec // a path of this package
	if err != nil {
		return false, false
	}
	alarm = !strings.HasPrefix(string(b), pending)
	if fi, err := os.Stat(path); !alarm && err == nil {
		alarm = now.Sub(fi.ModTime()) > longestApply
	}
	return alarm, strings.Contains(string(b), "relay")
}

// Stale says whether the services may run other files than the installed ones, and whether the media relay is one of them.
func Stale(root string) (is, relayToo bool) {
	b, err := os.ReadFile(filepath.Join(root, StaleFile)) //nolint:gosec // a path of this package
	return err == nil, strings.Contains(string(b), "relay")
}

// MarkStale is called before the services are restarted on new files. A relay that was noted before stays noted, and what was left over stays so until it is
// restarted.
func MarkStale(root string, relayToo bool) error {
	b, err := os.ReadFile(filepath.Join(root, StaleFile)) //nolint:gosec // a path of this package
	before := pending
	if err == nil && !strings.HasPrefix(string(b), pending) {
		before = ""
	}
	return write(root, before, relayToo || strings.Contains(string(b), "relay"))
}

// MarkLeft is called when a restart failed and was not taken back.
func MarkLeft(root string) error {
	_, relay := Stale(root)
	return write(root, "", relay)
}

func write(root, state string, relay bool) error {
	what := "signalling\n"
	if relay {
		what = "relay\n"
	}
	path := filepath.Join(root, StaleFile)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // the management service reads the file
		return err
	}
	return os.WriteFile(path, []byte(state+what), 0o644) //nolint:gosec // as above
}

// Restarted is called when the signalling service, and with relayToo the media relay, run the installed files again.
func Restarted(root string, relayToo bool) error {
	if _, noted := Stale(root); noted && !relayToo {
		return write(root, "", true) // the relay is left over
	}
	if err := os.Remove(filepath.Join(root, StaleFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
