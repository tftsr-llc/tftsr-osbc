// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// StaleFile is there while the services of the calls may not run the installed files: a restart failed and was not taken back. It is under /run, so a start of the
// machine, which starts every service on the installed files, clears it. Root writes it, the management service reads it (the alarm config.services.stale).
// Nothing restarts a service because of it by itself: a person's commit or rollback does.
const StaleFile = "run/osbc-apply/services-stale"

// Stale says whether the services may run other files than the installed ones, and whether the media relay is one of them.
func Stale(root string) (is, relayToo bool) {
	b, err := os.ReadFile(filepath.Join(root, StaleFile)) //nolint:gosec // a path of this package
	return err == nil, strings.Contains(string(b), "relay")
}

// MarkStale is called before the services are restarted on new files. A relay that was noted before stays noted.
func MarkStale(root string, relayToo bool) error {
	what := "signalling\n"
	if _, before := Stale(root); before || relayToo {
		what = "relay\n"
	}
	path := filepath.Join(root, StaleFile)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // the management service reads the file
		return err
	}
	return os.WriteFile(path, []byte(what), 0o644) //nolint:gosec // as above
}

// Restarted is called when the signalling service, and with relayToo the media relay, run the installed files again.
func Restarted(root string, relayToo bool) error {
	if _, noted := Stale(root); noted && !relayToo {
		return nil
	}
	if err := os.Remove(filepath.Join(root, StaleFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
