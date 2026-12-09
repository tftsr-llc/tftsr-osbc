// SPDX-License-Identifier: AGPL-3.0-only

package logfwd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	cursorFile = "cursor"
	statusFile = "status.json"
	maxState   = 1024
)

// store keeps the shipper's saved position and its status in its state directory (systemd's StateDirectory, private to the service).
type store struct{ dir string }

// load returns the saved cursor, or "" when there is none. A file that is not a cursor is an error: it would be handed to journalctl.
func (s store) load() (string, error) {
	f, err := os.OpenFile(filepath.Join(s.dir, cursorFile), os.O_RDONLY|noFollow, 0) //nolint:gosec // the service's own state directory
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("logfwd: the saved position: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxState {
		return "", errors.New("logfwd: the saved position is not a plain file of a sane size; remove it to start from the end of the journal")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil {
		return "", err
	}
	c := strings.TrimSuffix(string(b), "\n")
	if !cursorRe.MatchString(c) {
		return "", errors.New("logfwd: the saved position is not a journal cursor; remove it to start from the end of the journal")
	}
	return c, nil
}

func (s store) save(cursor string) error { return s.write(cursorFile, []byte(cursor+"\n")) }

// write replaces a file whole (written and synced aside, then renamed), private to the service.
func (s store) write(name string, b []byte) error {
	tmp, err := os.CreateTemp(s.dir, name+".tmp*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(s.dir, name))
}

// status is how the shipper is doing, for the operator (and for the management service, later): when the collector last took a batch, the last error, and the
// counts since the start. It holds no message and no cursor.
type status struct {
	Time          time.Time `json:"time"`
	LastSuccess   time.Time `json:"last_success,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
	LastErrorTime time.Time `json:"last_error_time,omitzero"`
	Shipped       uint64    `json:"shipped"`
	Dropped       uint64    `json:"dropped"`
}

func (s store) writeStatus(st status) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.write(statusFile, append(b, '\n'))
}
