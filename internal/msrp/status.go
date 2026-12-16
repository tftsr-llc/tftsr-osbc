// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Status is what the sidecar publishes for the management service: its counters, and what it holds of the revocation lists. Nothing of a session is in it.
type Status struct {
	Updated     time.Time   `json:"updated"`
	MaxSessions int         `json:"max_sessions"`
	Stats       Stats       `json:"stats"`
	Lists       []ListState `json:"lists,omitempty"`
}

// ListState is what the relay holds of the revocation lists of one context.
type ListState struct {
	Context string `json:"context"`
	// Loaded says whether a list is held; Error is why the file, as it is now, is not read (the words are of the relay's own).
	Loaded     bool      `json:"loaded"`
	Error      string    `json:"error,omitempty"`
	NextUpdate time.Time `json:"next_update,omitzero"`
}

const (
	// statusFresh is how old a status that is current may be: the sidecar writes one every few seconds.
	statusFresh = 30 * time.Second
	maxStatus   = 1 << 18
)

// WriteStatus writes the status, readable by all, under a new name that replaces the old one.
func WriteStatus(path string, s Status) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".status-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	err = errors.Join(err, tmp.Chmod(0o644), tmp.Close()) //nolint:gosec // counters and names of the configuration
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// ReadStatus reads the status at path, when it is current at now.
func ReadStatus(path string, now time.Time) (Status, error) {
	// The directory is the relay's: without these a pipe put there would hold up the reader for good, and a link would lead it elsewhere.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0) //nolint:gosec // the path the administrator of the unit gave
	if err != nil {
		return Status{}, fmt.Errorf("the MSRP relay's status: %w", err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return Status{}, errors.New("the MSRP relay's status is not a file only its writer can change")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStatus+1))
	if err != nil || len(b) > maxStatus {
		return Status{}, errors.New("the MSRP relay's status cannot be read or is too large")
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return Status{}, errors.New("the MSRP relay's status is not one")
	}
	if age := now.Sub(s.Updated); age > statusFresh || age < -statusFresh {
		return Status{}, fmt.Errorf("the MSRP relay's status is not current (written %s)", s.Updated.UTC().Format(time.RFC3339))
	}
	return s, nil
}
