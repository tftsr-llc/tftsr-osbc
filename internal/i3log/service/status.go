// SPDX-License-Identifier: AGPL-3.0-only

package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
)

const (
	// statusFresh is how old a status that is current may be: the service writes one every few seconds.
	statusFresh = 30 * time.Second
	maxStatus   = 1 << 18
)

// ReadStatus reads the status the service wrote at path, when it is current at now.
func ReadStatus(path string, now time.Time) (Status, error) {
	// the directory is the service's: a pipe put there must not hold up the reader, nor a link lead it elsewhere
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0) //nolint:gosec // the path the administrator of the unit gave
	if err != nil {
		return Status{}, fmt.Errorf("the i3 logging service's status: %w", err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return Status{}, errors.New("the i3 logging service's status is not a file only its writer can change")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStatus+1))
	if err != nil || len(b) > maxStatus {
		return Status{}, errors.New("the i3 logging service's status cannot be read or is too large")
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return Status{}, errors.New("the i3 logging service's status is not one")
	}
	if age := now.Sub(s.Updated); age > statusFresh || age < -statusFresh {
		return Status{}, fmt.Errorf("the i3 logging service's status is not current (written %s)", s.Updated.UTC().Format(time.RFC3339))
	}
	return s, nil
}
