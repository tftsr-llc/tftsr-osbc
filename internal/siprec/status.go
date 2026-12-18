// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

// ServiceStatus is what the recording service publishes for the management service, which raises the alarms from it.
type ServiceStatus struct {
	Time  time.Time `json:"time"`
	Stats Stats     `json:"stats"`
}

// StatusMaxAge is how old a status may be and still be taken as current.
const StatusMaxAge = 2 * time.Minute

// PublishStatus writes the status whole: a file of its own is made and moved over the old one.
func PublishStatus(path string, st Stats, now time.Time) error {
	b, err := json.Marshal(ServiceStatus{Time: now.UTC(), Stats: st})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".status-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadStatus reads the status, and refuses one that is older than StatusMaxAge at now.
func ReadStatus(path string, now time.Time) (ServiceStatus, error) {
	f, err := os.Open(path) //nolint:gosec // the service's own status file
	if err != nil {
		return ServiceStatus{}, err
	}
	defer func() { _ = f.Close() }()
	var st ServiceStatus
	dec := json.NewDecoder(io.LimitReader(f, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return ServiceStatus{}, err
	}
	if now.Sub(st.Time) > StatusMaxAge {
		return ServiceStatus{}, errors.New("siprec: the status is stale")
	}
	return st, nil
}
