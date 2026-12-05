// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

// What the management service accepts of the status file of the HA service: it is written by a user of its own, so it is read as input.
const (
	// MaxStatusAge is how old the file may be: the service writes it again every ten seconds, so a file older than this means the service is not running (or
	// cannot write), and the reader says the status is unknown.
	MaxStatusAge = time.Minute
	// StatusUnknownID is the alarm for a status that is old, missing or not right: "no conditions" is never assumed from it.
	StatusUnknownID = "ha.status.unknown"

	// MaxStatusSkew is how far in the future the time of the file may be: the writer and the reader are on one host.
	MaxStatusSkew = 5 * time.Second

	maxStatusBytes      = 128 << 10
	maxStatusConditions = 64
	maxStatusDetail     = 1024
	conditionKey        = "ha" // the key of every condition of the node
	maxStatusID         = 64
)

// ErrStatusStale is the error for a status file that is older than MaxStatusAge.
var ErrStatusStale = errors.New("ha: the status file is old: the HA service is not running")

// IsHAAlarm says whether id is one of the alarms the HA service decides: it can raise nothing else.
func IsHAAlarm(id string) bool {
	for _, a := range haAlarmIDs {
		if a == id {
			return true
		}
	}
	return false
}

// ManagedIDs are the alarms the management service raises and clears from the status file.
func ManagedIDs() []string { return append(append([]string(nil), haAlarmIDs...), StatusUnknownID) }

// ReadStatus reads the conditions the HA service published: a plain file that only its owner can write (a link is not followed, a pipe is not waited for), one
// JSON object of the form StatusFile writes, not older than MaxStatusAge and not from the future, with only ids of the HA alarms and bounded text.
func ReadStatus(path string, now time.Time) ([]alarm.Condition, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the service's status file, checked below
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || fi.Size() > maxStatusBytes {
		return nil, errors.New("ha: the status file is not a plain file that only its owner can write")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStatusBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxStatusBytes {
		return nil, errors.New("ha: the status file is too big")
	}
	var st struct {
		Time       *time.Time         `json:"time"`
		Conditions *[]alarm.Condition `json:"conditions"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("ha: the status file is damaged: %s", shorten(err.Error())) // the text of the file is in it
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("ha: the status file has data after the object")
	}
	if st.Time == nil || st.Conditions == nil {
		return nil, errors.New("ha: the status file has no time or no conditions")
	}
	switch age := now.Sub(*st.Time); {
	case age > MaxStatusAge:
		return nil, ErrStatusStale
	case age < -MaxStatusSkew:
		return nil, errors.New("ha: the status file is from the future")
	}
	if len(*st.Conditions) > maxStatusConditions {
		return nil, errors.New("ha: the status file has too many conditions")
	}
	for _, c := range *st.Conditions {
		// the node raises its alarms with this key and no other: the alarms it can make are the eight, and the churn it can cause is bounded by that
		if len(c.ID) > maxStatusID || !IsHAAlarm(c.ID) || c.Key != conditionKey || len(c.Detail) > maxStatusDetail {
			return nil, errors.New("ha: the status file has a condition that is not the service's")
		}
	}
	return *st.Conditions, nil
}

// shorten cuts a message that quotes the file, so that a hostile file cannot fill a log with it.
func shorten(s string) string {
	if len(s) > 160 {
		return s[:160] + "..."
	}
	return s
}
