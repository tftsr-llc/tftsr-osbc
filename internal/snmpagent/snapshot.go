// SPDX-License-Identifier: AGPL-3.0-only

// Package snmpagent is the SNMP service of the SBC (docs/MONITORING.md): it answers read requests over SNMPv3 with the state of the SBC. The management service writes
// what it knows into a file every few seconds (Snapshot), the agent adds what it reads of the host, and a request only looks into the result: no poll reaches the
// signalling service.
package snmpagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Where the parts are.
const (
	ConfigFile   = "/etc/osbc-snmp/osbc.json"
	SnapshotFile = "/run/osbc-snmp/state.json"
	StatusFile   = "/run/osbc-snmp-agent/status.json"
	EngineFile   = "/var/lib/osbc-snmp/engine.json"
)

const (
	// SnapshotMaxAge is the age from which a snapshot says nothing of now any more.
	SnapshotMaxAge = time.Minute
	statusMaxAge   = time.Minute
	fileVersion    = 1
	maxFile        = 4 << 20
	MaxAlarmRows   = 100
	maxRows        = 4096
)

// Snapshot is what the management service knows of the SBC. What is not known is left out.
type Snapshot struct {
	Version int       `json:"version"`
	Time    time.Time `json:"time"`
	Product string    `json:"product"`

	Paired    bool   `json:"paired"`
	Role      string `json:"role,omitempty"`
	PeerRole  string `json:"peer_role,omitempty"`
	PeerState string `json:"peer_state,omitempty"`

	TakingCalls string `json:"taking_calls,omitempty"`
	Calls       *int   `json:"calls,omitempty"`
	CallsEarly  *int   `json:"calls_early,omitempty"`
	Attempts    *int64 `json:"attempts,omitempty"`
	// AttemptsSince is when Attempts was zero: the start of the signalling service.
	AttemptsSince time.Time `json:"attempts_since,omitzero"`
	MemoryPercent *int      `json:"memory_percent,omitempty"`
	PortsPercent  *int      `json:"ports_percent,omitempty"`

	License      *License      `json:"license,omitempty"`
	Trunks       []Trunk       `json:"trunks,omitempty"`
	Alarms       *Alarms       `json:"alarms,omitempty"`
	Services     []Service     `json:"services,omitempty"`
	Certificates []Certificate `json:"certificates,omitempty"`
}

// License is the state of the license; MaxCalls 0 is no limit.
type License struct {
	State    string    `json:"state"`
	MaxCalls int       `json:"max_calls"`
	Expires  time.Time `json:"expires,omitzero"`
}

// Trunk is a trunk: State is up, partly, down, not_checked or unknown.
type Trunk struct {
	Name       string    `json:"name"`
	State      string    `json:"state"`
	Calls      *int      `json:"calls,omitempty"`
	LastAnswer time.Time `json:"last_answer,omitzero"`
}

// Alarms are the counts of the active alarms and the newest of them.
type Alarms struct {
	Critical, Major, Minor, Warning, Info, Unacknowledged int
	Active                                                []Alarm
}

// Alarm is one active alarm, without its details.
type Alarm struct {
	Seq      uint64    `json:"seq"`
	ID       string    `json:"id"`
	Key      string    `json:"key,omitempty"`
	Severity string    `json:"severity"`
	Title    string    `json:"title"`
	Raised   time.Time `json:"raised"`
	Acked    bool      `json:"acked,omitempty"`
}

// The numbers of the services (osbcServiceIndex): one keeps its number for ever.
const (
	ServiceSignalling = iota + 1
	ServiceMedia
	ServiceManagement
	ServicePair
	ServiceCallRecords
	ServiceLocation
	ServiceI3
	ServiceMSRP
	ServiceRecording
)

var serviceNames = map[int]string{ServiceSignalling: "signalling", ServiceMedia: "media", ServiceManagement: "management", ServicePair: "pair", ServiceCallRecords: "call records",
	ServiceLocation: "location routing", ServiceI3: "i3 logging", ServiceMSRP: "text (MSRP)", ServiceRecording: "recording"}

// Service is a service: State is up, down or unknown.
type Service struct {
	Number int    `json:"number"`
	State  string `json:"state"`
}

// Certificate is a certificate in use: Use is signalling, authority or management.
type Certificate struct {
	Name     string    `json:"name"`
	Use      string    `json:"use"`
	NotAfter time.Time `json:"not_after,omitzero"`
}

// WriteSnapshot writes the file for the agent: a new file with the mode 0640, whose group is that of the folder (setgid), renamed over the old one.
func WriteSnapshot(path string, s Snapshot) error {
	s.Version = fileVersion
	return writeJSON(path, s, 0o640, false)
}

// ReadSnapshot reads it. Its age is for the reader to judge.
func ReadSnapshot(path string) (Snapshot, error) {
	var s Snapshot
	if err := readJSON(path, &s); err != nil {
		return Snapshot{}, err
	}
	if s.Version != fileVersion {
		return Snapshot{}, errors.New("snmp: the state is of another version")
	}
	return s, nil
}

// Status is what the agent publishes of itself, for the alarms and metrics of the management service.
type Status struct {
	Version   int       `json:"version"`
	Time      time.Time `json:"time"`
	Listening []string  `json:"listening"`
	Failed    []string  `json:"failed,omitempty"` // the addresses it should listen on and cannot
	// MissingUsers are the users of the configuration whose passwords this node does not have.
	MissingUsers []string `json:"missing_users,omitempty"`
	EngineID     string   `json:"engine_id"`
	Boots        uint32   `json:"boots"`
	Answered     uint64   `json:"answered"`
	Refused      uint64   `json:"refused"`  // sets, and requests of a source that is not allowed
	BadAuth      uint64   `json:"bad_auth"` // unknown users, wrong passwords, a security level that is too low
	Limited      uint64   `json:"limited"`  // over a limit
	Dropped      uint64   `json:"dropped"`  // damaged, of another version, or seen before
}

// ErrStale says that the status of the agent is too old: it does not run.
var ErrStale = errors.New("the SNMP service has not published its state for a minute")

// ReadStatus reads the status of the agent.
func ReadStatus(path string, now time.Time) (Status, error) {
	var s Status
	if err := readJSON(path, &s); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Status{}, errors.New("the SNMP service has not published its state")
		}
		return Status{}, err
	}
	if s.Version != fileVersion {
		return Status{}, errors.New("the state of the SNMP service is of another version")
	}
	if d := now.Sub(s.Time); d > statusMaxAge || d < -statusMaxAge {
		return Status{}, ErrStale
	}
	return s, nil
}

func readJSON(path string, v any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) //nolint:gosec // a path of ours
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("snmp: %s is not a plain file that only its owner can write", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(b) > maxFile {
		return fmt.Errorf("snmp: %s cannot be read or is too large", path)
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any, mode os.FileMode, sync bool) (err error) {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(f.Name())
		}
	}()
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil && sync {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil || !sync {
		return err
	}
	d, err := os.Open(dir) //nolint:gosec // a path of ours
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
