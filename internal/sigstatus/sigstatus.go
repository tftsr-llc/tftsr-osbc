// SPDX-License-Identifier: AGPL-3.0-only

// Package sigstatus is what the management service may know about the signalling service and the media relay. The management service runs
// without privilege and cannot ask systemd or the signalling service's control socket; a small root helper (osbc-sigstatus) does, and publishes
// the answers as a file the management service reads. A file that is old is said to be old: a helper that stopped is itself something to alarm on.
package sigstatus

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultFile is where the helper publishes.
const DefaultFile = "/run/osbc-sigstatus/status.json"

// MaxAge is how old a published status may be and still be taken for the state of the services (the helper runs every 30 s).
const MaxAge = 2 * time.Minute

// ErrStale says the published status is older than MaxAge.
var ErrStale = errors.New("sigstatus: the published status is stale")

// Service is one systemd unit as the helper saw it.
type Service struct {
	Present  bool   `json:"present"` // the unit exists (a relay on another host has no unit here)
	Active   bool   `json:"active"`
	State    string `json:"state"` // systemd's ActiveState
	Restarts int    `json:"restarts"`
}

// Status is the published state.
type Status struct {
	Version  int       `json:"version"`
	Time     time.Time `json:"time"`
	Kamailio Service   `json:"kamailio"`
	Relay    Service   `json:"relay"`
	// CountersOK says the counters were read; when it is false they are not empty, they are unknown.
	CountersOK bool             `json:"counters_ok"`
	Counters   map[string]int64 `json:"counters,omitempty"`
	// TLSKnown says the table tlsok was read (it exists only when a TLS trunk is configured). TLSOK is its entries: the addresses of TLS trunks
	// that showed a certificate naming the trunk.
	TLSKnown bool     `json:"tls_known"`
	TLSOK    []string `json:"tls_ok,omitempty"`
}

// Run runs a command and returns its standard output.
type Run func(name string, args ...string) ([]byte, error)

const kamailioCtl = "unix:/run/kamailio/kamailio_ctl"

// a name is at most a trunk name, "|", a host name (253) and a port: 32 + 1 + 253 + 1 + 5, with room
var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.:|\[\]-]{1,320}$`)

// at most 1000 trunks of 8 addresses
const maxEntries = 10000

// ParseDump reads the output of `kamcmd htable.dump TABLE`: the integer entries by name. Text entries are left out.
func ParseDump(b []byte) (map[string]int64, error) {
	out := map[string]int64{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var name, value string
	haveName, haveValue := false, false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		switch k {
		case "name":
			name, haveName, haveValue = v, true, false
		case "value":
			value, haveValue = v, true
		case "type":
			if v == "int" && haveName && haveValue {
				if !nameRe.MatchString(name) {
					return nil, fmt.Errorf("sigstatus: an entry name that is not one of ours (%d bytes)", len(name))
				}
				n, err := strconv.ParseInt(value, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("sigstatus: %q is not a number", value)
				}
				if len(out) >= maxEntries {
					return nil, errors.New("sigstatus: too many entries")
				}
				out[name] = n
			}
			haveName, haveValue = false, false
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func unit(run Run, name string) Service {
	b, err := run("systemctl", "show", name, "-p", "LoadState,ActiveState,NRestarts")
	if err != nil {
		return Service{}
	}
	kv := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			kv[k] = v
		}
	}
	s := Service{Present: kv["LoadState"] == "loaded", State: clip(kv["ActiveState"])}
	n, err := strconv.Atoi(kv["NRestarts"])
	if err == nil && n >= 0 {
		s.Restarts = n
	}
	s.Active = s.Present && err == nil && n >= 0 && kv["ActiveState"] == "active"
	return s
}

func clip(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x21 || r > 0x7e {
			return -1
		}
		return r
	}, s)
}

// Collect asks systemd about the two services and the signalling service about its tables. What cannot be read is recorded as unknown.
func Collect(run Run, now time.Time) Status {
	st := Status{Version: 1, Time: now.UTC(), Kamailio: unit(run, "kamailio"), Relay: unit(run, "rtpengine")}
	if !st.Kamailio.Active {
		return st // nothing to ask a service that is not running
	}
	if stats, err := table(run, "stats"); err == nil {
		st.CountersOK, st.Counters = true, stats
	}
	if tls, err := table(run, "tlsok"); err == nil {
		st.TLSKnown = true
		for k := range tls {
			st.TLSOK = append(st.TLSOK, k)
		}
		sort.Strings(st.TLSOK)
	}
	return st
}

func table(run Run, name string) (map[string]int64, error) {
	b, err := run("kamcmd", "-s", kamailioCtl, "htable.dump", name)
	if err != nil {
		return nil, err
	}
	// kamcmd exits 0 when the server refused the command (a table that is not defined) and says so on its output
	if bytes.Contains(b, []byte("error: ")) && !bytes.Contains(b, []byte("\ttype: ")) {
		return nil, fmt.Errorf("sigstatus: the signalling service refused the dump of %s", name)
	}
	return ParseDump(b)
}

// Publish writes the status: a temporary file in the same directory, synced, renamed over the old one, mode 0644 (the management service
// reads it as another user).
func Publish(path string, st Status) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".status-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

// Read reads the published status. The file must be a regular file nobody but its owner can write, of a sane size and the version this build
// reads; a status older than MaxAge is ErrStale (the status itself is not returned), and one from the future is refused.
func Read(path string, now time.Time) (Status, error) {
	var st Status
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) //nolint:gosec // the helper's status file, checked below
	if err != nil {
		return st, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return st, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || fi.Size() > 1<<20 {
		return st, errors.New("sigstatus: the status file is not a plain file that only its owner can write")
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return st, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return Status{}, fmt.Errorf("sigstatus: the status file is damaged: %w", err)
	}
	if st.Version != 1 {
		return Status{}, fmt.Errorf("sigstatus: the status file is of version %d", st.Version)
	}
	age := now.Sub(st.Time)
	switch {
	case age > MaxAge:
		return Status{}, ErrStale
	case age < -time.Minute:
		return Status{}, errors.New("sigstatus: the status file is from the future")
	}
	return st, nil
}
