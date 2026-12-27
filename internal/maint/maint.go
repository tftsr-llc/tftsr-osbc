// SPDX-License-Identifier: AGPL-3.0-only

// Package maint is the maintenance of an SBC (docs/MAINTENANCE.md): what the root helper does to quiesce and resume, what it
// records, and what an operator is shown of it.
package maint

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

const (
	// DefaultStateDir holds the record of the helper: root's, readable by the management service.
	DefaultStateDir = "/var/lib/osbc-maint"
	// RecordFile is the record in it.
	RecordFile = "state.json"
	// settle is how long after a quiesce began a count of the calls must be taken to say the SBC is drained: a call admitted just
	// before may not have its dialog yet.
	settle = 5 * time.Second
	// tries, pause and budget bound the wait for the running service to confirm (it may be starting), and lockWait the wait for whoever
	// holds a lock: together they stay inside the unit's start limit, so that the helper always answers.
	tries    = 15
	pause    = time.Second
	budget   = 20 * time.Second
	lockWait = 10 * time.Second
)

// PairFile is there on a node of a pair (cfgstore writes it).
const PairFile = "etc/osbc-ha-runtime/runtime.json"

// Record is what was asked for: the refusal (0: take calls) and since when.
type Record struct {
	Code  int       `json:"code"`
	Since time.Time `json:"since"`
}

// Helper does what the operator asked, as root.
type Helper struct {
	Root        string
	StateDir    string
	Run         sigstatus.Run
	RPC         binrpc.RPC // the control socket, for the calls a force ends
	Now         func() time.Time
	Sleep       func(time.Duration)
	LockWait    time.Duration                 // lockWait when zero
	Budget      time.Duration                 // budget when zero
	ResendAfter time.Duration                 // resendAfter when zero
	ForceBudget time.Duration                 // forceBudget when zero
	Logf        func(format string, a ...any) // what a force did, call by call
	// HAOwner says which user the HA service runs as (its status file is believed only when that user wrote it); without it a node of a pair is not quiesced.
	HAOwner func() (int, error)
	// Relay opens the media relay's control port, for a session a person releases; HeldFile is the reaper's list of the sessions that stay
	// (relay.HeldFile under Root when empty).
	Relay    func() (relay.Relay, error)
	HeldFile string
}

func (h *Helper) lock() (func(), error) {
	wait := h.LockWait
	if wait == 0 {
		wait = lockWait
	}
	return deploy.LockPair(h.Root, wait)
}

// Apply refuses: the spool of this helper takes no configurations.
func (h *Helper) Apply(config.Config) error {
	return errors.New("this helper does not apply configurations")
}

type refusal struct{ text string }

func (r refusal) Error() string        { return r.text }
func (r refusal) Is(target error) bool { return target == applyspool.ErrRefused }

// Quiesce saves the state and tells the running service to refuse new calls with code. A node of a pair is refused until a
// quiesced standby is kept from taking over. A quiesce the service does not confirm is taken back: one that was reported as failed must
// not come into force at a later start.
func (h *Helper) Quiesce(code int) error {
	if !slices.Contains(render.DrainCodes, code) {
		return refusal{fmt.Sprintf("%d is not a refusal of a quiesced SBC (one of %v)", code, render.DrainCodes)}
	}
	unlock, err := h.lock()
	if err != nil {
		return err
	}
	defer unlock()
	haNode := false
	_, err = os.Lstat(filepath.Join(h.Root, PairFile))
	switch {
	case err == nil:
		haNode = true
		// Only the standby of a pair is quiesced (the active node fails over with its calls instead), and only when its role is known for sure: the HA service then
		// keeps it from taking over while the record stands (docs/MAINTENANCE.md, decision 6).
		if err := h.standbyOnly(); err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("maint: cannot tell whether this SBC is a node of a pair: %w", err)
	}
	old, oldErr := ReadRecord(h.record())
	before, beforeErr := deploy.ReadMaintenance(h.Root)
	now := h.Now().UTC()
	rec := Record{Code: code, Since: now}
	if oldErr == nil && old.Code != 0 {
		rec.Since = old.Since // the same quiesce with another answer
	}
	err = h.save(rec)
	if err == nil {
		err = h.tell(code)
	}
	if err == nil && haNode {
		// the role can change between the check and the record (the active node died meanwhile): a node that is no longer the standby is not quiesced
		err = h.standbyOnly()
	}
	if err == nil {
		return nil
	}
	back := Record{Since: now}
	if beforeErr == nil && before != 0 {
		back = Record{Code: before, Since: rec.Since}
	}
	if undo := h.restore(back); undo != nil {
		return fmt.Errorf("maint: the quiesce was not made (%w), and taking it back failed too: %w", err, undo)
	}
	return fmt.Errorf("maint: the quiesce was not made: %w", err)
}

// maxRoleAge is how fresh the HA status must be for a quiesce: the file is written at every step and before a fence, so a role older than this is not believed.
const maxRoleAge = 10 * time.Second

// haStatusFile is where the HA service publishes its role (under the root).
const haStatusFile = "run/osbc-ha/status.json"

// standbyOnly says nil when the HA service of this node says, in a status that is fresh and is its own, that the node is the standby.
func (h *Helper) standbyOnly() error {
	if h.HAOwner == nil {
		return refusal{"this SBC is a node of a pair and the user of its HA service is not known: it is not quiesced"}
	}
	uid, err := h.HAOwner()
	if err != nil || uid < 0 {
		return refusal{"this SBC is a node of a pair and the user of its HA service is not known: it is not quiesced"}
	}
	st, conds, err := ha.ReadNodeMaxAge(filepath.Join(h.Root, haStatusFile), h.Now(), uid, maxRoleAge)
	for _, c := range conds {
		// What a pair in trouble says: the standby is then the node that may have to take over. ha.failover is not trouble: it is the notice (ten minutes) that this
		// node took the role, so on a node that is the standby now it only says that it handed the role over. The role is checked below, and a quiesced standby
		// never takes over whatever the notice says (the HA service reads the record).
		// What the standby says of its own media sessions is no trouble of the active node, and a restart of the standby, which the quiesce prepares, is what may help.
		if !strings.HasSuffix(c.ID, ".quiesced") && c.ID != "ha.sessions.unwritable" && c.ID != "ha.failover" && c.ID != "ha.media.owner" && !strings.HasPrefix(c.ID, "ha.sessions.missing") && c.ID != "ha.sessions.unproven" {
			return refusal{"the pair is not healthy (" + c.ID + "): the standby is not quiesced"}
		}
	}
	switch {
	case err != nil || st.Role == "":
		return refusal{"this SBC is a node of a pair and its role is not known (the HA service has published nothing fresh): it is not quiesced"}
	case st.Role == "active":
		return refusal{"this SBC is the active node of a pair: it is not quiesced (it fails over with its calls. Quiesce the standby instead: Maintenance, Quiesce the standby, on this node; or switch over, then quiesce this one)"}
	case st.Role != "standby":
		return refusal{"this SBC is a node of a pair and is not a standby (it is " + st.Role + "): it is not quiesced"}
	}
	return nil
}

// Standby says whether this node is, for sure, the standby of a healthy pair: the calls its signalling service lists are then copies of those of the active node.
func (h *Helper) Standby() bool {
	if _, err := os.Lstat(filepath.Join(h.Root, PairFile)); err != nil {
		return false
	}
	return h.standbyOnly() == nil
}

// Resume takes calls again. It is never refused for what the host is, and the running service is told whatever else fails: an SBC
// that refuses emergency calls must not stay so because a disk is full or a lock is held.
func (h *Helper) Resume() error {
	unlock, err := h.lock()
	if err == nil {
		defer unlock() // without it, nothing is at risk: taking calls is allowed on any host
	}
	return h.restore(Record{Since: h.Now().UTC()})
}

// restore goes back to taking calls, or to the quiesce that was in force. The state is saved and the running service told whatever
// the other does, and the record is changed only when both are done: until then it keeps the alarm up and the status saying that calls
// may still be refused.
func (h *Helper) restore(to Record) error {
	serr := deploy.SetMaintenance(h.Root, to.Code)
	if serr != nil {
		serr = fmt.Errorf("maint: the state was not saved, so a restart would bring back what it was: %w", serr)
	}
	if err := errors.Join(serr, h.tell(to.Code)); err != nil {
		return err
	}
	return h.writeRecord(to)
}

func (h *Helper) writeRecord(rec Record) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := writeFile(h.record(), b); err != nil {
		return fmt.Errorf("maint: the record was not written: %w", err)
	}
	return nil
}

func (h *Helper) record() string { return filepath.Join(h.StateDir, RecordFile) }

// save writes the state of a quiesce (a service that starts reads it), then the record of what was asked: a record of a quiesce that
// is not confirmed keeps the alarm up.
func (h *Helper) save(rec Record) error {
	if err := deploy.SetMaintenance(h.Root, rec.Code); err != nil {
		return fmt.Errorf("maint: the state was not saved: %w", err)
	}
	return h.writeRecord(rec)
}

// tell sets the entry of the running service and reads it back: kamcmd exits 0 when the service refused a command.
func (h *Helper) tell(code int) error {
	args := []string{"-s", sigstatus.ControlSocket, "htable.delete", "maint", "code"}
	if code != 0 {
		args = []string{"-s", sigstatus.ControlSocket, "htable.sets", "maint", "code", "s:" + strconv.Itoa(code)}
	}
	limit := h.Budget
	if limit == 0 {
		limit = budget
	}
	var last error
	for i, end := 0, time.Now().Add(limit); i < tries && (i == 0 || time.Now().Before(end)); i++ {
		if i > 0 {
			h.Sleep(pause)
		}
		out, err := h.Run("systemctl", "show", "kamailio", "-p", "ActiveState")
		if err != nil {
			last = err
			continue
		}
		if s := strings.TrimSpace(string(out)); s == "ActiveState=inactive" || s == "ActiveState=failed" {
			return nil // nothing is running: its next start reads the file
		}
		if _, last = h.Run("kamcmd", args...); last != nil {
			continue
		}
		var running int
		if running, last = sigstatus.RunningMaintenance(h.Run); last == nil {
			if running == code {
				return nil
			}
			last = fmt.Errorf("it answers %d", running)
		}
	}
	return fmt.Errorf("maint: the signalling service did not confirm it: %w", last)
}

// writeFile replaces the record whole, readable by the management service.
func writeFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".record-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err = f.Chmod(0o644); err == nil { //nolint:gosec // the record holds no secret and the management service reads it
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil { //nolint:gosec // the helper's own directory
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ReadRecord reads the record; none is an SBC that was never quiesced. A link, a file others can write, or content that is not a
// record is an error.
func ReadRecord(path string) (Record, error) {
	var rec Record
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the helper's own file, checked below
	if errors.Is(err, fs.ErrNotExist) {
		return rec, nil
	}
	if err != nil {
		return rec, fmt.Errorf("maint: the record: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return rec, errors.New("maint: the record is not a file only its owner can write")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return rec, fmt.Errorf("maint: the record: %w", err)
	}
	if err := json.Unmarshal(b, &rec); err != nil || (rec.Code != 0 && !slices.Contains(render.DrainCodes, rec.Code)) {
		return Record{}, errors.New("maint: the record is damaged")
	}
	return rec, nil
}

// State is what an operator is shown.
type State string

const (
	InService State = "in-service"
	// Quiescing: new calls are refused and calls may still be up.
	Quiescing State = "quiescing"
	// Drained: new calls are refused and none is up.
	Drained State = "drained"
	// NotInEffect: the running service does not do what was last asked.
	NotInEffect State = "not-in-effect"
	// Unknown: a request was carried out and its state cannot be read.
	Unknown State = "unknown"
)

// Report is the state of the maintenance of this SBC.
type Report struct {
	State State `json:"state"`
	// Code is the refusal asked for, or the one the service gives when none was asked; 0 in service.
	Code  int        `json:"code,omitempty"`
	Since *time.Time `json:"since,omitempty"`
	// Calls is the number of calls that are left: those that are up, those being set up (which are in no count of the service yet) and, for some seconds, those that
	// ended. Whoever waits for 0 must not cut a call that is being set up. Absent when it is not known (a count made before the quiesce does not count).
	Calls *int `json:"calls,omitempty"`
	// CallsUp is how many of them are up: the number of the dashboard.
	CallsUp   *int       `json:"calls_up,omitempty"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	// Detail says why the state is not the one an operator may be waiting for.
	Detail string `json:"detail,omitempty"`
}

// Evaluate puts the record beside the published status of the services (nil when there is none, or it is stale).
func Evaluate(rec Record, st *sigstatus.Status) Report {
	r := Report{State: InService, Code: rec.Code}
	from := time.Time{}
	if rec.Code != 0 {
		r.State, r.Since = Quiescing, &rec.Since
		from = rec.Since.Add(settle)
	}
	// a status published before the last request says nothing of what it did
	if st == nil || st.Time.Before(rec.Since) {
		return r
	}
	r.CheckedAt = &st.Time
	if d := st.Dialogs; d != nil && !d.Time.Before(from) {
		left, up := max(d.Count, d.Listed), d.Count // a call being set up is listed and in no count
		r.Calls, r.CallsUp = &left, &up
	}
	if st.Maintenance == nil {
		if rec.Code != 0 && st.Kamailio.Active {
			r.State, r.Detail = NotInEffect, "the signalling service runs and does not say whether it is quiesced"
		}
		return r
	}
	switch running := *st.Maintenance; {
	case running != rec.Code:
		r.State = NotInEffect
		if rec.Code == 0 {
			r.Code = running
		}
	case running != 0 && r.Calls != nil && *r.Calls == 0:
		r.State, r.Detail = drained(st)
	}
	return r
}

// drained decides on a quiesced SBC with no call counted. A signalling service that restarted has forgotten its calls while the relay
// may still carry their audio: with the relay on this host, which a reboot would cut, its ports must be free. A relay on another host
// is not touched by what is done to this one, so the count is believed and the limit of it is said.
func drained(st *sigstatus.Status) (State, string) {
	switch {
	case !st.Relay.Present:
		return Drained, "the media relay is on another host: calls made before a restart of the signalling service are not counted"
	case st.Ports == nil:
		return Quiescing, "no call is counted, and the use of the media relay is not known"
	case st.Ports.Used != 0:
		return Quiescing, "no call is counted, and the media relay is still carrying media"
	}
	return Drained, ""
}

// ShutdownRefuse refuses new calls, emergency calls included, while the host waits to go down (internal/shutdown). Only the running service is told: nothing is
// saved, so the SBC takes calls after the boot. A quiesce that is in effect stays with its answer. It is asked on any node: the caller knows that no standby can
// take the calls.
func (h *Helper) ShutdownRefuse() error {
	unlock, err := h.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if running, err := sigstatus.RunningMaintenance(h.Run); err == nil && running != 0 {
		return nil
	}
	return h.tell(render.DefaultDrainCode)
}

// ShutdownAllow takes back ShutdownRefuse for a shutdown that does not come: the running service does again what the record says.
func (h *Helper) ShutdownAllow() error {
	unlock, lerr := h.lock()
	if lerr == nil {
		defer unlock()
	}
	rec, err := ReadRecord(h.record())
	if err != nil {
		rec = Record{} // a record that cannot be read must not leave an SBC refusing emergency calls
	}
	// Without the lock only the taking of calls goes on, which is what a resume does too. A recorded quiesce is not told: whoever holds the lock may be ending it.
	if lerr != nil && rec.Code != 0 {
		return lerr
	}
	return h.tell(rec.Code)
}
