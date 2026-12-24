// SPDX-License-Identifier: AGPL-3.0-only

package maint

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// service plays the signalling service: its unit state and its table maint.
type service struct {
	unit    string
	running string // the entry "code", empty when there is none
	deaf    bool   // takes the command and does not do it
	mute    bool   // its control socket does not answer
	cmds    []string
	onSet   func() // runs when the running service is told something
}

func (s *service) run(name string, args ...string) ([]byte, error) {
	if name == "systemctl" {
		return []byte("ActiveState=" + s.unit + "\n"), nil
	}
	if s.mute {
		return nil, errors.New("no answer")
	}
	a := args[2:] // after -s <socket>
	switch a[0] {
	case "htable.sets":
		s.cmds = append(s.cmds, strings.Join(a, " "))
		if !s.deaf {
			s.running = strings.TrimPrefix(a[3], "s:")
		}
		if s.onSet != nil {
			s.onSet()
		}
	case "htable.delete":
		s.cmds = append(s.cmds, strings.Join(a, " "))
		if !s.deaf {
			s.running = ""
		}
	case "htable.dump":
		if s.running == "" {
			return nil, nil
		}
		return []byte("{\n\t\t\tname: code\n\t\t\tvalue: " + s.running + "\n\t\t\ttype: str\n}\n"), nil
	}
	return []byte("Ok.\n"), nil
}

type rig struct {
	h    *Helper
	svc  *service
	now  time.Time
	root string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{svc: &service{unit: "active"}, now: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC), root: t.TempDir()}
	state := t.TempDir()
	r.h = &Helper{Root: r.root, StateDir: state, Run: r.svc.run, Now: func() time.Time { return r.now }, Sleep: func(time.Duration) {}}
	return r
}

func (r *rig) saved(t *testing.T) int {
	t.Helper()
	code, err := deploy.ReadMaintenance(r.root)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func (r *rig) record(t *testing.T) Record {
	t.Helper()
	rec, err := ReadRecord(filepath.Join(r.h.StateDir, RecordFile))
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func (r *rig) pair(t *testing.T) {
	t.Helper()
	dir := filepath.Join(r.root, "etc/osbc-ha-runtime")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "runtime.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestQuiesceSavesTheStateAndSetsTheRunningService(t *testing.T) {
	r := newRig(t)
	if err := r.h.Quiesce(486); err != nil {
		t.Fatal(err)
	}
	if r.saved(t) != 486 || r.svc.running != "486" {
		t.Errorf("saved %d, running %q", r.saved(t), r.svc.running)
	}
	if rec := r.record(t); rec.Code != 486 || !rec.Since.Equal(r.now) {
		t.Errorf("%+v", rec)
	}
	// another code later: the quiesce is the same one
	since := r.now
	r.now = r.now.Add(time.Hour)
	if err := r.h.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	if rec := r.record(t); rec.Code != 503 || !rec.Since.Equal(since) {
		t.Errorf("%+v", rec)
	}
	if err := r.h.Resume(); err != nil {
		t.Fatal(err)
	}
	if r.saved(t) != 0 || r.svc.running != "" || r.record(t).Code != 0 {
		t.Errorf("saved %d, running %q, %+v", r.saved(t), r.svc.running, r.record(t))
	}
	// resume when nothing is quiesced: the service has no entry to delete, and that is fine
	if err := r.h.Resume(); err != nil {
		t.Fatal(err)
	}
}

func TestQuiesceRefusesACodeThatIsNotARefusal(t *testing.T) {
	r := newRig(t)
	for _, code := range []int{0, 200, 603} {
		if err := r.h.Quiesce(code); err == nil {
			t.Errorf("%d accepted", code)
		}
	}
	if r.saved(t) != 0 || len(r.svc.cmds) != 0 {
		t.Errorf("%d %v", r.saved(t), r.svc.cmds)
	}
}

func TestTheActiveNodeOfAPairIsNotQuiescedButCanResume(t *testing.T) {
	r := newRig(t)
	r.pair(t)
	r.haStatus(t, "active", 0)
	err := r.h.Quiesce(503)
	if !errors.Is(err, applyspool.ErrRefused) || !strings.Contains(err.Error(), "active") {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(err.Error(), "Quiesce the standby") || !strings.Contains(err.Error(), "Maintenance") {
		t.Errorf("the refusal does not offer the action: %v", err)
	}
	if r.saved(t) != 0 || len(r.svc.cmds) != 0 {
		t.Errorf("%d %v", r.saved(t), r.svc.cmds)
	}
	if err := r.h.Resume(); err != nil {
		t.Errorf("taking calls again is never refused: %v", err)
	}
}

func TestAPairThatCannotBeRuledOutRefusesTheQuiesce(t *testing.T) {
	r := newRig(t)
	if err := os.MkdirAll(filepath.Join(r.root, "etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	// not a directory: asking for the file in it fails with something other than "not there"
	if err := os.WriteFile(filepath.Join(r.root, "etc/osbc-ha-runtime"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.h.Quiesce(503); err == nil || r.saved(t) != 0 {
		t.Errorf("%v %d", err, r.saved(t))
	}
}

func TestAStoppedServiceIsQuiescedAtItsNextStart(t *testing.T) {
	for _, unit := range []string{"inactive", "failed"} {
		r := newRig(t)
		r.svc.unit = unit
		if err := r.h.Quiesce(503); err != nil {
			t.Fatalf("%s: %v", unit, err)
		}
		if r.saved(t) != 503 || len(r.svc.cmds) != 0 {
			t.Errorf("%s: %d %v", unit, r.saved(t), r.svc.cmds)
		}
	}
}

// A quiesce that was reported as failed must not come into force at some later start.
func TestAQuiesceThatIsNotConfirmedIsNotKept(t *testing.T) {
	for _, unit := range []string{"active", "activating"} {
		r := newRig(t)
		r.svc.unit, r.svc.deaf = unit, true
		err := r.h.Quiesce(503)
		if err == nil || errors.Is(err, applyspool.ErrRefused) || !strings.Contains(err.Error(), "not confirm") {
			t.Fatalf("%s: %v", unit, err)
		}
		if r.saved(t) != 0 || r.record(t).Code != 0 || !slices.Contains(r.svc.cmds, "htable.sets maint code s:503") {
			t.Errorf("%s: %d %v", unit, r.saved(t), r.svc.cmds)
		}
	}
	// a change of the answer that fails keeps the quiesce that was in force
	r := newRig(t)
	if err := r.h.Quiesce(486); err != nil {
		t.Fatal(err)
	}
	since := r.record(t).Since
	r.svc.deaf = true
	r.now = r.now.Add(time.Hour)
	if err := r.h.Quiesce(503); err == nil {
		t.Fatal("confirmed")
	}
	if rec := r.record(t); r.saved(t) != 486 || rec.Code != 486 || !rec.Since.Equal(since) {
		t.Errorf("%d %+v", r.saved(t), rec)
	}
}

// Taking calls again is told to the running service whatever else fails: an SBC that refuses 911 calls must not stay that way because a
// disk is full or a lock is held.
func TestResumeReachesTheRunningServiceWhenSavingFails(t *testing.T) {
	for name, spoil := range map[string]func(*testing.T, *rig){
		"the record cannot be written": func(_ *testing.T, r *rig) { r.h.StateDir = filepath.Join(r.root, "gone") },
		"the state cannot be written": func(t *testing.T, r *rig) {
			if err := os.Chmod(filepath.Join(r.root, "etc/kamailio/dbtext"), 0o777); err != nil { //nolint:gosec // the fault under test
				t.Fatal(err)
			}
		},
		"a lock is held": func(t *testing.T, r *rig) {
			unlock, err := deploy.LockPair(r.root, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(unlock)
		},
	} {
		r := newRig(t)
		if err := r.h.Quiesce(503); err != nil {
			t.Fatal(err)
		}
		r.h.LockWait = 50 * time.Millisecond
		spoil(t, r)
		err := r.h.Resume()
		if r.svc.running != "" {
			t.Errorf("%s: still refusing calls (%v)", name, err)
		}
		if name != "a lock is held" && err == nil {
			t.Errorf("%s: not said", name)
		}
	}
}

func TestTheWaitForTheServiceHasALimitInTime(t *testing.T) {
	r := newRig(t)
	r.svc.deaf = true
	r.h.Budget = 50 * time.Millisecond
	r.h.Sleep = func(time.Duration) { time.Sleep(40 * time.Millisecond) }
	if err := r.h.Quiesce(503); err == nil {
		t.Fatal("confirmed")
	}
	if n := len(r.svc.cmds); n > 6 {
		t.Errorf("%d commands: the tries did not stop with the time", n)
	}
}

func TestTheStateAnOperatorIsShown(t *testing.T) {
	since := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	later := since.Add(time.Minute)
	status := func(running int, calls int, listed time.Time) *sigstatus.Status {
		st := &sigstatus.Status{Time: listed, Maintenance: &running, Kamailio: sigstatus.Service{Present: true, Active: true},
			Relay: sigstatus.Service{Present: true, Active: true}, Ports: &sigstatus.PortUsage{}}
		if calls >= 0 {
			st.Dialogs = &sigstatus.DialogsInfo{Time: listed, Count: calls}
		}
		return st
	}
	quiesced := Record{Code: 503, Since: since}
	with := func(st *sigstatus.Status, f func(*sigstatus.Status)) *sigstatus.Status { f(st); return st }
	for name, c := range map[string]struct {
		rec   Record
		st    *sigstatus.Status
		state State
		calls string
	}{
		"never quiesced": {Record{}, nil, InService, "?"},
		// published every 30 s: a status from before the request says nothing of what it did
		"a status from before the quiesce":   {quiesced, status(0, 0, since.Add(-time.Second)), Quiescing, "?"},
		"a status from before the resume":    {Record{Since: since}, status(503, 0, since.Add(-time.Second)), InService, "?"},
		"taking calls":                       {Record{}, status(0, 4, later), InService, "4"},
		"calls still up":                     {quiesced, status(503, 2, later), Quiescing, "2"},
		"the last call ended":                {quiesced, status(503, 0, later), Drained, "0"},
		"a count from before the quiesce":    {quiesced, status(503, 0, since.Add(-time.Second)), Quiescing, "?"},
		"a count a moment after the quiesce": {quiesced, status(503, 0, since.Add(time.Second)), Quiescing, "?"},
		"no count":                           {quiesced, status(503, -1, later), Quiescing, "?"},
		"no status":                          {quiesced, nil, Quiescing, "?"},
		"saved, not running":                 {quiesced, status(0, 0, later), NotInEffect, "0"},
		"running, not saved":                 {Record{}, status(503, 0, later), NotInEffect, "0"},
		"running another code":               {quiesced, status(486, 0, later), NotInEffect, "0"},
		// a restart of the signalling service forgets its calls while the relay still carries their audio
		"the relay still carries media":   {quiesced, with(status(503, 0, later), func(st *sigstatus.Status) { st.Ports.Used = 4 }), Quiescing, "0"},
		"the relay's ports are not known": {quiesced, with(status(503, 0, later), func(st *sigstatus.Status) { st.Ports = nil }), Quiescing, "0"},
		// a remote relay's audio is not cut by anything done to this host: the count is believed, and the limit is said
		"a remote relay":           {quiesced, with(status(503, 0, later), func(st *sigstatus.Status) { st.Relay, st.Ports = sigstatus.Service{}, nil }), Drained, "0"},
		"the table cannot be read": {quiesced, with(status(503, 0, later), func(st *sigstatus.Status) { st.Maintenance = nil }), NotInEffect, "0"},
		"the service is stopped": {quiesced, with(status(503, -1, later), func(st *sigstatus.Status) {
			st.Maintenance, st.Kamailio.Active = nil, false
		}), Quiescing, "?"},
	} {
		got := Evaluate(c.rec, c.st)
		calls := "?"
		if got.Calls != nil {
			calls = strconv.Itoa(*got.Calls)
		}
		if got.State != c.state || calls != c.calls {
			t.Errorf("%s: %s calls %s, want %s calls %s", name, got.State, calls, c.state, c.calls)
		}
	}
}

func TestARecordThatCannotBeTrustedIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), RecordFile)
	if rec, err := ReadRecord(path); err != nil || rec.Code != 0 {
		t.Errorf("no record: never quiesced: %+v %v", rec, err)
	}
	for name, body := range map[string]string{"not json": "x", "another code": `{"code":200}`} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadRecord(path); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

func TestADrainWithARemoteRelaySaysWhatItCannotSee(t *testing.T) {
	since := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	running := 503
	st := &sigstatus.Status{Time: since.Add(time.Minute), Maintenance: &running, Kamailio: sigstatus.Service{Active: true},
		Dialogs: &sigstatus.DialogsInfo{Time: since.Add(time.Minute)}}
	if r := Evaluate(Record{Code: 503, Since: since}, st); r.State != Drained || !strings.Contains(r.Detail, "another host") {
		t.Errorf("%+v", r)
	}
}

// A resume whose state could not be saved keeps its record, so that the status goes on saying the host is not as it should be: the
// next start of the service would refuse calls again.
func TestAResumeThatCouldNotBeSavedIsNotRecordedAsDone(t *testing.T) {
	r := newRig(t)
	if err := r.h.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(r.root, "etc/kamailio/dbtext"), 0o777); err != nil { //nolint:gosec // the fault under test
		t.Fatal(err)
	}
	if err := r.h.Resume(); err == nil {
		t.Fatal("not said")
	}
	if rec := r.record(t); rec.Code != 503 || r.svc.running != "" {
		t.Errorf("%+v running %q", rec, r.svc.running)
	}
}

// A resume the service does not confirm is not recorded as done: the record is what keeps the alarm up and the status saying that
// calls may still be refused.
func TestAResumeThatIsNotConfirmedStaysOnTheRecord(t *testing.T) {
	r := newRig(t)
	if err := r.h.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	r.svc.mute = true
	if err := r.h.Resume(); err == nil {
		t.Fatal("confirmed")
	}
	if rec := r.record(t); rec.Code != 503 {
		t.Errorf("%+v", rec)
	}
	if r.saved(t) != 0 {
		t.Errorf("the next start takes calls: %d", r.saved(t))
	}
}

// haStatus writes the status file of the HA service under the root, as the service writes it (role and term), made this long ago.
func (r *rig) haStatus(t *testing.T, role string, age time.Duration) {
	r.haStatusWith(t, role, age, "")
}

func (r *rig) haStatusWith(t *testing.T, role string, age time.Duration, conds string) {
	t.Helper()
	dir := filepath.Join(r.root, "run/osbc-ha")
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // a test folder, like the service's
		t.Fatal(err)
	}
	doc := fmt.Sprintf(`{"time":%q,"conditions":[%s],"role":%q,"term":3}`, r.now.Add(-age).Format(time.RFC3339Nano), conds, role)
	if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(doc), 0o644); err != nil { //nolint:gosec // like the service's
		t.Fatal(err)
	}
	r.h.HAOwner = func() (int, error) { return os.Geteuid(), nil }
}

// A standby is quiesced, and then it is kept from taking over (the HA service reads the record): the first half of decision 6.
func TestTheStandbyOfAPairCanBeQuiesced(t *testing.T) {
	r := newRig(t)
	r.pair(t)
	r.haStatus(t, "standby", time.Second)
	if err := r.h.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	if r.saved(t) != 503 || r.record(t).Code != 503 {
		t.Errorf("%d %+v", r.saved(t), r.record(t))
	}
}

func TestAPairNodeWhoseRoleIsNotKnownForSureIsNotQuiesced(t *testing.T) {
	for name, set := range map[string]func(r *rig, t *testing.T){
		"no status":      func(r *rig, t *testing.T) {},
		"a stale one":    func(r *rig, t *testing.T) { r.haStatus(t, "standby", 5*time.Minute) },
		"an unknown":     func(r *rig, t *testing.T) { r.haStatus(t, "unknown", time.Second) },
		"promoting":      func(r *rig, t *testing.T) { r.haStatus(t, "promoting", time.Second) },
		"no owner known": func(r *rig, t *testing.T) { r.haStatus(t, "standby", time.Second); r.h.HAOwner = nil },
		"owner lookup fails": func(r *rig, t *testing.T) {
			r.haStatus(t, "standby", time.Second)
			r.h.HAOwner = func() (int, error) { return 0, errors.New("no such user") }
		},
		"another owner": func(r *rig, t *testing.T) {
			r.haStatus(t, "standby", time.Second)
			r.h.HAOwner = func() (int, error) { return os.Geteuid() + 1, nil }
		},
	} {
		r := newRig(t)
		r.pair(t)
		set(r, t)
		err := r.h.Quiesce(503)
		if !errors.Is(err, applyspool.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
		if r.saved(t) != 0 || len(r.svc.cmds) != 0 {
			t.Errorf("%s: something was done: %d %v", name, r.saved(t), r.svc.cmds)
		}
	}
}

func TestAStandbyOfAPairInTroubleIsNotQuiesced(t *testing.T) {
	for _, id := range []string{"ha.peer.lost", "ha.path.lost", "ha.gateway.lost", "ha.fence.hold", "ha.fence.failed", "ha.split.brain", "ha.release.failed", "ha.pair.unformed", "ha.heartbeat.refused"} {
		r := newRig(t)
		r.pair(t)
		r.haStatusWith(t, "standby", time.Second, `{"id":"`+id+`","key":"ha","detail":"x"}`)
		if err := r.h.Quiesce(503); !errors.Is(err, applyspool.ErrRefused) {
			t.Errorf("%s: %v", id, err)
		}
		if r.saved(t) != 0 {
			t.Errorf("%s: it was saved", id)
		}
	}
}

// ha.failover is the notice, kept for ten minutes, that this node took the role: on a node that has since handed it over (it is the standby now) it is history, not
// trouble, and an operator who switched over must be able to quiesce the node that handed over. It is the notice of the node that has the role that stays a refusal,
// and a standby that is in trouble now says so with other alarms (peer lost, split brain, fence hold), which still refuse.
func TestAStandbyThatHandedOverRecentlyCanBeQuiescedButTheActiveNodeStillCannot(t *testing.T) {
	r := newRig(t)
	r.pair(t)
	r.haStatusWith(t, "standby", time.Second, `{"id":"ha.failover","key":"ha","detail":"node 1 is active (term 2): the peer is a standby and this node takes the role"}`)
	if err := r.h.Quiesce(503); err != nil {
		t.Fatalf("a standby that handed over was refused: %v", err)
	}
	if r.saved(t) != 503 {
		t.Errorf("%d", r.saved(t))
	}
	r = newRig(t)
	r.pair(t)
	r.haStatusWith(t, "active", time.Second, `{"id":"ha.failover","key":"ha","detail":"x"}`)
	if err := r.h.Quiesce(503); !errors.Is(err, applyspool.ErrRefused) {
		t.Errorf("the active node was quiesced: %v", err)
	}
	r = newRig(t)
	r.pair(t)
	r.haStatusWith(t, "standby", time.Second, `{"id":"ha.failover","key":"ha","detail":"x"},{"id":"ha.peer.lost","key":"ha","detail":"x"}`)
	if err := r.h.Quiesce(503); !errors.Is(err, applyspool.ErrRefused) {
		t.Errorf("a standby that cannot hear its peer was quiesced: %v", err)
	}
}

func TestTheStatusOfAStandbyMustBeVeryFreshToQuiesceIt(t *testing.T) {
	for age, ok := range map[time.Duration]bool{2 * time.Second: true, 9 * time.Second: true, 15 * time.Second: false, 45 * time.Second: false} {
		r := newRig(t)
		r.pair(t)
		r.haStatus(t, "standby", age)
		err := r.h.Quiesce(503)
		if ok != (err == nil) {
			t.Errorf("%s old: %v", age, err)
		}
	}
}

// The role can change between the check and the record: the quiesce is taken back when the node is no longer a standby after the running service was told.
func TestAQuiesceIsTakenBackWhenTheStandbyBecameActiveMeanwhile(t *testing.T) {
	r := newRig(t)
	r.pair(t)
	r.haStatus(t, "standby", time.Second)
	r.svc.onSet = func() {
		if r.svc.running == "503" {
			r.haStatus(t, "active", 0) // the peer died and this node took the role while the quiesce was being made
		}
	}
	if err := r.h.Quiesce(503); !errors.Is(err, applyspool.ErrRefused) {
		t.Fatalf("%v", err)
	}
	if r.saved(t) != 0 || r.svc.running != "" || r.record(t).Code != 0 {
		t.Errorf("it stands: saved %d, running %q, record %+v", r.saved(t), r.svc.running, r.record(t))
	}
}

// What the helper writes is what the HA service reads: the two packages share only the name of a key.
func TestWhatTheHelperWritesIsWhatTheHAServiceReadsAsQuiesced(t *testing.T) {
	r := newRig(t)
	if err := r.h.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(r.h.StateDir, RecordFile)
	if !ha.QuiesceRecord(path, os.Geteuid())() {
		t.Error("the HA service does not see the quiesce the helper recorded")
	}
	if err := r.h.Resume(); err != nil {
		t.Fatal(err)
	}
	if ha.QuiesceRecord(path, os.Geteuid())() {
		t.Error("the HA service still sees a quiesce after the resume")
	}
}

// A call that was forwarded and has no provisional answer yet is listed, and is in neither count of the service (active, early): the drain does not
// call the node drained while the list has dialogs, as it did before the count of calls up was the service's own. (The ended dialogs that are not
// yet removed only hold the drain for those few seconds.)
func TestADrainWaitsForTheListedDialogsToo(t *testing.T) {
	since := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	later := since.Add(time.Minute)
	zero := 0
	st := &sigstatus.Status{Time: later, Maintenance: ptr(503), Kamailio: sigstatus.Service{Present: true, Active: true},
		Relay: sigstatus.Service{Present: false}, Dialogs: &sigstatus.DialogsInfo{Time: later, Count: zero, Listed: 1}}
	r := Evaluate(Record{Code: 503, Since: since}, st)
	if r.State == Drained {
		t.Fatalf("drained with a dialog listed that is in no count: %+v", r)
	}
	// a script that quiesces, waits for calls to be 0 and reboots must not cut the call that is being set up
	if r.Calls == nil || *r.Calls != 1 || r.CallsUp == nil || *r.CallsUp != 0 {
		t.Errorf("one call is left, and none is up (the count of the dashboard): %+v", r)
	}
	st.Dialogs.Listed = 0
	if r := Evaluate(Record{Code: 503, Since: since}, st); r.State != Drained {
		t.Errorf("nothing listed, nothing counted: %+v", r)
	}
}

func ptr(n int) *int { return &n }

// Whose calls a node lists: the standby holds a copy of the calls of the active node. Only a role that is known for sure says so.
func TestTheStandbyIsToldFromEveryOtherNode(t *testing.T) {
	r := newRig(t)
	if r.h.Standby() {
		t.Error("a node of no pair is a standby")
	}
	r.pair(t)
	if r.h.Standby() {
		t.Error("a role nobody published was believed")
	}
	for role, want := range map[string]bool{"standby": true, "active": false, "promoting": false, "unknown": false} {
		r.haStatus(t, role, time.Second)
		if got := r.h.Standby(); got != want {
			t.Errorf("%s: %v", role, got)
		}
	}
	r.haStatus(t, "standby", 5*time.Minute)
	if r.h.Standby() {
		t.Error("a stale role was believed")
	}
	r.haStatusWith(t, "standby", time.Second, `{"id":"ha.peer.lost","key":"ha","detail":"x"}`)
	if r.h.Standby() {
		t.Error("with the peer lost the calls may be this node's to carry")
	}
}

// The standby's own media sessions are not trouble of the active node: a standby that cannot load a call has to be restarted, which begins with the quiesce.
func TestAStandbyWhoseMediaSessionsAreIncompleteCanBeQuiesced(t *testing.T) {
	for _, id := range []string{"ha.media.owner", "ha.sessions.missing", "ha.sessions.missing.emergency"} {
		r := newRig(t)
		r.pair(t)
		r.haStatusWith(t, "standby", time.Second, `{"id":"`+id+`","key":"ha","detail":"x"}`)
		if err := r.h.Quiesce(503); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
}
