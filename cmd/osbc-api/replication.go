// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/replica"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// replicationOpts is what the replication of the configuration needs (docs/HA-REPLICATION.md): the status file of the HA service and its user, and the two sockets.
type replicationOpts struct {
	statusFile  string // the status file of osbc-ha
	syncSock    string // osbc-ha's, which this service calls
	ctlSock     string // osbc-ha's control socket, for the settings it takes once the standby has the configuration; empty: not told
	replicaSock string // this service's, which osbc-ha calls
	haUser      string
	running     func() (config.Config, bool)                        // the running configuration for the alarm of a node that does not replicate; nil is the store's
	alarms      *alarm.Engine                                       // the alarm engine of this node; nil keeps the alarm state out of the replication
	dialogs     func() (int, time.Time, bool)                       // the count of dialogs this node holds as published, and when; nil keeps the calls out of the replication
	signalling  func() (sigstatus.Status, error)                    // the published state of the signalling service: whether the calls are back after its restart; nil: not looked at
	auth        *auth.Store                                         // the users, API tokens and sessions of this node; nil keeps them out of the replication
	record      func(audit.Event) error                             // the audit log, for what the standby takes from the active node
	maint       *api.Maintenance                                    // this node's own maintenance helper, which carries out the quiesce or resume the active node asks of the standby; nil: none is carried out
	cdrSource   func(afterEnd int64, max int) ([]cdr.Record, error) // the records of calls this node made that ended at or after the time, oldest first; nil keeps them out of the replication
	cdrAdopt    func(recs []cdr.Record) error                       // takes the records the active node tells (adoptPeerCDRs); nil refuses them
	cdrWalk     func() *cdr.Walk                                    // starts a look at the records this node made, newest first; nil: the history is told from the oldest on
	cdrLack     func(marks []cdr.Mark) ([]bool, error)              // says which records of the active node this node lacks; nil: it does not know the question
	cdrOld      func(recs []cdr.Record) error                       // takes those
	cdrOwn      func(start bool) ([]cdr.Mark, error)                // the marks of the records this node made, a part at a time, for the active node; nil: it does not know the question
	cdrGive     func(marks []cdr.Mark) ([]cdr.Record, error)        // ... and the records
	freeze      *freeze.Gate                                        // hears the release of the other node and tells this one's; nil: neither
	uidOf       func(name string) (int, error)
	logf        func(format string, args ...any)
}

// newReplicationRole reads the node's role from the status file of the HA service, which must be that user's.
func newReplicationRole(o replicationOpts) func() (string, error) {
	return func() (string, error) {
		uid, err := o.uidOf(o.haUser)
		if err != nil {
			return "", err
		}
		ns, _, err := ha.ReadNode(o.statusFile, time.Now(), uid)
		if err != nil {
			return "", err
		}
		return ns.Role, nil
	}
}

// newStandbyGate says whether the node is the standby: its status is fresh and says so. Anything else (an old status, no status, another role) is "no".
func newStandbyGate(role func() (string, error)) func() bool {
	return func() bool {
		r, err := role()
		return err == nil && r == "standby"
	}
}

// pathsWait is how long a change of the heartbeat addresses waits for an HA service that does not answer: one that starts again answers within it.
var pathsWait = 10 * time.Second

// pathsReady says why the addresses of the heartbeat paths may not change: with them the HA service of this node would not hear its healthy peer after a restart. When there
// is no service for pathsWait (no socket, or nobody behind it, and no fresh status) the change is allowed, and logged, with cfgstore.ErrPathsUnchecked: a wrong address can be
// what keeps it from starting. A service that runs and gives no answer is no such reason.
func pathsReady(ctx context.Context, may func() (bool, error), fresh func() bool, now func() time.Time, sleep func(time.Duration), logf func(string, ...any)) error {
	for end := now().Add(pathsWait); ; sleep(pathsWait / 10) {
		ok, err := may()
		switch {
		case ok:
			return nil
		case err == nil:
			return errors.New("with this change the HA service of this node would not hear its peer on any path that it hears it on now, and neither node would take over by itself until they hear each other again: change one path at a time, on both nodes, and only while the other path is up on the addresses the service uses. If the last change of a path still waits, wait until it is taken or take it back first")
		case ctx.Err() != nil: // every question fails now, which says nothing of the service
			return errors.New("the management service is ending: commit again when it is back")
		case !now().Before(end) && errors.Is(err, ha.ErrStarting):
			return errors.New("the HA service of this node has just started and has not had the time to hear its peer: try again in a moment")
		case now().Before(end):
		case !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ECONNREFUSED) || fresh():
			return errors.New("the HA service of this node runs and does not say whether it would still hear its peer: look at its log, and commit again when it answers")
		default:
			if logf != nil {
				logf("osbc-api: the addresses of a heartbeat path change without a check, because the HA service of this node does not run: %v", err)
			}
			return cfgstore.ErrPathsUnchecked
		}
	}
}

// roleMemory is how long a node that said it is the standby is taken for one when its role is not known: its HA service starts again (to take new settings, after a
// hand-over) or fences its peer (45 seconds at most, of which its status is believed for 20), and a change of the shared configuration made in those seconds would be lost to the active node's.
const roleMemory = 30 * time.Second

// rememberStandby gives the role as read says it, and the gate of the standby that also remembers it for roleMemory. The gate knows what either was last told.
func rememberStandby(read func() (string, error), now func() time.Time) (role func() (string, error), gate func() bool) {
	var mu sync.Mutex
	var at time.Time // when it was last the standby; zero: what was last known is another role
	role = func() (string, error) {
		r, err := read()
		mu.Lock()
		defer mu.Unlock()
		switch {
		case err == nil && (r == "standby" || r == "promoting"): // a node that fences its peer has not taken the role: the peer may still be the active node
			at = now()
		case err == nil && r != "unknown" && r != "":
			at = time.Time{}
		}
		return r, err
	}
	return role, func() bool {
		_, _ = role()
		mu.Lock()
		defer mu.Unlock()
		return !at.IsZero() && now().Sub(at) < roleMemory
	}
}

// adoptAlarmState is what the standby does with the alarm state the active node tells it: the document is read strictly (no unknown field, nothing after it)
// and the engine checks what it says. Every refusal begins "alarm: " so that it is told to the active node as it is.
func adoptAlarmState(eng *alarm.Engine) func(doc []byte) error {
	return func(doc []byte) error {
		var r alarm.ReplicaState
		dec := json.NewDecoder(bytes.NewReader(doc))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			return errors.New("alarm: the alarm state is not in the form it should be")
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return errors.New("alarm: the alarm state has data after its document")
		}
		return eng.Adopt(r)
	}
}

// adoptAuthState is what the standby does with the users, tokens and sessions the active node tells it (they arrived encrypted: the handler checked). The document
// is read strictly and the store checks what it says; a refusal that is the document's fault begins "auth: " and is told to the active node as it is, anything else
// (a disk, a path) stays in this node's log. A change of the users or tokens is recorded in the audit log with the names of the users it set aside, never a hash.
func adoptAuthState(st *auth.Store, record func(audit.Event) error, logf func(string, ...any)) func(doc []byte) error {
	return func(doc []byte) error {
		x, err := auth.ParseSync(doc)
		if err != nil {
			return err
		}
		res, err := st.Adopt(x)
		var inv *auth.InvalidError
		switch {
		case errors.As(err, &inv) || errors.Is(err, auth.ErrStaleSync) || errors.Is(err, auth.ErrNotStandby):
			return err
		case err != nil:
			logf("osbc-api: replication: the users could not be taken: %v", err)
			return errors.New("the users could not be stored")
		}
		if !res.Changed {
			return nil
		}
		d := map[string]string{"users": strconv.Itoa(res.Users), "tokens": strconv.Itoa(res.Tokens)}
		if len(res.Dropped) > 0 {
			names := res.Dropped
			if len(names) > 10 {
				names = append(append([]string(nil), names[:10]...), "and "+strconv.Itoa(len(res.Dropped)-10)+" more")
			}
			d["dropped"] = strings.Join(names, ",")
			if res.SetAside > 0 {
				d["note"] = "users this node had that the active node has not were set aside (a copy of the store is kept beside it as auth.json.dropped)"
				if !res.Kept {
					d["note"] = "users this node had that the active node has not were set aside; no copy of them was kept (auth.json.dropped is from an earlier time)"
				}
			}
		}
		if record != nil {
			if err := record(audit.Event{Actor: "replication", Action: "auth.sync", Target: "users", Result: audit.ResultOK, Detail: d}); err != nil {
				logf("osbc-api: replication: the audit record of the users taken could not be written: %v", err)
			}
		}
		return nil
	}
}

// adoptSSHKeys is what the standby does with the SSH keys of the users that the active node tells it.
func adoptSSHKeys(st *auth.Store, record func(audit.Event) error, logf func(string, ...any)) func(doc []byte) error {
	return func(doc []byte) error {
		changed, err := st.AdoptSSHKeys(doc)
		if err != nil || !changed || record == nil {
			return err
		}
		if err := record(audit.Event{Actor: "replication", Action: "auth.sync", Target: "ssh-keys", Result: audit.ResultOK}); err != nil {
			logf("osbc-api: replication: the audit record of the SSH keys taken could not be written: %v", err)
		}
		return nil
	}
}

// adoptMaintCommand is what the standby does with a quiesce or a resume the active node asks for: its own maintenance helper does it, with every rule the helper
// has (a node that is not a fresh standby, or a pair that is not healthy, is refused there), and the audit log says that it came from the other node. The record of it
// failing is logged and never turns the outcome round.
func adoptMaintCommand(m *api.Maintenance, record func(audit.Event) error, logf func(string, ...any)) func(action string, code int) error {
	return func(action string, code int) error {
		err := m.CarryOut(action, code, logf)
		ev := audit.Event{Actor: "replication", Action: "maintenance.peer." + action, Target: "maintenance", Result: audit.ResultOK, Detail: map[string]string{"from": "the active node"}}
		if action == replica.MaintQuiesce {
			ev.Detail["code"] = strconv.Itoa(code)
		}
		if err != nil {
			ev.Result = audit.ResultError
			ev.Detail["reason"] = err.Error()
		}
		if record != nil {
			if rerr := record(ev); rerr != nil {
				logf("osbc-api: replication: the audit record of the maintenance command could not be written: %v", rerr)
			}
		}
		return err
	}
}

// localCaller is ha.LocalCall (a seam for the tests: the check of the other side's user is Linux's).
type localCaller func(ctx context.Context, path string, uid int, req []byte, timeout time.Duration) ([]byte, error)

// peerMaintenanceOf is how the active node asks its standby to quiesce or resume: through the socket of the HA service, whose user is the only one trusted (the HA service
// alone holds the key of the pair and sends it over the link). Nil on a host with no HA user: there is no standby to ask.
func peerMaintenanceOf(syncSock, haUser string, uidOf func(string) (int, error), localCall localCaller) func(ctx context.Context, action string, code int) error {
	if haUser == "" {
		return nil
	}
	return func(ctx context.Context, action string, code int) error {
		uid, err := uidOf(haUser)
		if err != nil || uid <= 0 || uid == 65534 {
			return errors.New("the user of the HA service is not known, so the standby cannot be asked")
		}
		return replica.AskMaint(ctx, func(ctx context.Context, req []byte) ([]byte, error) {
			return localCall(ctx, syncSock, uid, req, ha.ForwardWait)
		}, action, code)
	}
}

// authSource is what the active node tells the standby of its users: the document, and what to call once the standby has taken it. A store with no administrator
// has nothing a standby could take (it would refuse it), and one that holds more than a pair replicates, or more than a frame holds, is an error.
func authSource(st *auth.Store) func() ([]byte, func(), error) {
	return func() ([]byte, func(), error) {
		x, err := st.Export()
		if err != nil {
			return nil, nil, err
		}
		admin := false
		for _, u := range x.Users {
			admin = admin || u.Role == auth.RoleAdmin
		}
		if !admin {
			return nil, nil, errors.New("there is no administrator to replicate")
		}
		doc, err := json.Marshal(x)
		if err != nil {
			return nil, nil, err
		}
		if len(doc) > ha.MaxSyncFrame-1024 {
			return nil, nil, errors.New("the users, tokens and sessions do not fit one frame")
		}
		return doc, func() { st.MarkSent(x) }, nil
	}
}

// ownDialogs is the count of dialogs this node holds as the helper (osbc-sigstatus) published it, and when; not known when the status cannot be read or has no listing.
func ownDialogs(read func() (sigstatus.Status, error)) (n int, at time.Time, ok bool) {
	st, err := read()
	if err != nil || st.Dialogs == nil || st.Dialogs.Count < 0 || st.Dialogs.Count > replica.MaxCalls {
		return 0, time.Time{}, false
	}
	return st.Dialogs.Count, st.Dialogs.Time, true
}

// The times of callsMissing. The other node sends its copies within seconds of finding this one again. What has not come back in a quarter of an hour will not, and a
// standby on the configuration of before for longer is the worse risk.
const (
	callsBackAfter = 15 * time.Second
	callsHoldMax   = 15 * time.Minute
)

// callsMissing says why the standby must not restart for the new configuration yet: this node lost calls in its own restart, and the copies the standby holds are the
// only ones. It is "" when nothing is missing, and that needs no word of the helper that counts, so the usual change is not held up.
func callsMissing(now time.Time, last *cfgstore.Restart, st *sigstatus.Status) string {
	if st != nil && st.Restored != nil && (last == nil || st.Restored.Time.After(last.At)) { // this service was started again since, or the other one was, or its start is known better by now
		r := st.Restored
		last = &cfgstore.Restart{At: r.Time, Report: keepcalls.Report{Kept: r.Calls, Lost: r.LeftOut, Silent: r.Silent, Problem: r.Problem, Unknown: r.Unknown}}
	}
	if last == nil {
		return ""
	}
	lost := last.Lost
	if (lost <= 0 && !last.Unknown && last.Problem == "") || now.Sub(last.At) >= callsHoldMax {
		return ""
	}
	had := last.Kept + max(lost, 0)
	have := "not known yet"
	if st != nil && st.Kamailio.Active && st.Calls != nil && st.Calls.Time.Sub(last.At) >= callsBackAfter {
		if st.Calls.Up >= had-max(2, had/20) { // calls end meanwhile: the same gap as between the counts of the nodes (replica.CallWatch)
			return ""
		}
		have = strconv.Itoa(st.Calls.Up)
	}
	return fmt.Sprintf("the restart of the signalling service of this node lost calls that may come back (it had %d, now: %s); the standby keeps its copies and is not restarted until they are back, for %s at most", had, have, callsHoldMax)
}

// adoptCalls is what the standby does with the count of dialogs the active node tells it: it is kept with the time it arrived by this node's clock (never the
// active node's). A refusal begins "calls: " so that it is told to the active node as it is.
func adoptCalls(w *replica.CallWatch, now func() time.Time) func(n int) error {
	return func(n int) error { return w.Told(now(), n) }
}

// adoptPeerCDRs is what the standby does with the records of calls the active node tells it (they arrived encrypted: the handler checked): every record is checked
// as if it were hostile and put into the store of the other node's history, marked with the node it came from. A refusal that is the batch's fault begins "cdr: " and is
// told to the active node as it is; a disk error stays in this node's log.
func adoptPeerCDRs(st *cdr.Store, peer string) func(recs []cdr.Record) error {
	return func(recs []cdr.Record) error {
		_, err := st.AdoptPeer(recs, peer)
		return err
	}
}

// settingsTeller tells the HA service that the standby holds the configuration that runs, with no commit let in until the role has moved or cannot move for it any
// more: a commit made on a node that is giving the role away would be lost with it.
func settingsTeller(whileSettled func(config.Config, func()) bool, role func() (string, error), ask func(ctx context.Context, sum string) (bool, error)) func(context.Context, config.Config, string) (bool, error) {
	return func(ctx context.Context, run config.Config, sum string) (done bool, err error) {
		ran := whileSettled(run, func() {
			if done, err = ask(ctx, sum); done || (err != nil && !errors.Is(err, ha.ErrOutcomeUnknown)) {
				return // it runs on them, or it said no, or it was never asked: the role stays
			}
			// asked, or asked with no answer
			t := time.NewTicker(100 * time.Millisecond)
			defer t.Stop()
			for end := time.Now().Add(ha.SettingsHold); time.Now().Before(end); {
				if r, rerr := role(); rerr == nil && r == "standby" { // "unknown" is a service that starts again
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		})
		if !ran {
			return false, errors.New("a change of the configuration is being made")
		}
		return done, err
	}
}

type stagedStore interface {
	Staged() (string, bool)
	DropStaged() error
}

// dropOnce forgets a staged version when the node is the active one: what was offered and never confirmed is not applied by a node that has taken over.
func dropOnce(s stagedStore, role func() (string, error), logf func(string, ...any)) {
	r, err := role()
	if err != nil || r != "active" {
		return
	}
	if _, ok := s.Staged(); !ok {
		return
	}
	if err := s.DropStaged(); err != nil {
		logf("osbc-api: replication: the staged version could not be dropped: %v", err)
	}
}

// replicationOffConds is what a node that does not replicate says: if it is in a pair (the running configuration has the HA part), it says so, since what the
// pair is meant to share is then not shared. A node that is not in a pair has nothing to say.
func replicationOffConds(running func() (config.Config, bool)) func() []alarm.Condition {
	return func() []alarm.Condition {
		if c, ok := running(); ok && c.HA != nil {
			return []alarm.Condition{{ID: replica.OffID, Detail: "the HA service's user is not set or cannot be trusted (-ha-user)"}}
		}
		return nil
	}
}

const replicationRetry = 10 * time.Second

// news is what the other node is told of this one's release; nil when nobody asks (a nil gate in the interface would not be nil).
func news(g *freeze.Gate) cfgstore.PeerNews {
	if g == nil {
		return nil
	}
	return g
}

// setHAChecks sets the questions to the HA service that a commit waits for: with a change that both nodes have not taken, or that leaves this node no path on which it hears its
// peer, a healthy peer is powered off. Everybody who commits sets them; a store without them refuses such a change. fresh says whether the service wrote its status just now.
func setHAChecks(ctx context.Context, cs *cfgstore.Store, ctlSock string, uid int, fresh func() bool, logf func(string, ...any)) {
	cs.SetHAPathCheck(askPaths(ctx, ctlSock, uid, fresh, logf))
	cs.SetHASettingsCheck(func(run config.Config) error {
		rt, err := ha.RuntimeFrom(run)
		var sum string
		if err == nil {
			sum, err = rt.Sum()
		}
		runs := false
		if err == nil {
			runs, err = ha.AskRunsOn(ctx, ctlSock, uid, sum)
		}
		if err != nil {
			return errors.New("the HA service of this node did not say which settings it runs on")
		}
		if !runs {
			return errors.New("the HA service of this node still runs on the settings of before: try again when the role has moved (the alarm ha.settings.pending gives the reason if it does not)")
		}
		return nil
	})
}

// askHAPaths asks the HA service (a variable for the tests).
var askHAPaths = ha.AskPaths

// askPaths is the question of setHAChecks about the addresses of the heartbeat paths.
func askPaths(ctx context.Context, ctlSock string, uid int, fresh func() bool, logf func(string, ...any)) func(to config.Config) error {
	return func(to config.Config) error {
		rt, err := ha.RuntimeFrom(to)
		if err != nil {
			return err
		}
		return pathsReady(ctx, func() (bool, error) { return askHAPaths(ctx, ctlSock, uid, rt.Link, rt.Second) }, fresh, time.Now, func(d time.Duration) {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		}, logf)
	}
}

// once keeps a yes for the commit that follows the trial: a command makes one commit, and with nobody to ask each question takes pathsWait.
func once(ask func(to config.Config) error) func(to config.Config) error {
	var sum string
	var said error
	return func(to config.Config) error {
		if d := cfgstore.Digest(to); d != sum {
			if said, sum = ask(to), ""; said == nil || errors.Is(said, cfgstore.ErrPathsUnchecked) {
				sum = d
			}
		}
		return said
	}
}

// setGates sets every gate of a commit of a person on the store of a command that runs in the place of the service. startReplication and serve set the same ones.
func setGates(ctx context.Context, cs *cfgstore.Store, o replicationOpts) {
	cs.SetStandby(newStandbyGate(newReplicationRole(o)))
	cs.SetFrozen(func(paired bool) bool { return o.freeze.State(paired).Frozen })
	if uid, err := o.uidOf(o.haUser); err == nil && uid > 0 && uid != 65534 && uid != os.Geteuid() {
		setHAChecks(ctx, cs, o.ctlSock, uid, o.statusFresh, o.logf)
		cs.SetHAPathCheck(once(askPaths(ctx, o.ctlSock, uid, o.statusFresh, o.logf)))
	}
}

// statusFresh says that the HA service wrote its status just now: it runs, whatever its socket does.
func (o replicationOpts) statusFresh() bool {
	_, err := newReplicationRole(o)()
	return err == nil
}

// startReplication starts the node's side of the replication: the receiver (the standby's store opened to the active node's offers), the sender (the active
// node's pushes) and the drop of a version that was never applied. It returns the alarms of the sender, and a function that stops it all and waits. With no
// service user to trust it does nothing and says so (conds gives the alarm `ha.replica.off` when the node is in a pair).
func startReplication(ctx context.Context, cs *cfgstore.Store, o replicationOpts) (conds func() []alarm.Condition, stop func()) {
	uid, err := o.uidOf(o.haUser)
	if err != nil || uid <= 0 || uid == 65534 || uid == os.Geteuid() {
		o.logf("osbc-api: no replication of the configuration: the user %q is not known, is root, the unmapped user or this service's own", o.haUser)
		run := o.running
		if run == nil {
			run = cs.Running
		}
		return replicationOffConds(run), func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	o.uidOf = func(string) (int, error) { return uid, nil } // the user that was checked is the one that is trusted from here on
	role, standby := rememberStandby(newReplicationRole(o), time.Now)
	cs.SetStandby(standby)
	var wg sync.WaitGroup
	snd := &replica.Sender{
		Running: cs.Running, Role: role, Now: time.Now, Logf: o.logf, Release: buildinfo.Version,
		Call: func(ctx context.Context, req []byte) ([]byte, error) {
			return ha.LocalCall(ctx, o.syncSock, uid, req, ha.ForwardWait)
		},
	}
	if o.freeze != nil {
		snd.Heard = o.freeze.Heard
	}
	if o.ctlSock != "" {
		snd.Settled = cs.Settled
		setHAChecks(ctx, cs, o.ctlSock, uid, o.statusFresh, o.logf)
		snd.Settings = settingsTeller(cs.WhileSettled, role, func(ctx context.Context, sum string) (bool, error) { return ha.AskSettings(ctx, o.ctlSock, uid, sum) })
	}
	cs.SetRelease(buildinfo.Version)
	if o.auth != nil {
		snd.Auth = authSource(o.auth)
		o.auth.SetStandby(standby)
		cs.SetAuthAdopter(adoptAuthState(o.auth, o.record, o.logf))
		snd.SSHKeys = o.auth.ExportSSHKeys
		cs.SetSSHKeysAdopter(adoptSSHKeys(o.auth, o.record, o.logf))
	}
	if o.maint != nil {
		cs.SetMaintAdopter(adoptMaintCommand(o.maint, o.record, o.logf))
	}
	if o.alarms != nil {
		snd.Alarms = o.alarms.Replica
		o.alarms.SetHeldGate(newStandbyGate(role))
		cs.SetAlarmAdopter(adoptAlarmState(o.alarms))
	}
	if o.cdrSource != nil {
		snd.CDR, snd.CDRHistory = o.cdrSource, o.cdrWalk
	}
	if o.cdrAdopt != nil {
		cs.SetCDRAdopter(o.cdrAdopt)
		cs.SetCDRHistory(o.cdrLack, o.cdrOld)
		snd.CDRLack, snd.CDRAdopt = o.cdrLack, o.cdrOld
	}
	if o.cdrOwn != nil {
		cs.SetCDRSource(o.cdrOwn, o.cdrGive)
	}
	var watch *replica.CallWatch
	if o.dialogs != nil {
		watch = &replica.CallWatch{}
		snd.Calls = func() (int, bool) { n, _, ok := o.dialogs(); return n, ok }
		cs.SetCallsAdopter(adoptCalls(watch, time.Now))
	}
	if o.signalling != nil {
		snd.CallsMissing = func() string {
			st, err := o.signalling()
			if err != nil {
				return callsMissing(time.Now(), cs.LastRestart(), nil)
			}
			return callsMissing(time.Now(), cs.LastRestart(), &st)
		}
	}
	wg.Add(3)
	if watch != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(replica.Tick)
			defer t.Stop()
			for {
				r, err := role()
				if err != nil {
					r = ""
				}
				n, at, ok := o.dialogs()
				watch.Step(time.Now(), r, n, at, ok)
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	go func() { defer wg.Done(); snd.Run(ctx) }()
	go func() {
		defer wg.Done()
		t := time.NewTicker(replica.Tick)
		defer t.Stop()
		for {
			dropOnce(cs, role, o.logf)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	go func() { // the receiver: the socket may not be there yet at boot, so it is tried again
		defer wg.Done()
		for ctx.Err() == nil {
			ln, err := ha.ListenLocal(o.replicaSock, 0o660) //nolint:contextcheck // made once per try
			if err == nil {
				srv := &ha.LocalServer{UID: uid, Handle: cfgstore.ReplicaHandler(cs, "replica", o.logf, news(o.freeze)), Logf: o.logf}
				_ = srv.Serve(ctx, ln) // closing the listener removes the socket
			} else {
				o.logf("osbc-api: replication: the receiving socket: %v", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(replicationRetry):
			}
		}
	}()
	conds = snd.Conditions
	if watch != nil {
		conds = func() []alarm.Condition { return append(snd.Conditions(), watch.Conditions()...) }
	}
	return conds, func() { cancel(); wg.Wait() }
}

func uidOf(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

// overviewRoleOf is what the overview shows of the node's place in its pair: nothing for a host whose running configuration has no pair (the role is not asked
// for), the role otherwise, or an error when the HA service's status cannot be read.
func overviewRoleOf(running func() (config.Config, bool), role func() (string, error)) func() (string, bool, error) {
	return func() (string, bool, error) {
		if c, ok := running(); !ok || c.HA == nil {
			return "", false, nil
		}
		r, err := role()
		return r, true, err
	}
}

// audioAtRiskOf is what a restart of the media relay would cost now: every call that is up, and every session without a call record that carries audio
// (leftovers asks the maintenance helper; nil: the host has none), unless this node is the standby of a pair.
func audioAtRiskOf(running func() (config.Config, bool), read func() (ha.NodeStatus, error), sigFile string, leftovers func() relay.Leftovers) func() ha.AudioLoss {
	return func() ha.AudioLoss {
		c, ok := running()
		if !ok {
			return ha.AudioLoss{} // nothing runs: there is no call
		}
		node, err := read()
		if err != nil {
			node = ha.NodeStatus{}
		}
		pair := c.HA != nil
		loss := ha.RelayRestartAudioLoss(pair, node, ha.CallsUp(sigFile, time.Now()))
		if leftovers == nil || pair && node.Role == "standby" {
			return loss
		}
		return loss.WithLeftovers(pair, node, leftovers())
	}
}

// haInfoOf is what the overview shows of the pair: the configuration's values (the addresses, the policy) and the status the HA service published. A host whose
// running configuration has no pair is not in one, and the status is not read; a status that cannot be read or is old gives the role "unknown" and no pair, never a
// calm one.
func haInfoOf(running func() (config.Config, bool), read func() (ha.NodeStatus, error)) func() api.HAInfo {
	return func() api.HAInfo {
		c, ok := running()
		if !ok || c.HA == nil {
			return api.HAInfo{}
		}
		h := c.HA
		info := api.HAInfo{Configured: true, NodeID: h.NodeID, Role: "unknown", PeerAddress: h.Link.Peer, VIPs: append([]string(nil), h.VIPs...), ManagementVIP: h.ManagementVIP,
			OnFenceFailure: h.OnFenceFailure}
		if h.Fence != nil {
			info.FenceConfigured, info.FenceMethod = true, h.Fence.Method
		}
		if ns, err := read(); err == nil {
			if ns.Role != "" {
				info.Role = ns.Role
			}
			info.Term, info.Pair = ns.Term, ns.Pair
		}
		return info
	}
}

// nodeStatusReader reads the status file of the HA service as its user's (the file must be that user's).
func nodeStatusReader(o replicationOpts) func() (ha.NodeStatus, error) {
	return func() (ha.NodeStatus, error) {
		uid, err := o.uidOf(o.haUser)
		if err != nil {
			return ha.NodeStatus{}, err
		}
		ns, _, err := ha.ReadNode(o.statusFile, time.Now(), uid)
		return ns, err
	}
}
