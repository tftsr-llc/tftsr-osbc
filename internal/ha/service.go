// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

// stopTime is how long the stop hook has to release the addresses.
const stopTime = 10 * time.Second

// Service is one node of the pair as a running thing: the heartbeats on both paths and the decision loop. Its stop hook gives the addresses up.
type Service struct {
	Node   *Node
	Runner *Runner
	Tick   time.Duration // how often the node looks at the peer and the gateway
	Logf   func(format string, args ...any)
	// Relay, if set, runs with the service (it carries the replication of the configuration; it does not take part in the decisions).
	Relay *Relay
	// Control, if set, serves the operator's commands (a switchover) with the service.
	Control *Control
	// Sessions, if set, probes the session database of the peer on a loop of its own (SetSessionsWritable tells the node what it found).
	Sessions func(ctx context.Context) error
	// Media, if set, keeps the media relay of this node in step with the role (media.go).
	Media *MediaOwner
	// SessionSync, if set, compares the media sessions of the two nodes (sessionsync.go).
	SessionSync *SessionSync
	// Settings, if set, watches the file of the settings: Run ends with ErrSettingsChanged when the service has to start again to take a change of it.
	Settings *Settings
}

// Run starts the node (it releases the addresses first: a node that cannot is not ready), runs the heartbeats and the decision loop until ctx is done, and then
// hands over: the active node releases its addresses and the heartbeats go on for a moment saying that it has, so that its peer takes over without a fence. The
// heartbeats have a context of their own for that. A heartbeat runner that cannot run ends the service with its error.
func (s *Service) Run(ctx context.Context) error {
	if s.Node == nil || s.Runner == nil || s.Tick < 10*time.Millisecond || s.Tick > 10*time.Second || s.Logf == nil {
		return errors.New("ha: the service needs a node, a runner, a tick of 10 ms to 10 s and a log")
	}
	if s.Node.Logf == nil {
		s.Node.Logf = s.Logf
	}
	if s.SessionSync != nil {
		var cancel context.CancelFunc
		ctx, cancel = holdStop(ctx, s.Node.missingAtStop, stopMediaWait, s.Logf)
		defer cancel()
	}
	var once sync.Once
	ends := func() { once.Do(s.noteEnd) }
	defer context.AfterFunc(ctx, ends)() // also while a step is busy
	defer func() {
		if ctx.Err() != nil {
			ends() // it has been written when this returns
		}
	}()
	if err := s.Node.Start(ctx); err != nil {
		return err
	}
	rctx, rcancel := context.WithCancel(context.WithoutCancel(ctx))
	defer rcancel()
	runErr := make(chan error, 1)
	go func() { runErr <- s.Runner.Run(rctx) }()
	pctx, pcancel := context.WithCancel(ctx) // the relay, the control socket and the probe end with the loop below, whatever ends it
	defer pcancel()
	relayDone := make(chan struct{})
	if s.Relay != nil {
		go func() { defer close(relayDone); s.Relay.Keep(pctx) }() // it stops before the node does: a node that is handing over pushes nothing more
	} else {
		close(relayDone)
	}
	controlDone := make(chan struct{})
	if s.Control != nil {
		go func() {
			defer close(controlDone)
			for pctx.Err() == nil { // a socket that cannot be made is not a reason to stop failing over: it is tried again
				if err := s.Control.Run(pctx); err != nil && pctx.Err() == nil {
					s.Logf("osbc-ha: the control socket: %v", err)
				}
				select {
				case <-pctx.Done():
				case <-time.After(retryRelayFor):
				}
			}
		}()
	} else {
		close(controlDone)
	}
	sessionsDone := make(chan struct{})
	if s.Sessions != nil {
		go func() {
			defer close(sessionsDone)
			keepSessions(pctx, s.Sessions, sessionProbeEvery, s.Node.SetSessionsWritable)
		}()
	} else {
		close(sessionsDone)
	}
	mediaDone := make(chan struct{})
	if s.Media != nil {
		go func() { defer close(mediaDone); s.Media.Run(pctx) }()
	} else {
		close(mediaDone)
	}
	syncDone := make(chan struct{})
	if s.SessionSync != nil {
		go func() { defer close(syncDone); s.SessionSync.Run(pctx) }()
	} else {
		close(syncDone)
	}
	log := &rateLog{logf: s.Logf, now: time.Now}
	tick := time.NewTicker(s.Tick)
	defer tick.Stop()
	var out error
	runnerDone := false
loop:
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case err := <-runErr:
			runnerDone = true
			out = fmt.Errorf("ha: the heartbeats stopped: %w", err)
			break loop
		case <-tick.C:
			if ctx.Err() == nil {
				if err := s.Node.Step(ctx); ctx.Err() == nil { // a step that the stop cut short is not an error
					log.err(err)
				}
				if s.Settings != nil && ctx.Err() == nil && s.Settings.Look(s.Node) {
					out = ErrSettingsChanged
					ends()
					break loop
				}
			}
		}
	}
	sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), stopTime)
	defer scancel()
	pcancel()
	s.Node.Leaving(s.Settings != nil && s.Settings.otherPaths())
	stopErr := s.Node.Stop(sctx)
	if stopErr != nil {
		out = errors.Join(out, fmt.Errorf("ha: the addresses could not be released at stop: %w", stopErr))
	}
	if s.Media != nil && s.Node.State().HandedOver {
		mctx, mcancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		go func() { defer mcancel(); <-mediaDone; s.Media.GiveUp(mctx) }() // the hand-over below does not wait for it
		defer func() { <-mctx.Done() }()                                   // and the end of the service does, for a moment
	}
	if last := s.Node.State(); !runnerDone && (last.HandedOver || last.Moves) {
		// The peer hears the hand-over in the heartbeats of the next moments and looks at them every tick: they go on for that long, and then until the peer says it
		// is active (a node that restarts at once, before the peer has acted, would wipe the news and the pair would be two standbys), but not for longer than a tick and
		// the dead time. A node that goes to other addresses says that too, and has nothing to wait for.
		start := time.Now()
		for done := false; !done; {
			select {
			case <-time.After(20 * time.Millisecond):
				el := time.Since(start)
				done = el >= s.Tick+s.Node.Dead || (el >= s.Tick+2*s.Runner.Interval && (!last.HandedOver || s.Node.PeerTookOver()))
			case err := <-runErr:
				runnerDone = true
				out = errors.Join(out, err)
				done = true
			}
		}
	}
	s.Node.lastLook()
	if s.Node.State().HandedOver && s.Node.PeerTookOver() {
		s.Node.gaveUp()
	}
	rcancel()
	if r, ok := s.Node.Alarms.(interface{ Retire() error }); ok {
		if err := r.Retire(); err != nil {
			out = errors.Join(out, fmt.Errorf("ha: the status could not be written at the end: %w", err))
		}
	}
	deadline := time.Now().Add(5 * time.Second) // one wait for all: the unit's stop time has room for five seconds
	waitedFor := func() <-chan time.Time { return time.After(time.Until(deadline)) }
	select {
	case <-relayDone:
	case <-waitedFor():
		out = errors.Join(out, errors.New("ha: the replication relay did not stop"))
	}
	select {
	case <-controlDone:
	case <-waitedFor():
		out = errors.Join(out, errors.New("ha: the control socket did not stop"))
	}
	select {
	case <-sessionsDone:
	case <-waitedFor():
		out = errors.Join(out, errors.New("ha: the probe of the peer's database did not stop"))
	}
	select {
	case <-syncDone:
	case <-waitedFor():
		out = errors.Join(out, errors.New("ha: the comparison of the media sessions did not stop"))
	}
	if !runnerDone {
		select {
		case err := <-runErr:
			if err != nil && !errors.Is(err, context.Canceled) {
				out = errors.Join(out, err)
			}
		case <-waitedFor():
			out = errors.Join(out, errors.New("ha: the heartbeats did not stop"))
		}
	}
	return out
}

// Retire says that the service has ended: the file is written again with the role "unknown", so that no one goes on trusting the role it last had.
func (f *StatusFile) Retire() error {
	f.mu.Lock()
	f.retired = true
	conds := f.lastC
	f.mu.Unlock()
	return f.Sync(nil, conds)
}

// roleName is the word for a role in the status file.
func roleName(r Role) string {
	switch r {
	case Standby:
		return "standby"
	case Active:
		return "active"
	case Promoting:
		return "promoting"
	}
	return "unknown"
}

// oneLine is a text made safe for one line of a log: control characters become spaces, and it is cut at 300 bytes.
func oneLine(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c == 0x7f {
			b[i] = ' '
		}
	}
	if len(b) > 300 {
		b = append(b[:300], "..."...)
	}
	return string(b)
}

// rateLog logs an error when it is new and then at most once a minute while it lasts, however many errors alternate; a step that works clears them all, so the
// next failure is logged at once. What is logged is one line.
type rateLog struct {
	logf func(string, ...any)
	now  func() time.Time
	seen map[string]time.Time
}

const maxSeenErrors = 16

func (l *rateLog) err(err error) {
	if err == nil {
		l.seen = nil
		return
	}
	now := l.now()
	msg := oneLine(err.Error())
	if at, ok := l.seen[msg]; ok && now.Sub(at) < time.Minute {
		return
	}
	if l.seen == nil || len(l.seen) >= maxSeenErrors {
		l.seen = map[string]time.Time{}
	}
	l.seen[msg] = now
	l.logf("osbc-ha: %s", msg)
}

// statusRefresh is how often an unchanged status is written again, so that its time shows the service is alive.
const statusRefresh = 2 * time.Second

// StatusFile publishes the alarm conditions of the HA service as a file that the management service reads (as it reads the status of the signalling service) and
// raises the alarms from: this service does not hold the alarm state, a user of its own cannot write it. The file says when it was written; a reader must take a
// file that is old, or that it cannot read, as "the HA status is unknown", never as "no conditions".
type StatusFile struct {
	Path string
	Now  func() time.Time // time.Now by default
	// State, if set, gives the node's role and term, which the file carries too (the management service needs them: only the standby takes the active node's
	// configuration). Assemble sets it.
	State func() State
	// Pair, if set, gives the pair as the node sees it (the peer, the switchover, the last change of role), which the file carries too. Assemble sets it.
	Pair func() *PairStatus
	// retired is set when the service ends: the file then says "unknown", so that a reader does not go on trusting the role of a service that is gone.
	retired bool
	lastC   []alarm.Condition
	mu      sync.Mutex
	last    []byte
	at      time.Time
}

// Check refuses a directory that is not the service's own: it must be a real directory (not a link) owned by the user of the service and closed to group and
// others for writing, or someone else could replace the status.
func (f *StatusFile) Check() error {
	dir := filepath.Dir(f.Path)
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || !ownedByUs(fi) || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("ha: %s must be a directory of the service, closed to group and others for writing", dir)
	}
	return nil
}

// Sync writes the conditions that are true now when they changed, and again every statusRefresh; the managed ids are the management service's to know. The file is
// replaced whole and made durable before it is.
func (f *StatusFile) Sync(_ []string, conds []alarm.Condition) error {
	if conds == nil {
		conds = []alarm.Condition{}
	}
	now := time.Now
	if f.Now != nil {
		now = f.Now
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastC = conds
	role, term := "unknown", uint64(0)
	var pair *PairStatus
	if f.State != nil && !f.retired {
		st := f.State()
		role, term = roleName(st.Role), st.Term
		if f.Pair != nil {
			pair = f.Pair()
		}
	}
	// what decides whether the file is written again: the age of a heartbeat moves at every step and is not a change
	var steady *PairStatus
	if pair != nil {
		c := *pair
		c.Peer.Paths = make([]PairPath, len(pair.Peer.Paths))
		for i, pp := range pair.Peer.Paths {
			pp.HeardAgoMS = nil
			c.Peer.Paths[i] = pp
		}
		steady = &c
	}
	key, err := json.Marshal(struct {
		C []alarm.Condition
		R string
		T uint64
		P *PairStatus
	}{conds, role, term, steady})
	if err != nil {
		return err
	}
	raw := now() // compared as it is, with its monotonic reading when it has one; only what is written is UTC
	if d := raw.Sub(f.at); bytes.Equal(key, f.last) && !f.at.IsZero() && d >= 0 && d < statusRefresh {
		return nil
	}
	t := raw.UTC()
	b, err := json.Marshal(struct {
		Time       time.Time         `json:"time"`
		Conditions []alarm.Condition `json:"conditions"`
		Role       string            `json:"role"`
		Term       uint64            `json:"term"`
		Pair       *PairStatus       `json:"pair,omitempty"`
	}{t, conds, role, term, utcPair(pair)})
	if err != nil {
		return err
	}
	dir := filepath.Dir(f.Path)
	tmp, err := os.CreateTemp(dir, ".status-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	if err := tmp.Chmod(0o644); err != nil { //nolint:gosec // a status file the management service reads: nothing secret in it
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, f.Path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil { //nolint:gosec // the directory of the status file, checked by Check
		_ = d.Sync()
		_ = d.Close()
	}
	f.last, f.at = key, raw
	return nil
}
