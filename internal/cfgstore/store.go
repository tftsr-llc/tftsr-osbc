// SPDX-License-Identifier: AGPL-3.0-only

// Package cfgstore holds the SBC's configuration transactions (docs/API.md): the running configuration, one candidate that people edit
// (with a revision, so that two editors cannot overwrite each other unseen), a diff of the two, a commit that makes the candidate live
// through an Applier and records a version, a commit-confirm that goes back by itself unless it is confirmed in time, and a rollback to
// an earlier version. Documents are kept by their digest in private files; the state is one small file written atomically.
package cfgstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostnet"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// Bounds.
const (
	// MaxVersions is how many committed versions are kept.
	MaxVersions = 20
	// MinConfirm and MaxConfirm bound the time a commit-confirm waits for its confirmation.
	MinConfirm = 10 * time.Second
	MaxConfirm = time.Hour
	// RevertRetry is how long a revert that failed waits before it is tried again, and MaxRevertTries how many times it is tried: a
	// revert that keeps failing (and restarts the service each time, dropping the calls) is given up and the SBC stays on what it runs.
	RevertRetry = 30 * time.Second
	// confirmPause is how long a way back that waits for a 911 call holds off after a confirmation that found it busy.
	confirmPause = 3 * time.Minute
	// maxBackOff is how often the pause after a late refusal doubles: 8 minutes at most.
	maxBackOff     = 4
	MaxRevertTries = 3
	// closeWait is how long Close waits for a change that is being applied: longer than the 31 minutes the service waits for the helper
	// (applyspool.DefaultTimeout), which is longer than the helper's own 30 minutes.
	closeWait = 31*time.Minute + 30*time.Second

	maxDoc    = 16 << 20
	maxState  = 4 << 20
	stateFile = "state.json"
	// staleMark is there while the services do not run the installed files (keepcalls.StaleError). A file of its own: an earlier release reads state.json.
	staleMark   = "services-stale"
	lockFile    = "store.lock"
	cfgPrefix   = "cfg-"
	stateFormat = 1
)

// confirmWait is how long a confirmation takes at most, less than the time the web server has for an answer: it waits for a try of the way back, and leaves of
// that time confirmHostTime to the helper when there is a network to confirm. Variables for the tests.
var (
	confirmWait     = 50 * time.Second
	confirmHostTime = 35 * time.Second
)

// The errors callers tell apart.
var (
	ErrInvalid     = errors.New("cfgstore: not acceptable")
	ErrConflict    = errors.New("cfgstore: the candidate was changed by someone else (its revision is not the one given)")
	ErrNoCandidate = errors.New("cfgstore: there is no candidate configuration")
	ErrApply       = errors.New("cfgstore: the configuration could not be made live")
	ErrPending     = errors.New("cfgstore: a commit is waiting for its confirmation")
	ErrNoPending   = errors.New("cfgstore: no commit is waiting for confirmation")
	ErrNotFound    = errors.New("cfgstore: no such version")
	ErrBusy        = errors.New("cfgstore: a configuration change is being applied: try again in a moment")

	errCrashed = errors.New("cfgstore: simulated crash")
)

// maxCanonical is the largest document a candidate may be once it is stored (config.Parse refuses a larger one when the store reads
// it back, which would keep the service from starting). A variable so that a test can lower it.
var maxCanonical = config.MaxConfigBytes

// Event is something that happened to the configuration without a request: a commit that was not confirmed and was reverted, a revert
// that failed or was given up, a change an earlier run did not finish. The service records them in the audit log.
type Event struct {
	Kind   string // "revert", "revert.waits", "revert.failed", "revert.abandoned", "commit.interrupted", "reapply", "reapply.failed"
	Detail map[string]string
}

// Applier makes a configuration live: it renders, installs, checks and restarts the services. It must be all or nothing: when it
// returns an error the services still run the configuration they ran before.
type Applier interface {
	Apply(config.Config) error
}

// Version is one committed configuration in the history.
type Version struct {
	N      int       `json:"n"`
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Note   string    `json:"note,omitempty"`
	Digest string    `json:"digest"`
	// JournalRestartFailed is set on the Version that Commit and Rollback return when the apply made the configuration live but journald did not take a new log
	// retention. It is not part of the history (it is not written), and it belongs to this result alone: no other apply can change it.
	JournalRestartFailed bool `json:"-"`
	// Restart is, in the same way, what the restart of the signalling service did to the calls; nil when there was none or nothing is known of it.
	Restart *keepcalls.Report `json:"-"`
	// FenceUnchecked is set in the same way when the change brought another fence and it could not be checked that it does not name this very machine.
	FenceUnchecked bool `json:"-"`
	// HAPathsUnchecked is set in the same way when an address of a heartbeat path changed while there was no HA service to ask (ErrPathsUnchecked).
	HAPathsUnchecked bool `json:"-"`
}

// Pending is a commit that waits for its confirmation.
type Pending struct {
	Deadline time.Time `json:"deadline"`
	Previous string    `json:"previous"` // the digest of the configuration to go back to
	Version  int       `json:"version"`  // the version the commit made
	Actor    string    `json:"actor"`
}

// Intent is a change that was started: it is saved before the applier runs and cleared when the change is recorded, so that a run that
// died between the two is noticed (the services may be running the new configuration while the state says the old one).
type Intent struct {
	Kind     string `json:"kind"` // "commit" or "rollback"
	Digest   string `json:"digest"`
	Previous string `json:"previous"`
	Actor    string `json:"actor"`
}

type state struct {
	Format    int       `json:"format"`
	Next      int       `json:"next"` // the number of the next version
	Running   string    `json:"running,omitempty"`
	Candidate string    `json:"candidate,omitempty"`
	CandRev   int       `json:"candidate_revision"`
	Pending   *Pending  `json:"pending,omitempty"`
	Intent    *Intent   `json:"intent,omitempty"`
	Versions  []Version `json:"versions"` // oldest first
	// NetRender is the digest of the network files rendered for the configuration whose network was last confirmed. A commit whose files would differ
	// (another interfaces section, or a SBC whose rendering changed since: an upgrade) is a change of the network and needs a time to confirm.
	NetRender string `json:"net_render,omitempty"`
	// Staged is the document (the shared part the active node offered, joined with this node's own part) that waits to be told to apply, and
	// StagedShared the digest of that shared part (see replica.go).
	Staged       string `json:"staged,omitempty"`
	StagedShared string `json:"staged_shared,omitempty"`
}

// Store is the configuration store. One process owns a directory at a time.
type Store struct {
	applier    Applier
	dir        string
	lock       *os.File
	now        func() time.Time
	haSettings func(run config.Config) error // SetHASettingsCheck
	haPaths    func(to config.Config) error  // SetHAPathCheck
	ownUUID    func() (string, error)        // SetOwnUUID

	commitMu sync.Mutex // one commit, revert or rollback at a time

	mu              sync.Mutex // the state
	st              state
	run, cand       *config.Config
	applying        string // the digest of the document a commit is applying: its file must not be swept
	waiting         string // why the automatic way back waits (RevertWaiting)
	revertErr       error
	retryAt         time.Time
	stale           bool
	staleTries      int         // restarts of stale services that did not go through, one after the other
	lateWaits       int         // late refusals of the way back that waits now
	confirmAsked    atomic.Bool // a confirmation found a try of the way back running
	revertFail      int         // failed reverts of the pending commit (or of an interrupted change) so far
	notify          func(Event)
	lastFailAt      time.Time
	suppressedFails int                                    // failures not told since
	lastReplicaFail string                                 // the last failure told of a version from the active node (replica.go)
	frozen          func(paired bool) bool                 // says whether changes are refused because of an upgrade (replica.go)
	standby         func() bool                            // says whether this node is the standby of its pair (replica.go)
	release         string                                 // the release this node runs; an offer from a peer more than one release away is refused (replica.go)
	callsAdopter    func(n int) error                      // takes the count of dialogs of the active node (replica.go)
	adopter         func(doc []byte) error                 // takes the alarm state of the active node (replica.go)
	authAdopter     func(doc []byte) error                 // takes the users, tokens and sessions of the active node, sealed (replica.go)
	sshAdopter      func(doc []byte) error                 // takes the SSH keys of those users, sealed (replica.go)
	maintAdopter    func(action string, code int) error    // carries out a quiesce or a resume the active node asks for (replica.go)
	stagingRev      int                                    // the revision of the candidate that ApplyStaged commits (0: none)
	cdrAdopter      func(recs []cdr.Record) error          // takes the records of calls of the active node, sealed (replica.go)
	cdrLack         func(marks []cdr.Mark) ([]bool, error) // says which records of the active node this node lacks
	cdrOldAdopter   func(recs []cdr.Record) error          // takes those
	cdrOwn          func(start bool) ([]cdr.Mark, error)   // the marks of this node's own records, for the active node (SetCDRSource)
	cdrGive         func([]cdr.Mark) ([]cdr.Record, error) // ... and the records

	pathsUnchecked atomic.Bool                      // the commit that is made changes a heartbeat path with nobody to ask (commitMu)
	journalFailed  atomic.Bool                      // the last apply could not make journald take a new log retention (see RetentionDetail)
	restart        atomic.Pointer[keepcalls.Report] // what the restart of the last apply did to the calls
	lastRestart    atomic.Pointer[Restart]          // the last apply that made one

	crashAfterApply bool // tests: the process "dies" after the applier ran, before the state is saved
	failSave        bool // tests: the state cannot be saved
}

// SetNotify sets the function that is told what happens without a request. It is called with no lock held.
func (s *Store) SetNotify(f func(Event)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notify = f
}

func (s *Store) emit(e Event) {
	s.mu.Lock()
	f := s.notify
	s.mu.Unlock()
	if f != nil {
		f(e)
	}
}

// Open opens (creating it, mode 0700) the store in dir.
func Open(dir string, a Applier) (*Store, error) {
	if a == nil {
		return nil, errors.New("cfgstore: an applier is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("cfgstore: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 || !ownedByUs(fi) {
		return nil, fmt.Errorf("cfgstore: %s must be a real directory, owned by the service and closed to others (mode 0700)", dir)
	}
	lk, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // the service's own directory
	if err != nil {
		return nil, fmt.Errorf("cfgstore: %w", err)
	}
	if err := syscall.Flock(int(lk.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor fits an int
		_ = lk.Close()
		return nil, fmt.Errorf("cfgstore: another process owns the store: %w", err)
	}
	s := &Store{applier: a, dir: dir, lock: lk, now: time.Now, st: state{Format: stateFormat, Next: 1}}
	_, serr := os.Stat(filepath.Join(dir, staleMark))
	s.stale = serr == nil
	if err := s.load(); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func ownedByUs(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// SetClock replaces the clock (tests move it to make a confirmation time out).
func (s *Store) SetClock(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

// Run calls Tick every interval until ctx ends, and once at the start (a service that was down past a deadline reverts then). The
// channel is closed when it has stopped.
func (s *Store) Run(ctx context.Context, every time.Duration) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Tick()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.Tick()
			}
		}
	}()
	return done
}

// Close waits (up to closeWait) for a change that is being applied, so that it is recorded, and then releases the store.
func (s *Store) Close() error {
	deadline := time.Now().Add(closeWait)
	held := true
	for !s.commitMu.TryLock() {
		if time.Now().After(deadline) {
			held = false
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if held {
		defer s.commitMu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	return err
}

// ---- documents -----------------------------------------------------------------------------------

// canonical is the form a configuration is kept and compared in.
func canonical(c config.Config) []byte {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil // a Config always marshals
	}
	return append(b, '\n')
}

// Digest is the SHA-256 of the canonical form of a configuration.
func Digest(c config.Config) string {
	sum := sha256.Sum256(canonical(c))
	return hex.EncodeToString(sum[:])
}

func (s *Store) docPath(digest string) string { return filepath.Join(s.dir, cfgPrefix+digest+".json") }

func validDigest(d string) bool {
	b, err := hex.DecodeString(d)
	return err == nil && len(b) == sha256.Size
}

// writeDoc keeps a configuration under its digest and returns the digest.
func (s *Store) writeDoc(c config.Config) (string, error) {
	d := Digest(c)
	p := s.docPath(d)
	if _, err := os.Lstat(p); err == nil {
		return d, nil
	}
	if err := s.writeFile(p, canonical(c)); err != nil {
		return "", err
	}
	return d, nil
}

// readDoc reads a configuration back and checks that it is the document its name says it is, and acceptable.
func (s *Store) readDoc(digest string) (config.Config, error) {
	if !validDigest(digest) {
		return config.Config{}, fmt.Errorf("cfgstore: %q is not a digest", digest)
	}
	f, err := os.OpenFile(s.docPath(digest), os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // the service's own directory
	if err != nil {
		return config.Config{}, fmt.Errorf("cfgstore: the configuration %.12s: %w", digest, err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxDoc+1))
	if err != nil || len(b) > maxDoc {
		return config.Config{}, fmt.Errorf("cfgstore: the configuration %.12s cannot be read", digest)
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != digest {
		return config.Config{}, fmt.Errorf("cfgstore: the file of configuration %.12s was changed (its digest does not match)", digest)
	}
	c, err := config.Parse(bytes.NewReader(b))
	if err != nil {
		return config.Config{}, fmt.Errorf("cfgstore: the configuration %.12s is not valid: %w", digest, err)
	}
	return c, nil
}

func (s *Store) writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(s.dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("cfgstore: %w", err)
	}
	name := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cfgstore: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cfgstore: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cfgstore: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("cfgstore: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("cfgstore: %w", err)
	}
	done = true
	if d, err := os.Open(s.dir); err == nil { //nolint:gosec // the service's own directory
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ---- state ---------------------------------------------------------------------------------------

func (s *Store) load() error {
	p := filepath.Join(s.dir, stateFile)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // the service's own directory
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cfgstore: the state file: %w (a link is refused)", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ownedByUs(fi) {
		return fmt.Errorf("cfgstore: %s must be a regular file, owned by the service and closed to others (mode 0600)", p)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil || len(b) > maxState {
		return errors.New("cfgstore: the state file cannot be read or is too large")
	}
	var st state
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return fmt.Errorf("cfgstore: the state file is not valid: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("cfgstore: the state file has data after its document")
	}
	if st.Format != stateFormat || st.Next < 1 || st.CandRev < 0 || len(st.Versions) > MaxVersions {
		return errors.New("cfgstore: the state file is of a form this build does not read")
	}
	s.st = st
	if st.Running != "" {
		c, err := s.readDoc(st.Running)
		if err != nil {
			return err
		}
		s.run = &c
	}
	if st.Candidate != "" {
		c, err := s.readDoc(st.Candidate)
		if err != nil {
			return err
		}
		s.cand = &c
	}
	if (st.Staged == "") != (st.StagedShared == "") || (st.Staged != "" && (!validDigest(st.Staged) || !validDigest(st.StagedShared))) {
		return errors.New("cfgstore: the staged version in the state file is not valid")
	}
	if st.Staged != "" {
		sc, err := s.readDoc(st.Staged)
		if err != nil {
			return err
		}
		if sh, _, err := config.Split(sc); err != nil || sh.Digest() != st.StagedShared {
			return errors.New("cfgstore: the staged document is not the one its digest names")
		}
	}
	if st.Pending != nil {
		if st.Pending.Previous == "" {
			return errors.New("cfgstore: a pending commit has nothing to go back to")
		}
		if _, err := s.readDoc(st.Pending.Previous); err != nil {
			return err
		}
	}
	if in := st.Intent; in != nil && ((in.Kind != "commit" && in.Kind != "rollback") || !validDigest(in.Digest) || (in.Previous != "" && !validDigest(in.Previous))) {
		return errors.New("cfgstore: the unfinished change in the state file is not valid")
	}
	// An old version whose document is gone only shortens the history: the service must still start. The running configuration, the
	// candidate and a pending commit's way back are checked above and are required.
	last, kept := 0, s.st.Versions[:0:0]
	for _, v := range st.Versions {
		if v.N <= last || v.N >= st.Next {
			return errors.New("cfgstore: the versions in the state file are out of order")
		}
		last = v.N
		if _, err := s.readDoc(v.Digest); err != nil && v.Digest != st.Running {
			continue
		}
		kept = append(kept, v)
	}
	s.st.Versions = kept
	return nil
}

// saveLocked writes the state file. The caller holds s.mu.
func (s *Store) saveLocked() error {
	if s.failSave {
		return errors.New("cfgstore: the state could not be saved (test)")
	}
	b, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return fmt.Errorf("cfgstore: %w", err)
	}
	return s.writeFile(filepath.Join(s.dir, stateFile), append(b, '\n'))
}

// trimLocked drops the versions beyond MaxVersions from the state. The files go only after the state without them is saved (sweepLocked).
func (s *Store) trimLocked() {
	if len(s.st.Versions) > MaxVersions {
		s.st.Versions = s.st.Versions[len(s.st.Versions)-MaxVersions:]
	}
}

// sweepLocked removes the document files nothing refers to: not the running configuration, the candidate, a pending commit's way back,
// the history, an unfinished change's target or previous, nor the document a commit is applying right now. The caller holds s.mu and
// has saved the state it is based on.
func (s *Store) sweepLocked() {
	keep := map[string]bool{s.st.Running: true, s.st.Candidate: true, s.applying: true, s.st.Staged: true}
	if s.st.Pending != nil {
		keep[s.st.Pending.Previous] = true
	}
	if in := s.st.Intent; in != nil {
		keep[in.Digest], keep[in.Previous] = true, true
	}
	for _, v := range s.st.Versions {
		keep[v.Digest] = true
	}
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		name := e.Name()
		if !strings.HasPrefix(name, cfgPrefix) || !strings.HasSuffix(name, ".json") {
			continue
		}
		if d := strings.TrimSuffix(strings.TrimPrefix(name, cfgPrefix), ".json"); !keep[d] {
			_ = os.Remove(filepath.Join(s.dir, name))
		}
	}
}

// ---- reading -------------------------------------------------------------------------------------

// Running is the configuration the services run, if one was ever committed.
func (s *Store) Running() (config.Config, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.run == nil {
		return config.Config{}, false
	}
	return *s.run, true
}

// Candidate is the configuration being edited, with its revision.
func (s *Store) Candidate() (config.Config, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cand == nil {
		return config.Config{}, s.st.CandRev, false
	}
	return *s.cand, s.st.CandRev, true
}

// CandidateRevision is the revision the next edit must be based on.
func (s *Store) CandidateRevision() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.CandRev
}

// Versions lists the history, newest first.
func (s *Store) Versions() []Version {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Version, 0, len(s.st.Versions))
	for i := len(s.st.Versions) - 1; i >= 0; i-- {
		out = append(out, s.st.Versions[i])
	}
	return out
}

// Pending is the commit that waits for its confirmation, if any.
func (s *Store) Pending() (Pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Pending == nil {
		return Pending{}, false
	}
	return *s.st.Pending, true
}

// WhileSettled runs f if the configuration that runs is c, and nothing is being changed or waits for its confirmation; it says whether it ran. A commit or a rollback
// that comes meanwhile waits until f is done (and asks then whether this node is still the owner of the configuration), so f must not take long.
func (s *Store) WhileSettled(c config.Config, f func()) bool {
	if !s.commitMu.TryLock() {
		return false
	}
	defer s.commitMu.Unlock()
	if run, ok := s.Running(); !ok || !s.Settled() || !reflect.DeepEqual(run, c) {
		return false
	}
	f()
	return true
}

// SetHASettingsCheck sets the question whether the HA service of this node runs on the settings of the configuration that runs (nil: it does; else why not). With no question set, a change that needs it is refused. It is
// asked before a change of the timing of the heartbeats, without the store's lock.
func (s *Store) SetHASettingsCheck(f func(run config.Config) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.haSettings = f
}

// SetHAPathCheck sets the question whether the addresses of the heartbeat paths may become the ones of a configuration (nil: yes; else why not; with no question set such a change is refused): not when the HA
// service would then hear its peer on no path. It is asked without the store's lock.
func (s *Store) SetHAPathCheck(f func(to config.Config) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.haPaths = f
}

// ErrPathsUnchecked is the answer to the question of SetHAPathCheck when there is nobody to ask: the change is made, and the Version says so.
var ErrPathsUnchecked = errors.New("cfgstore: there is no HA service to ask")

// errNoHACheck is a store whose owner set no such question: a node that hears its peer on no path powers it off while it is healthy, so nothing is taken for granted.
var errNoHACheck = errors.New("the HA service of this node cannot be asked whether it would still hear its peer, so this is not changed")

// haReady refuses a change of the heartbeats, of their timing or of their addresses, that has to wait until the HA service has taken the last one. The caller holds
// commitMu and not s.mu.
func (s *Store) haReady(c config.Config) error {
	s.pathsUnchecked.Store(false)
	if err := s.timingReady(c); err != nil {
		return err
	}
	s.mu.Lock()
	run, check := s.run, s.haPaths
	s.mu.Unlock()
	if run == nil || run.HA == nil || c.HA == nil {
		return nil
	}
	if link, second := run.HA.PathsChanged(*c.HA); link == second { // none, or both, which stepGateLocked refuses
		return nil
	}
	if check == nil {
		return fmt.Errorf("%w: the addresses of a heartbeat path (ha.link, ha.second): %w", ErrInvalid, errNoHACheck)
	}
	if err := check(c); errors.Is(err, ErrPathsUnchecked) {
		s.pathsUnchecked.Store(true)
	} else if err != nil {
		return fmt.Errorf("%w: the addresses of a heartbeat path (ha.link, ha.second): %w", ErrInvalid, err)
	}
	return nil
}

// timingReady refuses a change of the timing of the heartbeats while the HA service does not run on the last one: each step is small enough for two nodes that are
// one step apart, and two steps are not. The caller holds commitMu, so what runs does not change, and not s.mu.
func (s *Store) timingReady(c config.Config) error {
	s.mu.Lock()
	run, check := s.run, s.haSettings
	s.mu.Unlock()
	if run == nil || run.HA == nil || c.HA == nil || (run.HA.Heartbeat() == c.HA.Heartbeat() && run.HA.Dead() == c.HA.Dead()) {
		return nil
	}
	if check == nil {
		return fmt.Errorf("%w: ha.heartbeat_ms and ha.dead_ms: %w", ErrInvalid, errNoHACheck)
	}
	if err := check(*run); err != nil {
		return fmt.Errorf("%w: ha.heartbeat_ms and ha.dead_ms are not changed before both nodes run on the last change of the ha section: %w", ErrInvalid, err)
	}
	return nil
}

// stepGateLocked refuses a change of the heartbeats that is too big for one step: the two nodes could not run side by side, or not hear each other. The caller holds s.mu.
func (s *Store) stepGateLocked(c config.Config) error {
	if s.run == nil || s.run.HA == nil || c.HA == nil {
		return nil
	}
	if err := errors.Join(s.run.HA.TimingStep(*c.HA), s.run.HA.PathStep(*c.HA)); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

// Settled says that no commit, revert or rollback is being applied and none waits for its confirmation: what runs is what stays. It takes no lock a change of
// the configuration tries to take, so asking never makes one fail.
func (s *Store) Settled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.run != nil && s.applying == "" && s.st.Intent == nil && s.st.Pending == nil
}

// RevertError is why the last automatic revert failed, until one succeeds.
func (s *Store) RevertError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revertErr
}

// ---- editing -------------------------------------------------------------------------------------

// SetCandidate replaces the candidate with c, which must pass the configuration's own validation and be small enough to be read back
// from the store, if baseRev is the candidate's current revision (ErrConflict otherwise). It returns the new revision.
func (s *Store) SetCandidate(actor string, baseRev int, c config.Config) (int, error) {
	if err := s.checkCandidate(c); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if baseRev != s.st.CandRev {
		return 0, ErrConflict
	}
	if err := s.standbyGateLocked(c, false); err != nil {
		return 0, err
	}
	if s.frozenLocked() {
		return 0, ErrFrozen
	}
	return s.setLocked(actor, c)
}

// checkCandidate is what a configuration must pass to be a candidate.
func (s *Store) checkCandidate(c config.Config) error {
	if err := c.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if n := len(canonical(c)); n > maxCanonical {
		return fmt.Errorf("%w: the document is too large once stored (%d bytes, the limit is %d)", ErrInvalid, n, maxCanonical)
	}
	return nil
}

// setLocked stores c as the candidate (s.mu held, c checked) and returns the new revision.
func (s *Store) setLocked(actor string, c config.Config) (int, error) {
	d, err := s.writeDoc(c)
	if err != nil {
		return 0, err
	}
	prev := s.st
	s.st.Candidate, s.st.CandRev = d, s.st.CandRev+1
	if err := s.saveLocked(); err != nil {
		s.st = prev
		return 0, err
	}
	s.cand = &c
	s.sweepLocked()
	_ = actor
	return s.st.CandRev, nil
}

// ImportOutcome is what Import made: the configuration, the revision and whether it was stored, and the change it makes against the
// running configuration as a unified diff.
type ImportOutcome struct {
	Config   config.Config
	Revision int
	Stored   bool
	Diff     string
}

// Import builds a configuration from the one it is based on and, if store is set, makes it the candidate. merge gets the base (the
// candidate while there is one, else the running configuration, else the empty one) and returns the result; it runs under the store's lock, so
// the base it saw is the one the result replaces: nothing can change the candidate or what runs between the two. With store, baseRev must be
// the candidate's revision (ErrConflict otherwise, before merge runs). An error of merge is returned as it is; a result that fails the
// candidate's checks is ErrInvalid. merge must not call the store, and should do only what is bounded: it runs under the lock (a caller
// decodes a document before, outside it). The diff is made after the lock is let go.
func (s *Store) Import(actor string, baseRev int, store bool, merge func(base config.Config) (config.Config, error)) (ImportOutcome, error) {
	out, old, err := s.importLocked(actor, baseRev, store, merge)
	if err != nil {
		return ImportOutcome{}, err
	}
	out.Diff = unifiedDiff(string(old), string(canonical(out.Config)))
	return out, nil
}

// importLocked is the part of Import that holds the lock, which is let go by a defer: a panic in merge must not leave the store locked
// (the automatic revert of an unconfirmed commit needs it). It returns the running configuration's text for the diff.
func (s *Store) importLocked(actor string, baseRev int, store bool, merge func(base config.Config) (config.Config, error)) (ImportOutcome, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if store && baseRev != s.st.CandRev {
		return ImportOutcome{}, nil, ErrConflict
	}
	var base config.Config
	switch {
	case s.cand != nil:
		base = *s.cand
	case s.run != nil:
		base = *s.run
	}
	c, err := merge(base)
	if err == nil {
		err = s.checkCandidate(c)
	}
	if err == nil && store {
		err = s.standbyGateLocked(c, false)
	}
	if err == nil && store && s.frozenLocked() {
		err = ErrFrozen
	}
	if err != nil {
		return ImportOutcome{}, nil, err
	}
	out := ImportOutcome{Config: c}
	if store {
		rev, err := s.setLocked(actor, c)
		if err != nil {
			return ImportOutcome{}, nil, err
		}
		out.Revision, out.Stored = rev, true
	}
	return out, s.runningText(), nil
}

// DiscardCandidate drops the candidate (if baseRev is its revision).
func (s *Store) DiscardCandidate(actor string, baseRev int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cand == nil {
		return ErrNoCandidate
	}
	if baseRev != s.st.CandRev {
		return ErrConflict
	}
	prev := s.st
	s.st.Candidate, s.st.CandRev = "", s.st.CandRev+1
	if err := s.saveLocked(); err != nil {
		s.st = prev
		return err
	}
	s.cand = nil
	s.sweepLocked()
	_ = actor
	return nil
}

// Diff shows what a commit would change: the candidate against the running configuration, as a unified diff of their canonical forms
// (nothing at all when they are the same). The comparison is made after the store's lock is let go.
func (s *Store) Diff() (string, error) {
	d, _, _, err := s.DiffRevision()
	return d, err
}

// DiffRevision is the diff and the revision of the candidate it is of, taken together (a commit of that revision commits what the diff showed).
func (s *Store) DiffRevision() (string, int, config.Config, error) {
	s.mu.Lock()
	if s.cand == nil {
		s.mu.Unlock()
		return "", 0, config.Config{}, ErrNoCandidate
	}
	cand := *s.cand
	old, next, rev := s.runningText(), canonical(cand), s.st.CandRev
	s.mu.Unlock()
	return unifiedDiff(string(old), string(next)), rev, cand, nil
}

// runningText is the canonical form of the running configuration, nil when there is none (s.mu held).
func (s *Store) runningText() []byte {
	if s.run == nil {
		return nil
	}
	return canonical(*s.run)
}

// ---- committing ----------------------------------------------------------------------------------

func (s *Store) apply(c config.Config, opts ...Option) error {
	s.journalFailed.Store(false)
	s.restart.Store(nil)
	var o options
	for _, f := range opts {
		f(&o)
	}
	apply := s.applier.Apply
	if a, ok := s.applier.(cuttingApplier); ok && o.cut {
		apply = a.ApplyCutting
	}
	err := apply(c)
	s.noteStale(err)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrApply, err)
	}
	if r, ok := s.applier.(journalReporter); ok {
		s.journalFailed.Store(r.TakeJournalRestartFailed())
	}
	if r, ok := s.applier.(restartReporter); ok {
		rep := r.TakeRestartReport()
		s.restart.Store(rep)
		if rep != nil {
			s.lastRestart.Store(&Restart{At: time.Now(), Report: *rep})
		}
	}
	return nil
}

// Restart is a restart of the signalling service that a change of the configuration made (a commit, a rollback, or going back without a confirmation).
type Restart struct {
	At time.Time
	keepcalls.Report
}

// LastRestart is the last one since this process started, nil when there was none.
func (s *Store) LastRestart() *Restart { return s.lastRestart.Load() }

// LostRole says that this node is the standby now. A change of the shared part that was made here while it was the active one does not stay: the configuration of the
// node that took over wins (docs/HA-REPLICATION.md).
func (s *Store) LostRole() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isStandbyLocked()
}

// journalReporter is what an applier offers that restarts journald for a new log retention (cfgstore.SystemApplier, and the spool client for the helper's).
type journalReporter interface {
	TakeJournalRestartFailed() bool
}

// restartReporter is what an applier offers that knows what its restart did to the calls (the same two).
type restartReporter interface {
	TakeRestartReport() *keepcalls.Report
}

// Impact says what making the candidate the running configuration does to the calls, or making an earlier version it again (version 0 is the candidate). With no
// running configuration there is no call.
func (s *Store) Impact(version int) (Impact, error) {
	s.mu.Lock()
	digest := ""
	if version == 0 && s.cand == nil {
		s.mu.Unlock()
		return Impact{}, ErrNoCandidate
	}
	for _, v := range s.st.Versions {
		if v.N == version {
			digest = v.Digest
		}
	}
	var to config.Config
	if version == 0 {
		to = *s.cand
	}
	run := s.run
	s.mu.Unlock()
	if version != 0 {
		if digest == "" {
			return Impact{}, ErrNotFound
		}
		c, err := s.readDoc(digest)
		if err != nil {
			return Impact{}, err
		}
		to = c
	}
	if run == nil {
		return Impact{}, nil
	}
	return ImpactOf(*run, to)
}

// RetentionDetail is what the audit record of a change of the configuration says about the retention of the journal, when it changed: the days before and
// after, whether it was lowered (lowering deletes the older entries when journald restarts, and the sealing of the journal cannot show that they were
// deleted), and whether journald did not take it. Nothing when it did not change.
func RetentionDetail(before, after int, journalFailed bool) map[string]string {
	d := map[string]string{}
	if before == after {
		return d
	}
	d["retention_days_before"] = strconv.Itoa(before)
	d["retention_days_after"] = strconv.Itoa(after)
	if after < before {
		d["retention_lowered"] = "true"
	}
	if journalFailed {
		d["journal_restart"] = "failed"
	}
	return d
}

// networkConfirmer is what an applier that manages the host's network offers (cfgstore.SystemApplier through the spool).
type networkConfirmer interface {
	ConfirmNetwork(tag string) error
}

// confirmNetwork confirms the change of the host's network that belongs to c, if the applier manages the network and c has interfaces. The tag is
// the digest of the configuration, so a confirmation of another configuration confirms nothing.
func (s *Store) confirmNetwork(c config.Config) error {
	nc, ok := s.applier.(networkConfirmer)
	if !ok || len(c.Interfaces) == 0 {
		return nil
	}
	return nc.ConfirmNetwork(Digest(c))
}

// unsettled is an error that says the change may or may not have taken: the configuration is live but its network was not confirmed. The next Tick
// settles it as it settles any change that an earlier run did not finish.
type unsettled struct{ err error }

func (u *unsettled) Error() string   { return u.err.Error() }
func (u *unsettled) Unwrap() error   { return u.err }
func (u *unsettled) Uncertain() bool { return true }

// Option changes how one commit or rollback is made.
type Option func(*options)

type options struct{ cut bool }

// CutRinging makes the change although it cuts a 911 call that is still ringing: a person has typed keepcalls.CutRingingPhrase. Without it such a change is
// refused with a *keepcalls.RingingError, and nothing is changed.
func CutRinging() Option { return func(o *options) { o.cut = true } }

// cuttingApplier is an applier that looks for ringing 911 calls, and can be told not to (SystemApplier, and the spool client for the helper's).
type cuttingApplier interface {
	ApplyCutting(c config.Config) error
}

// waitsLocked says whether err is a revert that waits because a 911 call rings. It is then tried again for as long as that takes, never given up, and said once.
// The caller holds s.mu, which is released when it is true.
func (s *Store) waitsLocked(err error, version int, of string) bool {
	var ringing *keepcalls.RingingError
	if !errors.As(err, &ringing) {
		s.waiting, s.lateWaits = "", 0
		return false
	}
	first := s.waiting == ""
	s.waiting = "the automatic way back waits: a 911 call is ringing, and the restart would cut it"
	if ringing.Calls < 0 {
		s.waiting = "the automatic way back waits: it is not known whether a 911 call is ringing, and the restart would cut it"
	}
	// the error of the refusal is kept in it: it says the phrase
	pause := RevertRetry
	// a try that got as far as changing things restarted sidecars for nothing: the next one waits longer each time
	if ringing.Late {
		pause <<= min(s.lateWaits, maxBackOff)
		s.lateWaits++
	}
	if s.confirmAsked.Swap(false) { // somebody is there who wants to keep it
		pause = max(pause, confirmPause)
	}
	s.revertErr, s.retryAt = fmt.Errorf("cfgstore: %s: %w", s.waiting, ringing), s.now().Add(pause)
	detail := map[string]string{"reason": s.waiting}
	if version != 0 {
		detail["version"] = strconv.Itoa(version)
	} else {
		detail["of"] = of
	}
	s.mu.Unlock()
	if first {
		s.emit(Event{Kind: "revert.waits", Detail: detail})
	}
	return true
}

// RevertWaiting says why the automatic way back has not happened yet, while it waits for a ringing 911 call.
func (s *Store) RevertWaiting() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waiting, s.waiting != ""
}

// applyConfirmed applies c and confirms its network at once: for a change that goes back to a configuration that was confirmed before (a revert, a
// rollback, the recovery of an interrupted change), or that has nothing to go back to.
func (s *Store) applyConfirmed(c config.Config, opts ...Option) error {
	if err := s.apply(c, opts...); err != nil {
		return err
	}
	if err := s.confirmNetwork(c); err != nil {
		return &unsettled{fmt.Errorf("%w: the configuration is live but its network was not confirmed: %w", ErrApply, err)}
	}
	return nil
}

// Reapplier is the applier that can load the TLS profile of the running configuration again and restarts nothing for it.
type Reapplier interface {
	Reapply(c config.Config) error
}

// reapply asks for that. An applier that cannot do it is an error and never a reason for an apply: that is a restart, which ends every call.
func (s *Store) reapply(c config.Config) error {
	a, ok := s.applier.(Reapplier)
	if !ok {
		return fmt.Errorf("%w: the TLS profile cannot be loaded again without a restart here", ErrApply)
	}
	if err := a.Reapply(c); err != nil {
		return fmt.Errorf("%w: %w", ErrApply, err)
	}
	return nil
}

// netRenderDigest is the digest of the network files the configuration is rendered to ("" with no interfaces): what the host's network will be.
func netRenderDigest(c config.Config) string {
	if len(c.Interfaces) == 0 {
		return ""
	}
	files, err := hostnet.Keyfiles(c.NetworkLinks())
	if err != nil {
		return "unrenderable"
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		h.Write([]byte(n + "\x00" + files[n] + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sameInterfaces says whether two configurations have the same network.
func sameInterfaces(a, b config.Config) bool {
	if len(a.Interfaces) == 0 && len(b.Interfaces) == 0 {
		return true
	}
	// the model as written, and what the host's network is made of from it: a virtual address that renders nothing (the default route's link, a link with no
	// gateway) is not a change of the network
	return reflect.DeepEqual(a.Interfaces, b.Interfaces) && netRenderDigest(a) == netRenderDigest(b)
}

// uncertain says whether an applier's error means that it is not known whether the configuration went live (the helper took the request
// and did not answer): the commit is then neither recorded nor cleared, and the next Tick settles it as it settles a change that an
// earlier run did not finish.
func uncertain(err error) bool {
	var u interface{ Uncertain() bool }
	return errors.As(err, &u) && u.Uncertain()
}

// recordLocked makes digest the running configuration as a new version. The caller holds s.mu.
func (s *Store) recordLocked(actor, note, digest string, c config.Config) Version {
	s.st.NetRender = netRenderDigest(c) // the network of a configuration that was applied and confirmed at once
	v := Version{N: s.st.Next, Time: s.now().UTC(), Actor: actor, Note: note, Digest: digest}
	s.st.Next++
	s.st.Versions = append(s.st.Versions, v)
	s.st.Running = digest
	s.run = &c
	return v
}

// begin saves the intent to change the running configuration to digest, before the applier runs: a run that dies in the middle leaves it
// behind and the next one reconciles. The caller holds s.mu.
func (s *Store) beginLocked(kind, digest, actor string) error {
	s.st.Intent = &Intent{Kind: kind, Digest: digest, Previous: s.st.Running, Actor: actor}
	s.applying = digest
	if err := s.saveLocked(); err != nil {
		s.st.Intent, s.applying = nil, ""
		return err
	}
	return nil
}

// networkChangeNeedsConfirm says whether the candidate changes the host's network in a way that has to be confirmed. The apply of an offer from the
// active node of the pair (the candidate is the staged one) keeps the node's own interfaces, and what it changes in the rendered network is the shared
// addresses of the pair (the virtual addresses, the management address): that cannot cut the node off. Anything else compares the network as rendered.
func (s *Store) networkChangeNeedsConfirm(baseRev int) bool {
	if s.stagingRev != 0 && baseRev == s.stagingRev {
		return !reflect.DeepEqual(s.cand.Interfaces, s.run.Interfaces)
	}
	return !sameInterfaces(*s.cand, *s.run) || netRenderDigest(*s.cand) != s.st.NetRender
}

// managesNetwork says whether the applier manages the host's network: only then is a change of the interfaces one that has to be confirmed.
func (s *Store) managesNetwork() bool {
	_, ok := s.applier.(networkConfirmer)
	return ok
}

// failedLocked ends a change whose applier refused it: nothing changed. The caller holds s.mu.
func (s *Store) failedLocked() {
	s.st.Intent, s.applying = nil, ""
	_ = s.saveLocked() // best effort: an intent left behind is reconciled by re-applying what is recorded, which is what is running
}

// Commit makes the candidate (if baseRev is its revision) the running configuration through the applier. With confirm > 0 the commit
// goes back by itself after that time unless Confirm is called (it needs a running configuration to go back to).
func (s *Store) Commit(actor string, baseRev int, confirm time.Duration, opts ...Option) (Version, error) {
	if confirm != 0 && (confirm < MinConfirm || confirm > MaxConfirm) {
		return Version{}, fmt.Errorf("%w: the time to confirm is %s to %s", ErrInvalid, MinConfirm, MaxConfirm)
	}
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	s.pathsUnchecked.Store(false)
	s.mu.Lock()
	cc, own := s.cand, s.stagingRev == 0 || baseRev != s.stagingRev
	waiting := s.st.Pending != nil || s.st.Intent != nil
	s.mu.Unlock()
	unchecked := false
	if cc != nil && own && baseRev == s.CandidateRevision() {
		if waiting { // before the questions below, which take seconds and keep the confirmation of that commit out
			return Version{}, ErrPending
		}
		var err error
		if unchecked, err = s.fenceReady(*cc); err != nil {
			return Version{}, err
		}
		if err := s.haReady(*cc); err != nil { // an edit that comes meanwhile is a conflict below
			return Version{}, err
		}
	}
	s.mu.Lock()
	switch {
	case s.cand == nil:
		s.mu.Unlock()
		return Version{}, ErrNoCandidate
	case s.st.Pending != nil || s.st.Intent != nil:
		s.mu.Unlock()
		return Version{}, ErrPending
	case baseRev != s.st.CandRev:
		s.mu.Unlock()
		return Version{}, ErrConflict
	case confirm > 0 && s.run == nil:
		s.mu.Unlock()
		return Version{}, fmt.Errorf("%w: a commit with a confirmation needs a running configuration to go back to", ErrInvalid)
	case confirm == 0 && s.run != nil && s.managesNetwork() && s.networkChangeNeedsConfirm(baseRev):
		s.mu.Unlock()
		return Version{}, fmt.Errorf("%w: a change of the interfaces can cut the SBC off, so it is committed with a time to confirm it (it goes back by itself otherwise)", ErrInvalid)
	}
	replicated := s.stagingRev != 0 && baseRev == s.stagingRev
	if err := s.standbyGateLocked(*s.cand, replicated); err != nil {
		s.mu.Unlock()
		return Version{}, err
	}
	if !replicated && s.frozenLocked() { // the standby still takes what the active node runs
		s.mu.Unlock()
		return Version{}, ErrFrozen
	}
	if !replicated { // what comes from the active node was checked there, and a standby that is far behind must still be able to take it
		if err := s.stepGateLocked(*s.cand); err != nil {
			s.mu.Unlock()
			return Version{}, err
		}
	}
	cand, digest, previous := *s.cand, s.st.Candidate, s.st.Running
	if err := s.beginLocked("commit", digest, actor); err != nil {
		s.mu.Unlock()
		return Version{}, err
	}
	s.mu.Unlock()

	// With a time to confirm, the network is confirmed by Confirm; without one the change has nothing to wait for.
	var err error
	if confirm > 0 {
		err = s.apply(cand, opts...)
	} else {
		err = s.applyConfirmed(cand, opts...)
	}
	if err == nil && s.crashAfterApply {
		return Version{}, errCrashed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if uncertain(err) {
			s.applying = "" // the intent stays in the saved state, and with it the documents it names
			return Version{}, err
		}
		s.failedLocked()
		return Version{}, err
	}
	prevRender := s.st.NetRender
	v := s.recordLocked(actor, "", digest, cand)
	v.JournalRestartFailed = s.journalFailed.Load() // commitMu is held: this is the flag of the apply above
	v.Restart = s.restart.Load()
	v.FenceUnchecked = unchecked
	v.HAPathsUnchecked = s.pathsUnchecked.Load()
	if confirm > 0 { // the network of this commit is confirmed by Confirm
		s.st.NetRender = prevRender
	}
	if s.st.CandRev == baseRev { // nobody edited the candidate while it was applied
		s.st.Candidate, s.cand = "", nil
	}
	if confirm > 0 {
		s.st.Pending = &Pending{Deadline: s.now().Add(confirm), Previous: previous, Version: v.N, Actor: actor}
	}
	s.st.Intent, s.applying = nil, ""
	s.trimLocked()
	if err := s.saveLocked(); err != nil {
		// the configuration is live but the record of it could not be written: it is kept in memory, and the sweep is not run
		return v, fmt.Errorf("cfgstore: the configuration is live (version %d) but the state could not be saved: %w", v.N, err)
	}
	s.sweepLocked()
	return v, nil
}

// Confirm keeps a commit that waited for it. It is refused (ErrBusy) while a change is being applied, a revert included: the answer
// is then not "kept" but "look at the history". A way back that waits for a ringing 911 call is tried again and again, and each try takes as long as the look for
// the call: a confirmation waits for the try in hand, within confirmWait, and is then taken before the next one. When the try takes longer, the answer is ErrBusy
// (nothing was taken) and the next one gives way (confirmPause), so that the confirmation can be given again.
func (s *Store) Confirm(actor string) error {
	if !s.lockToConfirm() {
		return ErrBusy
	}
	defer s.commitMu.Unlock()
	s.mu.Lock()
	if s.st.Pending == nil {
		s.mu.Unlock()
		return ErrNoPending
	}
	var run *config.Config
	if s.run != nil {
		c := *s.run
		run = &c
	}
	s.mu.Unlock()
	if run != nil {
		// the host first, and without holding the lock of the store while the helper answers (a spool round trip may take minutes): a confirmation it
		// refuses leaves the commit waiting, and the commit goes back at its deadline. Nothing else can change the state meanwhile: commitMu is held.
		if err := s.confirmNetwork(*run); err != nil {
			return fmt.Errorf("%w: the host did not confirm its network: %w", ErrApply, err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.st.Pending
	s.st.Pending = nil
	if run != nil {
		s.st.NetRender = netRenderDigest(*run)
	}
	if err := s.saveLocked(); err != nil {
		s.st.Pending = prev
		return err
	}
	s.revertErr, s.revertFail, s.waiting, s.lateWaits = nil, 0, "", 0
	s.sweepLocked()
	_ = actor
	return nil
}

// lockToConfirm takes commitMu for a confirmation: at once, or while a way back waits for a 911 call after the try in hand, when that ends in time.
func (s *Store) lockToConfirm() bool {
	if s.commitMu.TryLock() {
		return true
	}
	s.confirmAsked.Store(true)
	s.mu.Lock()
	waits, wait := s.waiting != "", confirmWait
	if s.run != nil && len(s.run.Interfaces) > 0 {
		wait -= confirmHostTime
	}
	s.mu.Unlock()
	if !waits {
		return false
	}
	for end := time.Now().Add(wait); time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
		if s.commitMu.TryLock() {
			return true
		}
	}
	return false
}

// Reapply has the signalling service load the TLS profile of the running configuration again, with no new version and no restart: which revocation lists it names
// depends on the lists that are kept, and those changed. It does nothing (false, nil) with no running configuration, or while a commit waits to be confirmed or a
// change is unfinished (the next Tick settles it, and the render then takes the new state). The notifier is told why, and when it failed.
func (s *Store) Reapply(reason string) (bool, error) {
	if !s.commitMu.TryLock() { // a commit, a revert or a rollback is running: it renders what is good as it goes, and the next reading asks again
		return false, nil
	}
	defer s.commitMu.Unlock()
	s.mu.Lock()
	if s.run == nil || s.st.Intent != nil || s.st.Pending != nil {
		s.mu.Unlock()
		return false, nil
	}
	c := *s.run
	s.mu.Unlock()
	if err := s.reapply(c); err != nil {
		s.emit(Event{Kind: "reapply.failed", Detail: map[string]string{"reason": clip(reason), "error": clip(err.Error())}})
		return false, err
	}
	s.emit(Event{Kind: "reapply", Detail: map[string]string{"reason": clip(reason)}})
	return true, nil
}

// ApplySNMP makes the SNMPv3 agent what the running configuration and the password files on this node say, and touches nothing else. It is false, with no error, when
// there is nothing running, or a change is unfinished or waits to be confirmed: the caller asks again.
func (s *Store) ApplySNMP() (bool, error) {
	if !s.commitMu.TryLock() {
		return false, nil
	}
	defer s.commitMu.Unlock()
	s.mu.Lock()
	if s.run == nil || s.st.Intent != nil || s.st.Pending != nil {
		s.mu.Unlock()
		return false, nil
	}
	c := *s.run
	s.mu.Unlock()
	a, ok := s.applier.(interface{ ApplySNMP(config.Config) error })
	if !ok {
		return false, errors.New("cfgstore: this host cannot set up the SNMPv3 agent alone")
	}
	if err := a.ApplySNMP(c); err != nil {
		return false, err
	}
	return true, nil
}

// Tick reverts a commit whose confirmation did not come in time, and puts right a change an earlier run did not finish. It returns true
// when it did something. A revert that fails is tried again after RevertRetry, at most MaxRevertTries times, and then given up (the
// SBC stays on what it runs, RevertError says why, and the notifier is told). The service calls it every second and once at its
// start (a service that was down past a deadline reverts then).
func (s *Store) Tick() bool { return s.tick() }

// tick is Tick; the options are those of a person who asks for the way back now (RevertNow).
func (s *Store) tick(opts ...Option) bool {
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	s.confirmAsked.Store(false) // what counts is one that comes while this try runs
	s.mu.Lock()
	now := s.now()
	if now.Before(s.retryAt) {
		s.mu.Unlock()
		return false
	}
	if in := s.st.Intent; in != nil {
		in := *in
		s.mu.Unlock()
		return s.reconcile(in, opts...)
	}
	p := s.st.Pending
	if p == nil && s.stale && s.run != nil {
		run := *s.run
		s.mu.Unlock()
		return s.restartStale(run, opts...)
	}
	if p == nil || now.Before(p.Deadline) {
		s.mu.Unlock()
		return false
	}
	pc := *p
	var before int
	if s.run != nil {
		before = s.run.Logging.Retention()
	}
	s.mu.Unlock()

	prev, err := s.readDoc(pc.Previous)
	if err == nil {
		err = s.applyConfirmed(prev, opts...)
	}
	s.mu.Lock()
	if s.st.Pending == nil || *s.st.Pending != pc { // changed while we were applying (nothing else can: commitMu is held)
		s.mu.Unlock()
		return false
	}
	if s.waitsLocked(err, pc.Version, "") {
		return false
	}
	if err != nil {
		s.revertFail++
		failed := Event{Kind: "revert.failed", Detail: map[string]string{"version": strconv.Itoa(pc.Version), "try": strconv.Itoa(s.revertFail), "reason": clip(err.Error())}}
		s.revertErr, s.retryAt = err, s.now().Add(RevertRetry)
		var abandoned *Event
		if s.revertFail >= MaxRevertTries {
			s.revertErr = fmt.Errorf("gave up reverting the commit of version %d after %d tries (the SBC stays on it): %w", pc.Version, s.revertFail, err)
			s.st.Pending, s.revertFail, s.retryAt = nil, 0, time.Time{}
			_ = s.saveLocked()
			abandoned = &Event{Kind: "revert.abandoned", Detail: map[string]string{"version": strconv.Itoa(pc.Version), "reason": clip(err.Error())}}
		}
		s.mu.Unlock()
		s.emit(failed)
		if abandoned != nil {
			s.emit(*abandoned)
		}
		return false
	}
	s.recordLocked("system", fmt.Sprintf(revertedNote, pc.Version), pc.Previous, prev)
	s.st.Pending = nil
	s.revertErr, s.retryAt, s.revertFail = nil, time.Time{}, 0
	s.trimLocked()
	if err := s.saveLocked(); err != nil {
		s.revertErr = err
	} else {
		s.sweepLocked()
	}
	s.mu.Unlock()
	detail := RetentionDetail(before, prev.Logging.Retention(), s.journalFailed.Load())
	detail["from"] = strconv.Itoa(pc.Version)
	s.emit(Event{Kind: "revert", Detail: detail})
	return true
}

// clip makes a reason one line of printable text of at most what an audit field takes (256 bytes): the audit log refuses a record whose field is not.
func clip(s string) string {
	s = printable(s)
	if len(s) > 256 {
		return strings.ToValidUTF8(s[:253], "?") + "..."
	}
	return s
}

// Stale says whether the services do not run the installed configuration: an apply that failed left them on another one. Tick applies the running one until it
// went through (the alarm config.services.stale).
func (s *Store) Stale() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stale
}

// noteStale keeps what an apply said about the services, also for the next start of this service.
func (s *Store) noteStale(err error) {
	var stale *keepcalls.StaleError
	is := errors.As(err, &stale)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil && !is || is == s.stale { // another failure says nothing about them
		return
	}
	s.stale, s.staleTries = is, 0
	mark := filepath.Join(s.dir, staleMark)
	if is {
		err = s.writeFile(mark, []byte("the services are to be restarted\n"))
	} else {
		err = os.Remove(mark)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.revertErr = fmt.Errorf("cfgstore: %w", err)
	}
}

// restartStale applies the running configuration, which restarts the services that are not on it. It is never given up; the tries are spaced further and further
// apart. The caller holds commitMu.
func (s *Store) restartStale(run config.Config, opts ...Option) bool {
	err := s.applyConfirmed(run, opts...)
	s.mu.Lock()
	if err != nil {
		s.revertErr, s.retryAt = err, s.now().Add(RevertRetry<<min(s.staleTries, maxBackOff))
		s.staleTries++
		s.mu.Unlock()
		return false
	}
	s.revertErr, s.retryAt = nil, time.Time{}
	s.mu.Unlock()
	s.emit(Event{Kind: "services.restarted", Detail: map[string]string{"reason": "they did not run the installed configuration"}})
	return true
}

// reconcile puts right a change that an earlier run started and did not record: the services may run the new configuration while the
// state says the old one, so the recorded running configuration is applied again (nothing is restarted if the files are the same). With
// no running configuration recorded there is nothing to go back to: the intent is cleared and the event says so. The caller holds
// commitMu.
func (s *Store) reconcile(in Intent, opts ...Option) bool {
	s.mu.Lock()
	run := s.run
	s.mu.Unlock()
	var err error
	if run != nil {
		err = s.applyConfirmed(*run, opts...)
	}
	s.mu.Lock()
	if s.waitsLocked(err, 0, "interrupted "+in.Kind) {
		return false
	}
	if err != nil {
		s.revertFail++
		s.revertErr, s.retryAt = err, s.now().Add(RevertRetry)
		failed := Event{Kind: "revert.failed", Detail: map[string]string{"try": strconv.Itoa(s.revertFail), "reason": clip(err.Error()), "of": "interrupted " + in.Kind}}
		giveUp := s.revertFail >= MaxRevertTries
		if giveUp {
			s.revertErr = fmt.Errorf("gave up putting the services back on the recorded configuration after %d tries: %w", s.revertFail, err)
			s.st.Intent, s.revertFail, s.retryAt, s.applying = nil, 0, time.Time{}, ""
			_ = s.saveLocked()
		}
		s.mu.Unlock()
		s.emit(failed)
		if giveUp {
			s.emit(Event{Kind: "revert.abandoned", Detail: map[string]string{"of": "interrupted " + in.Kind, "reason": clip(err.Error())}})
		}
		return false
	}
	s.st.Intent, s.applying = nil, ""
	s.revertErr, s.revertFail, s.retryAt = nil, 0, time.Time{}
	if err := s.saveLocked(); err != nil {
		s.revertErr = err
	} else {
		s.sweepLocked()
	}
	s.mu.Unlock()
	s.emit(Event{Kind: "commit.interrupted", Detail: map[string]string{"kind": in.Kind, "by": in.Actor, "back_on_recorded": strconv.FormatBool(run != nil)}})
	return true
}

// Rollback makes an earlier version the running configuration again, as a new version. The candidate is left alone.
func (s *Store) Rollback(actor string, version int, opts ...Option) (Version, error) {
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	s.mu.Lock()
	if s.st.Pending != nil || s.st.Intent != nil {
		s.mu.Unlock()
		return Version{}, ErrPending
	}
	var digest string
	for _, v := range s.st.Versions {
		if v.N == version {
			digest = v.Digest
		}
	}
	s.mu.Unlock()
	if digest == "" {
		return Version{}, ErrNotFound
	}
	c, err := s.readDoc(digest)
	if err != nil {
		return Version{}, err
	}
	unchecked, err := s.fenceReady(c)
	if err != nil {
		return Version{}, err
	}
	if err := s.haReady(c); err != nil {
		return Version{}, err
	}
	s.mu.Lock()
	if err := s.standbyGateLocked(c, false); err != nil { // the history holds what the node ran as the active one or alone
		s.mu.Unlock()
		return Version{}, err
	}
	if s.frozenLocked() {
		s.mu.Unlock()
		return Version{}, ErrFrozen
	}
	if err := s.stepGateLocked(c); err != nil {
		s.mu.Unlock()
		return Version{}, err
	}
	// a rollback is confirmed at once, because it goes back to a configuration that was confirmed; but the host may not fit it any more (a NIC was
	// replaced, a subnet moved), so a rollback that changes the interfaces is not made this way
	if s.run != nil && s.managesNetwork() && !sameInterfaces(c, *s.run) {
		s.mu.Unlock()
		return Version{}, fmt.Errorf("%w: that version has other interfaces than the running configuration: put it in the candidate and commit it with a time to confirm", ErrInvalid)
	}
	if err := s.beginLocked("rollback", digest, actor); err != nil {
		s.mu.Unlock()
		return Version{}, err
	}
	s.mu.Unlock()
	err = s.applyConfirmed(c, opts...)
	if err == nil && s.crashAfterApply {
		return Version{}, errCrashed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if uncertain(err) {
			s.applying = ""
			return Version{}, err
		}
		s.failedLocked()
		return Version{}, err
	}
	v := s.recordLocked(actor, fmt.Sprintf("rollback to version %d", version), digest, c)
	v.JournalRestartFailed = s.journalFailed.Load() // commitMu is held: this is the flag of the apply above
	v.Restart = s.restart.Load()
	v.FenceUnchecked = unchecked
	v.HAPathsUnchecked = s.pathsUnchecked.Load()
	s.st.Intent, s.applying = nil, ""
	s.trimLocked()
	if err := s.saveLocked(); err != nil {
		return v, fmt.Errorf("cfgstore: the configuration is live (version %d) but the state could not be saved: %w", v.N, err)
	}
	s.sweepLocked()
	return v, nil
}
