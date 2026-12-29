// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// cfg returns a valid configuration that differs from the others by its trunk's port.
func cfg(port int) config.Config {
	return config.Config{
		Listen:    config.Listen{Address: "192.0.2.10", UDPPort: 5060, TCPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"127.0.0.1"}},
		Trunks:    []config.Trunk{{Name: "carrier-a", Host: "203.0.113.5", Port: port, Transport: "udp"}},
		Routes:    []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}},
	}
}

// fakeApplier records what it was asked to make live and fails when told to.
type fakeApplier struct {
	mu      sync.Mutex
	applied []config.Config
	failing int // the next n Apply calls fail
	err     error
	always  bool          // every Apply fails
	entered chan struct{} // when set, Apply says it has begun and waits for release
	release chan struct{}
}

func (f *fakeApplier) Apply(c config.Config) error {
	f.mu.Lock()
	entered, release := f.entered, f.release
	f.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
		<-release
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.always {
		return f.err
	}
	if f.failing > 0 {
		f.failing--
		return f.err
	}
	f.applied = append(f.applied, c)
	return nil
}

func (f *fakeApplier) last() config.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applied[len(f.applied)-1]
}

func (f *fakeApplier) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.applied)
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newStore(t *testing.T) (*Store, *fakeApplier, *clock, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "config")
	fa := &fakeApplier{err: errors.New("the check failed")}
	s, err := Open(dir, fa)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	s.now = c.now
	return s, fa, c, dir
}

func mustCandidate(t *testing.T, s *Store, port int) int {
	t.Helper()
	rev, err := s.SetCandidate("alice", s.CandidateRevision(), cfg(port))
	if err != nil {
		t.Fatal(err)
	}
	return rev
}

func mustCommit(t *testing.T, s *Store, port int) Version {
	t.Helper()
	rev := mustCandidate(t, s, port)
	v, err := s.Commit("alice", rev, 0)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestACandidateIsValidatedAndTheRevisionGuardsConcurrentEdits(t *testing.T) {
	s, _, _, _ := newStore(t)
	if _, ok := s.Running(); ok {
		t.Error("a new store has a running configuration")
	}
	bad := cfg(5060)
	bad.Routes[0].Trunk = "nobody"
	if _, err := s.SetCandidate("alice", 0, bad); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("an invalid candidate: %v", err)
	}
	rev, err := s.SetCandidate("alice", 0, cfg(5060))
	if err != nil || rev != 1 {
		t.Fatalf("%d %v", rev, err)
	}
	if _, err := s.SetCandidate("bob", 0, cfg(5061)); !errors.Is(err, ErrConflict) {
		t.Errorf("an edit based on a stale revision: %v", err)
	}
	if rev2, err := s.SetCandidate("bob", rev, cfg(5061)); err != nil || rev2 != 2 {
		t.Errorf("%d %v", rev2, err)
	}
	c, r, ok := s.Candidate()
	if !ok || r != 2 || c.Trunks[0].Port != 5061 {
		t.Errorf("%+v %d %v", c, r, ok)
	}
}

func TestOnlyOneOfTwoParallelEditsWins(t *testing.T) {
	s, _, _, _ := newStore(t)
	var wg sync.WaitGroup
	var ok, conflict int
	var mu sync.Mutex
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.SetCandidate("alice", 0, cfg(5000+i))
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			} else if errors.Is(err, ErrConflict) {
				conflict++
			}
		}(i)
	}
	wg.Wait()
	if ok != 1 || conflict != 19 {
		t.Errorf("%d won, %d conflicted", ok, conflict)
	}
}

func TestTheDiffShowsWhatACommitWouldChange(t *testing.T) {
	s, _, _, _ := newStore(t)
	if _, err := s.Diff(); !errors.Is(err, ErrNoCandidate) {
		t.Errorf("a diff without a candidate: %v", err)
	}
	rev := mustCandidate(t, s, 5060)
	d, err := s.Diff()
	if err != nil || !strings.Contains(d, `+      "port": 5060`) || strings.Contains(d, "\n-") {
		t.Fatalf("%v\n%s", err, d)
	}
	if _, err := s.Commit("alice", rev, 0); err != nil {
		t.Fatal(err)
	}
	mustCandidate(t, s, 5099)
	d, err = s.Diff()
	if err != nil || !strings.Contains(d, `-      "port": 5060`) || !strings.Contains(d, `+      "port": 5099`) {
		t.Fatalf("%v\n%s", err, d)
	}
	if strings.Count(d, "\n+")+strings.Count(d, "\n-") != 2 {
		t.Errorf("only the changed line should differ:\n%s", d)
	}
	// the same candidate as the running configuration: nothing to show
	mustCandidate(t, s, 5060)
	if d, _ := s.Diff(); strings.TrimSpace(d) != "" {
		t.Errorf("an unchanged candidate has a diff:\n%s", d)
	}
}

func TestACommitMakesTheCandidateRunningAndRecordsAVersion(t *testing.T) {
	s, fa, c, _ := newStore(t)
	if _, err := s.Commit("alice", 0, 0); !errors.Is(err, ErrNoCandidate) {
		t.Errorf("a commit without a candidate: %v", err)
	}
	rev := mustCandidate(t, s, 5060)
	if _, err := s.Commit("alice", rev+1, 0); !errors.Is(err, ErrConflict) {
		t.Errorf("a commit of another revision: %v", err)
	}
	v, err := s.Commit("alice", rev, 0)
	if err != nil || v.N != 1 || v.Actor != "alice" || !v.Time.Equal(c.now()) || len(v.Digest) != 64 {
		t.Fatalf("%+v %v", v, err)
	}
	if fa.count() != 1 || fa.last().Trunks[0].Port != 5060 {
		t.Errorf("the applier: %d calls", fa.count())
	}
	if run, ok := s.Running(); !ok || run.Trunks[0].Port != 5060 {
		t.Errorf("running: %+v %v", run, ok)
	}
	if _, _, ok := s.Candidate(); ok {
		t.Error("the candidate is still there after its commit")
	}
	if vs := s.Versions(); len(vs) != 1 || vs[0].N != 1 {
		t.Errorf("%+v", vs)
	}
}

func TestAFailedApplyChangesNothing(t *testing.T) {
	s, fa, _, _ := newStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	fa.failing = 1
	_, err := s.Commit("alice", rev, 0)
	if !errors.Is(err, ErrApply) || !strings.Contains(err.Error(), "the check failed") {
		t.Fatalf("%v", err)
	}
	if run, _ := s.Running(); run.Trunks[0].Port != 5060 {
		t.Errorf("running changed to %d", run.Trunks[0].Port)
	}
	if _, r, ok := s.Candidate(); !ok || r != rev {
		t.Error("the candidate was lost with the failed commit")
	}
	if len(s.Versions()) != 1 {
		t.Errorf("a failed commit left a version: %+v", s.Versions())
	}
	if _, err := s.Commit("alice", rev, 0); err != nil {
		t.Errorf("the commit after the failure: %v", err)
	}
}

func TestACommitConfirmRevertsByItselfUnlessConfirmed(t *testing.T) {
	s, fa, c, _ := newStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 5*time.Second); !errors.Is(err, ErrInvalid) {
		t.Errorf("a confirm time under 10 s: %v", err)
	}
	if _, err := s.Commit("alice", rev, 2*time.Hour); !errors.Is(err, ErrInvalid) {
		t.Errorf("a confirm time over an hour: %v", err)
	}
	v, err := s.Commit("alice", rev, 60*time.Second)
	if err != nil || v.N != 2 {
		t.Fatalf("%+v %v", v, err)
	}
	p, ok := s.Pending()
	if !ok || !p.Deadline.Equal(c.now().Add(60*time.Second)) {
		t.Fatalf("%+v %v", p, ok)
	}
	if _, err := s.Commit("alice", mustCandidate(t, s, 5111), 0); !errors.Is(err, ErrPending) {
		t.Errorf("a commit while one awaits confirmation: %v", err)
	}
	// before the deadline nothing happens
	c.advance(59 * time.Second)
	if s.Tick() {
		t.Error("a revert before the deadline")
	}
	// after it, the previous configuration is applied again
	c.advance(2 * time.Second)
	if !s.Tick() {
		t.Fatal("no revert after the deadline")
	}
	if fa.last().Trunks[0].Port != 5060 {
		t.Errorf("the revert applied port %d", fa.last().Trunks[0].Port)
	}
	if run, _ := s.Running(); run.Trunks[0].Port != 5060 {
		t.Errorf("running after the revert: %d", run.Trunks[0].Port)
	}
	if _, ok := s.Pending(); ok {
		t.Error("still pending after the revert")
	}
	vs := s.Versions()
	if len(vs) != 3 || !strings.Contains(vs[0].Note, "not confirmed") {
		t.Errorf("the revert is not in the history: %+v", vs)
	}
}

func TestConfirmingKeepsTheNewConfiguration(t *testing.T) {
	s, _, c, _ := newStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm("alice"); err != nil {
		t.Fatal(err)
	}
	c.advance(time.Hour)
	if s.Tick() {
		t.Error("a confirmed commit was reverted")
	}
	if run, _ := s.Running(); run.Trunks[0].Port != 5099 {
		t.Errorf("%d", run.Trunks[0].Port)
	}
	if err := s.Confirm("alice"); !errors.Is(err, ErrNoPending) {
		t.Errorf("a second confirm: %v", err)
	}
}

func TestARevertThatFailsIsRetriedLater(t *testing.T) {
	s, fa, c, _ := newStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	c.advance(31 * time.Second)
	fa.failing = 1
	if s.Tick() {
		t.Error("a revert that failed was reported as done")
	}
	p, ok := s.Pending()
	if !ok || s.RevertError() == nil {
		t.Fatalf("the failed revert is not visible: %+v %v", p, ok)
	}
	c.advance(RevertRetry + time.Second)
	if !s.Tick() {
		t.Error("the revert was not retried")
	}
	if s.RevertError() != nil {
		t.Errorf("an old failure is still reported: %v", s.RevertError())
	}
}

func TestRollbackAppliesAnEarlierVersion(t *testing.T) {
	s, fa, _, _ := newStore(t)
	mustCommit(t, s, 5060)
	mustCommit(t, s, 5070)
	if _, err := s.Rollback("alice", 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown version: %v", err)
	}
	v, err := s.Rollback("alice", 1)
	if err != nil || v.N != 3 || !strings.Contains(v.Note, "rollback to version 1") {
		t.Fatalf("%+v %v", v, err)
	}
	if fa.last().Trunks[0].Port != 5060 {
		t.Errorf("applied %d", fa.last().Trunks[0].Port)
	}
	if run, _ := s.Running(); run.Trunks[0].Port != 5060 {
		t.Errorf("%d", run.Trunks[0].Port)
	}
	// a rollback does not touch what somebody is editing
	mustCandidate(t, s, 5555)
	if _, err := s.Rollback("alice", 2); err != nil {
		t.Fatal(err)
	}
	if c, _, ok := s.Candidate(); !ok || c.Trunks[0].Port != 5555 {
		t.Error("the candidate was lost by a rollback")
	}
	rev := mustCandidate(t, s, 5600)
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rollback("alice", 1); !errors.Is(err, ErrPending) {
		t.Errorf("a rollback while a commit awaits confirmation: %v", err)
	}
}

func TestTheHistoryIsBoundedAndItsFilesGoWithIt(t *testing.T) {
	s, _, _, dir := newStore(t)
	for i := 0; i < MaxVersions+5; i++ {
		mustCommit(t, s, 6000+i)
	}
	vs := s.Versions()
	if len(vs) != MaxVersions || vs[0].N != MaxVersions+5 {
		t.Fatalf("%d versions, newest %d", len(vs), vs[0].N)
	}
	if _, err := s.Rollback("alice", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("a pruned version: %v", err)
	}
	ents, _ := os.ReadDir(dir)
	n := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "cfg-") {
			n++
		}
	}
	if n > MaxVersions+1 { // the versions and a candidate, if any
		t.Errorf("%d configuration files for %d versions", n, MaxVersions)
	}
}

func TestEverythingSurvivesARestart(t *testing.T) {
	s, fa, c, dir := newStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 60*time.Second); err != nil {
		t.Fatal(err)
	}
	cand := mustCandidate(t, s, 5123)
	_ = s.Close()
	s2, err := Open(dir, fa)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	s2.now = c.now
	if run, ok := s2.Running(); !ok || run.Trunks[0].Port != 5099 {
		t.Errorf("running: %+v", run)
	}
	if cc, r, ok := s2.Candidate(); !ok || r != cand || cc.Trunks[0].Port != 5123 {
		t.Errorf("candidate: %+v %d %v", cc, r, ok)
	}
	if p, ok := s2.Pending(); !ok || !p.Deadline.Equal(c.now().Add(60*time.Second)) {
		t.Errorf("pending: %+v %v", p, ok)
	}
	if len(s2.Versions()) != 2 {
		t.Errorf("%+v", s2.Versions())
	}
	// the service was down past the deadline: the first tick after the restart reverts
	c.advance(2 * time.Minute)
	if !s2.Tick() {
		t.Error("a pending commit that expired while the service was down was not reverted")
	}
}

func TestTheFilesArePrivateAndATamperedOneIsFound(t *testing.T) {
	s, _, _, dir := newStore(t)
	mustCommit(t, s, 5060)
	_ = s.Close()
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("directory %v", fi.Mode().Perm())
	}
	var cfgFile string
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		fi, _ := e.Info()
		if !fi.IsDir() && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", e.Name(), fi.Mode().Perm())
		}
		if strings.HasPrefix(e.Name(), "cfg-") {
			cfgFile = filepath.Join(dir, e.Name())
		}
	}
	b, _ := os.ReadFile(cfgFile)                                                                                //nolint:gosec // test path
	if err := os.WriteFile(cfgFile, []byte(strings.Replace(string(b), "5060", "5061", 1)), 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	if s2, err := Open(dir, &fakeApplier{}); err == nil {
		_ = s2.Close()
		t.Error("a configuration file that no longer matches its digest was accepted")
	}
}

func TestOnlyOneProcessOwnsTheStore(t *testing.T) {
	s, _, _, dir := newStore(t)
	if s2, err := Open(dir, &fakeApplier{}); err == nil {
		_ = s2.Close()
		t.Error("two stores on one directory")
	}
	_ = s.Close()
	s3, err := Open(dir, &fakeApplier{})
	if err != nil {
		t.Fatal(err)
	}
	_ = s3.Close()
}

func TestADocumentIsKeptByItsDigest(t *testing.T) {
	a, b := Digest(cfg(5060)), Digest(cfg(5060))
	if a != b || len(a) != 64 || Digest(cfg(5061)) == a {
		t.Errorf("%s %s", a, b)
	}
	if fmt.Sprint(Version{}) == "" {
		t.Error("unreachable")
	}
}

func nenaEntitlements() license.Entitlements {
	e := license.Free()
	e.Features = append(e.Features, license.FeatureNENA)
	return e
}

func TestRunRevertsAnExpiredCommitAtStartAndKeepsTicking(t *testing.T) {
	s, _, c, _ := newStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	c.advance(time.Minute) // the deadline passed while the service was down
	ctx, cancel := context.WithCancel(context.Background())
	done := s.Run(ctx, 10*time.Millisecond)
	for i := 0; i < 200; i++ {
		if _, ok := s.Pending(); !ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := s.Pending(); ok {
		t.Error("an expired commit was not reverted by the loop")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not stop")
	}
}

// ---- the review's findings -------------------------------------------------------------------------

func TestACandidateThatWouldNotBeReadBackIsRefusedWhenItIsStored(t *testing.T) {
	s, _, _, _ := newStore(t)
	old := maxCanonical
	maxCanonical = 500
	defer func() { maxCanonical = old }()
	if _, err := s.SetCandidate("alice", 0, cfg(5060)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a document larger than the limit that Parse applies when it is read back: %v", err)
	}
	if got := len(canonical(cfg(5060))); got <= 500 {
		t.Fatalf("the test document is only %d bytes", got)
	}
}

func TestAnEditDuringACommitDoesNotDeleteTheVersionBeingCommitted(t *testing.T) {
	s, fa, _, dir := newStore(t)
	fa.entered, fa.release = make(chan struct{}), make(chan struct{})
	rev := mustCandidate(t, s, 5060)
	done := make(chan error, 1)
	go func() {
		_, err := s.Commit("alice", rev, 0)
		done <- err
	}()
	<-fa.entered // the commit is being applied
	if _, err := s.SetCandidate("bob", rev, cfg(5099)); err != nil {
		t.Fatal(err)
	}
	if err := s.DiscardCandidate("bob", rev+1); err != nil {
		t.Fatal(err)
	}
	fa.release <- struct{}{}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s2, err := Open(dir, &fakeApplier{})
	if err != nil {
		t.Fatalf("the store cannot be opened after an edit during a commit: %v", err)
	}
	defer func() { _ = s2.Close() }()
	if run, ok := s2.Running(); !ok || run.Trunks[0].Port != 5060 {
		t.Errorf("running %+v", run)
	}
}

func TestConfirmDuringARevertIsRefusedNotAnsweredWithASuccessThatIsNotTrue(t *testing.T) {
	s, fa, c, _ := newStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	c.advance(time.Minute)
	fa.entered, fa.release = make(chan struct{}), make(chan struct{})
	reverted := make(chan bool, 1)
	go func() { reverted <- s.Tick() }()
	<-fa.entered // the revert is being applied
	if err := s.Confirm("alice"); !errors.Is(err, ErrBusy) {
		t.Errorf("a confirmation while the revert runs: %v", err)
	}
	fa.release <- struct{}{}
	if !<-reverted {
		t.Fatal("no revert")
	}
	if run, _ := s.Running(); run.Trunks[0].Port != 5060 {
		t.Errorf("running %d", run.Trunks[0].Port)
	}
	if err := s.Confirm("alice"); !errors.Is(err, ErrNoPending) {
		t.Errorf("after the revert: %v", err)
	}
	if s.RevertError() != nil {
		t.Errorf("a stale revert error: %v", s.RevertError())
	}
}

func TestACommitThatDiedBetweenApplyAndRecordIsReconciledAtTheNextTick(t *testing.T) {
	s, fa, _, dir := newStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	s.crashAfterApply = true
	if _, err := s.Commit("alice", rev, 30*time.Second); !errors.Is(err, errCrashed) {
		t.Fatalf("%v", err)
	}
	_ = s.Close()
	if left, err := ReadUnfinished(dir); err != nil || !left {
		t.Error("nobody can see that it is not finished:", err)
	}
	var events []Event
	s2, err := Open(dir, fa)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	s2.SetNotify(func(e Event) { events = append(events, e) })
	before := fa.count()
	if !s2.Tick() {
		t.Fatal("the unfinished commit was not reconciled")
	}
	if left, err := ReadUnfinished(dir); err != nil || left {
		t.Error("it is finished:", err)
	}
	// the services are put back on what the store recorded as running: version 1, port 5060
	if fa.count() != before+1 || fa.last().Trunks[0].Port != 5060 {
		t.Errorf("the applier was not asked to go back to the recorded configuration: %d calls, port %d", fa.count()-before, fa.last().Trunks[0].Port)
	}
	if run, _ := s2.Running(); run.Trunks[0].Port != 5060 {
		t.Errorf("running %d", run.Trunks[0].Port)
	}
	if _, _, ok := s2.Candidate(); !ok {
		t.Error("the candidate was lost with the interrupted commit")
	}
	if len(events) != 1 || events[0].Kind != "commit.interrupted" {
		t.Errorf("%+v", events)
	}
	if s2.Tick() {
		t.Error("the reconciliation ran twice")
	}
}

func TestAFirstCommitThatDiedLeavesNothingToGoBackToAndSaysSo(t *testing.T) {
	s, fa, _, dir := newStore(t)
	rev := mustCandidate(t, s, 5060)
	s.crashAfterApply = true
	_, _ = s.Commit("alice", rev, 0)
	_ = s.Close()
	s2, err := Open(dir, fa)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	var events []Event
	s2.SetNotify(func(e Event) { events = append(events, e) })
	n := fa.count()
	s2.Tick()
	if fa.count() != n || len(events) != 1 || events[0].Kind != "commit.interrupted" {
		t.Errorf("%d applies, %+v", fa.count()-n, events)
	}
	if _, ok := s2.Running(); ok {
		t.Error("a configuration that was never recorded is running")
	}
}

func TestNothingIsDeletedBeforeTheStateThatNoLongerNeedsItIsSaved(t *testing.T) {
	s, _, _, dir := newStore(t)
	for i := 0; i < MaxVersions; i++ {
		mustCommit(t, s, 7000+i)
	}
	oldest := s.Versions()[MaxVersions-1].Digest
	rev := mustCandidate(t, s, 7999)
	s.failSave = true
	if _, err := s.Commit("alice", rev, 0); err == nil {
		t.Fatal("a commit whose state could not be saved reported success")
	}
	s.failSave = false
	if _, err := os.Stat(filepath.Join(dir, "cfg-"+oldest+".json")); err != nil {
		t.Errorf("the document of a version still in the saved history was deleted: %v", err)
	}
	_ = s.Close()
	s2, err := Open(dir, &fakeApplier{})
	if err != nil {
		t.Fatalf("the store cannot be opened after a failed save: %v", err)
	}
	_ = s2.Close()
}

func TestAMissingHistoryDocumentShortensTheHistoryButTheRunningOneIsRequired(t *testing.T) {
	s, _, _, dir := newStore(t)
	mustCommit(t, s, 5060)
	mustCommit(t, s, 5070)
	vs := s.Versions()
	_ = s.Close()
	if err := os.Remove(filepath.Join(dir, "cfg-"+vs[1].Digest+".json")); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir, &fakeApplier{})
	if err != nil {
		t.Fatalf("a missing old version must not stop the service: %v", err)
	}
	if got := s2.Versions(); len(got) != 1 || got[0].N != 2 {
		t.Errorf("%+v", got)
	}
	_ = s2.Close()
	if err := os.Remove(filepath.Join(dir, "cfg-"+vs[0].Digest+".json")); err != nil {
		t.Fatal(err)
	}
	if s3, err := Open(dir, &fakeApplier{}); err == nil {
		_ = s3.Close()
		t.Error("a store whose running configuration is gone was opened")
	}
}

func TestARevertThatKeepsFailingIsGivenUpAndSaidSo(t *testing.T) {
	s, fa, c, _ := newStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	var events []Event
	s.SetNotify(func(e Event) { events = append(events, e) })
	fa.always = true
	c.advance(time.Minute)
	n := fa.count()
	for i := 0; i < MaxRevertTries+3; i++ {
		s.Tick()
		c.advance(RevertRetry + time.Second)
	}
	if fa.count() != n {
		t.Errorf("a failing applier succeeded?")
	}
	kinds := ""
	for _, e := range events {
		kinds += e.Kind + " "
	}
	if strings.Count(kinds, "revert.failed") != MaxRevertTries || !strings.Contains(kinds, "revert.abandoned") {
		t.Errorf("events: %s", kinds)
	}
	if _, ok := s.Pending(); ok {
		t.Error("the commit is still pending after the revert was given up")
	}
	if run, _ := s.Running(); run.Trunks[0].Port != 5099 {
		t.Errorf("running %d: the SBC stays on what it runs", run.Trunks[0].Port)
	}
	if s.RevertError() == nil || !strings.Contains(s.RevertError().Error(), "gave up") {
		t.Errorf("%v", s.RevertError())
	}
	// a commit is possible again
	fa.always = false
	if _, err := s.Commit("alice", mustCandidate(t, s, 5123), 0); err != nil {
		t.Errorf("after the revert was given up: %v", err)
	}
}

func TestCloseWaitsForACommitThatIsBeingApplied(t *testing.T) {
	s, fa, _, _ := newStore(t)
	fa.entered, fa.release = make(chan struct{}), make(chan struct{})
	rev := mustCandidate(t, s, 5060)
	go func() { _, _ = s.Commit("alice", rev, 0) }()
	<-fa.entered
	closed := make(chan struct{})
	go func() {
		_ = s.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while a commit was still being applied")
	case <-time.After(150 * time.Millisecond):
	}
	fa.release <- struct{}{}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the commit finished")
	}
	if len(s.Versions()) != 1 {
		t.Error("the commit was not recorded before Close returned")
	}
}

func TestARevertIsReportedToTheNotifier(t *testing.T) {
	s, _, c, _ := newStore(t)
	mustCommit(t, s, 5060)
	rev := mustCandidate(t, s, 5099)
	_, _ = s.Commit("alice", rev, 30*time.Second)
	var events []Event
	s.SetNotify(func(e Event) { events = append(events, e) })
	c.advance(time.Minute)
	s.Tick()
	if len(events) != 1 || events[0].Kind != "revert" || events[0].Detail["from"] != "2" {
		t.Errorf("%+v", events)
	}
}

type uncertainErr struct{}

func (uncertainErr) Error() string   { return "the helper took the request but did not answer" }
func (uncertainErr) Uncertain() bool { return true }

func TestACommitWhoseOutcomeIsUnknownIsNotRecordedAsFailedAndIsSettledByTheNextTick(t *testing.T) {
	s, fa, _, _ := newStore(t)
	mustCommit(t, s, 5060)
	var events []Event
	s.SetNotify(func(e Event) { events = append(events, e) })
	rev := mustCandidate(t, s, 5099)
	fa.mu.Lock()
	fa.err, fa.failing = uncertainErr{}, 1
	fa.mu.Unlock()
	if _, err := s.Commit("alice", rev, 0); err == nil || !errors.Is(err, ErrApply) {
		t.Fatalf("%v", err)
	}
	// the SBC may be running either configuration: nothing else is committed until that is settled
	if _, err := s.Commit("alice", rev, 0); !errors.Is(err, ErrPending) {
		t.Errorf("a commit while the outcome of the last is not known: %v", err)
	}
	if _, err := s.Rollback("alice", 1); !errors.Is(err, ErrPending) {
		t.Errorf("a rollback: %v", err)
	}
	before := fa.count()
	if !s.Tick() {
		t.Fatal("the unknown outcome was not settled")
	}
	if fa.count() != before+1 || fa.last().Trunks[0].Port != 5060 {
		t.Errorf("the services were not put back on the recorded configuration: %d applies, port %d", fa.count()-before, fa.last().Trunks[0].Port)
	}
	if len(events) != 1 || events[0].Kind != "commit.interrupted" {
		t.Errorf("%+v", events)
	}
	if _, err := s.Commit("alice", rev, 0); err != nil {
		t.Errorf("after it was settled: %v", err)
	}
}

func TestACommitThatFailedForCertainStillClearsItsIntent(t *testing.T) {
	s, fa, _, _ := newStore(t)
	rev := mustCandidate(t, s, 5060)
	fa.mu.Lock()
	fa.err, fa.failing = errors.New("the check refused it"), 1
	fa.mu.Unlock()
	if _, err := s.Commit("alice", rev, 0); err == nil {
		t.Fatal("no error")
	}
	if _, err := s.Commit("alice", rev, 0); err != nil {
		t.Errorf("a refused commit does not block the next one: %v", err)
	}
}

func TestImportMergesOnTheBaseItReadsUnderTheLock(t *testing.T) {
	s, fa, _, _ := newStore(t)
	fa.err = nil
	var saw []config.Config
	merge := func(port int) func(config.Config) (config.Config, error) {
		return func(base config.Config) (config.Config, error) {
			saw = append(saw, base)
			return cfg(port), nil
		}
	}
	// nothing running, no candidate: the base is the empty configuration
	out, err := s.Import("alice", 0, true, merge(5060))
	if err != nil || !out.Stored || out.Revision != 1 || len(saw) != 1 || saw[0].Trunks != nil {
		t.Fatalf("%+v %v %v", out, err, saw)
	}
	// a candidate is the base while there is one
	if _, err := s.Import("alice", 1, false, merge(5099)); err != nil || saw[1].Trunks[0].Port != 5060 {
		t.Fatalf("%v %+v", err, saw)
	}
	if c, rev, _ := s.Candidate(); rev != 1 || c.Trunks[0].Port != 5060 {
		t.Fatal("a dry run stored something")
	}
	// after a commit the candidate is gone and the running configuration is the base, whatever the revision the caller read
	if _, err := s.Commit("alice", 1, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Import("alice", 1, true, merge(5070)); err != nil || saw[2].Trunks[0].Port != 5060 {
		t.Fatalf("%v %+v", err, saw)
	}
}

func TestImportRefusesAStaleRevisionBeforeMergingAndPassesTheMergeErrorOn(t *testing.T) {
	s, fa, _, _ := newStore(t)
	fa.err = nil
	called := false
	if _, err := s.Import("alice", 7, true, func(config.Config) (config.Config, error) { called = true; return cfg(5060), nil }); !errors.Is(err, ErrConflict) || called {
		t.Fatalf("%v (merge called: %v)", err, called)
	}
	boom := errors.New("the merge says no")
	if _, err := s.Import("alice", 0, true, func(config.Config) (config.Config, error) { return config.Config{}, boom }); !errors.Is(err, boom) {
		t.Fatalf("%v", err)
	}
	bad := cfg(5060)
	bad.Routes[0].Trunk = "nobody"
	if _, err := s.Import("alice", 0, true, func(config.Config) (config.Config, error) { return bad, nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	if _, _, ok := s.Candidate(); ok || s.CandidateRevision() != 0 {
		t.Error("a refused import stored something")
	}
}

func TestImportShowsTheChangeAgainstTheRunningConfiguration(t *testing.T) {
	s, fa, _, _ := newStore(t)
	fa.err = nil
	mustCommit(t, s, 5060)
	out, err := s.Import("alice", s.CandidateRevision(), false, func(config.Config) (config.Config, error) { return cfg(5099), nil })
	if err != nil || !strings.Contains(out.Diff, `+      "port": 5099`) || out.Stored {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestAPanicInTheMergeLeavesTheStoreUsable(t *testing.T) {
	s, fa, _, _ := newStore(t)
	fa.err = nil
	func() {
		defer func() { _ = recover() }()
		_, _ = s.Import("alice", 0, true, func(config.Config) (config.Config, error) { panic("the merge failed") })
	}()
	done := make(chan struct{})
	go func() {
		s.Candidate()
		s.Versions()
		_, _ = s.Import("alice", 0, false, func(config.Config) (config.Config, error) { return cfg(5060), nil })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the store's lock is still held after a panic in the merge")
	}
}

type journalApplier struct {
	*fakeApplier
	failed bool
}

func (j *journalApplier) TakeJournalRestartFailed() bool { f := j.failed; j.failed = false; return f }

func withRetention(c config.Config, days int) config.Config {
	c.Logging = &config.Logging{RetentionDays: days}
	return c
}

type countingApplier struct {
	*fakeApplier
	report *keepcalls.Report
}

func (c *countingApplier) TakeRestartReport() *keepcalls.Report {
	r := c.report
	c.report = nil
	return r
}

func TestTheResultOfACommitSaysWhatTheRestartDidToTheCalls(t *testing.T) {
	fa := &countingApplier{fakeApplier: &fakeApplier{}, report: &keepcalls.Report{Kept: 7, Cut: 1}}
	s, err := Open(filepath.Join(t.TempDir(), "config"), fa)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	rev, _ := s.SetCandidate("alice", 0, cfg(5060))
	v, err := s.Commit("alice", rev, 0)
	if err != nil || v.Restart == nil || v.Restart.Kept != 7 {
		t.Fatalf("%+v %v", v.Restart, err)
	}
	rev, _ = s.SetCandidate("alice", s.CandidateRevision(), cfg(5061))
	if v, err := s.Commit("alice", rev, 0); err != nil || v.Restart != nil {
		t.Errorf("the next commit still reports it: %+v %v", v.Restart, err)
	}
	fa.report = &keepcalls.Report{Kept: 2}
	if v, err := s.Rollback("alice", 1); err != nil || v.Restart == nil || v.Restart.Kept != 2 {
		t.Errorf("rollback: %+v %v", v.Restart, err)
	}
	if got := s.Versions()[0].Restart; got != nil {
		t.Errorf("the history has it: %+v", got)
	}
}

// What the store knows of the last apply: the audit record of a commit says whether journald took the new retention.
func TestTheResultOfACommitSaysWhetherJournaldTookTheRetention(t *testing.T) {
	fa := &journalApplier{fakeApplier: &fakeApplier{}}
	s, err := Open(filepath.Join(t.TempDir(), "config"), fa)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	rev, _ := s.SetCandidate("alice", 0, withRetention(cfg(5060), 90))
	fa.failed = true
	v, err := s.Commit("alice", rev, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !v.JournalRestartFailed {
		t.Error("the failure did not come back with the result of the commit")
	}
	rev, _ = s.SetCandidate("alice", s.CandidateRevision(), withRetention(cfg(5061), 90))
	if v, err := s.Commit("alice", rev, 0); err != nil || v.JournalRestartFailed {
		t.Errorf("the next commit still reports it: %v", err)
	}
	// a rollback carries its own flag, and the flag never reaches the document of the version
	fa.failed = true
	rb, err := s.Rollback("alice", 1)
	if err != nil || !rb.JournalRestartFailed {
		t.Errorf("rollback: %v %+v", err, rb)
	}
	if b, _ := json.Marshal(rb); strings.Contains(string(b), "journal") {
		t.Errorf("the flag is in the document of the version: %s", b)
	}
}

// The revert at the deadline of an unconfirmed commit changes the retention too, and nobody asked for it: its event says so, with the fields of the commit.
func TestARevertThatChangesTheLogRetentionSaysSoInItsEvent(t *testing.T) {
	fa := &journalApplier{fakeApplier: &fakeApplier{}}
	dir := filepath.Join(t.TempDir(), "config")
	s, err := Open(dir, fa)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	s.now = c.now
	rev, _ := s.SetCandidate("alice", 0, withRetention(cfg(5060), 365))
	if _, err := s.Commit("alice", rev, 0); err != nil {
		t.Fatal(err)
	}
	rev, _ = s.SetCandidate("alice", s.CandidateRevision(), withRetention(cfg(5060), 7))
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	var events []Event
	s.SetNotify(func(e Event) { events = append(events, e) })
	fa.failed = true
	c.advance(time.Minute)
	s.Tick()
	if len(events) != 1 || events[0].Kind != "revert" {
		t.Fatalf("%+v", events)
	}
	d := events[0].Detail
	if d["retention_days_before"] != "7" || d["retention_days_after"] != "365" || d["retention_lowered"] != "" || d["journal_restart"] != "failed" {
		t.Errorf("%+v", d)
	}
	// and when the revert lowers it
	rev, _ = s.SetCandidate("alice", s.CandidateRevision(), withRetention(cfg(5060), 3650))
	if _, err := s.Commit("alice", rev, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	events = nil
	c.advance(time.Minute)
	s.Tick()
	if len(events) != 1 || events[0].Detail["retention_days_before"] != "3650" || events[0].Detail["retention_days_after"] != "365" || events[0].Detail["retention_lowered"] != "true" {
		t.Errorf("%+v", events)
	}
}

func TestRetentionDetailNamesTheChangeAndOnlyAChange(t *testing.T) {
	if len(RetentionDetail(30, 30, false)) != 0 {
		t.Error("no change, no fields")
	}
	d := RetentionDetail(90, 7, true)
	if d["retention_days_before"] != "90" || d["retention_days_after"] != "7" || d["retention_lowered"] != "true" || d["journal_restart"] != "failed" {
		t.Errorf("%v", d)
	}
	if d := RetentionDetail(7, 90, false); d["retention_lowered"] != "" || d["journal_restart"] != "" {
		t.Errorf("%v", d)
	}
}
