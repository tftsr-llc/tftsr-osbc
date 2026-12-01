// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// rig is a guard with a clock, a boot and an NTP state the test moves.
type rig struct {
	g      *ClockGuard
	boot   string
	up     time.Duration
	synced bool
	broken bool // the uptime cannot be read
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{boot: "boot-1"}
	r.g = &ClockGuard{
		Dir:    t.TempDir(),
		Synced: func() bool { return r.synced },
		Uptime: func() (string, time.Duration, error) {
			if r.broken {
				return "", 0, errors.New("no /proc")
			}
			return r.boot, r.up, nil
		},
	}
	return r
}

// tick moves real time forward by d (the uptime and the clock both) and observes.
func (r *rig) tick(t *testing.T, now time.Time, d time.Duration) ClockReport {
	t.Helper()
	r.up += d
	rep, err := r.g.Observe(now)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestAFreshInstallStartsOKAndWritesItsKeyAndStatePrivately(t *testing.T) {
	r := newRig(t)
	rep, err := r.g.Observe(t0)
	if err != nil || rep.Mode != ClockOK || !rep.HighWater.Equal(t0) {
		t.Fatalf("%+v %v", rep, err)
	}
	for _, f := range []string{"clock.key", "clock.state"} {
		fi, err := os.Stat(filepath.Join(r.g.Dir, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
}

func TestTheHighWaterMarkFollowsTheClockForwardAndIgnoresSmallStepsBack(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0, 0)
	rep := r.tick(t, t0.Add(48*time.Hour), 48*time.Hour)
	if !rep.HighWater.Equal(t0.Add(48 * time.Hour)) {
		t.Fatalf("%+v", rep)
	}
	// (the mark advances with the uptime too: an hour went by)
	// 24 hours behind the mark (an hour of uptime moved it) is the edge of the tolerance: nothing is flagged
	rep = r.tick(t, t0.Add(25*time.Hour), time.Hour)
	if rep.Mode != ClockOK || !rep.HighWater.Equal(t0.Add(49*time.Hour)) {
		t.Errorf("%+v", rep)
	}
}

func TestAClockMovedBackBeyondTheToleranceWithoutNTPIsARollbackAndTheGraceStarts(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(40*24*time.Hour), 0)
	back := t0 // forty days back
	rep := r.tick(t, back, time.Minute)
	if rep.Mode != ClockRollback || rep.Behind.Round(time.Hour) != 40*24*time.Hour || rep.Since.IsZero() {
		t.Fatalf("%+v", rep)
	}
	// the end of the grace is thirty days of real time from the detection (the minute that went by before the look that found it is used)
	if want := back.Add(ClockGrace - time.Minute); rep.GraceEnds.Sub(want).Abs() > time.Second {
		t.Errorf("grace ends %v, want about %v", rep.GraceEnds, want)
	}
}

func TestTheGraceRunsOnRealTimeNotOnTheClockSoRollingTheClockBackAgainDoesNotStopIt(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(100*24*time.Hour), 0)
	r.tick(t, t0, time.Hour) // detected
	// every hour the clock is put back to the same place; the uptime goes on
	var rep ClockReport
	for i := 0; i < 24*29; i++ {
		rep = r.tick(t, t0, time.Hour)
	}
	if rep.Mode != ClockRollback {
		t.Fatalf("29 days in: %+v", rep)
	}
	for i := 0; i < 24*2; i++ {
		rep = r.tick(t, t0, time.Hour)
	}
	if rep.Mode != ClockLocked {
		t.Errorf("after the grace: %+v", rep)
	}
}

func TestARebootCountsTheUptimeOfTheNewBootAndNotLess(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(100*24*time.Hour), 0)
	r.tick(t, t0, 0) // detected, nothing used yet
	r.boot, r.up = "boot-2", 20*24*time.Hour
	rep, err := r.g.Observe(t0)
	if err != nil || rep.Mode != ClockRollback {
		t.Fatalf("%+v %v", rep, err)
	}
	if rep.GraceEnds.Sub(t0.Add(10*24*time.Hour)).Abs() > time.Second {
		t.Errorf("20 of 30 days are used: %v", rep.GraceEnds)
	}
	r.up += 11 * 24 * time.Hour
	if rep, _ = r.g.Observe(t0); rep.Mode != ClockLocked {
		t.Errorf("%+v", rep)
	}
}

func TestAClockMovedBackWhileNTPIsSynchronisedIsACorrectionNotARollback(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(400*24*time.Hour), 0) // the clock was wrong by a year ahead
	r.synced = true
	rep := r.tick(t, t0, time.Minute)
	if rep.Mode != ClockOK || !rep.Corrected || !rep.HighWater.Equal(t0) {
		t.Errorf("%+v", rep)
	}
}

func TestARollbackClearsWhenNTPIsBackAndTheClockIsRight(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(100*24*time.Hour), 0)
	if rep := r.tick(t, t0, time.Minute); rep.Mode != ClockRollback {
		t.Fatal(rep)
	}
	r.synced = true
	if rep := r.tick(t, t0.Add(time.Hour), time.Hour); rep.Mode != ClockOK || !rep.Corrected {
		t.Errorf("%+v", rep)
	}
}

func TestALockedGuardIsUnlockedByTheNTPCorrectionToo(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(100*24*time.Hour), 0)
	r.tick(t, t0, time.Minute)
	if rep := r.tick(t, t0, 31*24*time.Hour); rep.Mode != ClockLocked {
		t.Fatal(rep)
	}
	r.synced = true
	if rep := r.tick(t, t0.Add(31*24*time.Hour), time.Hour); rep.Mode != ClockOK {
		t.Errorf("%+v", rep)
	}
}

func TestARollbackEndsByItselfWhenTheClockCatchesUpWithTheMark(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(30*24*time.Hour), 0)
	if rep := r.tick(t, t0, time.Minute); rep.Mode != ClockRollback {
		t.Fatal(rep)
	}
	// 31 days of uptime: the mark has advanced with them, so the clock must reach t0+61 days to have caught up
	if rep := r.tick(t, t0.Add(62*24*time.Hour), 31*24*time.Hour); rep.Mode != ClockOK {
		t.Errorf("%+v", rep)
	}
}

func TestAckClearsARollbackRecordsWhoAndIsRefusedWhenThereIsNone(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(30*24*time.Hour), 0)
	if _, err := r.g.Ack(t0, "alice"); !errors.Is(err, ErrNoRollback) {
		t.Errorf("an ack with nothing to acknowledge: %v", err)
	}
	r.tick(t, t0, time.Minute)
	rep, err := r.g.Ack(t0, "alice")
	if err != nil || rep.Mode != ClockOK || !rep.HighWater.Equal(t0) || rep.AckedBy != "alice" || rep.AckedAt.IsZero() {
		t.Fatalf("%+v %v", rep, err)
	}
	// the mark is the new time: going on from there is normal
	if rep := r.tick(t, t0.Add(time.Hour), time.Hour); rep.Mode != ClockOK || !rep.AckedAt.Equal(t0) {
		t.Errorf("%+v", rep)
	}
}

func TestAckClearsALockToo(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(100*24*time.Hour), 0)
	r.tick(t, t0, time.Minute)
	r.tick(t, t0, 31*24*time.Hour)
	if rep, err := r.g.Ack(t0, "bob"); err != nil || rep.Mode != ClockOK {
		t.Errorf("%+v %v", rep, err)
	}
}

func TestAckedByIsAShortPrintableName(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(30*24*time.Hour), 0)
	r.tick(t, t0, time.Minute)
	rep, err := r.g.Ack(t0, "al\x1b[2Jice\n"+strings.Repeat("x", 200))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(rep.AckedBy, "\x1b\n") || len(rep.AckedBy) > 64 {
		t.Errorf("%q", rep.AckedBy)
	}
}

func TestAStateThatWasChangedOrDeletedIsATamperAndStartsTheGrace(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, dir string){
		"a byte changed": func(t *testing.T, dir string) {
			p := filepath.Join(dir, "clock.state")
			b, _ := os.ReadFile(p) //nolint:gosec // a path of the test's own temporary directory
			b = []byte(strings.Replace(string(b), `"rollback":false`, `"rollback":true `, 1))
			if err := os.WriteFile(p, b, 0o600); err != nil { //nolint:gosec // a path of the test's own temporary directory
				t.Fatal(err)
			}
		},
		"the state deleted, the key kept": func(t *testing.T, dir string) { _ = os.Remove(filepath.Join(dir, "clock.state")) },
		"the key replaced": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "clock.key"), []byte(strings.Repeat("k", 32)), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"garbage": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "clock.state"), []byte("not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"an unknown field": func(t *testing.T, dir string) {
			p := filepath.Join(dir, "clock.state")
			b, _ := os.ReadFile(p) //nolint:gosec // a path of the test's own temporary directory
			b = []byte(strings.Replace(string(b), "{", `{"x":1,`, 1))
			if err := os.WriteFile(p, b, 0o600); err != nil { //nolint:gosec // a path of the test's own temporary directory
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.tick(t, t0, 0)
			damage(t, r.g.Dir)
			rep := r.tick(t, t0.Add(time.Hour), time.Hour)
			if rep.Mode != ClockRollback || !rep.Tampered {
				t.Fatalf("%+v", rep)
			}
			// it is a fail-open grace like any other, and it is written down again with a valid mark
			if rep = r.tick(t, t0.Add(2*time.Hour), time.Hour); rep.Mode != ClockRollback || !rep.Tampered {
				t.Errorf("a second look: %+v", rep)
			}
		})
	}
}

func TestATamperedGraceCanBeAckedLikeARollback(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0, 0)
	_ = os.Remove(filepath.Join(r.g.Dir, "clock.state"))
	r.tick(t, t0.Add(time.Hour), time.Hour)
	if rep, err := r.g.Ack(t0.Add(time.Hour), "carol"); err != nil || rep.Mode != ClockOK || rep.Tampered {
		t.Errorf("%+v %v", rep, err)
	}
}

func TestCheckReadsTheStateAndWritesNothing(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(100*24*time.Hour), 0)
	r.tick(t, t0, time.Minute)
	r.tick(t, t0, 31*24*time.Hour)
	p := filepath.Join(r.g.Dir, "clock.state")
	before, _ := os.ReadFile(p) //nolint:gosec // a path of the test's own temporary directory
	if rep := r.g.Check(t0); rep.Mode != ClockLocked {
		t.Errorf("%+v", rep)
	}
	after, _ := os.ReadFile(p) //nolint:gosec // a path of the test's own temporary directory
	if string(before) != string(after) {
		t.Error("Check changed the state")
	}
	// nothing there is a clock that is fine: the publisher makes the state, a helper that only looks does not invent a lock
	if rep := (&ClockGuard{Dir: t.TempDir()}).Check(t0); rep.Mode != ClockOK {
		t.Errorf("%+v", rep)
	}
	// a damaged state is not believed to be fine
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := r.g.Check(t0); rep.Mode != ClockRollback || !rep.Tampered {
		t.Errorf("%+v", rep)
	}
}

func TestTheStateFileIsNeverFollowedThroughALinkOrReadFromAnUnsafeDirectory(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0, 0)
	p := filepath.Join(r.g.Dir, "clock.state")
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(p)
	if err := os.Symlink(other, p); err != nil {
		t.Fatal(err)
	}
	if rep := r.tick(t, t0.Add(time.Hour), time.Hour); !rep.Tampered {
		t.Errorf("a link was followed: %+v", rep)
	}
	if err := os.Chmod(r.g.Dir, 0o777); err != nil { //nolint:gosec // the test makes a directory that others can write
		t.Fatal(err)
	}
	if _, err := r.g.Observe(t0.Add(2 * time.Hour)); err == nil {
		t.Error("a directory that others can write is used")
	}
}

func TestTheStateOnDiskNamesNothingSecretAndIsMACd(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0, 0)
	b, _ := os.ReadFile(filepath.Join(r.g.Dir, "clock.state"))
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["mac"]; !ok {
		t.Errorf("%s", b)
	}
	k, _ := os.ReadFile(filepath.Join(r.g.Dir, "clock.key"))
	if strings.Contains(string(b), string(k)) {
		t.Error("the key is in the state")
	}
}

func TestTheDefaultsAreADayAndThirtyDays(t *testing.T) {
	if ClockTolerance != 24*time.Hour || ClockGrace != 30*24*time.Hour {
		t.Errorf("%v %v", ClockTolerance, ClockGrace)
	}
	g := &ClockGuard{Dir: t.TempDir()}
	if g.tolerance() != ClockTolerance || g.grace() != ClockGrace {
		t.Error("zero means the default")
	}
	g.Tolerance, g.Grace = time.Hour, time.Hour
	if g.tolerance() != time.Hour || g.grace() != time.Hour {
		t.Error("the configured values are used")
	}
}

func TestAnUptimeThatCannotBeReadFallsBackToTheClockMovingForward(t *testing.T) {
	g := &ClockGuard{Dir: t.TempDir(), Uptime: func() (string, time.Duration, error) { return "", 0, errors.New("no /proc") }}
	if _, err := g.Observe(t0.Add(100 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if rep, _ := g.Observe(t0); rep.Mode != ClockRollback {
		t.Fatal(rep)
	}
	// without an uptime source, the clock moving forward is the only measure there is: 31 days forward use up the 30 days of grace
	if rep, _ := g.Observe(t0.Add(31 * 24 * time.Hour)); rep.Mode != ClockLocked {
		t.Errorf("%+v", rep)
	}
}

func TestCheckOnAHostWithNoGuardDirectoryIsFine(t *testing.T) {
	if rep := (&ClockGuard{Dir: filepath.Join(t.TempDir(), "nope")}).Check(t0); rep.Mode != ClockOK {
		t.Errorf("%+v", rep)
	}
	if _, err := (&ClockGuard{Dir: filepath.Join(t.TempDir(), "nope")}).Observe(t0); err == nil {
		t.Error("the keeper of the state cannot work without its directory")
	}
}

func TestATamperIsClearedByASynchronisedClockAtTheNextLook(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0, 0)
	_ = os.Remove(filepath.Join(r.g.Dir, "clock.state"))
	if rep := r.tick(t, t0.Add(time.Hour), time.Hour); rep.Mode != ClockRollback || !rep.Tampered {
		t.Fatalf("%+v", rep)
	}
	r.synced = true
	if rep := r.tick(t, t0.Add(2*time.Hour), time.Hour); rep.Mode != ClockOK || rep.Tampered || !rep.Corrected {
		t.Errorf("%+v", rep)
	}
}

func TestTheGraceIsOverAtExactlyTheGraceAndNotBefore(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(100*24*time.Hour), 0)
	r.tick(t, t0, 0) // detected, nothing used
	if rep := r.tick(t, t0, ClockGrace-time.Second); rep.Mode != ClockRollback {
		t.Fatalf("a second short of the grace: %+v", rep)
	}
	if rep := r.tick(t, t0, time.Second); rep.Mode != ClockLocked {
		t.Errorf("exactly the grace: %+v", rep)
	}
}

// The grace that was used stays used when the clock catches up with the mark without being synchronised: otherwise a clock that is put right for one
// look every 29 days would never run out of grace.
func TestAnUnsynchronisedCatchUpDoesNotGiveTheGraceBack(t *testing.T) {
	r := newRig(t)
	high := t0.Add(100 * 24 * time.Hour)
	r.tick(t, high, 0)
	r.tick(t, t0, 0) // detected
	if rep := r.tick(t, t0, 29*24*time.Hour); rep.Mode != ClockRollback {
		t.Fatalf("29 days in: %+v", rep)
	}
	// the clock is put right for one look: the notice ends
	if rep := r.tick(t, high.Add(29*24*time.Hour+time.Hour), time.Minute); rep.Mode != ClockOK {
		t.Fatalf("the catch-up ends the notice: %+v", rep)
	}
	// and wrong again: the 29 days are still used, so the grace is nearly over
	r.tick(t, t0, time.Minute)
	if rep := r.tick(t, t0, 2*24*time.Hour); rep.Mode != ClockLocked {
		t.Errorf("a clock that is right for one look is not a new start: %+v", rep)
	}
}

func TestASynchronisedClockForgivesTheUsedGraceAndSoDoesAnAck(t *testing.T) {
	r := newRig(t)
	high := t0.Add(100 * 24 * time.Hour)
	r.tick(t, high, 0)
	r.tick(t, t0, 0)
	r.tick(t, t0, 20*24*time.Hour) // 20 days used
	r.tick(t, high.Add(time.Hour), time.Minute)
	r.synced = true
	r.tick(t, high.Add(2*time.Hour), time.Minute) // a synchronised look
	r.synced = false
	r.tick(t, t0, time.Minute) // a new rollback: full grace again
	if rep := r.tick(t, t0, 25*24*time.Hour); rep.Mode != ClockRollback {
		t.Errorf("the grace was forgiven by the synchronised look: %+v", rep)
	}
	// an ack forgives it too
	r2 := newRig(t)
	r2.tick(t, high, 0)
	r2.tick(t, t0, 0)
	r2.tick(t, t0, 20*24*time.Hour)
	if _, err := r2.g.Ack(t0, "alice"); err != nil {
		t.Fatal(err)
	}
	r2.tick(t, t0.Add(100*24*time.Hour), time.Minute)
	r2.tick(t, t0, time.Minute)
	if rep := r2.tick(t, t0, 25*24*time.Hour); rep.Mode != ClockRollback {
		t.Errorf("%+v", rep)
	}
}

func TestACorrectionSaysHowFarTheMarkWasMovedBack(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(400*24*time.Hour), 0)
	r.synced = true
	rep := r.tick(t, t0, time.Minute)
	if !rep.Corrected || rep.Moved != 400*24*time.Hour+time.Minute {
		t.Errorf("%+v", rep)
	}
	if rep := r.tick(t, t0.Add(time.Hour), time.Hour); rep.Corrected || rep.Moved != 0 {
		t.Errorf("an ordinary look is no correction: %+v", rep)
	}
}

func TestTheGraceCannotOverflowAndNegativeTimeIsNotCredited(t *testing.T) {
	r := newRig(t)
	r.tick(t, time.Date(9500, 1, 1, 0, 0, 0, 0, time.UTC), 0) // a mark thousands of years ahead
	r.tick(t, t0, 0)
	r.tick(t, t0, 31*24*time.Hour) // locked: the used grace is past the grace, and goes on being counted
	// a reboot with the clock thousands of years ahead (but still behind the mark): the time that went by saturates, and must not wrap the used grace around
	r.boot, r.up = "boot-2", time.Minute
	if rep, err := r.g.Observe(time.Date(9000, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil || rep.Mode != ClockLocked {
		t.Fatalf("%+v %v", rep, err)
	}
	// back at the real time: still locked, not a grace of centuries
	if rep := r.tick(t, t0, time.Minute); rep.Mode != ClockLocked {
		t.Errorf("%+v", rep)
	}
}

func TestASynchronisedLookWhileInARollbackJustBehindTheMarkEndsItAndMovesTheMark(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(25*time.Hour), 0)
	if rep := r.tick(t, t0, time.Minute); rep.Mode != ClockRollback {
		t.Fatal(rep)
	}
	if rep := r.tick(t, t0.Add(20*time.Hour), time.Hour); rep.Mode != ClockRollback { // 5 hours behind the mark, not synchronised
		t.Fatalf("%+v", rep)
	}
	r.synced = true
	rep := r.tick(t, t0.Add(20*time.Hour), time.Hour)
	if rep.Mode != ClockOK || !rep.Corrected || rep.Moved != 7*time.Hour+time.Minute || !rep.HighWater.Equal(t0.Add(20*time.Hour)) {
		t.Errorf("%+v", rep)
	}
}

func TestTwoLooksAtOnceTakeTurns(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0, 0)
	f, err := os.OpenFile(filepath.Join(r.g.Dir, "clock.lock"), os.O_RDWR, 0) //nolint:gosec // a path of the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil { //nolint:gosec // the test's own descriptor
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_, _ = r.g.Observe(t0.Add(time.Hour))
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("a look went on while another held the lock")
	case <-time.After(300 * time.Millisecond):
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:gosec // the test's own descriptor
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the look did not go on when the lock was let go")
	}
}

func TestWithoutAnUptimeTheClockMovingBackCreditsNothing(t *testing.T) {
	g := &ClockGuard{Dir: t.TempDir(), Uptime: func() (string, time.Duration, error) { return "", 0, errors.New("no /proc") }}
	if _, err := g.Observe(t0.Add(100 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, _ = g.Observe(t0)
	_, _ = g.Observe(t0.Add(10 * 24 * time.Hour))     // 10 days forward: 10 used
	rep, _ := g.Observe(t0)                           // back 10 days: no credit
	rep2, _ := g.Observe(t0.Add(25 * 24 * time.Hour)) // 25 days forward: 35 in all
	if rep.Mode != ClockRollback || rep2.Mode != ClockLocked {
		t.Errorf("%+v %+v", rep, rep2)
	}
}

func TestARebootAfterADowntimeCountsTheTimeTheHostWasOff(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(100*24*time.Hour), 0)
	r.tick(t, t0, 0)
	r.boot, r.up = "boot-2", time.Minute
	rep, err := r.g.Observe(t0.Add(20 * 24 * time.Hour)) // off for 20 days, up for a minute, the clock 80 days behind the mark
	if err != nil || rep.Mode != ClockRollback || rep.GraceEnds.Sub(t0.Add(20*24*time.Hour)).Round(time.Hour) != 10*24*time.Hour {
		t.Errorf("%+v %v", rep, err)
	}
}

func TestATamperedLookDoesNotCountTheTimeBeforeItAndIsClearedAtOnceBySync(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0, 0)
	_ = os.Remove(filepath.Join(r.g.Dir, "clock.state"))
	r.boot, r.up = "boot-2", 20*24*time.Hour
	rep, err := r.g.Observe(t0.Add(time.Hour))
	if err != nil || !rep.Tampered || rep.GraceEnds.Sub(t0.Add(time.Hour)).Round(time.Hour) != 30*24*time.Hour {
		t.Errorf("a tamper starts the grace in full: %+v %v", rep, err)
	}
	// the same look with a synchronised clock ends it at once
	r2 := newRig(t)
	r2.tick(t, t0, 0)
	_ = os.Remove(filepath.Join(r2.g.Dir, "clock.state"))
	r2.synced = true
	if rep := r2.tick(t, t0.Add(time.Hour), time.Hour); rep.Mode != ClockOK || rep.Tampered || !rep.Corrected {
		t.Errorf("%+v", rep)
	}
}

func TestCheckOnAnUnsafeDirectoryIsNotBelievedButNeverLocks(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0, 0)
	if err := os.Chmod(r.g.Dir, 0o777); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if rep := r.g.Check(t0); rep.Mode != ClockRollback || !rep.Tampered {
		t.Errorf("%+v", rep)
	}
}

// Alternating the clock between looks must not stop the time from being counted: the look that ends a rollback and the one that starts the next both
// count the real time that went by.
func TestAClockThatAlternatesBetweenLooksRunsOutTheGrace(t *testing.T) {
	r := newRig(t)
	mark := t0.Add(60 * 24 * time.Hour)
	r.tick(t, mark, 0)
	locked := false
	for i := 0; i < 24*2*120; i++ { // half-hour looks for 120 days
		now := t0 // behind
		if i%2 == 0 {
			now = mark // at the mark
		}
		if rep := r.tick(t, now, 30*time.Minute); rep.Mode == ClockLocked {
			locked = true
			break
		}
	}
	if !locked {
		t.Error("120 days of real time with the clock wrong at every second look, and the grace never ran out")
	}
}

func TestAHandFixAcrossARebootIsNotChargedTheJumpOfTheClock(t *testing.T) {
	r := newRig(t)
	mark := t0.Add(60 * 24 * time.Hour)
	r.tick(t, mark, 0)
	r.tick(t, t0, 0) // a rollback
	r.boot, r.up = "boot-2", time.Minute
	// after a reboot an administrator has put the clock right: it is at the mark, 60 days ahead of the clock the host had
	if rep, err := r.g.Observe(mark.Add(time.Hour)); err != nil || rep.Mode != ClockOK {
		t.Fatalf("%+v %v", rep, err)
	}
	// wrong again: what was used is the minute of the real time, not the 60 days of the jump
	rep := r.tick(t, t0, time.Minute)
	if rep.Mode != ClockRollback || rep.GraceEnds.Sub(t0.Add(ClockGrace)).Abs() > time.Hour {
		t.Errorf("%+v", rep)
	}
}

func TestTheUsedGraceIsShownAndCanBeAcknowledgedWhileTheClockIsFine(t *testing.T) {
	r := newRig(t)
	mark := t0.Add(60 * 24 * time.Hour)
	r.tick(t, mark, 0)
	r.tick(t, t0, 0)
	r.tick(t, t0, 10*24*time.Hour) // 10 days used
	rep := r.tick(t, mark.Add(10*24*time.Hour+time.Hour), time.Minute)
	if rep.Mode != ClockOK || rep.Used < 10*24*time.Hour || rep.Used > 10*24*time.Hour+time.Hour {
		t.Fatalf("a fine clock with a grace used says so: %+v", rep)
	}
	if rep := r.g.Check(mark.Add(time.Hour)); rep.Used < 10*24*time.Hour {
		t.Errorf("Check says it too: %+v", rep)
	}
	rep, err := r.g.Ack(mark.Add(2*time.Hour), "alice")
	if err != nil || rep.Used != 0 || rep.AckedBy != "alice" {
		t.Fatalf("%+v %v", rep, err)
	}
	// with nothing used and nothing wrong there is nothing to acknowledge
	if _, err := r.g.Ack(mark.Add(3*time.Hour), "alice"); !errors.Is(err, ErrNoRollback) {
		t.Errorf("%v", err)
	}
}

func TestASynchronisedLookAtTheMarkForgivesTheUsedGrace(t *testing.T) {
	r := newRig(t)
	mark := t0.Add(100 * 24 * time.Hour)
	r.tick(t, mark, 0)
	r.tick(t, t0, 0)
	r.tick(t, t0, 20*24*time.Hour) // 20 days used; the mark is now 120 days ahead of the epoch of the test
	// the clock reaches the mark without being synchronised: ok, and the grace stays used
	caught := r.tick(t, mark.Add(21*24*time.Hour), time.Minute)
	if caught.Mode != ClockOK || caught.Used < 20*24*time.Hour {
		t.Fatalf("%+v", caught)
	}
	// a synchronised look forgives it
	r.synced = true
	if rep := r.tick(t, caught.HighWater.Add(time.Hour), time.Minute); rep.Mode != ClockOK || rep.Used != 0 {
		t.Fatalf("%+v", rep)
	}
	r.synced = false
	r.tick(t, t0, time.Minute)
	if rep := r.tick(t, t0, 25*24*time.Hour); rep.Mode != ClockRollback {
		t.Errorf("a full grace again: %+v", rep)
	}
}

func TestATamperThenASynchronisedClockBehindTheMarkMovesTheMark(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0, 0)
	_ = os.Remove(filepath.Join(r.g.Dir, "clock.state"))
	ahead := t0.Add(10 * 24 * time.Hour) // the clock was ten days ahead when the damage was found
	if rep := r.tick(t, ahead, time.Hour); !rep.Tampered {
		t.Fatalf("%+v", rep)
	}
	r.synced = true
	rep := r.tick(t, t0, time.Hour) // right again, and synchronised
	if rep.Mode != ClockOK || !rep.HighWater.Equal(t0) || rep.Moved != 10*24*time.Hour+time.Hour {
		t.Errorf("%+v", rep)
	}
}

// The mark is a lower bound on the true time: it advances with the time the kernel measures, so a clock held back in small steps (never more than the
// tolerance behind the highest value it showed) falls behind it and is found.
func TestAClockHeldBackInSmallStepsIsFoundBecauseTheMarkAdvancesWithUptime(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0, 0)
	var rep ClockReport
	for i := 0; i < 30; i++ { // 30 hours of uptime with the clock held at the same time
		rep = r.tick(t, t0, time.Hour)
	}
	if rep.Mode != ClockRollback || rep.Behind < 29*time.Hour {
		t.Fatalf("%+v", rep)
	}
	for i := 0; i < 24*31; i++ {
		rep = r.tick(t, t0, time.Hour)
	}
	if rep.Mode != ClockLocked {
		t.Errorf("400 hours..., %+v", rep)
	}
}

func TestAClockThatKeepsStepWithTheUptimeIsNeverFlaggedAndNeitherIsOneAcrossReboots(t *testing.T) {
	r := newRig(t)
	now := t0
	r.tick(t, now, 0)
	for i := 0; i < 24*60; i++ { // two months, a look every hour
		now = now.Add(time.Hour)
		if rep := r.tick(t, now, time.Hour); rep.Mode != ClockOK || rep.Used != 0 {
			t.Fatalf("look %d: %+v", i, rep)
		}
	}
	// reboots: the host was off for six hours each time, the clock (a good RTC) is right
	for i := 0; i < 20; i++ {
		now = now.Add(6 * time.Hour)
		r.boot, r.up = "boot-"+string(rune('a'+i)), 0
		if rep, err := r.g.Observe(now); err != nil || rep.Mode != ClockOK {
			t.Fatalf("reboot %d: %+v %v", i, rep, err)
		}
		now = now.Add(30 * time.Minute)
		if rep := r.tick(t, now, 30*time.Minute); rep.Mode != ClockOK {
			t.Fatalf("after reboot %d: %+v", i, rep)
		}
	}
}

func TestCheckFindsARollbackMadeBetweenLooksAndLocksAtOnceWhenTheGraceIsUsed(t *testing.T) {
	r := newRig(t)
	now := t0
	r.tick(t, now, 0)
	r.tick(t, now.Add(time.Hour), time.Hour)
	back := now.Add(-365 * 24 * time.Hour) // set back a year after the last look
	if rep := r.g.Check(back); rep.Mode != ClockRollback {
		t.Fatalf("%+v", rep)
	}
	r.synced = true
	g := &ClockGuard{Dir: r.g.Dir, Synced: func() bool { return true }, Uptime: r.g.Uptime}
	if rep := g.Check(back); rep.Mode != ClockOK {
		t.Errorf("a synchronised clock behind the mark is a correction the next look makes: %+v", rep)
	}
	// a host whose grace is used up, whose clock caught up and went wrong again between two looks
	r2 := newRig(t)
	r2.tick(t, t0.Add(100*24*time.Hour), 0)
	r2.tick(t, t0, 0)
	locked := r2.tick(t, t0, 31*24*time.Hour)
	if locked.Mode != ClockLocked {
		t.Fatalf("%+v", locked)
	}
	fine := r2.tick(t, locked.HighWater.Add(time.Hour), time.Minute) // the clock reaches the mark: ok, with the grace used
	if fine.Mode != ClockOK || fine.Used == 0 {
		t.Fatalf("%+v", fine)
	}
	r2.up += time.Minute
	if rep := r2.g.Check(t0); rep.Mode != ClockLocked {
		t.Errorf("the clock went wrong again, and the grace was used: locked at once: %+v", rep)
	}
}

func TestTheUsedGraceStaysCappedAcrossManyRebootsWhateverTheClockDoes(t *testing.T) {
	// a grace of about 90 years, so that a few looks that each add the whole grace would wrap an int64 around
	r := newRig(t)
	r.g.Grace = 90 * 365 * 24 * time.Hour
	r.tick(t, time.Date(9500, 1, 1, 0, 0, 0, 0, time.UTC), 0)
	r.tick(t, t0, 0)
	now := t0
	for i := 0; i < 40; i++ { // each reboot: a few seconds of uptime, the clock moved forward 100 years, still far behind the mark
		now = now.Add(100 * 365 * 24 * time.Hour)
		r.boot, r.up = "boot-"+strconv.Itoa(i), 5*time.Second
		rep, err := r.g.Observe(now)
		if err != nil || (rep.Mode != ClockLocked && i > 2) {
			t.Fatalf("reboot %d: %+v %v", i, rep, err)
		}
	}
}

func TestAnObserveThatCannotWorkIsAnError(t *testing.T) {
	// the guard's own failure is handled by the command; here only that the guard's errors are errors
	g := &ClockGuard{Dir: filepath.Join(t.TempDir(), "missing")}
	if _, err := g.Observe(t0); err == nil {
		t.Error("an Observe that cannot work must say so")
	}
}

func TestCheckMeasuresTheTimeSinceTheLastLookOnTheSameBootAndNotTheWholeUptime(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0, 0)
	r.tick(t, t0.Add(10*24*time.Hour), 10*24*time.Hour) // ten days of uptime, the clock in step
	mark := t0.Add(10 * 24 * time.Hour)
	if rep := r.g.Check(mark.Add(-23 * time.Hour)); rep.Mode != ClockOK {
		t.Errorf("23 hours behind, within the tolerance, with no time gone by since the look: %+v", rep)
	}
	// after a reboot the uptime of the new boot is all that has gone by
	r.boot, r.up = "boot-2", time.Hour
	if rep := r.g.Check(mark.Add(30 * time.Minute)); rep.Mode != ClockOK {
		t.Errorf("%+v", rep)
	}
}

// An uptime that cannot be read for one look is nothing to measure from, not a new boot: the host that was being followed is not a host that just
// started.
func TestAnUptimeThatFailsForOneLookDoesNotLockAHostWithACorrectClock(t *testing.T) {
	r := newRig(t)
	now := t0
	r.tick(t, now, 0)
	for i := 0; i < 40; i++ { // 40 days, the clock in step, a look a day
		now = now.Add(24 * time.Hour)
		r.tick(t, now, 24*time.Hour)
	}
	r.broken = true
	now = now.Add(time.Hour)
	if rep, err := r.g.Observe(now); err != nil || rep.Mode != ClockOK {
		t.Fatalf("the look with no uptime: %+v %v", rep, err)
	}
	if rep := r.g.Check(now.Add(time.Minute)); rep.Mode != ClockOK {
		t.Errorf("Check with no uptime: %+v", rep)
	}
	r.broken = false
	r.up += time.Hour
	now = now.Add(time.Hour)
	if rep := r.g.Check(now); rep.Mode != ClockOK {
		t.Errorf("Check with an uptime again, but none stored to measure from: %+v", rep)
	}
	if rep, err := r.g.Observe(now); err != nil || rep.Mode != ClockOK || rep.Used != 0 {
		t.Fatalf("the look when it can be read again: %+v %v", rep, err)
	}
	if rep := r.tick(t, now.Add(time.Hour), time.Hour); rep.Mode != ClockOK || rep.Used != 0 {
		t.Errorf("%+v", rep)
	}
}

func TestAFirstInstallWithoutAnUptimeDoesNotLockOnTheFirstLookThatHasOne(t *testing.T) {
	r := newRig(t)
	r.up = 40 * 24 * time.Hour
	r.broken = true
	r.tick(t, t0, 0)
	r.broken = false
	if rep := r.tick(t, t0.Add(time.Hour), time.Hour); rep.Mode != ClockOK || rep.Used != 0 {
		t.Errorf("%+v", rep)
	}
}

func TestAnAckWithNoUptimeForgetsTheBootSoTheNextLookDoesNotOvercount(t *testing.T) {
	r := newRig(t)
	now := t0
	r.tick(t, now.Add(60*24*time.Hour), 0)
	r.tick(t, now, time.Minute) // a rollback
	// ten days go by (the clock in step) before the acknowledgement, which cannot read the uptime
	now = now.Add(10 * 24 * time.Hour)
	r.up += 10 * 24 * time.Hour
	r.broken = true
	if _, err := r.g.Ack(now, "alice"); err != nil {
		t.Fatal(err)
	}
	r.broken = false
	r.up += time.Hour
	now = now.Add(time.Hour)
	if rep, err := r.g.Observe(now); err != nil || rep.Mode != ClockOK || rep.Used != 0 {
		t.Errorf("the ten days before the acknowledgement are not counted again: %+v %v", rep, err)
	}
}

func TestASynchronisedLookKeepsTheMarkOnTheClockSoNoDeficitBuildsUp(t *testing.T) {
	r := newRig(t)
	r.synced = true
	r.tick(t, t0, 0)
	rep := r.tick(t, t0.Add(-3*time.Hour), time.Hour) // a step back of 3 hours (a correction by the hypervisor tools), within the tolerance
	if !rep.HighWater.Equal(t0.Add(-3 * time.Hour)) {
		t.Errorf("the mark follows a synchronised clock down: %+v", rep)
	}
}

func TestCheckTrustsASynchronisedClockEvenBeforeTheNextLookForgivesTheRollback(t *testing.T) {
	r := newRig(t)
	r.tick(t, t0.Add(60*24*time.Hour), 0)
	r.tick(t, t0, time.Minute) // a rollback
	if rep := r.g.Check(t0); rep.Mode != ClockRollback {
		t.Fatal(rep)
	}
	g := &ClockGuard{Dir: r.g.Dir, Synced: func() bool { return true }, Uptime: r.g.Uptime}
	if rep := g.Check(t0); rep.Mode != ClockOK {
		t.Errorf("%+v", rep)
	}
}
