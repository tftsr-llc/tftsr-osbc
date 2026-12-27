// SPDX-License-Identifier: AGPL-3.0-only

package shutdown

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// sbc is a machine with a clock that moves only when the wait sleeps.
type sbc struct {
	env     Env
	now     time.Time
	calls   int
	left    relay.Leftovers
	asked   int
	pair    bool
	node    ha.NodeStatus
	refused bool
	said    []string
	refuses int
	each    func(passed time.Duration) // what happens on the way
}

func newSBC(t *testing.T, calls int) *sbc {
	m := &sbc{now: time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC), calls: calls}
	start := m.now
	m.env = Env{
		Root: t.TempDir(),
		Now:  func() time.Time { return m.now },
		Sleep: func(d time.Duration) {
			m.now = m.now.Add(d)
			if m.each != nil {
				m.each(m.now.Sub(start))
			}
		},
		Node:      func() (bool, ha.NodeStatus) { return m.pair, m.node },
		Calls:     func() int { return m.calls },
		Leftovers: func() relay.Leftovers { m.asked++; return m.left },
		Refuse:    func() error { m.refused = true; m.refuses++; return nil },
		Allow:     func() error { m.refused = false; return nil },
		Say:       func(f string, a ...any) { m.said = append(m.said, fmt.Sprintf(f, a...)) },
	}
	return m
}

func (m *sbc) wait(t *testing.T, limit time.Duration) (Result, time.Duration) {
	t.Helper()
	start := m.now
	r := m.env.Wait(context.Background(), limit)
	return r, m.now.Sub(start)
}

func activeNode(media string, missing int) ha.NodeStatus {
	return ha.NodeStatus{Role: "active", Pair: &ha.PairStatus{
		Peer:  ha.PairPeer{Role: "standby", Quiesced: "no", Paths: []ha.PairPath{{Name: "link", Up: true}}},
		Media: &ha.PairMedia{State: media, Missing: missing},
	}}
}

func TestASingleSBCRefusesNewCallsAndWaitsForTheLast(t *testing.T) {
	m := newSBC(t, 2)
	m.each = func(p time.Duration) {
		if !m.refused {
			t.Fatal("waits without refusing new calls")
		}
		if p >= time.Minute {
			m.calls = 0
		}
	}
	r, took := m.wait(t, 15*time.Minute)
	if r.Outcome != Drained || took < time.Minute || took > 70*time.Second || !m.refused {
		t.Fatalf("%+v %s refused=%v", r, took, m.refused)
	}
	if !strings.Contains(strings.Join(m.said, "\n"), "2 calls") {
		t.Fatalf("no progress: %q", m.said)
	}
}

// A call admitted a moment before the refusal is in no count yet: none is not believed at once.
func TestNoCallIsNotBelievedAtOnce(t *testing.T) {
	m := newSBC(t, 0)
	m.each = func(p time.Duration) {
		if p >= 2*time.Second && p < 20*time.Second {
			m.calls = 1
		} else {
			m.calls = 0
		}
	}
	r, took := m.wait(t, 15*time.Minute)
	if r.Outcome != Drained || took < 20*time.Second {
		t.Fatalf("%+v %s", r, took)
	}
}

func TestTheWaitEndsAtTheLimit(t *testing.T) {
	for name, set := range map[string]func(*sbc){
		"calls":                  func(m *sbc) { m.calls = 3 },
		"calls not known":        func(m *sbc) { m.calls = -1 },
		"a leftover with audio":  func(m *sbc) { m.left.Sessions = 1 },
		"the relay does not say": func(m *sbc) { m.left.Sessions = -1 },
	} {
		m := newSBC(t, 0)
		set(m)
		r, took := m.wait(t, 15*time.Minute)
		if r.Outcome != Limit || took < 15*time.Minute || took > 15*time.Minute+2*time.Second {
			t.Errorf("%s: %+v %s", name, r, took)
		}
		if !m.refused {
			t.Errorf("%s: takes calls while it goes down", name)
		}
	}
}

func TestAForcedCommandEndsTheWait(t *testing.T) {
	m := newSBC(t, 3)
	m.each = func(p time.Duration) {
		if p == 30*time.Second {
			if err := Force(m.env.Root, m.now); err != nil {
				t.Fatal(err)
			}
		}
	}
	r, took := m.wait(t, 15*time.Minute)
	if r.Outcome != Forced || took > 32*time.Second || r.Calls != 3 {
		t.Fatalf("%+v %s", r, took)
	}
}

// A force that did not come to a shutdown does not skip the wait of one hours later.
func TestAnOldForceIsNotBelieved(t *testing.T) {
	m := newSBC(t, 3)
	if err := Force(m.env.Root, m.now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r, _ := m.wait(t, time.Minute); r.Outcome != Limit {
		t.Fatalf("%+v", r)
	}
}

// The console waits and then asks systemd for the shutdown, whose stop of the unit comes through here again.
func TestAWaitThatIsOverIsNotMadeTwice(t *testing.T) {
	m := newSBC(t, 3)
	if r, _ := m.wait(t, time.Minute); r.Outcome != Limit {
		t.Fatalf("%+v", r)
	}
	r, took := m.wait(t, time.Minute)
	if r.Outcome != Passed || took != 0 {
		t.Fatalf("%+v %s", r, took)
	}
	m.now = m.now.Add(time.Hour)
	if r, _ := m.wait(t, time.Minute); r.Outcome != Limit {
		t.Fatalf("an old wait is believed: %+v", r)
	}
}

// Two waits at once (the console's, and a shutdown the hypervisor asked for meanwhile) end at the same time.
func TestASecondWaitKeepsTheFirstOnesLimit(t *testing.T) {
	m := newSBC(t, 3)
	var second Result
	var secondTook time.Duration
	m.each = func(p time.Duration) {
		if p != 10*time.Minute {
			return
		}
		each := m.each
		m.each = nil
		second, secondTook = m.wait(t, 15*time.Minute)
		m.each = each
	}
	m.wait(t, 15*time.Minute)
	if second.Outcome != Limit || secondTook > 5*time.Minute+2*time.Second {
		t.Fatalf("%+v %s", second, secondTook)
	}
}

func TestTheStandbyOfAPairHasNothingToWaitFor(t *testing.T) {
	m := newSBC(t, 7) // the dialogs it lists are copies of the active node's
	m.pair, m.node = true, ha.NodeStatus{Role: "standby"}
	r, took := m.wait(t, time.Hour)
	if r.Outcome != Standby || took != 0 || m.refuses != 0 {
		t.Fatalf("%+v %s %d", r, took, m.refuses)
	}
}

// The calls go with the addresses to a standby that has their media: nothing is left to wait for, and nothing is refused.
func TestAnActiveNodeHandsOverAtOnce(t *testing.T) {
	m := newSBC(t, 7)
	m.pair, m.node = true, activeNode(ha.MediaComplete, 0)
	r, took := m.wait(t, time.Hour)
	if r.Outcome != HandOver || took != 0 || m.refuses != 0 {
		t.Fatalf("%+v %s %d", r, took, m.refuses)
	}
}

func TestAnActiveNodeWaitsForTheStandbyToHaveTheMedia(t *testing.T) {
	m := newSBC(t, 7)
	m.pair, m.node = true, activeNode(ha.MediaIncomplete, 2)
	m.each = func(p time.Duration) {
		if p >= 40*time.Second {
			m.node = activeNode(ha.MediaComplete, 0)
		}
	}
	r, took := m.wait(t, time.Hour)
	if r.Outcome != HandOver || took < 40*time.Second || took > 42*time.Second || m.refuses != 0 {
		t.Fatalf("%+v %s %d", r, took, m.refuses)
	}
}

// With no standby that can take the role, the node is on its own.
func TestAnActiveNodeWithNoStandbyRefusesAndWaits(t *testing.T) {
	for name, node := range map[string]ha.NodeStatus{
		"no peer":     {Role: "active"},
		"not known":   {},
		"quiesced":    {Role: "active", Pair: &ha.PairStatus{Peer: ha.PairPeer{Role: "standby", Quiesced: "yes", Paths: []ha.PairPath{{Up: true}}}}},
		"not heard":   {Role: "active", Pair: &ha.PairStatus{Peer: ha.PairPeer{Role: "standby", Quiesced: "no"}}},
		"both active": {Role: "active", Pair: &ha.PairStatus{Peer: ha.PairPeer{Role: "active", Paths: []ha.PairPath{{Up: true}}}}},
	} {
		m := newSBC(t, 1)
		m.pair, m.node = true, node
		if r, _ := m.wait(t, time.Minute); r.Outcome != Limit || !m.refused {
			t.Errorf("%s: %+v refused=%v", name, r, m.refused)
		}
	}
}

// A standby that comes back during the wait takes the calls: this node stops refusing them.
func TestAStandbyThatComesBackEndsTheRefusal(t *testing.T) {
	m := newSBC(t, 1)
	m.pair, m.node = true, ha.NodeStatus{Role: "active"}
	m.each = func(p time.Duration) {
		if p >= 10*time.Second {
			m.node = activeNode(ha.MediaComplete, 0)
		}
	}
	if r, _ := m.wait(t, time.Hour); r.Outcome != HandOver || m.refused {
		t.Fatalf("%+v refused=%v", r, m.refused)
	}
}

// A wait that is ended without a shutdown takes calls again.
func TestAWaitThatIsGivenUpTakesCallsAgain(t *testing.T) {
	m := newSBC(t, 1)
	ctx, cancel := context.WithCancel(context.Background())
	m.each = func(p time.Duration) {
		if p >= 5*time.Second {
			cancel()
		}
	}
	if r := m.env.Wait(ctx, time.Hour); r.Outcome != Aborted || m.refused {
		t.Fatalf("%+v refused=%v", r, m.refused)
	}
	if _, ok := ReadStatus(m.env.Root, m.now); ok {
		t.Error("the status says it is still waiting")
	}
}

// A refusal that fails is said and tried again; the wait goes on.
func TestARefusalThatFailsIsTriedAgain(t *testing.T) {
	m := newSBC(t, 1)
	tries := 0
	m.env.Refuse = func() error {
		if tries++; tries < 3 {
			return errors.New("no answer")
		}
		m.refused = true
		return nil
	}
	if r, _ := m.wait(t, time.Minute); r.Outcome != Limit || !m.refused || !strings.Contains(strings.Join(m.said, "\n"), "no answer") {
		t.Fatalf("%+v %q", r, m.said)
	}
}

func TestTheStatusSaysWhatIsWaitedFor(t *testing.T) {
	m := newSBC(t, 2)
	seen := false
	m.each = func(time.Duration) {
		s, ok := ReadStatus(m.env.Root, m.now)
		if ok && s.Calls == 2 && s.Until.Sub(s.Since) == time.Minute {
			seen = true
		}
	}
	m.wait(t, time.Minute)
	if !seen {
		t.Error("no status while it waits")
	}
}

func TestTheLimitIsTheSettingAndFifteenMinutesWithout(t *testing.T) {
	for content, want := range map[string]time.Duration{
		"": 15 * time.Minute, "600\n": 10 * time.Minute, "3600": time.Hour, "59": 15 * time.Minute, "3601": 15 * time.Minute, "soon": 15 * time.Minute, "-1": 15 * time.Minute,
	} {
		root := t.TempDir()
		if content != "" {
			p := filepath.Join(root, SettingFile)
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := WaitLimit(root); got != want {
			t.Errorf("%q: %s", content, got)
		}
	}
}

// A shutdown that did not come must not let the next one skip its wait.
func TestAShutdownThatDidNotComeIsForgotten(t *testing.T) {
	m := newSBC(t, 3)
	if err := Force(m.env.Root, m.now); err != nil {
		t.Fatal(err)
	}
	if r, _ := m.wait(t, time.Minute); r.Outcome != Forced {
		t.Fatalf("%+v", r)
	}
	if err := m.env.TakeBack(); err != nil {
		t.Fatal(err)
	}
	if r, _ := m.wait(t, time.Minute); r.Outcome != Limit {
		t.Fatalf("%+v", r)
	}
}

// restart cancel: the wait that a person started ends with nothing done and the calls taken again.
func TestACancelEndsAConsoleWaitAndTakesCallsAgain(t *testing.T) {
	m := newSBC(t, 2)
	m.each = func(p time.Duration) {
		if p == 20*time.Second {
			if err := Cancel(m.env.Root, m.now); err != nil {
				t.Fatal(err)
			}
		}
	}
	r, took := m.wait(t, 15*time.Minute)
	if r.Outcome != Cancelled || took > 22*time.Second || m.refused {
		t.Fatalf("%+v %s refused=%v", r, took, m.refused)
	}
	if said := strings.Join(m.said, "\n"); !strings.Contains(said, "poweroff cancel") {
		t.Errorf("the way to cancel is not said: %s", said)
	}
	// it is over: the next wait is not cancelled by it, and is made in full
	m.each = nil
	m.now = m.now.Add(time.Second)
	if r, _ := m.wait(t, time.Minute); r.Outcome != Limit {
		t.Fatalf("%+v", r)
	}
}

// A shutdown that systemd has queued cannot be cancelled: calls that a person takes again stay taken, and the wait goes on.
func TestAResumeDuringAShutdownFromOutsideIsNotUndone(t *testing.T) {
	m := newSBC(t, 2)
	m.env.Stopping = true
	m.each = func(p time.Duration) {
		if p == 20*time.Second {
			if err := Cancel(m.env.Root, m.now); err != nil {
				t.Fatal(err)
			}
			m.refused = false
		}
		if p > 21*time.Second && m.refused {
			t.Fatal("refused again after the resume")
		}
	}
	if r, _ := m.wait(t, time.Minute); r.Outcome != Limit || m.refused {
		t.Fatalf("%+v refused=%v", r, m.refused)
	}
	if said := strings.Join(m.said, "\n"); strings.Contains(said, "poweroff cancel") {
		t.Errorf("a cancel is offered that cannot be had: %s", said)
	}
}

// One status of the HA service that cannot be read does not make the active node of a pair refuse calls.
func TestOneUnreadableStatusDoesNotRefuseCalls(t *testing.T) {
	m := newSBC(t, 3)
	m.pair, m.node = true, activeNode(ha.MediaIncomplete, 1)
	m.each = func(p time.Duration) {
		switch {
		case p >= 30*time.Second:
			m.node = activeNode(ha.MediaComplete, 0)
		case p%(10*time.Second) < 3*time.Second:
			m.node = ha.NodeStatus{}
		default:
			m.node = activeNode(ha.MediaIncomplete, 1)
		}
	}
	if r, _ := m.wait(t, time.Hour); r.Outcome != HandOver || m.refuses != 0 {
		t.Fatalf("%+v refuses=%d", r, m.refuses)
	}
}

func TestHowAWaitEndedIsKept(t *testing.T) {
	m := newSBC(t, 3)
	start := m.now
	m.wait(t, time.Minute)
	if r, ok := ResultSince(m.env.Root, start); !ok || r.Outcome != Limit || r.Calls != 3 {
		t.Fatalf("%+v %v", r, ok)
	}
	if _, ok := ResultSince(m.env.Root, m.now.Add(time.Second)); ok {
		t.Error("the end of an earlier wait is taken for a later one")
	}
}

// A wait that was killed, or a shutdown that systemd did not carry out, leaves calls refused: that is taken back.
func TestARefusalThatNobodyWaitsForIsTakenBack(t *testing.T) {
	m := newSBC(t, 3)
	m.wait(t, time.Minute) // ends at the limit; the shutdown it was for does not come
	tidy := func() bool {
		done, err := m.env.Tidy()
		if err != nil {
			t.Fatal(err)
		}
		return done
	}
	if tidy() || !m.refused {
		t.Fatal("taken back before the shutdown had its time")
	}
	m.now = m.now.Add(3 * time.Minute)
	if !tidy() || m.refused {
		t.Fatal("still refused")
	}
	if tidy() {
		t.Error("taken back twice")
	}
	if r, took := m.wait(t, time.Minute); r.Outcome == Passed || took == 0 {
		t.Errorf("the next shutdown does not wait: %+v", r)
	}
}

func TestAWaitThatRunsIsNotTidiedAway(t *testing.T) {
	m := newSBC(t, 3)
	m.each = func(p time.Duration) {
		if done, err := m.env.Tidy(); err != nil || done || !m.refused {
			t.Fatalf("%s: %v %v", p, done, err)
		}
	}
	m.wait(t, 5*time.Minute)
}

// The shutdown that a wait was for comes within seconds: a minute later the wait is made again.
func TestAPassedWaitDoesNotCountForLong(t *testing.T) {
	m := newSBC(t, 3)
	m.wait(t, time.Minute)
	m.now = m.now.Add(2 * time.Minute)
	if r, _ := m.wait(t, time.Minute); r.Outcome != Limit {
		t.Fatalf("%+v", r)
	}
}

// A wait that is killed right after it has refused calls has left the note that they are to be taken back.
func TestTheRefusalIsNotedBeforeItIsAsked(t *testing.T) {
	m := newSBC(t, 1)
	noted := false
	m.env.Refuse = func() error {
		_, err := os.Stat(filepath.Join(m.env.Root, refusingFile))
		noted = err == nil
		return errors.New("the service does not confirm")
	}
	ctx, stop := context.WithCancel(context.Background())
	allowed := false
	m.env.Allow = func() error { allowed = true; return nil }
	m.each = func(time.Duration) { stop() }
	m.env.Wait(ctx, time.Minute)
	if !noted {
		t.Error("asked before it was noted")
	}
	if !allowed { // a refusal that was not confirmed may be in force all the same
		t.Error("not taken back")
	}
}

// A clock that was set back does not keep a refusal for ever.
func TestAClockThatWasSetBackStillTidies(t *testing.T) {
	m := newSBC(t, 1)
	m.wait(t, time.Minute)
	m.now = m.now.Add(-time.Hour)
	if done, err := m.env.Tidy(); err != nil || !done {
		t.Fatalf("%v %v", done, err)
	}
}

// A shutdown that was asked for and did not come: calls are taken again, and a failure to do so is retried later.
func TestTakingBackKeepsTheNoteWhenItFails(t *testing.T) {
	m := newSBC(t, 1)
	m.wait(t, time.Minute)
	allow := m.env.Allow
	m.env.Allow = func() error { return errors.New("no") }
	if err := m.env.TakeBack(); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(filepath.Join(m.env.Root, refusingFile)); err != nil {
		t.Error("the note is gone")
	}
	m.env.Allow = allow
	if err := m.env.TakeBack(); err != nil || m.refused {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(m.env.Root, refusingFile)); err == nil {
		t.Error("the note stays")
	}
}

// A session without a call record is waited for while it carries audio, and no longer: a silent one does not hold the shutdown.
func TestALeftoverSessionIsWaitedForUntilItIsSilent(t *testing.T) {
	m := newSBC(t, 0)
	m.left = relay.Leftovers{Sessions: 1, Emergency: 1}
	m.each = func(p time.Duration) {
		if p >= 3*time.Minute {
			m.left = relay.Leftovers{}
		}
	}
	r, took := m.wait(t, 15*time.Minute)
	if r.Outcome != Drained || took < 3*time.Minute || took > 3*time.Minute+5*time.Second || !m.refused {
		t.Fatalf("%+v %s", r, took)
	}
	if said := strings.Join(m.said, "\n"); !strings.Contains(said, "audio") {
		t.Fatalf("what is waited for is not said: %s", said)
	}
}

// While calls are counted the relay is not asked every second.
func TestTheRelayIsAskedOnlyWhenNoCallIsCounted(t *testing.T) {
	m := newSBC(t, 1)
	if m.wait(t, time.Minute); m.asked != 0 {
		t.Fatal(m.asked)
	}
}

// The standby is compared over the calls with a record only: a session without one that carries audio holds the hand-over too.
func TestAnActiveNodeDoesNotHandOverALiveLeftover(t *testing.T) {
	m := newSBC(t, 1)
	m.pair, m.node = true, activeNode(ha.MediaComplete, 0)
	m.left.Sessions = 1
	m.each = func(p time.Duration) {
		if p >= time.Minute {
			m.left.Sessions = 0
		}
	}
	r, took := m.wait(t, 15*time.Minute)
	if r.Outcome != HandOver || took < time.Minute || m.refused {
		t.Fatalf("%+v %s", r, took)
	}
}
