// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"testing"
	"time"
)

type watchRig struct {
	f       *fake
	svc     *Service
	w       *Watcher
	pending []string
	perr    error
	nocall  map[string]bool
	emerg   map[string]bool
	now     time.Time
	alarms  []string
}

func newWatchRig() *watchRig {
	r := &watchRig{f: &fake{}, nocall: map[string]bool{}, emerg: map[string]bool{}, now: time.Unix(1_000_000, 0)}
	r.svc = &Service{Group: Group{Servers: []string{"a"}, Mode: ModeActiveStandby, Dialer: r.f, Alarm: func(m string) { r.alarms = append(r.alarms, m) }}, Max: 10}
	r.w = &Watcher{
		Svc:     r.svc,
		Pending: func(context.Context) ([]string, error) { return r.pending, r.perr },
		Find: func(_ context.Context, id string) (Request, error) {
			if r.nocall[id] {
				return Request{}, ErrNoCall
			}
			q := req()
			q.CallID = id
			q.Emergency = r.emerg[id]
			return q, nil
		},
		RetryEvery: 10 * time.Second,
		MaxTries:   3,
		Now:        func() time.Time { return r.now },
	}
	return r
}

// A call a rule marked is recorded once, however many times it is seen pending.
func TestAMarkedCallIsRecordedOnce(t *testing.T) {
	r := newWatchRig()
	r.pending = []string{"c1"}
	for i := 0; i < 3; i++ {
		r.w.Tick(context.Background())
	}
	if len(r.f.calls) != 1 || len(r.svc.Active()) != 1 {
		t.Fatalf("dialled %d times, %d recordings", len(r.f.calls), len(r.svc.Active()))
	}
}

// An administrator who ends the recording of a call that is still marked is obeyed: the call is not recorded again.
func TestARecordingAnAdministratorEndedIsNotStartedAgain(t *testing.T) {
	r := newWatchRig()
	r.pending = []string{"c1"}
	r.w.Tick(context.Background())
	if err := r.svc.Stop(context.Background(), "c1"); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(time.Minute)
	r.w.Tick(context.Background())
	if len(r.f.calls) != 1 {
		t.Fatalf("the ended recording was dialled again: %d", len(r.f.calls))
	}
}

// A call the signalling service does not hold as answered yet is looked at again on the next round.
func TestACallNotAnsweredYetIsTriedAgain(t *testing.T) {
	r := newWatchRig()
	r.pending, r.nocall["c1"] = []string{"c1"}, true
	r.w.Tick(context.Background())
	if len(r.f.calls) != 0 {
		t.Fatal("a call with no answered dialog was dialled")
	}
	r.nocall["c1"] = false
	r.w.Tick(context.Background())
	if len(r.f.calls) != 1 {
		t.Fatalf("dialled %d times", len(r.f.calls))
	}
}

// No server answers for an ordinary call: it is tried again after the wait, a few times, and then left.
func TestACallThatNoServerTakesIsRetriedAFewTimes(t *testing.T) {
	r := newWatchRig()
	r.f.failed = map[string]bool{"a": true}
	r.pending = []string{"c1"}
	for i := 0; i < 8; i++ {
		r.w.Tick(context.Background())
		r.w.Tick(context.Background()) // no wait between: the second must not dial
		r.now = r.now.Add(11 * time.Second)
	}
	if len(r.f.calls) != 3 {
		t.Fatalf("dialled %d times, want 3 (MaxTries)", len(r.f.calls))
	}
}

// An emergency call goes on without a recording when no server answers (the service says so with Recording false): it is dialled again for as long as it stands.
func TestAnEmergencyCallWithNoRecordingIsRetriedForAsLongAsItStands(t *testing.T) {
	r := newWatchRig()
	r.f.failed = map[string]bool{"a": true}
	r.pending, r.emerg["c1"] = []string{"c1"}, true
	for i := 0; i < 6; i++ {
		r.w.Tick(context.Background())
		r.now = r.now.Add(11 * time.Second)
	}
	if len(r.f.calls) != 6 {
		t.Fatalf("dialled %d times, want 6", len(r.f.calls))
	}
	r.f.failed = nil // the server is back
	r.w.Tick(context.Background())
	if got := r.svc.Active(); len(got) != 1 || !got[0].Recording {
		t.Fatalf("not recorded after the server came back: %+v", got)
	}
}

// A call that is no longer pending is forgotten: a later call with the same Call-ID is recorded afresh.
func TestAForgottenCallIsRecordedAgainWhenItIsMarkedAgain(t *testing.T) {
	r := newWatchRig()
	r.pending = []string{"c1"}
	r.w.Tick(context.Background())
	_ = r.svc.Stop(context.Background(), "c1")
	r.pending = nil
	r.w.Tick(context.Background())
	r.pending = []string{"c1"}
	r.w.Tick(context.Background())
	if len(r.f.calls) != 2 {
		t.Fatalf("dialled %d times, want 2", len(r.f.calls))
	}
}

// When the list cannot be read nothing is started and nothing is forgotten.
func TestAListThatCannotBeReadChangesNothing(t *testing.T) {
	r := newWatchRig()
	r.pending = []string{"c1"}
	r.w.Tick(context.Background())
	r.perr = errors.New("down")
	r.w.Tick(context.Background())
	_ = r.svc.Stop(context.Background(), "c1")
	r.perr = nil
	r.w.Tick(context.Background())
	if len(r.f.calls) != 1 {
		t.Fatalf("dialled %d times: the call was forgotten while the list was unreadable", len(r.f.calls))
	}
}
