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
	pending []Pending
	perr    error
	nocall  map[string]bool
	emerg   map[string]bool // an emergency call by what the script marked
	toEmerg map[string]bool // one that only the To header calls an emergency
	tags    map[string]string
	now     time.Time
	alarms  []string
}

func newWatchRig() *watchRig {
	r := &watchRig{f: &fake{}, nocall: map[string]bool{}, emerg: map[string]bool{}, toEmerg: map[string]bool{}, tags: map[string]string{}, now: time.Unix(1_000_000, 0)}
	r.svc = &Service{Group: Group{Servers: []string{"a"}, Mode: ModeActiveStandby, Dialer: r.f, Alarm: func(m string) { r.alarms = append(r.alarms, m) }}, Max: 10}
	r.w = &Watcher{
		Svc:     r.svc,
		Pending: func(context.Context) ([]Pending, error) { return r.pending, r.perr },
		Find: func(_ context.Context, id string) (Request, error) {
			if r.nocall[id] {
				return Request{}, ErrNoCall
			}
			q := req()
			q.CallID = id
			q.FromTag = r.tags[id]
			if q.FromTag == "" {
				q.FromTag = "ft"
			}
			q.Emergency = r.emerg[id] || r.toEmerg[id]
			q.DialogEmergency = r.emerg[id]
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
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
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
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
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
	r.pending, r.nocall["c1"] = []Pending{{CallID: "c1", FromTag: "ft"}}, true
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
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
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
	r.pending, r.emerg["c1"] = []Pending{{CallID: "c1", FromTag: "ft"}}, true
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
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
	r.w.Tick(context.Background())
	_ = r.svc.Stop(context.Background(), "c1")
	r.pending = nil
	r.w.Tick(context.Background())
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
	r.w.Tick(context.Background())
	if len(r.f.calls) != 2 {
		t.Fatalf("dialled %d times, want 2", len(r.f.calls))
	}
}

// When the list cannot be read nothing is started and nothing is forgotten.
func TestAListThatCannotBeReadChangesNothing(t *testing.T) {
	r := newWatchRig()
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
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

// The To header is the caller's: it does not make a call an emergency call here (that would lift the limit on recordings and the cap on the tries). Only what
// the script marked in the dialog does.
func TestTheToHeaderDoesNotMakeAMarkedCallAnEmergency(t *testing.T) {
	r := newWatchRig()
	r.f.failed = map[string]bool{"a": true}
	r.pending, r.toEmerg["c1"] = []Pending{{CallID: "c1", FromTag: "ft"}}, true
	for i := 0; i < 8; i++ {
		r.w.Tick(context.Background())
		r.now = r.now.Add(11 * time.Second)
	}
	if len(r.f.calls) != 3 {
		t.Fatalf("dialled %d times, want 3: the call was kept as an emergency", len(r.f.calls))
	}
}

// An administrator's stop, held by the service, is obeyed even by a watcher that has never seen the call (a stop in the first seconds, a restart of the watcher
// state, a list that came back short).
func TestAnAdministratorsStopHeldByTheServiceIsObeyed(t *testing.T) {
	r := newWatchRig()
	r.svc.Hold("c1")
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
	r.w.Tick(context.Background())
	if len(r.f.calls) != 0 {
		t.Fatal("a call an administrator stopped was recorded")
	}
	r.pending = nil
	r.w.Tick(context.Background()) // the call is gone: the hold goes with it
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
	r.w.Tick(context.Background())
	if len(r.f.calls) != 1 {
		t.Fatalf("a later call with the Call-ID was not recorded: %d", len(r.f.calls))
	}
}

// A Call-ID used again by a new conversation (another From-tag) is a new call: it is recorded, and the old recording of the Call-ID is ended.
func TestACallIDUsedAgainWithAnotherFromTagIsRecordedAgain(t *testing.T) {
	r := newWatchRig()
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
	r.w.Tick(context.Background())
	r.pending = []Pending{{CallID: "c1", FromTag: "ft2"}}
	r.tags["c1"] = "ft2"
	r.w.Tick(context.Background())
	if len(r.f.calls) != 2 {
		t.Fatalf("dialled %d times, want 2", len(r.f.calls))
	}
	if got := r.svc.Active(); len(got) != 1 {
		t.Fatalf("%d recordings stand, want only the new one", len(got))
	}
}

// With few places for the dialling an emergency call is dialled before the others, whatever the order of the list.
func TestAnEmergencyCallIsDialledFirst(t *testing.T) {
	r := newWatchRig()
	r.w.Workers = 1
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}, {CallID: "c2", FromTag: "ft"}}
	r.emerg["c2"] = true
	var order []string
	r.svc.Group.Dialer = dialFunc(func(s Session) { order = append(order, s.CallID) }, r.f)
	r.w.Tick(context.Background())
	if len(order) != 2 || order[0] != "c2" {
		t.Fatalf("order %v", order)
	}
}

// What cannot be listed or looked up is said, once in a while, and a missing table (nothing records) is not.
func TestWhatCannotBeReadIsLoggedSparinglyAndAMissingTableIsNot(t *testing.T) {
	r := newWatchRig()
	var logs []string
	r.w.Logf = func(f string, a ...any) { logs = append(logs, f) }
	r.perr = errors.New("siprec: the lookup helper cannot be reached")
	r.w.Tick(context.Background())
	r.w.Tick(context.Background())
	if len(logs) != 1 {
		t.Fatalf("%d lines for two failures in a row, want 1", len(logs))
	}
	logs = nil
	r.now = r.now.Add(10 * time.Minute)
	r.perr = errors.New("siprec: the marked calls were not listed: binrpc: refused: 500 htable: no such table recq")
	r.w.Tick(context.Background())
	if len(logs) != 0 {
		t.Fatalf("a missing table was logged: %v", logs)
	}
}

// dialFunc wraps a dialer and tells a function of each session it is asked for.
type dialer interface {
	Start(ctx context.Context, server string, s Session) (Recording, error)
}

type dialObserver struct {
	inner dialer
	see   func(Session)
}

func (d dialObserver) Start(ctx context.Context, server string, s Session) (Recording, error) {
	d.see(s)
	return d.inner.Start(ctx, server, s)
}

func dialFunc(see func(Session), inner dialer) dialObserver {
	return dialObserver{inner: inner, see: see}
}
