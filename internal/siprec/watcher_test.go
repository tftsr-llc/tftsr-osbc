// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type watchRig struct {
	mu      sync.Mutex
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
	r.svc = &Service{Group: Group{Servers: []string{"a"}, Mode: ModeActiveStandby, Dialer: r.f, Alarm: func(m string) { r.mu.Lock(); r.alarms = append(r.alarms, m); r.mu.Unlock() }}, Max: 10}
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

// tryTimes runs the watcher every 2 s, as the service does, and gives the times (in seconds from the start) at which a call was dialled.
func (r *watchRig) tryTimes(d time.Duration) []int {
	start, n := r.now, len(r.f.calls)
	var out []int
	for r.now.Sub(start) <= d {
		r.w.Tick(context.Background())
		if len(r.f.calls) != n {
			n = len(r.f.calls)
			out = append(out, int(r.now.Sub(start)/time.Second))
		}
		r.now = r.now.Add(2 * time.Second)
	}
	return out
}

// No server answers for an ordinary call: it is tried again after a wait that grows, a few times, and then left.
func TestACallThatNoServerTakesIsRetriedAFewTimes(t *testing.T) {
	r := newWatchRig()
	r.w.MaxTries = 0 // the default
	r.f.failed = map[string]bool{"a": true}
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
	if got, want := r.tryTimes(2*time.Hour), []int{0, 10, 30, 70, 150, 310}; !slices.Equal(got, want) {
		t.Fatalf("dialled at %v, want %v", got, want)
	}
	if n, e := r.w.NotRecorded(); n != 1 || e != 0 {
		t.Fatalf("%d not recorded, %d emergency calls: a call that was left is still not recorded", n, e)
	}
}

// An emergency call goes on without a recording when no server answers: it is never given up. The wait grows to five minutes, and it is dialled every five minutes
// for as long as it stands.
func TestAnEmergencyCallWithNoRecordingIsNeverGivenUp(t *testing.T) {
	r := newWatchRig()
	r.f.failed = map[string]bool{"a": true}
	r.pending, r.emerg["c1"] = []Pending{{CallID: "c1", FromTag: "ft"}}, true
	got := r.tryTimes(24 * time.Hour)
	if len(got) < 290 || !slices.Equal(got[:8], []int{0, 10, 30, 70, 150, 310, 610, 910}) {
		t.Fatalf("dialled %d times, at %v", len(got), got[:min(len(got), 10)])
	}
	for i := 6; i < len(got); i++ {
		if got[i]-got[i-1] != 300 {
			t.Fatalf("a wait of %d s after try %d", got[i]-got[i-1], i)
		}
	}
	if n, e := r.w.NotRecorded(); n != 1 || e != 1 {
		t.Fatalf("%d not recorded, %d emergency calls", n, e)
	}
	r.f.failed = nil // the server is back
	r.tryTimes(5 * time.Minute)
	if got := r.svc.Active(); len(got) != 1 || !got[0].Recording {
		t.Fatalf("not recorded after the server came back: %+v", got)
	}
	if n, _ := r.w.NotRecorded(); n != 0 {
		t.Fatalf("%d not recorded", n)
	}
}

// The repeated tries of all calls together are limited, in a round and in a minute, an emergency call before the others; a first try is not held up.
func TestTheRepeatedTriesOfTheNodeAreLimited(t *testing.T) {
	r := newWatchRig()
	r.svc.Max = 0
	r.f.failed = map[string]bool{"a": true}
	for i := 0; i < 200; i++ {
		id := "c" + strconv.Itoa(i)
		r.pending = append(r.pending, Pending{CallID: id, FromTag: "ft"})
		r.emerg[id] = i >= 190
	}
	r.w.Tick(context.Background())
	if len(r.f.calls) != 200 {
		t.Fatalf("%d first tries", len(r.f.calls))
	}
	r.now = r.now.Add(11 * time.Second)
	seen := map[string]int{}
	r.svc.Group.Dialer = dialFunc(func(s Session) { r.mu.Lock(); seen[s.CallID]++; r.mu.Unlock() }, r.f)
	r.w.Tick(context.Background())
	if len(r.f.calls) != 210 {
		t.Fatalf("%d repeated tries in a round, want 10", len(r.f.calls)-200)
	}
	for i := 190; i < 200; i++ {
		if seen["c"+strconv.Itoa(i)] != 1 {
			t.Fatalf("the emergency call c%d was held back for ordinary calls", i)
		}
	}
	r.tryTimes(58 * time.Second)
	if n := len(r.f.calls); n > 230 {
		t.Fatalf("%d repeated tries in a minute", n-200)
	}
	if n, e := r.w.NotRecorded(); n != 200 || e != 10 {
		t.Fatalf("%d not recorded, %d emergency calls", n, e)
	}
}

// A recording server that was away answers again (a new call is recorded, by whoever asked for it): the calls it did not take are tried again at once, those that
// were left too, a few in each round and emergency calls first. The ones the media relay gave no copy of are not: the server has nothing to do with them.
func TestWhenTheServerIsBackTheCallsNotRecordedAreTriedAgainSoon(t *testing.T) {
	r := newWatchRig()
	r.svc.Max = 0
	add := func(id string, emergency bool) {
		r.pending = append(r.pending, Pending{CallID: id, FromTag: "ft"})
		r.emerg[id] = emergency
	}
	tries := 0
	broken := refuseOne{id: "media", err: fmt.Errorf("%w: a codec", ErrMedia), tries: &tries, inner: r.f}
	r.svc.Group.Dialer = broken
	add("media", false)
	r.f.failed = map[string]bool{"a": true}
	for i := 0; i < 60; i++ {
		add("c"+strconv.Itoa(i), i >= 45)
	}
	r.tryTimes(2 * time.Hour) // the ordinary calls were left long ago
	if n, e := r.w.NotRecorded(); n != 61 || e != 15 {
		t.Fatalf("%d not recorded, %d emergency calls", n, e)
	}
	r.f.failed = nil
	q := req()
	q.CallID = "asked-for-by-hand"
	if st, err := r.svc.Start(context.Background(), q); err != nil || !st.Recording {
		t.Fatal(st, err)
	}
	var order []string
	r.svc.Group.Dialer = dialFunc(func(s Session) { r.mu.Lock(); order = append(order, s.CallID); r.mu.Unlock() }, broken)
	r.w.Tick(context.Background())
	if len(order) != 10 {
		t.Fatalf("%d calls in the first round, want 10", len(order))
	}
	r.tryTimes(20 * time.Second)
	if len(order) != 60 || slices.Contains(order, "media") {
		t.Fatalf("%d calls tried again: %v", len(order), order)
	}
	for i, id := range order { // (the calls of a round are dialled side by side)
		if r.emerg[id] && i >= 20 || !r.emerg[id] && i < 10 {
			t.Fatalf("the emergency calls are not in the first two rounds: %v", order[:20])
		}
	}
	if n, e := r.w.NotRecorded(); n != 1 || e != 0 {
		t.Fatalf("%d not recorded, %d emergency calls", n, e)
	}
}

// A server that refuses one call while it takes others is not one that comes back: that call keeps its limit.
func TestACallThatAServerRefusesAmongOthersKeepsItsLimit(t *testing.T) {
	r := newWatchRig()
	r.svc.Max = 0
	tries := 0
	r.svc.Group.Dialer = refuseOne{id: "bad", err: errors.New("488"), tries: &tries, inner: r.f}
	r.pending = []Pending{{CallID: "bad", FromTag: "ft"}}
	for i := 0; i < 1800; i++ {
		if i%5 == 0 { // a new call is recorded every ten seconds
			r.pending = append(r.pending[:1:1], Pending{CallID: "c" + strconv.Itoa(i), FromTag: "ft"})
		}
		r.w.Tick(context.Background())
		r.now = r.now.Add(2 * time.Second)
	}
	if tries != 3 {
		t.Fatalf("%d tries, want 3 (MaxTries)", tries)
	}
}

type refuseOne struct {
	id    string
	err   error
	tries *int
	inner dialer
}

func (d refuseOne) Start(ctx context.Context, server string, s Session) (Recording, error) {
	if s.CallID == d.id {
		*d.tries++
		return nil, d.err
	}
	return d.inner.Start(ctx, server, s)
}

// A call with no audio since the takeover (its BYE was lost with the other node), or with no session at the relay, is looked at less and less often and is
// neither a try, nor an alarm, nor a call that is not recorded. When it speaks it is recorded.
func TestACallWithNothingToRecordIsNotATryAndIsRecordedWhenItSpeaks(t *testing.T) {
	for _, why := range []error{ErrNoAudio, ErrNoSession} {
		r := newWatchRig()
		r.f.err = why
		r.pending, r.emerg["c1"] = []Pending{{CallID: "c1", FromTag: "ft"}}, true
		if got := r.tryTimes(time.Hour); len(got) > 70 || len(got) < 50 || got[1] != 2 {
			t.Fatalf("%v: looked at %d times in an hour: %v", why, len(got), got)
		}
		if n, _ := r.w.NotRecorded(); n != 0 || len(r.alarms) != 0 || r.svc.Stats().Unrecorded != 0 || r.svc.Stats().Active != 0 {
			t.Fatalf("%v: %d not recorded, alarms %v, %+v", why, n, r.alarms, r.svc.Stats())
		}
		r.f.err = nil
		r.tryTimes(62 * time.Second)
		if got := r.svc.Active(); len(got) != 1 || !got[0].Recording {
			t.Fatalf("%v: not recorded when it speaks: %+v", why, got)
		}
	}
}

// With no media ports to spare nothing is dialled, for an emergency call neither; the call is counted as not recorded, and recorded when ports are free.
func TestWithNoPortsToSpareNothingIsDialled(t *testing.T) {
	r := newWatchRig()
	used := 90
	r.svc.Ports = &PortBudget{Total: 100, InUse: func() (int, error) { return used, nil }, Now: func() time.Time { return r.now }}
	r.pending, r.emerg["c1"] = []Pending{{CallID: "c1", FromTag: "ft"}}, true
	if got := r.tryTimes(2 * time.Hour); len(got) != 0 {
		t.Fatalf("dialled at %v", got)
	}
	if n, e := r.w.NotRecorded(); n != 1 || e != 1 {
		t.Fatalf("%d not recorded, %d emergency calls", n, e)
	}
	if n := r.svc.Stats().Unrecorded; n != 1 || len(r.alarms) != 1 {
		t.Fatalf("an emergency call with no ports to record it is counted %d times, alarms %v: want once", n, r.alarms)
	}
	used = 40
	r.tryTimes(32 * time.Second)
	if got := r.svc.Active(); len(got) != 1 || !got[0].Recording {
		t.Fatalf("not recorded with ports free again: %+v", got)
	}
}

// Which calls were set up here while this node was active: not those of the first list after a start or a takeover, which may have been taken over.
func TestACallOfTheFirstListIsNotOneOfThisNode(t *testing.T) {
	r := newWatchRig()
	standby := false
	r.w.Standby = func() bool { return standby }
	tick := func(ids ...string) {
		r.pending = nil
		for _, id := range ids {
			r.pending = append(r.pending, Pending{CallID: id, FromTag: "ft"})
		}
		r.w.Tick(context.Background())
	}
	check := func(when string, want map[string]bool) {
		t.Helper()
		for id, w := range want {
			if r.w.Fresh(id) != w {
				t.Errorf("%s: %s fresh is %v", when, id, !w)
			}
		}
	}
	r.perr = errors.New("down")
	tick("old")
	r.perr = nil
	tick("old")
	tick("old", "new")
	check("after a start", map[string]bool{"old": false, "new": true, "never": false})
	tick("new")
	tick("new", "old") // a list that was short for a moment
	check("back in the list", map[string]bool{"old": false, "new": true})
	standby = true
	tick("new", "old")
	standby = false
	tick("new", "old", "other")
	tick("new", "old", "other", "own")
	check("after a takeover", map[string]bool{"new": false, "old": false, "other": false, "own": true})

	// nothing records yet: the list is empty, and what comes later is ours
	r = newWatchRig()
	r.perr = errors.New("500 htable: no such table recq")
	r.w.Tick(context.Background())
	r.perr = nil
	r.pending = []Pending{{CallID: "first", FromTag: "ft"}}
	r.w.Tick(context.Background())
	if !r.w.Fresh("first") {
		t.Error("the first call after an empty list is taken for one of the other node")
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
		r.now = r.now.Add(5 * time.Minute)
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
	r.w.Tick(context.Background()) // the old recording is ended
	r.w.Tick(context.Background())
	if len(r.f.calls) != 2 {
		t.Fatalf("dialled %d times, want 2", len(r.f.calls))
	}
	if got := r.svc.Active(); len(got) != 1 {
		t.Fatalf("%d recordings stand, want only the new one", len(got))
	}
}

// A new emergency call is dialled at once, though the dials of 200 ordinary calls are under way or wait for a place, and the round before has not ended its own. In
// its own places it comes before the emergency calls that were dialled before.
func TestANewEmergencyCallWaitsForNoOtherDials(t *testing.T) {
	r := newWatchRig()
	r.svc.Max = 0
	block, dialled := make(chan struct{}), make(chan string, 300)
	r.svc.Group.Dialer = blockDialer{block: block, dialled: dialled}
	for i := 0; i < 200; i++ {
		r.pending = append(r.pending, Pending{CallID: "o" + strconv.Itoa(i), FromTag: "ft"})
	}
	r.w.Round(context.Background())
	for i := 0; i < 4; i++ {
		<-dialled
	}
	r.emerg["911"] = true
	r.pending = append(r.pending, Pending{CallID: "911", FromTag: "ft"})
	done := make(chan struct{})
	go func() { r.w.Round(context.Background()); close(done) }()
	select {
	case id := <-dialled:
		if id != "911" {
			t.Fatalf("%s was dialled with every place for ordinary calls taken", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the emergency call waits for the dials of the ordinary calls")
	}
	<-done
	close(block)
	r.w.running.Wait()
	if n := len(r.svc.Active()); n != 201 {
		t.Fatalf("%d recordings in the end: a call that waited was lost", n)
	}
	seen := map[string]bool{"911": true}
	for len(dialled) > 0 {
		id := <-dialled
		if seen[id] {
			t.Fatalf("%s was dialled twice", id)
		}
		seen[id] = true
	}

	l := &lane{wait: []candidate{{p: Pending{CallID: "again"}}, {p: Pending{CallID: "new"}, first: true, fresh: true}}}
	for _, want := range []string{"new", "again"} {
		if c, ok := l.next(); !ok || c.p.CallID != want {
			t.Fatalf("%q is dialled before %q", c.p.CallID, want)
		}
	}
	if _, ok := l.next(); ok {
		t.Fatal("a call from an empty lane")
	}
}

type blockDialer struct {
	block   chan struct{}
	dialled chan string
}

func (d blockDialer) Start(_ context.Context, server string, s Session) (Recording, error) {
	d.dialled <- s.CallID
	if s.CallID != "911" {
		<-d.block
	}
	return &rec{f: &fake{}, server: server}, nil
}

// A call that ended, a node that gave its role up and an administrator who ended the recording: each while the call waited to be dialled.
func TestACallThatWaitedInVainIsNotDialled(t *testing.T) {
	for name, change := range map[string]func(r *watchRig, standby *atomic.Bool){
		"the call ended":            func(r *watchRig, _ *atomic.Bool) { r.pending = r.pending[:1]; r.w.Round(context.Background()) },
		"the node is standby":       func(_ *watchRig, standby *atomic.Bool) { standby.Store(true) },
		"an administrator ended it": func(r *watchRig, _ *atomic.Bool) { r.svc.Hold("c2") },
	} {
		r := newWatchRig()
		var standby atomic.Bool
		r.w.Standby = standby.Load
		r.w.Workers = 1
		block, dialled := make(chan struct{}), make(chan string, 9)
		r.svc.Group.Dialer = blockDialer{block: block, dialled: dialled}
		r.pending = []Pending{{CallID: "c1", FromTag: "ft"}, {CallID: "c2", FromTag: "ft"}}
		r.w.Round(context.Background())
		<-dialled
		change(r, &standby)
		close(block)
		r.w.running.Wait()
		if len(dialled) != 0 {
			t.Errorf("%s: %s was dialled", name, <-dialled)
		}
	}
}

// The Call-ID of a recording that is just being started is used again: the end of the old one waits for its start, which asks the watcher whether the call was set
// up here. Neither may wait for the other.
func TestACallIDUsedAgainWhileItsRecordingStartsStopsNothingElse(t *testing.T) {
	r := newWatchRig()
	asked, went := make(chan struct{}), make(chan struct{})
	r.svc.Group.Dialer = dialFunc(func(Session) {
		close(asked)
		<-went
		time.Sleep(50 * time.Millisecond) // the round is at the old recording now
		r.w.Fresh("c1")
	}, r.f)
	r.w.state = map[string]*watched{"c1": {fromTag: "old"}}
	go func() { _, _ = r.svc.Start(context.Background(), req2("c1", "new")) }()
	<-asked
	r.pending = []Pending{{CallID: "c1", FromTag: "new"}}
	done := make(chan struct{})
	go func() { close(went); r.w.Tick(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the round never ends: nothing is recorded until the service is restarted")
	}
}

func req2(id, tag string) Request {
	q := req()
	q.CallID, q.FromTag = id, tag
	return q
}

// A listed call that cannot be looked up, or is not the call the list names, is a call that is not recorded: after a few rounds it is counted, for the alarm.
func TestAListedCallThatIsNotFoundAsListedCountsAsNotRecorded(t *testing.T) {
	for name, c := range map[string]struct {
		p         Pending
		err       error
		tag       string
		emergency bool // of the dialog
		want      [2]int
	}{
		"two calls with one Call-ID":    {p: Pending{CallID: "c1", FromTag: "ft"}, err: errors.New("siprec: 2 answered calls have the Call-ID"), want: [2]int{1, 1}},
		"another tag":                   {p: Pending{CallID: "c1", FromTag: "ft"}, tag: "other", want: [2]int{1, 0}},
		"another tag, an emergency":     {p: Pending{CallID: "c1", FromTag: "ft"}, tag: "other", emergency: true, want: [2]int{1, 1}},
		"a tag that cannot be used":     {p: Pending{CallID: "c1", FromTag: "ft", Unusable: true}, tag: "ft", emergency: true, want: [2]int{1, 1}},
		"not answered, or ended by now": {p: Pending{CallID: "c1", FromTag: "ft"}, err: ErrNoCall},
	} {
		r := newWatchRig()
		r.pending = []Pending{c.p}
		find := r.w.Find
		r.w.Find = func(context.Context, string) (Request, error) {
			q := req2("c1", c.tag)
			q.DialogEmergency = c.emergency
			return q, c.err
		}
		for i := 0; i < 5; i++ {
			n, e := r.w.NotRecorded()
			if i < 3 && n != 0 {
				t.Errorf("%s: counted after %d rounds", name, i)
			}
			if i >= 3 && [2]int{n, e} != c.want {
				t.Errorf("%s: %d not recorded, %d emergency calls after %d rounds, want %v", name, n, e, i, c.want)
			}
			r.w.Tick(context.Background())
		}
		if len(r.f.calls) != 0 {
			t.Errorf("%s: dialled", name)
		}
		r.w.Find = find
		r.pending[0].Unusable = false
		r.w.Tick(context.Background())
		if n, _ := r.w.NotRecorded(); n != 0 || len(r.svc.Active()) != 1 {
			t.Errorf("%s: %d not recorded and %d recordings when it is found", name, n, len(r.svc.Active()))
		}
	}
}

// Calls that did not fit in the list are not taken for calls of this node when they come up later.
func TestAListThatIsCutOffDoesNotSayWhichCallsAreNew(t *testing.T) {
	r := newWatchRig()
	r.w.Find = func(context.Context, string) (Request, error) { return Request{}, ErrNoCall }
	for i := 0; i <= maxPending; i++ {
		r.pending = append(r.pending, Pending{CallID: "c" + strconv.Itoa(i), FromTag: "ft"})
	}
	r.w.Tick(context.Background())
	last := r.pending[maxPending]
	r.pending = []Pending{last}
	r.w.Tick(context.Background())
	if r.w.Fresh(last.CallID) {
		t.Fatal("a call that was cut off the first list is taken for a new one")
	}
	r.pending = []Pending{last, {CallID: "new", FromTag: "ft"}}
	r.w.Tick(context.Background())
	if r.w.Fresh(last.CallID) || !r.w.Fresh("new") {
		t.Fatal("after the first whole list")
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

// A call that is not recorded stays counted when a later look finds no audio on it: it is still up and still has no recording.
func TestASilentLookDoesNotClearACallThatIsNotRecorded(t *testing.T) {
	for name, fail := range map[string]func(r *watchRig){
		"the relay gave no copy": func(r *watchRig) { r.f.err = ErrMedia; r.w.Tick(context.Background()) },
		"no server took it":      func(r *watchRig) { r.f.failed = map[string]bool{"a": true}; r.w.Tick(context.Background()) },
		"its recording lost its audio": func(r *watchRig) {
			r.w.Tick(context.Background())
			r.svc.takeAll()
			q, _ := r.w.Find(context.Background(), "c1")
			r.w.mu.Lock()
			r.w.again(q)
			r.w.mu.Unlock()
		},
	} {
		r := newWatchRig()
		r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
		fail(r)
		if n, _ := r.w.NotRecorded(); n != 1 {
			t.Fatalf("%s: %d not recorded before the silent look", name, n)
		}
		r.f.err, r.f.failed = ErrNoAudio, nil
		r.now = r.now.Add(time.Hour)
		tries := len(r.f.calls)
		r.w.Tick(context.Background())
		if n, _ := r.w.NotRecorded(); len(r.f.calls) == tries || n != 1 {
			t.Errorf("%s: %d dials in the silent look, %d not recorded", name, len(r.f.calls)-tries, n)
		}
		r.f.err = ErrNoSession
		r.now = r.now.Add(time.Hour)
		r.w.Tick(context.Background())
		if n, _ := r.w.NotRecorded(); n != 0 {
			t.Errorf("%s: a call whose media has ended is counted: %d", name, n)
		}
	}
}

// The watcher tells since when this node has served the calls: from the first whole list after it became active.
func TestTheWatcherTellsSinceWhenTheNodeIsActive(t *testing.T) {
	r := newWatchRig()
	standby := false
	r.w.Standby = func() bool { return standby }
	if got := r.w.ActiveSince(); !got.IsZero() {
		t.Fatalf("before the first list: %v", got)
	}
	r.w.Tick(context.Background())
	first := r.now
	r.now = r.now.Add(time.Minute)
	r.w.Tick(context.Background())
	if got := r.w.ActiveSince(); !got.Equal(first) {
		t.Fatalf("%v, want %v", got, first)
	}
	standby = true
	r.w.Tick(context.Background())
	if got := r.w.ActiveSince(); !got.IsZero() {
		t.Fatalf("on the standby: %v", got)
	}
	standby, r.now = false, r.now.Add(time.Minute)
	r.w.Tick(context.Background())
	if got := r.w.ActiveSince(); !got.Equal(r.now) {
		t.Fatalf("active again: %v, want %v", got, r.now)
	}
}
