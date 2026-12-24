// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func offRuntime() Runtime {
	rt := onAddresses("10.0.0.1", "10.0.0.2", "10.1.0.1", "10.1.0.2")
	rt.NodeID, rt.Fence = 1, &RuntimeFence{SystemUUID: testUUID}
	return rt
}

// upAt is a clock of the machine that stands.
func upAt(d time.Duration) func() (time.Duration, error) {
	return func() (time.Duration, error) { return d, nil }
}

// offFile is the note of a node that knew from a person that its peer is off, that long after the start of the machine.
func offFile(t *testing.T, up time.Duration) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "run")
	must(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "peer-off")
	must(t, OpenOffNote(path, "boot-a", key, offRuntime(), false, upAt(up)).Keep(offHand))
	return path
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestWhatTheNoteOfAPeerThatIsOffCountsFor(t *testing.T) {
	const at = 5000 * time.Second
	otherKey := append([]byte{key[0] + 1}, key[1:]...)
	for name, c := range map[string]struct {
		change  func(path string, rt *Runtime)
		boot    string
		key     []byte
		stopped bool
		after   time.Duration
		counts  bool
	}{
		"a crash":               {after: time.Second, counts: true},
		"a crash loop":          {after: activeNoteFor, counts: true},
		"the fence was removed": {counts: true, change: func(_ string, rt *Runtime) { rt.Fence = nil }},
		"a stop":                {stopped: true},
		"away for too long":     {after: activeNoteFor + time.Second},
		"written in the future": {after: -time.Second},
		"another start":         {boot: "boot-b"},
		"another key":           {key: otherKey},
		"another node":          {change: func(_ string, rt *Runtime) { rt.NodeID = 2 }},
		"another address": {change: func(_ string, rt *Runtime) {
			rt.Link = onAddresses("10.0.0.1", "10.0.0.3", "10.1.0.1", "10.1.0.2").Link
		}},
		"another second address": {change: func(_ string, rt *Runtime) {
			rt.Second = onAddresses("10.0.0.1", "10.0.0.2", "10.1.0.1", "10.1.0.3").Second
		}},
		"another machine": {change: func(_ string, rt *Runtime) {
			rt.Fence = &RuntimeFence{SystemUUID: strings.Replace(testUUID, testUUID[:1], "f", 1)}
		}},
		"others may write it":    {change: func(path string, _ *Runtime) { must(t, os.Chmod(path, 0o666)) }},               //nolint:gosec // the fault
		"others may write there": {change: func(path string, _ *Runtime) { must(t, os.Chmod(filepath.Dir(path), 0o777)) }}, //nolint:gosec // the fault
		"a link": {change: func(path string, _ *Runtime) {
			must(t, os.Rename(path, path+"-x"))
			must(t, os.Symlink(path+"-x", path))
		}},
		"empty": {change: func(path string, _ *Runtime) { must(t, os.WriteFile(path, nil, 0o600)) }},
	} {
		path, rt := offFile(t, at), offRuntime()
		if c.change != nil {
			c.change(path, &rt)
		}
		if c.boot == "" {
			c.boot = "boot-a"
		}
		if c.key == nil {
			c.key = key
		}
		o := OpenOffNote(path, c.boot, c.key, rt, !c.stopped, upAt(at+c.after))
		if got := o.Kept() != ""; got != c.counts || c.counts != (o.Why() == "") {
			t.Errorf("%s: %q, why %q", name, o.Kept(), o.Why())
		}
		if name != "others may write there" && exists(path) != c.counts {
			t.Errorf("%s: the note is there: %v", name, exists(path))
		}
	}
	// a byte that is another one, wherever it is
	path := offFile(t, at)
	b, err := os.ReadFile(path) //nolint:gosec // a file of the test
	must(t, err)
	for i := range b {
		bad := append([]byte(nil), b...)
		bad[i] ^= 1
		must(t, os.WriteFile(path, bad, 0o600)) //nolint:gosec // a file of the test
		if o := OpenOffNote(path, "boot-a", key, offRuntime(), true, upAt(at)); o.Kept() != "" {
			t.Fatalf("byte %d changed (%q), and it counts", i, bad)
		}
	}
	// nothing is written once the service was asked to end
	o := OpenOffNote(path, "boot-a", key, offRuntime(), true, upAt(at))
	must(t, o.Keep(offHand))
	must(t, o.End())
	must(t, o.Keep(offHand))
	if exists(path) {
		t.Error("the note is there after the end")
	}
	// a machine that does not say how long it runs: nothing is written that could count, and nothing counts
	bad := func() (time.Duration, error) { return 0, errors.New("no clock") }
	if o := OpenOffNote(offFile(t, at), "boot-a", key, offRuntime(), true, bad); o.Kept() != "" || !strings.Contains(o.Why(), "no clock") || exists(o.path) {
		t.Errorf("%q, %q", o.Kept(), o.Why())
	}
	if o := OpenOffNote(path, "boot-a", key, offRuntime(), true, bad); o.Keep(offHand) == nil || exists(path) {
		t.Error("a note without its time")
	}
}

// What /proc/uptime holds, which the time of day has no part in.
func TestHowLongTheMachineRuns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "uptime")
	for in, want := range map[string]time.Duration{"812345.67 1624691.34\n": 812345670 * time.Millisecond, "0.05 0.00\n": 50 * time.Millisecond, "": -1, "x 1\n": -1, "-1.00 1\n": -1, "NaN 1\n": -1, "+Inf 1\n": -1, "1e300 1\n": -1} {
		must(t, os.WriteFile(path, []byte(in), 0o600))
		if got, err := uptimeOf(path); (err != nil) != (want < 0) || err == nil && (got-want).Abs() > time.Millisecond {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	if _, err := uptimeOf(path + "-x"); err == nil {
		t.Error("no file")
	}
}

// A person or a time server sets the clock back or forward while the service is away: what counts is how long nobody listened.
func TestTheTimeOfDayDoesNotMakeANoteYounger(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700)) //nolint:gosec // a folder
	rt, err := RuntimeFrom(fullConfig(t))
	must(t, err)
	service := func(day time.Time, up time.Duration) *Service {
		w := wiring(t, &listenLog{})
		w.CrashPath, w.OffPath, w.Boot = filepath.Join(dir, "crashes"), filepath.Join(dir, "peer-off"), "boot-a"
		w.Now, w.Uptime = func() time.Time { return day }, upAt(up)
		svc, closer, err := Assemble(rt, w)
		must(t, err)
		t.Cleanup(func() { _ = closer.Close() })
		return svc
	}
	day := time.Unix(1_800_000_000, 0)
	for name, c := range map[string]struct {
		day, up time.Duration
		counts  bool
	}{
		"nobody listened for an hour, and the clock was set back": {time.Second, time.Hour, false},
		"it was set back a day, after a crash":                    {-24 * time.Hour, time.Second, true},
		"it was set forward a day, after a crash":                 {24 * time.Hour, time.Second, true},
	} {
		must(t, service(day, time.Hour).Node.Off.Keep(offHand))
		if got := service(day.Add(c.day), time.Hour+c.up).Node.Off.Kept() != ""; got != c.counts {
			t.Errorf("%s: it counts: %v", name, got)
		}
	}
}

// A crash note that is damaged says nothing about how the service before this one ended: it may have been a stop, and then nobody listened. So a good note of the peer
// does not count either.
func TestADamagedNoteOfTheCrashTakesTheOneOfThePeerWithIt(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700)) //nolint:gosec // a folder
	rt, err := RuntimeFrom(fullConfig(t))
	must(t, err)
	crashes, path := filepath.Join(dir, "crashes"), filepath.Join(dir, "peer-off")
	service := func() *Service {
		w := wiring(t, &listenLog{})
		w.CrashPath, w.OffPath, w.Boot = crashes, path, "boot-a"
		svc, closer, err := Assemble(rt, w)
		must(t, err)
		t.Cleanup(func() { _ = closer.Close() })
		return svc
	}
	must(t, service().Node.Off.Keep(offHand))
	must(t, os.WriteFile(crashes, []byte("x"), 0o600))
	n := service().Node
	if !n.Crashes.Crashed() || n.Crashes.Why() == "" || n.Off.Kept() != "" || exists(path) {
		t.Errorf("crashed %v (%q), kept %q, the file %v", n.Crashes.Crashed(), n.Crashes.Why(), n.Off.Kept(), exists(path))
	}
}

// The answer "off" is about the moment of the question. A peer that gave a sign of life after that may have been switched on, so nothing is remembered.
func TestAnAnswerThatIsOlderThanASignOfLifeIsNotRemembered(t *testing.T) {
	for name, c := range map[string]struct {
		sign time.Duration // after the question began (negative: none)
		want bool
	}{"no sign": {-1, true}, "in the same moment": {0, false}, "while it is asked": {4 * time.Second, false}} {
		r, f := offRig(t, 1, offHand, &bmc{})
		ask := r.n.Fence
		var asked time.Time
		before := 0
		r.n.Fence = func(ctx context.Context) error {
			asked, before = r.now, len(f.kept)
			err := ask(ctx)
			if c.sign >= 0 {
				r.life.sign = r.now.Add(c.sign)
			}
			r.now = r.now.Add(6 * time.Second)
			return err
		}
		for i := 0; i < 20 && asked.IsZero(); i++ {
			_ = r.step(500 * time.Millisecond)
		}
		if got := r.n.off.how != ""; got != c.want || got && !r.n.off.since.Equal(asked) {
			t.Errorf("%s: remembered %v, since %v after the question", name, got, r.n.off.since.Sub(asked))
		}
		if n := len(f.kept) - before; (n > 0) != c.want {
			t.Errorf("%s: written %d times", name, n)
		}
	}
	// an order is dated from its end: the peer may have spoken until it went off
	r, f := handNode(t, 1, true, &bmc{on: true}), &fakeOff{}
	r.n.Off = f
	order := r.n.Fence
	r.n.Fence = func(ctx context.Context) error {
		err := order(ctx)
		r.life.sign = r.now.Add(time.Second)
		r.now = r.now.Add(5 * time.Second)
		return err
	}
	if r.run(4 * time.Second); r.n.off.how != offController || len(f.kept) == 0 {
		t.Errorf("after an order: %+v", r.n.off)
	}
}

type fakeOff struct {
	how             string
	kept            []string
	cleared, ended  int
	keepErr, clrErr error
}

func (f *fakeOff) Kept() string { return f.how }
func (f *fakeOff) Keep(how string) error {
	f.kept = append(f.kept, how)
	return f.keepErr
}
func (f *fakeOff) Clear() error { f.cleared++; return f.clrErr }
func (f *fakeOff) End() error   { f.ended++; return nil }

// offRig is node id after a crash. The service before it knew (how) that its silent peer is off.
func offRig(t *testing.T, id int, how string, b *bmc) (*handRig, *fakeOff) {
	t.Helper()
	r, f := handNode(t, id, true, b), &fakeOff{how: how}
	r.n.started, r.n.Off, r.n.Crashes = false, f, simNote{true}
	must(t, r.n.Start(context.Background()))
	return r, f
}

// The role comes back within seconds after a crash, on either node, when the controller of the other one gives no answer or there is none.
func TestACrashDoesNotForgetThatThePeerIsOff(t *testing.T) {
	for _, id := range []int{1, 2} {
		for _, how := range []string{offHand, offController} {
			for name, b := range map[string]*bmc{"a dead controller": {dead: true}, "no fence": nil, "it says off": {}} {
				r, f := offRig(t, id, how, b)
				r.run(r.n.Dead - time.Second)
				if r.n.State().Role == Active {
					t.Fatalf("node %d, %s: it did not listen", id, name)
				}
				r.run(2 * time.Second)
				if r.n.State().Role != Active || b != nil && b.offs != 0 {
					t.Errorf("node %d, %s, %s: %+v, %+v", id, how, name, r.n.State(), b)
				}
				want := how
				if name == "it says off" {
					want = offController
				}
				if len(f.kept) == 0 || f.kept[len(f.kept)-1] != want {
					t.Errorf("node %d, %s, %s: for the next crash: %q", id, how, name, f.kept)
				}
				if d := r.detail("ha.failover"); name == "a dead controller" && !strings.Contains(d, "before the last crash of this service") {
					t.Errorf("the alarm: %q", d)
				}
				n := len(f.kept)
				if r.run(time.Minute); len(f.kept) < n+10 {
					t.Errorf("the note is not kept fresh: %d", len(f.kept)-n)
				}
			}
		}
	}
	r, _ := offRig(t, 1, "", &bmc{dead: true}) // nothing was confirmed: a person has to act
	if r.run(5 * time.Minute); r.n.State().Role == Active {
		t.Error("active on nobody's word")
	}
}

// The controller comes first: "on" ends what was known, and the node does what it does with any silent peer.
func TestAControllerThatSaysOnEndsWhatWasKnown(t *testing.T) {
	b := &bmc{on: true}
	r, f := offRig(t, 1, offHand, b)
	r.run(r.n.Dead)
	if b.asked != 1 || b.offs != 0 || f.cleared == 0 || r.n.State().Role == Active {
		t.Errorf("%+v, cleared %d, %+v", b, f.cleared, r.n.State())
	}
	r.run(time.Second)
	if b.offs != 1 || r.n.State().Role != Active {
		t.Errorf("a silent peer that is on: %+v, %+v", b, r.n.State())
	}
	b = &bmc{on: true, stuck: true}
	r, _ = offRig(t, 2, offController, b)
	r.run(40 * time.Second)
	b.dead = true
	if r.run(5 * time.Minute); r.n.State().Role == Active {
		t.Error("active although the last answer was that the peer is on")
	}
}

// What ends it before the role is taken, and while the node is active: the note is gone in the same step.
func TestWhatEndsTheConfirmationThatThePeerIsOff(t *testing.T) {
	standby := seenStandby()
	for name, c := range map[string]struct {
		do     func(r *handRig)
		active bool // it ends it on an active node too
	}{
		"heard as a standby":     {func(r *handRig) { r.peers.p = standby }, true},
		"heard on one path":      {func(r *handRig) { r.peers.p = Peer{OnSecond: true, Role: Role(99)} }, true},
		"heard in one direction": {func(r *handRig) { r.life.sign = r.now }, true},
		"quiesced":               {func(r *handRig) { r.n.Quiesced = func() bool { return true } }, false},
	} {
		r, f := offRig(t, 1, offHand, &bmc{dead: true})
		r.run(time.Second)
		c.do(r)
		_ = r.step(time.Second)
		if f.cleared != 1 {
			t.Errorf("%s: cleared %d times", name, f.cleared)
		}
		r.peers.p, r.life.sign, r.n.Quiesced = Peer{}, time.Time{}, nil // it is gone again, or resumed
		n := len(f.kept)
		if r.run(5 * time.Minute); r.n.State().Role == Active || len(f.kept) != n {
			t.Errorf("%s: %+v, kept again %d", name, r.n.State(), len(f.kept)-n)
		}

		r, f = offRig(t, 1, offHand, &bmc{dead: true})
		r.run(5 * time.Second)
		if r.n.State().Role != Active {
			t.Fatal("not active")
		}
		c.do(r)
		r.now = r.now.Add(time.Second)
		if name == "heard in one direction" {
			r.life.sign = r.now
		}
		_ = r.n.Step(context.Background())
		r.run(r.n.Dead) // the last heartbeats before it went off may still count for a dead time
		if (f.cleared != 0) != c.active {
			t.Errorf("%s, on the active node: cleared %d times", name, f.cleared)
		}
	}
	// the gateway goes, after the peer was silent already: it listens for a dead time after it is back
	r, _ := offRig(t, 1, offHand, &bmc{dead: true})
	r.run(time.Second)
	r.gw = false
	r.run(time.Minute)
	r.gw = true
	back := r.now
	for r.n.State().Role != Active && r.now.Sub(back) < time.Minute {
		_ = r.step(500 * time.Millisecond)
	}
	if d := r.now.Sub(back); d < r.n.Dead || d > 3*r.n.Dead {
		t.Errorf("active %v after the gateway was back", d)
	}
	// a note that cannot be taken away is tried again, and is one line in the log
	r, f := offRig(t, 1, offHand, &bmc{dead: true})
	f.clrErr = errors.New("read-only")
	r.peers.p = standby
	r.run(10 * time.Second)
	if n := strings.Count(strings.Join(r.logs, "\n"), "read-only"); f.cleared < 5 || n != 1 {
		t.Errorf("tried %d times, %d lines", f.cleared, n)
	}
}

// Where the confirmation comes from: a person, or the controller. A takeover that the site chose is none.
func TestWhatConfirmsThatThePeerIsOff(t *testing.T) {
	for name, c := range map[string]struct {
		b      *bmc
		policy FencePolicy
		person bool
		want   string
	}{
		"a fence that worked":            {b: &bmc{on: true}, want: offController},
		"a person, a dead controller":    {b: &bmc{dead: true}, person: true, want: offHand},
		"a person, no fence":             {person: true, want: offHand},
		"nobody, the site chose promote": {b: &bmc{dead: true}, policy: PromoteOnFenceFailure},
	} {
		r, f := handNode(t, 1, true, c.b), &fakeOff{}
		r.n.Off, r.n.Policy = f, c.policy
		r.run(5 * time.Second)
		if c.person {
			must(t, r.n.RequestTakeover())
			r.run(5 * time.Second)
		}
		if r.n.State().Role != Active {
			t.Fatalf("%s: %+v", name, r.n.State())
		}
		if got := strings.Join(f.kept, " "); c.want == "" && got != "" || c.want != "" && !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// The note through the whole program: it is written by one service, counts for the next one after a crash, and is gone when a stop is asked for.
func TestTheServiceRemembersThatThePeerIsOff(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700)) //nolint:gosec // a folder
	rt, err := RuntimeFrom(fullConfig(t))
	must(t, err)
	path := filepath.Join(dir, "peer-off")
	service := func() *Service {
		w := wiring(t, &listenLog{})
		w.CrashPath, w.OffPath, w.Boot = filepath.Join(dir, "crashes"), path, "boot-a"
		svc, closer, err := Assemble(rt, w)
		must(t, err)
		t.Cleanup(func() { _ = closer.Close() })
		return svc
	}
	must(t, service().Node.Off.Keep(offHand))
	svc := service()
	if svc.Node.Off.Kept() != offHand {
		t.Fatal("the service after a crash does not know it")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	must(t, <-done)
	if exists(path) {
		t.Error("the note is there after a stop")
	}
	must(t, os.WriteFile(path, []byte("x"), 0o600))
	if service().Node.Off.Kept() != "" || exists(path) {
		t.Error("a note after a stop counts")
	}
}

// alone brings the pair up and switches the other node of id off, which is then confirmed: by its controller, or by a person when that is dead or there is none.
func (s *crashSim) alone(id int, dead bool) (x, o *crashNode) {
	s.t.Helper()
	x, o = s.x[id-1], s.x[2-id]
	s.run(10 * time.Second)
	s.noBMC = [2]bool{dead, dead}
	o.up, o.vip.held, o.boot = false, false, o.boot+1
	s.run(20 * time.Second)
	if x.vip.held { // the active node asks nobody when its peer goes silent: nothing is confirmed until it has to take the role
		s.crash(x, time.Second)
		s.run(time.Minute)
	}
	if !x.vip.held {
		must(s.t, x.n.RequestTakeover())
		s.run(10 * time.Second)
	}
	if !x.vip.held {
		s.t.Fatalf("node %d is not active alone", id)
	}
	s.none, s.gap, s.orders, s.most = 0, 0, 0, 0
	return x, o
}

// The case of the review: a node runs alone, and its service crashes, once, again and again, or days later.
func TestANodeThatRunsAloneIsActiveAgainAfterACrash(t *testing.T) {
	t.Parallel()
	away := unitRestart(t) + timerLate + startTook
	for _, fence := range []bool{true, false} {
		for _, dead := range []bool{true, false} {
			for _, id := range []int{1, 2} {
				name := fmt.Sprintf("node %d, fence %v, dead controller %v", id, fence, dead)
				s := newCrashSim(t, 500*time.Millisecond, 3*time.Second, fence, HoldOnFenceFailure)
				x, _ := s.alone(id, dead)
				for range 3 {
					s.run(2 * activeNoteFor) // the note counts only as long as it is written again
					s.crash(x, away)
					s.gap, s.none = 0, 0
					s.run(15 * time.Second)
					if !x.vip.held || s.gap > 5*time.Second || s.orders != 0 {
						t.Fatalf("%s: active %v, nobody for %v, %d orders", name, x.vip.held, s.gap, s.orders)
					}
				}
				for range 60 { // it lives too short to take the role, for longer than a note counts
					s.crash(x, away)
					s.run(away + 2*time.Second)
				}
				if s.run(10 * time.Second); !x.vip.held {
					t.Fatalf("%s: not active after a loop", name)
				}
				// a stop: nobody listens meanwhile
				x.crashed, x.up, x.vip.held, x.backAt = false, false, false, s.now.Add(time.Second)
				s.run(5 * time.Minute)
				if want := fence && !dead; x.vip.held != want {
					t.Errorf("%s: after a stop active %v", name, x.vip.held)
				}
			}
		}
	}
}

// The other node is switched on at any moment around the crash: there are never two active nodes as long as one path is up, and one is active soon.
func TestTheOtherNodeComesBackAroundTheCrash(t *testing.T) {
	t.Parallel()
	away := unitRestart(t) + timerLate + startTook
	for _, id := range []int{1, 2} {
		for _, path := range []int{0, 1, 2} { // the one that is cut, or none
			for at := -6 * time.Second; at < 8*time.Second; at += 270 * time.Millisecond {
				s := newCrashSim(t, 500*time.Millisecond, 3*time.Second, true, HoldOnFenceFailure)
				x, o := s.alone(id, true)
				if path < 2 {
					s.cut[path] = true
				}
				o.crashed, o.backAt = false, s.now.Add(6*time.Second+at)
				s.run(6 * time.Second)
				s.crash(x, away)
				s.run(25 * time.Second)
				if s.x[0].vip.held == s.x[1].vip.held || s.most != 0 || s.gap > 12*time.Second || s.orders != 0 {
					t.Fatalf("node %d alone, cut %v, the other one on at %v: %v %v, both for %v, nobody for %v, %d orders", id, s.cut, at, s.x[0].vip.held, s.x[1].vip.held, s.most, s.gap, s.orders)
				}
			}
		}
	}
}

// Random runs of a node that is alone now and then: crashes, stops, the other node switched on and off, controllers that die, gateways and cables that go, a person
// who is right. Two nodes are never active for longer than they need to hear each other, but for the case that the owner accepted: the other node was switched on while
// both paths were down.
func TestRandomRunsOfANodeThatRunsAlone(t *testing.T) {
	t.Parallel()
	seeds, back, accepted, worst := int64(80), 0, 0, time.Duration(0)
	if testing.Short() {
		seeds = 40
	}
	for seed := range seeds {
		r := rand.New(rand.NewSource(seed)) //nolint:gosec // a simulation
		s := newCrashSim(t, 500*time.Millisecond, 3*time.Second, seed%4 != 0, HoldOnFenceFailure)
		s.alone(1+r.Intn(2), r.Intn(3) != 0)
		var log []string
		deaf := false // a node was switched on while both paths were down, and they did not hear each other since
		for range 25 {
			x := s.x[r.Intn(2)]
			o := s.x[2-x.id]
			switch k := r.Intn(12); {
			case k < 5 && x.up:
				log = append(log, fmt.Sprintf("crash %d", x.id))
				if !o.up && x.vip.held {
					back++
				}
				s.crash(x, time.Duration(500+r.Intn(500))*time.Millisecond)
			case k == 5 && x.up:
				log = append(log, fmt.Sprintf("stop %d", x.id))
				x.crashed, x.up, x.vip.held, x.backAt = false, false, false, s.now.Add(time.Duration(r.Intn(90))*time.Second)
			case k == 6 && !x.up && x.backAt.IsZero():
				log = append(log, fmt.Sprintf("on %d", x.id))
				x.crashed, x.backAt = false, s.now.Add(time.Duration(r.Intn(5000))*time.Millisecond)
				deaf = deaf || s.cut == [2]bool{true, true}
			case k == 7 && x.up && o.up:
				log = append(log, fmt.Sprintf("off %d", x.id))
				x.up, x.vip.held, x.backAt, x.boot = false, false, time.Time{}, x.boot+1
			case k == 8:
				p := r.Intn(2)
				s.cut[p] = !s.cut[p]
				log = append(log, fmt.Sprint("cut ", s.cut))
				for _, y := range s.x {
					deaf = deaf || s.cut == [2]bool{true, true} && !y.up
				}
			case k == 9:
				s.noBMC[x.id-1] = !s.noBMC[x.id-1]
				log = append(log, fmt.Sprint("no controller ", s.noBMC))
			case k == 10:
				x.noGW = !x.noGW
				log = append(log, fmt.Sprintf("no gateway on %d: %v", x.id, x.noGW))
			case k == 11 && x.up && !o.up && o.backAt.IsZero():
				log = append(log, fmt.Sprintf("a person on %d: %v", x.id, x.n.RequestTakeover()))
			}
			s.most = 0
			s.run(time.Duration(r.Intn(80)) * 100 * time.Millisecond)
			if s.most > 1500*time.Millisecond {
				if !deaf {
					t.Fatalf("seed %d: two active for %v: %v", seed, s.most, log)
				}
				accepted++
			}
			if a, b := s.x[0], s.x[1]; a.up && b.up && s.cut == [2]bool{} && a.n.peerHeard && b.n.peerHeard && s.both == 0 {
				deaf = false
			}
		}
		// all is put right
		s.cut, s.noBMC = [2]bool{}, [2]bool{}
		for _, x := range s.x {
			if x.noGW = false; !x.up && x.backAt.IsZero() {
				x.crashed, x.backAt = false, s.now
			}
		}
		at := s.now
		for (s.x[0].vip.held == s.x[1].vip.held || !s.x[0].up || !s.x[1].up) && s.now.Sub(at) < 4*time.Minute {
			s.run(100 * time.Millisecond)
			for _, x := range s.x {
				if !x.up && x.backAt.IsZero() {
					x.crashed, x.backAt = false, s.now.Add(time.Second)
				}
			}
		}
		if worst = max(worst, s.now.Sub(at)); s.now.Sub(at) >= 4*time.Minute {
			t.Fatalf("seed %d: not one active node: %v", seed, log)
		}
	}
	if t.Logf("%d crashes of a node that ran alone; two active in the accepted case %d times; one is active at most %v after all is put right", back, accepted, worst); back < int(seeds/4) {
		t.Error("the runs show little")
	}
}
