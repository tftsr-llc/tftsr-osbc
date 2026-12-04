// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAHeartbeatIsAnEventOfItsOwnThatNoAlarmIsBehind(t *testing.T) {
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	ev := HeartbeatEvent("sbc1", 300*time.Second, now)
	if ev.Kind != "heartbeat" || ev.Seq != 0 || ev.Alarm.ID != "heartbeat" || ev.Alarm.Severity != Info || !ev.Time.Equal(now) || !strings.Contains(ev.Alarm.Detail, "300") || !strings.Contains(ev.Alarm.Title, "sbc1") {
		t.Errorf("%+v", ev)
	}
	if _, ok := Lookup("heartbeat"); ok {
		t.Error("the heartbeat is in the catalogue of alarms: it is raised, queued and repeated like one")
	}
	s := string(FormatSyslog(ev, "sbc1"))
	if !strings.Contains(s, `state="heartbeat"`) || !strings.HasPrefix(s, "<134>1 ") { // the alarm facility, informational
		t.Errorf("%s", s)
	}
	if n, ok := trapNumber["heartbeat"]; !ok || n != 5 {
		t.Errorf("trap number %d", n)
	}
}

func TestAHeartbeatGoesToAChannelWhateverItsSeverityFloor(t *testing.T) {
	raw := &recSink{}
	sink, hb := wrapSink(raw, Critical) // a channel that is given the critical alarms only
	if err := sink.Send(context.Background(), HeartbeatEvent("h", time.Minute, time.Now())); err != nil || len(raw.got) != 0 {
		t.Fatalf("the floor let an info event through, or failed: %v %d", err, len(raw.got))
	}
	if err := hb.Send(context.Background(), HeartbeatEvent("h", time.Minute, time.Now())); err != nil || len(raw.got) != 1 || raw.got[0].Kind != "heartbeat" {
		t.Fatalf("the heartbeat did not reach the channel: %v %d", err, len(raw.got))
	}
}

func TestAFailingHeartbeatIsAnAlarmAfterTwoMissesAndEndsWhenItWorks(t *testing.T) {
	e, _, _ := newEngine(t)
	e.Register("nms")
	s := &recSink{fail: true}
	h := &heartbeater{e: e, c: Channel{Name: "nms", Heartbeat: s, HeartbeatEvery: time.Minute}, host: "sbc1", logf: func(string, ...any) {}}
	active := func() bool { return hasActive(e, "alarm.delivery.failing", "nms:heartbeat") }
	h.once(context.Background())
	if active() {
		t.Error("one missed heartbeat raised the alarm")
	}
	h.once(context.Background())
	if !active() {
		t.Error("two missed heartbeats did not raise the alarm")
	}
	h.once(context.Background())
	if n := len(e.Active()); n != 1 {
		t.Errorf("%d alarms for one channel", n)
	}
	s.mu.Lock()
	s.fail = false
	s.mu.Unlock()
	h.once(context.Background())
	if active() {
		t.Error("the alarm stays after the heartbeat works again")
	}
	if len(s.got) != 1 || s.got[0].Kind != "heartbeat" {
		t.Errorf("%+v", s.got)
	}
	// a heartbeat that fails because the service is stopping says nothing about the channel
	s.mu.Lock()
	s.fail = true
	s.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.once(ctx)
	h.once(ctx)
	h.once(ctx)
	if active() {
		t.Error("a stop was taken for a failing channel")
	}
}

func TestHeartbeatIntervalsAreReadStrictly(t *testing.T) {
	dir := t.TempDir()
	ap, pp := snmpFiles(t, dir)
	ch := func(extra string) string {
		return `{"name":"nms","type":"snmpv3","addr":"127.0.0.1:162","user":"osbc","auth":"sha256","auth_password_file":"` + ap + `","priv_password_file":"` + pp + `"` + extra + `}`
	}
	load := func(top, extra string) ([]Channel, error) {
		return LoadChannels(writeFile(t, dir, "hb.json", `{`+top+`"channels":[`+ch(extra)+`]}`), "h", "v", t.TempDir())
	}
	if cs, err := load("", ""); err != nil || cs[0].HeartbeatEvery != 0 || cs[0].Heartbeat == nil {
		t.Errorf("by default there is no heartbeat: %v %+v", err, cs)
	}
	if cs, err := load(`"heartbeat_seconds":300,`, ""); err != nil || cs[0].HeartbeatEvery != 300*time.Second {
		t.Errorf("the default of the file: %v", err)
	}
	if cs, err := load(`"heartbeat_seconds":300,`, `,"heartbeat_seconds":60`); err != nil || cs[0].HeartbeatEvery != time.Minute {
		t.Errorf("a channel's own: %v", err)
	}
	if cs, err := load(`"heartbeat_seconds":300,`, `,"heartbeat_seconds":0`); err != nil || cs[0].HeartbeatEvery != 0 {
		t.Errorf("a channel that turns it off: %v", err)
	}
	for name, c := range map[string][2]string{
		"too fast":      {"", `,"heartbeat_seconds":5`},
		"too slow":      {"", `,"heartbeat_seconds":100000`},
		"negative":      {"", `,"heartbeat_seconds":-1`},
		"file too fast": {`"heartbeat_seconds":10,`, ""},
		"file negative": {`"heartbeat_seconds":-60,`, ""},
	} {
		if _, err := load(c[0], c[1]); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestAnAlarmThatOutlivedARestartEndsWithTheFirstHeartbeatTaken(t *testing.T) {
	e, _, _ := newEngine(t)
	e.Register("nms")
	if err := e.Raise("alarm.delivery.failing", "nms:heartbeat", "down"); err != nil { // raised before the restart
		t.Fatal(err)
	}
	h := &heartbeater{e: e, c: Channel{Name: "nms", Heartbeat: &recSink{}, HeartbeatEvery: time.Minute}, host: "h", logf: func(string, ...any) {}}
	h.once(context.Background())
	if hasActive(e, "alarm.delivery.failing", "nms:heartbeat") {
		t.Error("the alarm of a heartbeat that works again stays after a restart")
	}
}

// A heartbeat that fails while the state cannot be written still raises its alarm (held in memory, as every alarm is) and keeps it once the state can be written.
func TestAHeartbeatAlarmIsRaisedWhenTheStateCannotBeWrittenAndKept(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	e, _, dir := newEngine(t)
	e.Register("nms")
	s := &recSink{fail: true}
	h := &heartbeater{e: e, c: Channel{Name: "nms", Heartbeat: s, HeartbeatEvery: time.Minute}, host: "h", logf: func(string, ...any) {}}
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // the test takes the right to write away
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // gives it back so the directory can be removed
	h.once(context.Background())
	h.once(context.Background())
	if !hasActive(e, "alarm.delivery.failing", "nms:heartbeat") {
		t.Fatal("the alarm of a failing heartbeat was lost because the state cannot be written")
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // the test gives the right back
		t.Fatal(err)
	}
	h.once(context.Background())
	if !hasActive(e, "alarm.delivery.failing", "nms:heartbeat") || len(e.Active()) != 1 {
		t.Errorf("after the state could be written: %+v", e.Active())
	}
}

type ctxSink struct {
	mu      sync.Mutex
	hold    time.Duration
	remain  []time.Duration
	started chan struct{} // told when a send has begun, so a test need not guess with a sleep
}

func (c *ctxSink) Send(ctx context.Context, _ Event) error {
	if c.started != nil {
		select {
		case c.started <- struct{}{}:
		default:
		}
	}
	c.mu.Lock()
	dl, ok := ctx.Deadline()
	if ok {
		c.remain = append(c.remain, time.Until(dl))
	} else {
		c.remain = append(c.remain, -1)
	}
	c.mu.Unlock()
	time.Sleep(c.hold)
	return nil
}

func TestTheTimeWaitedForTheChannelDoesNotCountAgainstTheSend(t *testing.T) {
	in := &ctxSink{hold: 300 * time.Millisecond, started: make(chan struct{}, 1)}
	alarms, hb := wrapSink(in, Info)
	done := make(chan struct{})
	go func() {
		_ = alarms.Send(context.Background(), sampleEvent())
		close(done)
	}()
	<-in.started
	if err := hb.Send(context.Background(), HeartbeatEvent("h", time.Minute, time.Now())); err != nil { // waits for the first
		t.Fatal(err)
	}
	<-done
	in.mu.Lock()
	defer in.mu.Unlock()
	if len(in.remain) != 2 || in.remain[1] < sendTimeout+dialTimeout-100*time.Millisecond {
		t.Errorf("the second send had %v left after it waited for the first", in.remain)
	}
	// and a wait for the channel ends when the service stops
	blocker := &ctxSink{hold: time.Second, started: make(chan struct{}, 1)}
	a2, h2 := wrapSink(blocker, Info)
	go func() { _ = a2.Send(context.Background(), sampleEvent()) }()
	<-blocker.started
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := h2.Send(ctx, HeartbeatEvent("h", time.Minute, time.Now())); err == nil || time.Since(start) > 700*time.Millisecond {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}

func TestAStaleHeartbeatAlarmOfAChannelWithoutOneIsCleared(t *testing.T) {
	e, _, _ := newEngine(t)
	e.Register("nms", "other")
	_ = e.Raise("alarm.delivery.failing", "nms:heartbeat", "down")
	_ = e.Raise("alarm.delivery.failing", "other:heartbeat", "down")
	_ = e.Raise("alarm.delivery.failing", "nms", "down")
	_ = e.Raise("alarm.delivery.failing", "off:heartbeat", "down")
	ClearStaleHeartbeats(e, []Channel{{Name: "nms", Heartbeat: &recSink{}, HeartbeatEvery: time.Minute}, {Name: "other"}, {Name: "off", Heartbeat: &recSink{}, HeartbeatEvery: 0}}, func(string, ...any) {})
	if !hasActive(e, "alarm.delivery.failing", "nms:heartbeat") || hasActive(e, "alarm.delivery.failing", "other:heartbeat") || hasActive(e, "alarm.delivery.failing", "off:heartbeat") || !hasActive(e, "alarm.delivery.failing", "nms") {
		t.Errorf("%+v", e.Active())
	}
}

// Deliver and the heartbeat give a send its time from the moment the channel's turn comes: for a channel with a severity floor too (the floor
// wraps the lock), and in the heartbeater as well as in Deliver.
func TestTheTimeWaitedForTheChannelIsNotTheTimeOfTheSendForDeliverAndTheHeartbeater(t *testing.T) {
	for _, floor := range []Severity{Info, Critical} {
		in := &ctxSink{hold: 300 * time.Millisecond, started: make(chan struct{}, 1)}
		alarms, hb := wrapSink(in, floor)
		e, _, _ := newEngine(t)
		e.Register("nms")
		_ = e.Raise("license.grace", "", "") // critical: passes any floor
		done := make(chan struct{})
		go func() {
			_ = hb.Send(context.Background(), HeartbeatEvent("h", time.Minute, time.Now())) // holds the turn
			close(done)
		}()
		<-in.started
		if n := Deliver(context.Background(), e, alarms, "nms"); n == 0 {
			t.Fatalf("floor %s: nothing was delivered", floor)
		}
		<-done
		in.mu.Lock()
		if len(in.remain) < 2 || in.remain[1] < sendTimeout+dialTimeout-100*time.Millisecond {
			t.Errorf("floor %s: Deliver's send had %v left after it waited for the heartbeat", floor, in.remain)
		}
		in.mu.Unlock()
		// and the heartbeater, waiting behind a delivery
		in2 := &ctxSink{hold: 300 * time.Millisecond, started: make(chan struct{}, 1)}
		a2, h2 := wrapSink(in2, floor)
		go func() { _ = a2.Send(context.Background(), sampleEvent()) }()
		<-in2.started
		hbr := &heartbeater{e: e, c: Channel{Name: "nms", Heartbeat: h2, HeartbeatEvery: time.Minute}, host: "h", logf: func(string, ...any) {}}
		hbr.once(context.Background())
		in2.mu.Lock()
		if len(in2.remain) < 2 || in2.remain[1] < sendTimeout+dialTimeout-100*time.Millisecond {
			t.Errorf("floor %s: the heartbeat's send had %v left", floor, in2.remain)
		}
		in2.mu.Unlock()
	}
}

func TestARejectedHeartbeatIntervalLeavesNoEngineState(t *testing.T) {
	dir := t.TempDir()
	ap, pp := snmpFiles(t, dir)
	state := t.TempDir()
	body := `{"channels":[{"name":"nms","type":"snmpv3","addr":"127.0.0.1:162","user":"osbc","auth":"sha256","auth_password_file":"` + ap + `","priv_password_file":"` + pp + `","heartbeat_seconds":5}]}`
	if _, err := LoadChannels(writeFile(t, dir, "x.json", body), "h", "v", state); err == nil {
		t.Fatal("accepted")
	}
	if ents, _ := os.ReadDir(state); len(ents) != 0 {
		t.Errorf("a channel that was refused wrote %d files of engine state", len(ents))
	}
}
