// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newEngine(t *testing.T) (*Engine, *fakeClock, string) {
	t.Helper()
	dir := t.TempDir()
	clk := &fakeClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	e, err := New(filepath.Join(dir, "alarms.json"), clk.now)
	if err != nil {
		t.Fatal(err)
	}
	return e, clk, dir
}

func TestAnAlarmIsRaisedOnceAndStaysUntilItIsCleared(t *testing.T) {
	e, clk, _ := newEngine(t)
	if err := e.Raise("license.grace", "", "ends 2027-03-01"); err != nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(time.Minute)
	if err := e.Raise("license.grace", "", "ends 2027-03-01"); err != nil { // the same condition seen again
		t.Fatal(err)
	}
	act := e.Active()
	if len(act) != 1 || act[0].ID != "license.grace" || act[0].Severity != Critical || act[0].Seq != 1 {
		t.Fatalf("active %+v", act)
	}
	if ev := e.Pending(); len(ev) != 1 || ev[0].Kind != "raised" {
		t.Fatalf("events %+v", ev)
	}
	if !act[0].Updated.After(act[0].Raised) {
		t.Error("the alarm does not show it was seen again")
	}
	if err := e.Clear("license.grace", ""); err != nil {
		t.Fatal(err)
	}
	if len(e.Active()) != 0 || len(e.History(10)) != 1 || e.History(10)[0].Cleared == nil {
		t.Errorf("active %+v history %+v", e.Active(), e.History(10))
	}
	if ev := e.Pending(); len(ev) != 2 || ev[1].Kind != "cleared" {
		t.Errorf("events %+v", ev)
	}
	// clearing what is not raised is nothing
	if err := e.Clear("license.grace", ""); err != nil || len(e.Pending()) != 2 {
		t.Errorf("a second clear: %v, %d events", err, len(e.Pending()))
	}
	// raised again it is a new alarm
	if err := e.Raise("license.grace", "", "again"); err != nil {
		t.Fatal(err)
	}
	if a := e.Active(); len(a) != 1 || a[0].Seq != 2 {
		t.Errorf("%+v", a)
	}
}

func TestOnlyAlarmsOfTheCatalogueCanBeRaised(t *testing.T) {
	e, _, _ := newEngine(t)
	for _, id := range []string{"", "nope", "license.grace "} {
		if err := e.Raise(id, "", "x"); err == nil {
			t.Errorf("%q was raised", id)
		}
	}
	for _, key := range []string{strings.Repeat("a", 65), "a b", "a\nb", `a"b`} {
		if err := e.Raise("trunk.tls", key, "x"); err == nil {
			t.Errorf("key %q was accepted", key)
		}
	}
}

func TestADetailIsCleanedAndCut(t *testing.T) {
	e, _, _ := newEngine(t)
	if err := e.Raise("audit.forward.failing", "", "line\r\nforged\x00\x1b[31m "+strings.Repeat("x", 2000)); err != nil {
		t.Fatal(err)
	}
	d := e.Active()[0].Detail
	if strings.ContainsAny(d, "\r\n\x00\x1b") || len(d) > MaxDetail {
		t.Errorf("detail %q", d)
	}
}

func TestAcknowledgingKeepsTheAlarmActiveAndSaysWho(t *testing.T) {
	e, clk, _ := newEngine(t)
	_ = e.Raise("license.expired", "", "")
	a := e.Active()[0]
	if err := e.Ack(a.Seq, "alice"); err != nil {
		t.Fatal(err)
	}
	got := e.Active()[0]
	if !got.Acked || got.AckedBy != "alice" || got.AckedAt == nil || !got.AckedAt.Equal(clk.t) {
		t.Errorf("%+v", got)
	}
	if err := e.Ack(999, "alice"); err == nil {
		t.Error("an alarm that does not exist was acknowledged")
	}
	if err := e.Ack(a.Seq, ""); err == nil {
		t.Error("an acknowledgement without a name")
	}
	if ev := e.Pending(); ev[len(ev)-1].Kind != "acked" {
		t.Errorf("events %+v", ev)
	}
	// a cleared alarm can no longer be acknowledged
	_ = e.Clear("license.expired", "")
	if err := e.Ack(a.Seq, "alice"); err == nil {
		t.Error("a cleared alarm was acknowledged")
	}
}

func TestTheStateSurvivesARestart(t *testing.T) {
	e, clk, dir := newEngine(t)
	_ = e.Raise("license.grace", "", "d")
	_ = e.Raise("trunk.tls", "pbx", "certificate does not name it")
	_ = e.Clear("license.grace", "")
	e2, err := New(filepath.Join(dir, "alarms.json"), clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(e2.Active()) != 1 || e2.Active()[0].Key != "pbx" || len(e2.History(10)) != 1 || len(e2.Pending()) != 3 {
		t.Errorf("active %+v history %+v pending %d", e2.Active(), e2.History(10), len(e2.Pending()))
	}
	_ = e2.Raise("audit.forward.failing", "", "")
	if got := e2.Active(); got[len(got)-1].Seq < 3 {
		t.Errorf("the sequence started again: %+v", got)
	}
	st, err := os.Stat(filepath.Join(dir, "alarms.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("state file %v %v", st, err)
	}
}

func TestADamagedStateFileIsRefusedNotIgnored(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "alarms.json")
	for _, body := range []string{"{", `{"version":9}`, `{"version":1,"active":[{"seq":1,"id":"nope"}]}`} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(p, time.Now); err == nil {
			t.Errorf("%q was accepted", body)
		}
	}
	if err := os.WriteFile(p, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // the test makes a readable file on purpose
		t.Fatal(err)
	}
	if _, err := New(p, time.Now); err == nil {
		t.Error("a state file others can read was accepted")
	}
}

func TestSyncRaisesWhatIsTrueAndClearsWhatIsNot(t *testing.T) {
	e, _, _ := newEngine(t)
	managed := []string{"license.grace", "license.expired"}
	if err := e.Sync(managed, []Condition{{ID: "license.grace", Detail: "a"}}); err != nil {
		t.Fatal(err)
	}
	_ = e.Raise("trunk.tls", "pbx", "not managed by this sync")
	if err := e.Sync(managed, []Condition{{ID: "license.expired"}}); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, a := range e.Active() {
		ids[a.ID] = true
	}
	if ids["license.grace"] || !ids["license.expired"] || !ids["trunk.tls"] {
		t.Errorf("active %v", ids)
	}
}

func TestACriticalAlarmIsRepeatedEveryDayUntilItIsCleared(t *testing.T) {
	e, clk, _ := newEngine(t)
	_ = e.Raise("license.grace", "", "")
	_ = e.Raise("audit.forward.failing", "", "") // major: not repeated
	e.DoneFor("", e.Pending()[len(e.Pending())-1].Seq)
	clk.t = clk.t.Add(23 * time.Hour)
	_ = e.Tick()
	if len(e.Pending()) != 0 {
		t.Fatalf("repeated too early: %+v", e.Pending())
	}
	clk.t = clk.t.Add(2 * time.Hour)
	_ = e.Tick()
	ev := e.Pending()
	if len(ev) != 1 || ev[0].Kind != "repeated" || ev[0].Alarm.ID != "license.grace" {
		t.Fatalf("%+v", ev)
	}
	_ = e.Tick() // not again at once
	if len(e.Pending()) != 1 {
		t.Errorf("%+v", e.Pending())
	}
}

func TestTheBoundsHold(t *testing.T) {
	e, _, _ := newEngine(t)
	for i := 0; i < MaxActive+10; i++ {
		_ = e.Raise("trunk.tls", "k"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+strings.Repeat("y", i/26), "")
	}
	if len(e.Active()) > MaxActive {
		t.Errorf("%d active", len(e.Active()))
	}
	if err := e.Raise("trunk.tls", "overflowing-key", ""); err == nil {
		t.Error("an alarm beyond the bound was raised without a word")
	}
	if len(e.Pending()) > MaxPending {
		t.Errorf("%d pending", len(e.Pending()))
	}
}

// docs/ALARMS.md lists the catalogue: a test fails when the two differ, so the manual cannot drift from the code.
func TestTheCatalogueIsInTheManual(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "ALARMS.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	seen := map[string]bool{}
	for _, d := range Catalogue {
		if seen[d.ID] {
			t.Errorf("%s is in the catalogue twice", d.ID)
		}
		seen[d.ID] = true
		if !strings.Contains(doc, "| `"+d.ID+"` | "+string(d.Severity)+" | "+d.Title+" |") {
			t.Errorf("the manual has no row for %s (%s)", d.ID, d.Severity)
		}
	}
	if n := strings.Count(doc, "\n| `"); n != len(Catalogue) {
		t.Errorf("the manual lists %d alarms, the catalogue has %d", n, len(Catalogue))
	}
}

func TestASecondAcknowledgementQueuesNothingAndAnUnknownAlarmIsNotActive(t *testing.T) {
	e, _, _ := newEngine(t)
	_ = e.Raise("license.expired", "", "")
	_ = e.Ack(1, "alice")
	n := len(e.Pending())
	for i := 0; i < 50; i++ {
		if err := e.Ack(1, "bob"); err != nil {
			t.Fatal(err)
		}
	}
	if len(e.Pending()) != n || e.Active()[0].AckedBy != "alice" {
		t.Errorf("repeated acknowledgements changed things: %d events, by %s", len(e.Pending()), e.Active()[0].AckedBy)
	}
	if err := e.Ack(77, "alice"); !errors.Is(err, ErrNotActive) {
		t.Errorf("%v", err)
	}
}

// unwritable makes the directory of the state unwritable (a full disk does the same to a write); it skips the test where that cannot be done (root).
func unwritable(t *testing.T, dir string) func() {
	t.Helper()
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // a directory: the test makes it unwritable
		t.Fatal(err)
	}
	back := func() { _ = os.Chmod(dir, 0o700) }            //nolint:gosec // a directory, put back
	if f, err := os.CreateTemp(dir, "probe"); err == nil { // running as root: the directory stays writable
		_ = f.Close()
		back()
		t.Skip("the directory can be written anyway")
	}
	return back
}

// An alarm about a full disk must not depend on a disk that can be written: a raise, a clear and a repeat are kept in memory (and delivered) when the state cannot
// be written, the failure is reported and is itself an alarm, and the state is written as soon as it can be.
func TestAnAlarmIsRaisedAndDeliveredWhenTheStateCannotBeWrittenAndIsKeptWhenItCan(t *testing.T) {
	e, _, dir := newEngine(t)
	_ = e.Raise("license.grace", "", "a")
	var logged []string
	e.SetLogf(func(f string, a ...any) { logged = append(logged, f) })
	back := unwritable(t, dir)
	defer back()
	before := len(e.Pending())
	if err := e.Raise("audit.forward.failing", "", ""); err != nil {
		t.Fatalf("a raise that could not be written to disk was refused: %v", err)
	}
	if len(e.Active()) != 2 || len(e.Pending()) != before+1 {
		t.Errorf("not raised or not delivered: %+v, %d events", e.Active(), len(e.Pending()))
	}
	if e.SaveError() == nil || len(logged) == 0 {
		t.Errorf("the failure is not reported: %v %v", e.SaveError(), logged)
	}
	// seen again every cycle: nothing more is delivered, and a clear is kept in memory too
	if err := e.Sync([]string{"audit.forward.failing", "license.grace"}, []Condition{{ID: "audit.forward.failing"}}); err != nil {
		t.Fatal(err)
	}
	if len(e.Active()) != 1 || len(e.Pending()) != before+2 {
		t.Errorf("a clear in memory: %+v, %d events", e.Active(), len(e.Pending()))
	}
	// an acknowledgement is a user's action: it is refused when it cannot be kept, and shown nowhere
	if err := e.Ack(e.Active()[0].Seq, "alice"); err == nil || errors.Is(err, ErrNotActive) {
		t.Errorf("an acknowledgement that could not be kept: %v", err)
	}
	if e.Active()[0].Acked {
		t.Error("the failed acknowledgement is shown")
	}
	// the disk can be written again: the next sync writes the state, and a restart sees it
	back()
	if err := e.Sync([]string{"audit.forward.failing"}, []Condition{{ID: "audit.forward.failing"}}); err != nil {
		t.Fatal(err)
	}
	if e.SaveError() != nil {
		t.Errorf("still unsaved: %v", e.SaveError())
	}
	e2, err := New(filepath.Join(dir, "alarms.json"), time.Now)
	if err != nil || len(e2.Active()) != 1 || e2.Active()[0].ID != "audit.forward.failing" {
		t.Errorf("after a restart: %+v %v", e2.Active(), err)
	}
}

func TestAnAcknowledgementThatCannotBeKeptIsNotKept(t *testing.T) {
	e, _, dir := newEngine(t)
	_ = e.Raise("license.grace", "", "a")
	before := len(e.Pending())
	back := unwritable(t, dir)
	defer back()
	if err := e.Ack(1, "alice"); err == nil || errors.Is(err, ErrNotActive) {
		t.Errorf("an acknowledgement that could not be kept: %v", err)
	}
	if e.Active()[0].Acked || len(e.Pending()) != before {
		t.Error("the failed acknowledgement left traces")
	}
}

func TestADeliveryIsDroppedOnlyUpToWhatWasTaken(t *testing.T) {
	e, _, _ := newEngine(t)
	for i := 0; i < MaxPending+5; i++ { // a full queue: the oldest are dropped as new ones come
		e.mu.Lock()
		e.queue("raised", Alarm{ID: "license.grace"})
		e.mu.Unlock()
	}
	p := e.Pending()
	if len(p) != MaxPending || e.Dropped() != 5 {
		t.Fatalf("%d pending, %d dropped", len(p), e.Dropped())
	}
	e.DoneFor("", p[9].Seq) // takes ten
	if got := e.Pending(); len(got) != MaxPending-10 || got[0].Seq != p[10].Seq {
		t.Errorf("%d pending, first %d", len(got), got[0].Seq)
	}
	// an event that was dropped meanwhile does not make Done take one that was never sent
	e.mu.Lock()
	e.queue("raised", Alarm{ID: "license.grace"})
	e.mu.Unlock()
	e.DoneFor("", p[9].Seq)
	if got := e.Pending(); got[0].Seq != p[10].Seq {
		t.Errorf("a second Done of the same number took more: first %d", got[0].Seq)
	}
}

func TestTheStateFileIsNotFollowedThroughALink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.json")
	if err := os.WriteFile(real, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "alarms.json")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no links here")
	}
	if _, err := New(link, time.Now); err == nil {
		t.Error("a link was followed")
	}
}

func TestEventsInTheStateFileAreChecked(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alarms.json")
	for _, body := range []string{
		`{"version":1,"pending":[{"seq":1,"kind":"exploded","alarm":{"id":"license.grace"}}]}`,
		`{"version":1,"pending":[{"seq":1,"kind":"raised","alarm":{"id":"nope"}}]}`,
		`{"version":1,"pending":[{"seq":1,"kind":"raised","alarm":{"id":"license.grace","key":"a b"}}]}`,
		`{"version":1,"pending":[{"seq":0,"kind":"raised","alarm":{"id":"license.grace"}}]}`,
		`{"version":1,"pending":[{"seq":5,"kind":"raised","alarm":{"id":"license.grace"}},{"seq":3,"kind":"raised","alarm":{"id":"license.grace"}}]}`,
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(p, time.Now); err == nil {
			t.Errorf("%q was accepted", body)
		}
	}
	good := `{"version":1,"pending":[{"seq":4,"kind":"raised","alarm":{"id":"license.grace","detail":"a\nb"}}]}`
	if err := os.WriteFile(p, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := New(p, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if ev := e.Pending(); ev[0].Alarm.Detail != "a b" {
		t.Errorf("detail %q", ev[0].Alarm.Detail)
	}
	_ = e.Raise("license.grace", "", "")
	if ev := e.Pending(); ev[len(ev)-1].Seq < 5 {
		t.Errorf("event numbers restart: %+v", ev)
	}
}

func TestSeenAgainOnlyWritesTheFileWhenTheDetailChanges(t *testing.T) {
	e, clk, dir := newEngine(t)
	_ = e.Raise("license.grace", "", "a")
	p := filepath.Join(dir, "alarms.json")
	st1, _ := os.Stat(p)
	clk.t = clk.t.Add(time.Minute)
	_ = e.Raise("license.grace", "", "a")
	st2, _ := os.Stat(p)
	if !st2.ModTime().Equal(st1.ModTime()) {
		t.Error("the file was written for an alarm seen again with the same detail")
	}
	_ = e.Raise("license.grace", "", "b")
	st3, _ := os.Stat(p)
	if st3.ModTime().Equal(st1.ModTime()) && st3.Size() == st1.Size() {
		t.Log("same second and size; the content is checked next")
	}
	e2, err := New(p, clk.now)
	if err != nil || e2.Active()[0].Detail != "b" {
		t.Errorf("%v %+v", err, e2.Active())
	}
}

func TestWhatTheFileSaysAboutAnAlarmIsReplacedByWhatThisBuildSays(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alarms.json")
	body := `{"version":1,"active":[{"seq":1,"id":"license.grace","severity":"emergency","title":"x","detail":"a\nb"}],"pending":[{"seq":1,"kind":"raised","alarm":{"id":"license.grace","severity":"emergency","title":"x"}}]}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := New(p, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if a := e.Active()[0]; a.Severity != Critical || a.Title == "x" || a.Detail != "a b" {
		t.Errorf("%+v", a)
	}
	if ev := e.Pending()[0]; ev.Alarm.Severity != Critical || ev.Alarm.Title == "x" {
		t.Errorf("%+v", ev)
	}
}

func TestEventsAreNotSentAgainOnEveryCycleWhenTheStateCannotBeWritten(t *testing.T) {
	e, _, dir := newEngine(t)
	_ = e.Raise("license.grace", "", "")
	_ = e.Raise("license.expired", "", "")
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // a directory: the test makes it unwritable
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }() //nolint:gosec // a directory, put back
	if f, err := os.CreateTemp(dir, "probe"); err == nil {
		_ = f.Close()
		t.Skip("the directory can be written anyway")
	}
	e.Register("syslog")
	var logged []string
	e.SetLogf(func(f string, a ...any) { logged = append(logged, f) })
	s := &recSink{}
	for i := 0; i < 3; i++ {
		Deliver(context.Background(), e, s, "syslog")
	}
	if len(s.got) != 2 || len(e.Pending()) != 0 {
		t.Errorf("sent %d times, %d left", len(s.got), len(e.Pending()))
	}
	if len(logged) == 0 {
		t.Error("a state that cannot be written is not reported")
	}
}

func TestNothingMoreIsSentOnceTheContextHasEnded(t *testing.T) {
	e, _, _ := newEngine(t)
	e.Register("syslog")
	_ = e.Raise("license.grace", "", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &recSink{}
	if n := Deliver(ctx, e, s, "syslog"); n != 0 || len(s.got) != 0 || len(e.Pending()) != 1 {
		t.Errorf("sent %d, %d pending", len(s.got), len(e.Pending()))
	}
}

// Every channel has its own place in the queue: an event is kept until all of them have taken it, a slow channel does not hold up another, a
// channel that is set up later starts with what is still kept, and one that is taken away stops holding events.
func TestEveryChannelHasItsOwnCursorAndAnEventIsKeptUntilAllTookIt(t *testing.T) {
	e, _, dir := newEngine(t)
	e.Register("a", "b")
	_ = e.Raise("license.grace", "", "")
	_ = e.Raise("license.expired", "", "")
	if len(e.PendingFor("a")) != 2 || len(e.PendingFor("b")) != 2 {
		t.Fatal("a channel was not given the events")
	}
	e.DoneFor("a", 2)
	if len(e.PendingFor("a")) != 0 || len(e.PendingFor("b")) != 2 || len(e.Pending()) != 2 {
		t.Errorf("a took them, b did not: a %d, b %d, kept %d", len(e.PendingFor("a")), len(e.PendingFor("b")), len(e.Pending()))
	}
	e.DoneFor("b", 1)
	if len(e.Pending()) != 1 || e.Pending()[0].Seq != 2 {
		t.Errorf("kept %+v", e.Pending())
	}
	// a channel that is set up now starts with what is kept
	e.Register("a", "b", "c")
	if got := e.PendingFor("c"); len(got) != 1 || got[0].Seq != 2 {
		t.Errorf("the new channel: %+v", got)
	}
	// the cursors are kept across a restart
	e2, err := New(filepath.Join(dir, "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	e2.Register("a", "b", "c")
	if len(e2.PendingFor("a")) != 0 || len(e2.PendingFor("b")) != 1 || len(e2.PendingFor("c")) != 1 {
		t.Errorf("after a restart: a %d b %d c %d", len(e2.PendingFor("a")), len(e2.PendingFor("b")), len(e2.PendingFor("c")))
	}
	// a channel that is taken away no longer holds the events
	e2.Register("a")
	if len(e2.Pending()) != 0 {
		t.Errorf("kept %+v for nobody", e2.Pending())
	}
	// with no channel at all nothing is kept
	e2.Register()
	_ = e2.Raise("audit.forward.failing", "", "")
	if len(e2.Pending()) != 0 {
		t.Errorf("kept %+v with no channel", e2.Pending())
	}
}

func TestACursorBeyondTheEventsIsRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alarms.json")
	if err := os.WriteFile(p, []byte(`{"version":1,"next_event":3,"cursors":{"x":9}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(p, time.Now); err == nil {
		t.Error("a cursor beyond the events was accepted")
	}
}

// The numbers of alarms and events that were handed to the channels while the state could not be written are not handed out again after a restart.
func TestSequenceNumbersAreNotReusedAfterARestartWithUnsavedState(t *testing.T) {
	e, _, dir := newEngine(t)
	_ = e.Raise("license.grace", "", "a")
	back := unwritable(t, dir)
	defer back()
	_ = e.Raise("audit.forward.failing", "", "") // held in memory, delivered with its numbers
	seen := e.Active()[len(e.Active())-1].Seq
	back()
	e2, err := New(filepath.Join(dir, "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	_ = e2.Raise("license.expired", "", "")
	for _, a := range e2.Active() {
		if a.ID == "license.expired" && a.Seq <= seen {
			t.Errorf("seq %d was given to another alarm before the restart (%d)", a.Seq, seen)
		}
	}
}
