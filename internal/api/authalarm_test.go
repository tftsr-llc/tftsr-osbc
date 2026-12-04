// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

func authAlarms(t *testing.T, e *alarm.Engine) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, a := range e.Active() {
		if strings.HasPrefix(a.ID, "auth.") {
			out[a.ID] = a.Detail
		}
	}
	return out
}

func TestALoginLockAndAChangeOfUsersAreAlarmsThatTheEngineAccepts(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	if err := h.srv.SyncAlarms(); err != nil || len(authAlarms(t, e)) != 0 {
		t.Fatalf("%v %v", err, authAlarms(t, e))
	}
	// failed logins up to a lock: the next one is answered "locked", and that is the alarm
	for i := 0; i < auth.MaxFailures; i++ {
		h.do("POST", "/v1/login", "", LoginRequest{Username: "mallory", Password: "wrong password here"})
	}
	if err := h.srv.SyncAlarms(); err != nil || len(authAlarms(t, e)) != 0 {
		t.Fatalf("the failures alone are not a lock: %v %v", err, authAlarms(t, e))
	}
	h.do("POST", "/v1/login", "", LoginRequest{Username: "mallory", Password: "wrong password here"})
	if err := h.srv.SyncAlarms(); err != nil {
		t.Fatal(err)
	}
	got := authAlarms(t, e)
	if _, ok := got["auth.locked"]; !ok || len(got) != 1 || strings.Contains(strings.Join(mapValues(got), " "), "mallory") {
		t.Fatalf("%v", got)
	}
	// a user made, a role changed, a user deleted: each says who did it, to whom
	tok := h.login("alice")
	if r := h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "newbie", Role: "viewer", Password: "a long password for the new one"}); r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := h.do("PATCH", "/v1/users/newbie", tok, UserPatchRequest{Role: "admin"}); r.status/100 != 2 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if err := h.srv.SyncAlarms(); err != nil {
		t.Fatal(err)
	}
	var d string
	for _, a := range e.Active() {
		if a.ID == "auth.users.changed" && strings.HasPrefix(a.Detail, "users.update") {
			d = a.Detail
		}
	}
	if !strings.Contains(d, "alice") || !strings.Contains(d, "newbie") || !strings.Contains(d, "role admin") {
		t.Fatalf("%q", d)
	}
	// a refused change (a role above the actor's) is not a change
	var fresh = newHarnessWith(t, func(d *Deps) { d.Alarms = alarmEngine(t) })
	ot := fresh.login("oscar")
	fresh.do("PATCH", "/v1/users/vera", ot, UserPatchRequest{Role: "admin"})
	_ = fresh.srv.SyncAlarms()
	if got := authAlarms(t, fresh.srv.deps.Alarms); len(got) != 0 {
		t.Errorf("%v", got)
	}
	// the hold ends the alarms
	h.clk.advance(authHold + time.Minute)
	if err := h.srv.SyncAlarms(); err != nil || len(authAlarms(t, e)) != 0 {
		t.Errorf("%v %v", err, authAlarms(t, e))
	}
}

func alarmEngine(t *testing.T) *alarm.Engine {
	t.Helper()
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func mapValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestTheHoldOfALoginAlarmSurvivesARestartAndNamesAreClipped(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var a authTracker
	a.seed(now, []alarm.Alarm{{ID: "auth.locked"}, {ID: "auth.users.changed", Detail: "users.update by alice on bob at 11:59:00Z"}})
	c := a.conditions(now.Add(time.Minute))
	if len(c) != 2 || c[1].Detail != "users.update by alice on bob at 11:59:00Z" {
		t.Fatalf("%+v", c)
	}
	if c := a.conditions(now.Add(authHold + time.Second)); len(c) != 0 {
		t.Errorf("%+v", c)
	}
	var b authTracker
	b.noteChange(now, "users.delete", "al\x00ice", strings.Repeat("x", 500), "")
	d := b.conditions(now)[0].Detail
	if strings.ContainsRune(d, 0) || len(d) > 140 {
		t.Errorf("%q", d)
	}
}

func TestASecondChangeOfUsersIsANewAlarmThatIsNotHiddenByAnAcknowledgement(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	tok := h.login("alice")
	h.do("PATCH", "/v1/users/vera", tok, UserPatchRequest{Role: "operator"})
	_ = h.srv.SyncAlarms()
	var first alarm.Alarm
	for _, a := range e.Active() {
		if a.ID == "auth.users.changed" {
			first = a
		}
	}
	if first.Seq == 0 || !strings.Contains(first.Detail, "role operator") {
		t.Fatalf("%+v", first)
	}
	if err := e.Ack(first.Seq, "oscar"); err != nil {
		t.Fatal(err)
	}
	// a change after the acknowledgement: another alarm, not acknowledged, that is sent in its own right
	h.clk.advance(time.Minute)
	h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "backdoor", Role: "admin", Password: "a long password for the new one"})
	_ = h.srv.SyncAlarms()
	var second *alarm.Alarm
	n := 0
	for _, a := range e.Active() {
		if a.ID == "auth.users.changed" {
			n++
			if a.Seq != first.Seq {
				a := a
				second = &a
			}
		}
	}
	if n != 2 || second == nil || second.Acked || !strings.Contains(second.Detail, "users.create") {
		t.Fatalf("%d %+v", n, second)
	}
	// the same change again in the hold does not rewrite the first one
	h.do("PATCH", "/v1/users/vera", tok, UserPatchRequest{Role: "operator"})
	_ = h.srv.SyncAlarms()
	for _, a := range e.Active() {
		if a.Seq == first.Seq && (!a.Acked || a.Detail != first.Detail) {
			t.Errorf("the first alarm was rewritten: %+v", a)
		}
	}
}

func TestAPasswordGuessLockAndAResetOrAnAPITokenAreAlarmsToo(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	tok := h.login("alice")
	for i := 0; i < auth.MaxFailures+1; i++ {
		h.do("POST", "/v1/password", tok, PasswordRequest{OldPassword: "not the password at all", NewPassword: "another long password here"})
	}
	_ = h.srv.SyncAlarms()
	if _, ok := authAlarms(t, e)["auth.locked"]; !ok {
		t.Errorf("a lock on the password change is not an alarm: %v", authAlarms(t, e))
	}
	e2 := alarmEngine(t)
	h2 := newHarnessWith(t, func(d *Deps) { d.Alarms = e2 })
	tok2 := h2.login("alice")
	h2.do("POST", "/v1/users/vera/reset", tok2, UserResetRequest{Password: "a long password for the new one"})
	h2.do("POST", "/v1/tokens", tok2, TokenCreateRequest{Name: "ci", Role: auth.RoleViewer, TTLHours: 24})
	_ = h2.srv.SyncAlarms()
	var ids []string
	for _, a := range e2.Active() {
		if a.ID == "auth.users.changed" {
			ids = append(ids, a.Detail)
		}
	}
	if len(ids) != 2 {
		t.Errorf("a reset and a new API token are changes of who can get in: %v", ids)
	}
}

func TestAnAlarmOfChangesIsBoundedAndKeysFitTheEngine(t *testing.T) {
	var a authTracker
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 500; i++ {
		a.noteChange(now, "users.update", "alice", "user"+strconv.Itoa(i), "admin")
	}
	c := a.conditions(now)
	if len(c) > maxAuthChanges {
		t.Errorf("%d alarms", len(c))
	}
	e := alarmEngine(t)
	if err := e.Sync(authIDs, c); err != nil {
		t.Errorf("the engine refuses a key: %v", err)
	}
}

// hostEvent is what `osbc-api user ...` on the host appends while the service is stopped.
func hostEvent(t *testing.T, h *harness, action, target, role, result string) {
	t.Helper()
	ev := audit.Event{Actor: "host:root", Source: "local", Action: action, Target: target, Result: result}
	if role != "" {
		ev.Detail = map[string]string{"role": role}
	}
	if _, err := h.log.Append(ev); err != nil {
		t.Fatal(err)
	}
}

// syncUntil runs the alarm sync until ok is true: the host's changes are read in the background.
func syncUntil(t *testing.T, h *harness, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if err := h.srv.SyncAlarms(); err != nil {
			t.Fatal(err)
		}
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the condition was not reached")
}

func serviceStart(t *testing.T, h *harness) {
	t.Helper()
	if _, err := h.log.Append(audit.Event{Actor: "system", Action: "service.start", Result: audit.ResultOK}); err != nil {
		t.Fatal(err)
	}
}

func hostChanged(e *alarm.Engine) []string {
	var out []string
	for _, a := range e.Active() {
		if a.ID == "auth.users.changed" {
			out = append(out, a.Detail)
		}
	}
	return out
}

func TestChangesMadeWithTheHostCommandsSinceThePreviousStartAreAlarms(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	h.clk.set(time.Now().UTC())
	serviceStart(t, h)
	hostEvent(t, h, "cli.users.create", "before", "admin", audit.ResultOK) // between the first and the second start: the service was stopped
	serviceStart(t, h)                                                     // (the service that ran then was started after this change; it alarmed then)
	hostEvent(t, h, "cli.users.create", "backdoor", "admin", audit.ResultOK)
	hostEvent(t, h, "cli.users.reset", "alice", "", audit.ResultOK)
	hostEvent(t, h, "cli.users.delete", "ghost", "", audit.ResultError) // a refused change is not a change
	hostEvent(t, h, "cli.users.list", "", "", audit.ResultOK)           // a read is not a change
	serviceStart(t, h)                                                  // this run
	syncUntil(t, h, func() bool { return len(hostChanged(e)) >= 2 })
	all := strings.Join(hostChanged(e), "\n")
	if len(hostChanged(e)) != 2 || !strings.Contains(all, "cli.users.create by host:root on backdoor (role admin)") || !strings.Contains(all, "cli.users.reset by host:root on alice") || strings.Contains(all, "before") {
		t.Fatalf("%q", all)
	}
	// the hold runs from when the service could first say it, not from the record, and ends the alarms; the log is not read again
	h.clk.advance(authHold + time.Minute)
	if err := h.srv.SyncAlarms(); err != nil || len(authAlarms(t, e)) != 0 {
		t.Errorf("%v %v", err, authAlarms(t, e))
	}
	time.Sleep(100 * time.Millisecond)
	_ = h.srv.SyncAlarms()
	if len(hostChanged(e)) != 0 {
		t.Errorf("raised again: %v", hostChanged(e))
	}
}

func TestWithNoPreviousStartOnlyRecentHostChangesCount(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	h.clk.set(time.Now().UTC())
	hostEvent(t, h, "cli.users.create", "fresh", "viewer", audit.ResultOK)
	serviceStart(t, h)
	syncUntil(t, h, func() bool { return len(hostChanged(e)) == 1 })
	// no start at all (a log of an older version): the same
	e2 := alarmEngine(t)
	h2 := newHarnessWith(t, func(d *Deps) { d.Alarms = e2 })
	h2.clk.set(time.Now().UTC())
	hostEvent(t, h2, "cli.users.create", "fresh", "viewer", audit.ResultOK)
	syncUntil(t, h2, func() bool { return len(hostChanged(e2)) == 1 })
}

func TestChangesThroughTheAPIAreNotTakenForHostChangesAtStart(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	h.clk.set(time.Now().UTC())
	serviceStart(t, h)
	// a record of another source, with a host action name, is not a host change (the API's own changes are noted when they are made)
	if _, err := h.log.Append(audit.Event{Actor: "alice", Source: "192.0.2.1", Action: "cli.users.create", Target: "api", Result: audit.ResultOK}); err != nil {
		t.Fatal(err)
	}
	serviceStart(t, h)
	for i := 0; i < 5; i++ {
		_ = h.srv.SyncAlarms()
		time.Sleep(30 * time.Millisecond)
	}
	if got := authAlarms(t, e); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestALogThatDoesNotVerifyIsAnAlarmAndIsReadAgainLater(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	h.clk.set(time.Now().UTC())
	serviceStart(t, h)
	hostEvent(t, h, "cli.users.create", "backdoor", "admin", audit.ResultOK)
	serviceStart(t, h)
	good := h.srv.deps.AuditKey
	h.srv.deps.AuditKey = bytes.Repeat([]byte{1}, 32) // the log cannot be verified with this key
	syncUntil(t, h, func() bool { _, ok := authAlarms(t, e)["auth.users.unchecked"]; return ok })
	// it is not read again at once, and not every half minute
	h.srv.deps.AuditKey = good
	for i := 0; i < 3; i++ {
		_ = h.srv.SyncAlarms()
		time.Sleep(30 * time.Millisecond)
	}
	if _, ok := authAlarms(t, e)["auth.users.unchecked"]; !ok || len(hostChanged(e)) != 0 {
		t.Fatalf("read again too soon: %v", authAlarms(t, e))
	}
	h.clk.advance(scanRetry + time.Second)
	syncUntil(t, h, func() bool { return len(hostChanged(e)) == 1 })
	if _, ok := authAlarms(t, e)["auth.users.unchecked"]; ok {
		t.Error("the alarm stays after a good read")
	}
}

func TestManyHostChangesAreCountedWhenTheyDoNotAllFit(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	h.clk.set(time.Now().UTC())
	serviceStart(t, h)
	for i := 0; i < maxAuthChanges+10; i++ {
		hostEvent(t, h, "cli.users.create", "u"+strconv.Itoa(i), "viewer", audit.ResultOK)
	}
	serviceStart(t, h)
	syncUntil(t, h, func() bool { return len(hostChanged(e)) > 0 })
	all := strings.Join(hostChanged(e), "\n")
	want := strconv.Itoa(maxAuthChanges+10-(maxAuthChanges-1)) + " more changes of users were made"
	if !strings.Contains(all, want) || !strings.Contains(all, "u"+strconv.Itoa(maxAuthChanges+9)) {
		t.Errorf("%q", all)
	}
}

func markSeq(t *testing.T, h *harness) (uint64, bool) {
	t.Helper()
	var through uint64
	var found bool
	if _, err := audit.Walk(h.dir, h.key, func(r audit.Record) {
		if r.Action == "auth.host_users.checked" {
			v, _ := strconv.ParseUint(r.Detail["through"], 10, 64)
			through, found = v, true
		}
	}); err != nil {
		t.Fatal(err)
	}
	return through, found
}

func TestAChangeBeforeAStartThatDiedIsStillAlarmedByTheNextStart(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	h.clk.set(time.Now().UTC())
	serviceStart(t, h) // run 1
	syncUntil(t, h, func() bool { _, ok := markSeq(t, h); return ok })
	// the service stopped; a user was made on the host; run 2 wrote its start and died before it could say anything
	hostEvent(t, h, "cli.users.create", "backdoor", "admin", audit.ResultOK)
	serviceStart(t, h)
	serviceStart(t, h) // run 3
	srv3, err := New(h.srv.deps)
	if err != nil {
		t.Fatal(err)
	}
	h.srv = srv3
	syncUntil(t, h, func() bool { return len(hostChanged(e)) == 1 })
	if d := hostChanged(e)[0]; !strings.Contains(d, "backdoor") {
		t.Errorf("%q", d)
	}
	// the mark is written after the sync that carried it, and a run after that finds nothing new
	syncUntil(t, h, func() bool {
		m, ok := markSeq(t, h)
		return ok && m > 0
	})
	srv4, err := New(h.srv.deps)
	if err != nil {
		t.Fatal(err)
	}
	e4 := alarmEngine(t)
	h.srv = srv4
	h.srv.deps.Alarms = e4
	serviceStart(t, h)
	for i := 0; i < 5; i++ {
		_ = h.srv.SyncAlarms()
		time.Sleep(30 * time.Millisecond)
	}
	if got := hostChanged(e4); len(got) != 0 {
		t.Errorf("alarmed again: %v", got)
	}
}

func TestTheCountOfAFirstRunsChangesIsExact(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	h.clk.set(time.Now().UTC())
	for i := 0; i < 100; i++ {
		hostEvent(t, h, "cli.users.create", "u"+strconv.Itoa(i), "viewer", audit.ResultOK)
	}
	serviceStart(t, h)
	syncUntil(t, h, func() bool { return len(hostChanged(e)) > 0 })
	if all := strings.Join(hostChanged(e), "\n"); !strings.Contains(all, strconv.Itoa(100-(maxAuthChanges-1))+" more changes of users were made") {
		t.Errorf("%q", all)
	}
}

func TestAnUncheckedAlarmSurvivesARestartAndChangesStillInTheirHoldAreNotEvicted(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var a authTracker
	a.seed(now, []alarm.Alarm{{ID: "auth.users.unchecked"}})
	if c := a.conditions(now); len(c) != 1 || c[0].ID != "auth.users.unchecked" {
		t.Fatalf("%+v", c)
	}
	var b authTracker
	for i := 0; i < maxAuthChanges+5; i++ {
		b.noteChange(now, "users.create", "alice", "u"+strconv.Itoa(i), "viewer")
	}
	c := b.conditions(now.Add(time.Minute))
	keys := map[string]bool{}
	for _, x := range c {
		keys[x.Key] = true
	}
	if !keys["users.create:u0:viewer"] || !keys["more"] || len(c) != maxAuthChanges {
		t.Errorf("%d conditions, keys %v", len(c), keys)
	}
}

func TestHostChangesWithTheSameKeyAreNotAbsorbedByAnEarlierAlarm(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var a authTracker
	rec := func(seq uint64, action string) audit.Record {
		return audit.Record{Seq: seq, Time: now, Actor: "host:root", Source: "local", Action: action, Target: "bob", Result: audit.ResultOK, Detail: map[string]string{"role": "admin"}}
	}
	a.mu.Lock()
	for i, act := range []string{"cli.users.create", "cli.users.delete", "cli.users.create"} {
		a.noteHostChangeLocked(now, rec(uint64(10+i), act))
	}
	a.mu.Unlock()
	c := a.conditions(now)
	if len(c) != 3 {
		t.Fatalf("a change was absorbed: %+v", c)
	}
	for _, x := range c {
		if len(x.Key) > 64 {
			t.Errorf("key %q", x.Key)
		}
	}
	// the key can be seeded back, and an acknowledged alarm of an earlier run does not hide a new change with the same words
	var b authTracker
	b.seed(now, []alarm.Alarm{{ID: "auth.users.changed", Key: c[0].Key, Detail: c[0].Detail}})
	b.mu.Lock()
	b.noteHostChangeLocked(now, rec(99, "cli.users.create"))
	b.mu.Unlock()
	if got := b.conditions(now); len(got) != 2 {
		t.Errorf("%+v", got)
	}
}

func TestTheCountOfChangesThatDidNotFitSurvivesARestartAndSeedRunsOnce(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var a authTracker
	a.seed(now, []alarm.Alarm{{ID: "auth.users.changed", Key: "more", Detail: "40 more changes of users were made (the audit log has them)"}})
	a.mu.Lock()
	a.addMore(now, 5)
	a.mu.Unlock()
	if c := a.conditions(now); len(c) != 1 || !strings.HasPrefix(c[0].Detail, "45 more") {
		t.Errorf("%+v", c)
	}
	// a second seed (every sync calls it) does not give an alarm that has gone a second hold
	var b authTracker
	b.seed(now, nil)
	b.seed(now, []alarm.Alarm{{ID: "auth.users.changed", Key: "users.create:old:viewer", Detail: "x"}})
	if c := b.conditions(now); len(c) != 0 {
		t.Errorf("seeded again: %+v", c)
	}
}

func TestAMarkKeepsOnlyTheChangesAfterItAndTheCountOfTheOlderOnesIsNotInvented(t *testing.T) {
	now := time.Now()
	mk := func(seqs ...uint64) changeSet {
		var c changeSet
		for _, s := range seqs {
			c.add(audit.Record{Seq: s, Time: now}, true)
		}
		return c
	}
	// 40 changes were seen, the newest 5 kept (seqs 36..40), 35 dropped; a mark through 38 leaves two, and nothing older is pending
	c := mk(36, 37, 38, 39, 40)
	c.n = 40
	got := c.afterMark(38, now)
	if len(got.recs) != 2 || got.n != 2 {
		t.Errorf("%+v", got)
	}
	// a mark older than everything kept leaves them all, with the ones that were dropped still counted
	d := mk(36, 37, 38)
	d.n = 10
	got = d.afterMark(20, now)
	if len(got.recs) != 3 || got.n != 10 {
		t.Errorf("%+v", got)
	}
	// a mark newer than everything leaves nothing
	if got := d.afterMark(50, now); got.n != 0 || len(got.recs) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestAnUncheckedAlarmFromAnEarlierRunIsReadAgainAtOnce(t *testing.T) {
	e := alarmEngine(t)
	if err := e.Sync(authIDs, []alarm.Condition{{ID: "auth.users.unchecked", Detail: "x"}}); err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	h.clk.set(time.Now().UTC())
	serviceStart(t, h)
	syncUntil(t, h, func() bool { _, ok := authAlarms(t, e)["auth.users.unchecked"]; return !ok })
}

// A host change whose alarm exists only in memory (the state could not be written) is not marked as alarmed: a restart would lose it for good.
func TestAHostChangeIsNotMarkedAsAlarmedWhileTheAlarmIsNotOnDisk(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	dir := t.TempDir()
	e, err := alarm.New(filepath.Join(dir, "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	h.clk.set(time.Now().UTC())
	serviceStart(t, h)
	hostEvent(t, h, "cli.users.create", "backdoor", "admin", audit.ResultOK)
	serviceStart(t, h)                           // this run
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // the test takes the right to write away
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // gives it back so the directory can be removed
	syncUntil(t, h, func() bool { return len(hostChanged(e)) == 1 })
	for i := 0; i < 5; i++ {
		_ = h.srv.SyncAlarms()
		time.Sleep(30 * time.Millisecond)
	}
	if m, ok := markSeq(t, h); ok && m > 0 {
		t.Fatalf("marked as alarmed (through %d) while the alarm is not on disk", m)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // the test gives the right back
		t.Fatal(err)
	}
	syncUntil(t, h, func() bool { m, ok := markSeq(t, h); return ok && m > 0 })
}
